import asyncio
import base64
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
import whois

from app.core.config import settings
from app.schemas.common import URLTelemetry

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "s.id",
        "lnkd.in",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        ".xyz",
        ".top",
        ".click",
        ".tk",
        ".ml",
        ".ga",
        ".cf",
        ".gq",
        ".work",
        ".zip",
        ".mov",
        ".loan",
        ".buzz",
        ".club",
        ".icu",
        ".rest",
        ".shop",
    }
)


def normalize_url(raw_url: str) -> str:
    """Normalize a URL string by adding an https:// scheme if omitted."""
    cleaned = raw_url.strip()
    if "://" not in cleaned:
        return f"https://{cleaned}"
    return cleaned


def _extract_domain(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return host.removeprefix("www.")


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_suspicious_tld(domain: str) -> bool:
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def _parse_whois_creation_date(creation_date: object) -> datetime | None:
    candidate: datetime | None = None
    if isinstance(creation_date, list):
        dates = [item for item in creation_date if isinstance(item, datetime)]
        if dates:
            candidate = min(
                dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
                for dt in dates
            )
    elif isinstance(creation_date, datetime):
        candidate = (
            creation_date.replace(tzinfo=timezone.utc)
            if creation_date.tzinfo is None
            else creation_date.astimezone(timezone.utc)
        )
    return candidate


async def _lookup_domain_age_days(domain: str) -> int | None:
    """Safely look up domain age in days via python-whois in a worker thread."""
    if not domain or _is_ip_address(domain):
        return None

    try:
        whois_data = await asyncio.wait_for(asyncio.to_thread(whois.whois, domain), timeout=5.0)
    except Exception:
        return None

    raw_creation = (
        whois_data.get("creation_date")
        if isinstance(whois_data, dict)
        else getattr(whois_data, "creation_date", None)
    )
    created_at = _parse_whois_creation_date(raw_creation)
    if created_at is None:
        return None

    age_days = (datetime.now(timezone.utc) - created_at).days
    return max(0, age_days)


async def _lookup_virustotal_malicious(url: str, client: httpx.AsyncClient) -> int | None:
    """Query VirusTotal v3 URL endpoint when VIRUSTOTAL_API_KEY is configured."""
    api_key = settings.virustotal_api_key.strip()
    if not api_key:
        return None

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = await client.get(
            endpoint,
            headers={"x-apikey": api_key, "Accept": "application/json"},
            timeout=6.0,
        )
    except httpx.HTTPError:
        return None

    if response.status_code != 200:
        return None

    try:
        payload = response.json()
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        return int(malicious)
    except (KeyError, TypeError, ValueError):
        return None


def _dedupe_flags(flags: list[str]) -> list[str]:
    return list(dict.fromkeys(flags))


def score_url_telemetry(telemetry: URLTelemetry) -> int:
    """Compute a deterministic 0-100 risk score from URL telemetry signals."""
    score = 0

    if telemetry.virustotal_malicious is not None and telemetry.virustotal_malicious > 0:
        score += min(80, 45 + telemetry.virustotal_malicious * 10)

    if telemetry.domain_age_days is not None:
        if telemetry.domain_age_days < 7:
            score += 40
        elif telemetry.domain_age_days < 30:
            score += 25

    if not telemetry.is_https:
        score += 20

    if telemetry.redirect_count >= 3:
        score += 15

    for flag in telemetry.risk_flags:
        lower = flag.lower()
        if "shortener" in lower:
            score += 20
        elif "suspicious tld" in lower:
            score += 20
        elif "raw ip" in lower:
            score += 30
        elif "obfuscated" in lower:
            score += 25
        elif "unreachable" in lower:
            score += 15

    return min(100, max(0, score))


async def inspect_url(url: str) -> URLTelemetry:
    """Trace redirects, HTTPS status, WHOIS domain age, and optional VirusTotal status."""
    original_url = url.strip()
    request_url = normalize_url(original_url)
    original_domain = _extract_domain(request_url)

    final_url = request_url
    redirect_count = 0
    risk_flags: list[str] = []

    if "@" in urlparse(request_url).netloc:
        risk_flags.append("URL contains '@' credential-obfuscation syntax")

    if original_domain in URL_SHORTENERS:
        risk_flags.append(f"Uses URL shortener ({original_domain})")

    async with httpx.AsyncClient(follow_redirects=True, timeout=8.0) as client:
        try:
            response = await client.get(request_url)
            final_url = str(response.url)
            redirect_count = len(response.history)
        except (httpx.HTTPError, ValueError):
            risk_flags.append("Destination URL unreachable or timed out")

        parsed_final = urlparse(final_url)
        is_https = parsed_final.scheme.lower() == "https"
        final_domain = _extract_domain(final_url) or original_domain

        if not is_https:
            risk_flags.append("Insecure HTTP connection (no HTTPS)")

        if redirect_count >= 3:
            risk_flags.append(f"Excessive redirects ({redirect_count} hops)")

        if _is_ip_address(final_domain):
            risk_flags.append(f"Raw IP address host ({final_domain})")

        if _is_suspicious_tld(final_domain):
            risk_flags.append(f"Suspicious TLD on destination domain ({final_domain})")

        domain_age_days, vt_malicious = await asyncio.gather(
            _lookup_domain_age_days(final_domain),
            _lookup_virustotal_malicious(final_url, client),
        )

    if domain_age_days is not None and domain_age_days < 30:
        risk_flags.append(f"Newly registered domain ({domain_age_days} days old)")

    if vt_malicious is not None and vt_malicious > 0:
        risk_flags.append(f"Flagged malicious by {vt_malicious} VirusTotal engines")

    return URLTelemetry(
        original_url=original_url,
        final_url=final_url,
        redirect_count=redirect_count,
        is_https=is_https,
        domain=final_domain,
        domain_age_days=domain_age_days,
        virustotal_malicious=vt_malicious,
        risk_flags=_dedupe_flags(risk_flags),
    )
