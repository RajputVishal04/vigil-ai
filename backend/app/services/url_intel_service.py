import asyncio
import base64
import ipaddress
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx
import whois

from app.core.config import settings
from app.schemas.common import HIGH_RISK_THRESHOLD, SUSPICIOUS_THRESHOLD, URLTelemetry

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
MAX_REDIRECT_HOPS = 5
HTTP_TIMEOUT = httpx.Timeout(5.0, connect=3.0, read=4.0)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rb.gy",
        "cutt.ly",
        "is.gd",
        "shorturl.at",
        "ow.ly",
        "rebrand.ly",
        "tiny.cc",
        "goo.gl",
        "buff.ly",
        "s.id",
        "lnkd.in",
    }
)

TRUSTED_CLOUD_DOMAINS: frozenset[str] = frozenset(
    {
        "1drv.ms",
        "onedrive.live.com",
        "onedrive.com",
        "sharepoint.com",
        "docs.google.com",
        "drive.google.com",
        "sheets.google.com",
        "slides.google.com",
        "forms.google.com",
        "dropbox.com",
        "dl.dropboxusercontent.com",
        "microsoft.com",
        "live.com",
        "office.com",
        "icloud.com",
        "box.com",
    }
)

BRAND_OFFICIAL_DOMAINS: dict[str, frozenset[str]] = {
    "sbi": frozenset(
        {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com", "yonosbi.com", "sbigeneral.in"}
    ),
    "hdfc": frozenset({"hdfcbank.com", "hdfc.com", "hdfcsec.com", "hdfclife.com", "hdfcergo.com"}),
    "icici": frozenset(
        {"icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"}
    ),
    "axis": frozenset({"axisbank.com", "axisdirect.in", "axismf.com"}),
    "kotak": frozenset({"kotak.com", "kotaksecurities.com", "kotaklife.com"}),
    "paytm": frozenset({"paytm.com", "paytmbank.com", "paytmmall.com"}),
    "phonepe": frozenset({"phonepe.com"}),
    "gpay": frozenset({"pay.google.com", "google.com"}),
    "amazon": frozenset(
        {"amazon.in", "amazon.com", "amzn.to", "amzn.in", "amazon.co.uk", "aws.amazon.com"}
    ),
    "flipkart": frozenset({"flipkart.com", "fkrt.it"}),
    "indiapost": frozenset({"indiapost.gov.in", "indiapostgdsonline.gov.in"}),
    "rbi": frozenset({"rbi.org.in"}),
    "uidai": frozenset({"uidai.gov.in"}),
    "aadhaar": frozenset({"uidai.gov.in"}),
    "epfo": frozenset({"epfindia.gov.in"}),
    "airtel": frozenset({"airtel.in", "airtel.com"}),
    "jio": frozenset({"jio.com", "jiomart.com", "jiocinema.com", "jiopay.com"}),
    "paypal": frozenset({"paypal.com", "paypal.me"}),
    "google": frozenset(
        {"google.com", "google.co.in", "youtube.com", "googleapis.com", "goo.gl", "g.co"}
    ),
    "microsoft": frozenset(
        {
            "microsoft.com",
            "live.com",
            "onedrive.com",
            "onedrive.live.com",
            "1drv.ms",
            "office.com",
            "sharepoint.com",
            "azure.com",
            "msn.com",
        }
    ),
    "whatsapp": frozenset({"whatsapp.com", "wa.me", "whatsapp.net"}),
}

_SHORT_SEGMENT_BRANDS: frozenset[str] = frozenset({"sbi", "rbi", "jio", "axis"})

LURE_WORD_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:kyc|verify|otp|login|signin|update|unblock|refund|claim)(?:$|[^a-z0-9])",
    re.IGNORECASE,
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

TRUSTED_CLOUD_NOTE = "Legitimate cloud-sharing link — verify sender before opening"

_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?://|[^\d])")
_VALID_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9]{2,59})$", re.IGNORECASE)

_COMMON_PUBLIC_TLDS: frozenset[str] = frozenset(
    {
        "com",
        "org",
        "net",
        "edu",
        "gov",
        "mil",
        "int",
        "info",
        "biz",
        "name",
        "pro",
        "aero",
        "coop",
        "museum",
        "app",
        "dev",
        "page",
        "cloud",
        "store",
        "shop",
        "online",
        "site",
        "tech",
        "space",
        "click",
        "link",
        "live",
        "work",
        "club",
        "buzz",
        "loan",
        "rest",
        "today",
        "email",
        "world",
        "group",
        "xyz",
        "top",
        "icu",
        "vip",
        "zip",
        "mov",
    }
)

_TRUNCATED_HOSTS: frozenset[str] = frozenset(
    {
        "docs.google",
        "drive.google",
        "sheets.google",
        "slides.google",
        "forms.google",
        "accounts.google",
        "mail.google",
        "onedrive.live",
        "login.live",
        "login.microsoftonline",
    }
)


def strip_trailing_url_punctuation(raw_url: str) -> str:
    """Strip sentence punctuation without masking truncated trailing dots on incomplete hosts."""
    cleaned = raw_url.strip().rstrip(",;)")
    if cleaned.endswith("."):
        without_dot = cleaned[:-1]
        parsed = urlsplit(normalize_url(without_dot))
        has_path = bool(parsed.path and parsed.path != "/")
        host = (parsed.hostname or "").lower()
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if has_path or len(tld) == 2 or tld in _COMMON_PUBLIC_TLDS:
            return without_dot
    return cleaned


def normalize_url(raw_url: str) -> str:
    """Normalize a URL string by adding https:// only when no URI scheme is present."""
    cleaned = raw_url.strip()
    if "://" in cleaned or _SCHEME_PREFIX_RE.match(cleaned):
        return cleaned
    return f"https://{cleaned}"


def _extract_domain(url: str) -> str:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    return host.removeprefix("www.")


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not host:
        return None
    bare = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        return None


def _is_ip_address(host: str) -> bool:
    return _parse_ip_literal(host) is not None


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    target: ipaddress.IPv4Address | ipaddress.IPv6Address = ip_obj
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        target = ip_obj.ipv4_mapped

    return (
        target.is_private
        or target.is_loopback
        or target.is_link_local
        or target.is_multicast
        or target.is_reserved
        or target.is_unspecified
        or not target.is_global
    )


def _matches_official_domain(host: str, official_domains: frozenset[str]) -> bool:
    cleaned = host.lower().strip().removeprefix("www.")
    return any(
        cleaned == domain or cleaned.endswith(f".{domain}")
        for domain in official_domains
    )


def is_trusted_cloud_domain(domain: str) -> bool:
    """Return True if domain exactly matches or is a subdomain of a trusted cloud provider."""
    cleaned = domain.lower().strip().removeprefix("www.")
    if not cleaned:
        return False
    return _matches_official_domain(cleaned, TRUSTED_CLOUD_DOMAINS)


def _is_internal_hostname(host: str) -> bool:
    cleaned = host.lower().strip(".")
    return (
        cleaned == "localhost"
        or cleaned.endswith(".localhost")
        or cleaned.endswith(".local")
        or cleaned.endswith(".internal")
    )


def is_valid_url_candidate(raw_url: str) -> bool:
    """Reject truncated line-wrap URL fragments while preserving SSRF-checked schemes/hosts."""
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return False

    normalized = normalize_url(cleaned)
    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return False

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return True  # Handled explicitly by SSRF scheme rejection

    host = (parsed.hostname or "").lower().rstrip()
    if not host or host.endswith(".") or ".." in host:
        return False

    if _is_ip_address(host) or _is_internal_hostname(host):
        return True

    if host in _TRUNCATED_HOSTS:
        return False

    labels = host.split(".")
    if len(labels) < 2:
        return False

    if not all(_VALID_HOST_LABEL_RE.match(label) for label in labels):
        return False

    return bool(_VALID_TLD_RE.match(labels[-1]))


def _is_suspicious_tld(domain: str) -> bool:
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def _detect_brand_impersonation(host: str) -> str | None:
    """Return impersonated brand if a known brand appears in a non-official host."""
    cleaned = host.lower().strip().removeprefix("www.")
    if not cleaned or _is_ip_address(cleaned):
        return None

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if _matches_official_domain(cleaned, official_domains):
            continue

        if brand in _SHORT_SEGMENT_BRANDS:
            if re.search(rf"(?:^|[.-]){re.escape(brand)}", cleaned):
                return brand
        elif brand in cleaned:
            return brand

    return None


def _is_apk_download(url: str) -> bool:
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return False
    return path.endswith(".apk")


def _collect_lexical_flags(url: str, domain: str) -> list[str]:
    """Collect static/lexical risk flags deterministically before any network fetch."""
    flags: list[str] = []
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().removeprefix("www.")
    check_domain = domain or host
    is_https = parsed.scheme.lower() == "https"
    is_trusted = is_trusted_cloud_domain(check_domain)

    if "@" in parsed.netloc:
        flags.append("URL contains '@' credential-obfuscation syntax")

    is_shortener = check_domain in URL_SHORTENERS and not is_trusted
    if is_shortener:
        flags.append(f"Uses URL shortener ({check_domain})")

    if _is_ip_address(check_domain):
        flags.append(f"Raw IP address host ({check_domain})")

    if _is_suspicious_tld(check_domain) and not is_trusted:
        flags.append(f"Suspicious TLD on domain ({check_domain})")

    impersonated_brand = _detect_brand_impersonation(check_domain)
    if impersonated_brand:
        flags.append(
            f"Brand impersonation suspected in host ({impersonated_brand} on {check_domain})"
        )

    if _is_apk_download(url):
        flags.append("Direct Android APK download path (.apk)")

    has_lure = bool(LURE_WORD_RE.search(url))
    if not is_https and not is_trusted:
        flags.append("Insecure HTTP connection (no HTTPS)")
        if has_lure and (impersonated_brand or is_shortener or _is_suspicious_tld(check_domain)):
            flags.append(
                "Combined phishing signals: brand/shortener/suspicious domain with lure keywords over plain HTTP"
            )

    return flags


async def _validate_target_ssrf(url: str) -> tuple[bool, str | None, bool]:
    """
    Validate scheme, hostname, and resolved DNS IPs against SSRF rules.
    Returns (is_allowed, block_reason, dns_failed).
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False, "SSRF blocked: malformed target URL", False

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, f"SSRF blocked: disallowed URL scheme ({scheme or 'missing'})", False

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False, "SSRF blocked: missing target hostname", False

    if _is_internal_hostname(host):
        return False, f"SSRF blocked: internal or local hostname ({host})", False

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            return False, f"SSRF blocked: non-public IP address ({host})", False
        return True, None, False

    port = parsed.port or (443 if scheme == "https" else 80)
    try:
        addr_infos = await asyncio.to_thread(
            socket.getaddrinfo,
            host,
            port,
            type=socket.SOCK_STREAM,
        )
    except OSError:
        return True, None, True

    if not addr_infos:
        return True, None, True

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        resolved_ip = _parse_ip_literal(ip_str)
        if resolved_ip is None or _is_disallowed_ip(resolved_ip):
            return False, f"SSRF blocked: {host} resolved to non-public IP ({ip_str})", False

    return True, None, False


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
    if not domain or _is_ip_address(domain) or _is_internal_hostname(domain):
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
            timeout=5.0,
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
    if not is_valid_url_candidate(telemetry.original_url) and not is_valid_url_candidate(
        telemetry.final_url
    ):
        return 0

    has_ssrf = any("ssrf blocked" in f.lower() for f in telemetry.risk_flags)
    if has_ssrf:
        return 95

    has_obfuscation = any("obfuscation" in f.lower() for f in telemetry.risk_flags)
    trusted_cloud = (
        is_trusted_cloud_domain(telemetry.domain)
        and not has_obfuscation
        and (telemetry.virustotal_malicious or 0) == 0
    )
    if trusted_cloud:
        return 0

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

    escalate_high_risk = False
    escalate_suspicious = False

    for flag in telemetry.risk_flags:
        lower = flag.lower()
        if "shortener" in lower:
            score += SUSPICIOUS_THRESHOLD
            escalate_suspicious = True
        elif "brand impersonation" in lower:
            score += 85
            escalate_high_risk = True
        elif "apk download" in lower:
            score += 85
            escalate_high_risk = True
        elif "combined phishing signals" in lower:
            score += 85
            escalate_high_risk = True
        elif "suspicious tld" in lower:
            score += 20
        elif "raw ip" in lower:
            score += 30
        elif "obfuscated" in lower or "obfuscation" in lower:
            score += 25
        elif "unreachable" in lower or "timed out" in lower:
            score += 5
        elif "login wall" in lower:
            score += 5

    if escalate_suspicious:
        score = max(score, SUSPICIOUS_THRESHOLD)
    if escalate_high_risk:
        score = max(score, 85, HIGH_RISK_THRESHOLD)

    return min(100, max(0, score))


async def _fetch_single_hop(client: httpx.AsyncClient, url: str) -> httpx.Response:
    """
    Fetch headers/status for one hop without downloading large response bodies.
    Supports both real httpx.AsyncClient.stream and simple mocked `.get()` clients.
    """
    stream_fn = getattr(client, "stream", None)
    if callable(stream_fn):
        async with stream_fn("GET", url) as response:  # type: ignore[misc]
            return response
    return await client.get(url)


async def inspect_url(url: str) -> URLTelemetry:
    """
    Compute static URL signals, guard against SSRF on every hop, trace bounded redirects,
    and gather WHOIS/VirusTotal intelligence.
    """
    original_url = url.strip()
    if not is_valid_url_candidate(original_url):
        request_url = normalize_url(original_url)
        parsed = urlsplit(request_url)
        return URLTelemetry(
            original_url=original_url,
            final_url=request_url,
            redirect_count=0,
            is_https=parsed.scheme.lower() == "https",
            domain=_extract_domain(request_url),
            domain_age_days=None,
            virustotal_malicious=None,
            risk_flags=[],
        )

    request_url = normalize_url(original_url)
    parsed_initial = urlsplit(request_url)
    initial_scheme = parsed_initial.scheme.lower()
    original_domain = _extract_domain(request_url)

    # Check scheme first before any lexical HTTP/trusted shortcut so file://, gopher://, etc. are always blocked
    if initial_scheme not in ALLOWED_SCHEMES:
        return URLTelemetry(
            original_url=original_url,
            final_url=request_url,
            redirect_count=0,
            is_https=False,
            domain=original_domain,
            domain_age_days=None,
            virustotal_malicious=None,
            risk_flags=[f"SSRF blocked: disallowed URL scheme ({initial_scheme or 'missing'})"],
        )

    risk_flags: list[str] = _collect_lexical_flags(request_url, original_domain)

    final_url = request_url
    redirect_count = 0
    status_code: int | None = None
    timed_out_or_unreachable = False
    ssrf_blocked = False

    async with httpx.AsyncClient(follow_redirects=False, timeout=HTTP_TIMEOUT) as client:
        current_url = request_url

        for hop in range(MAX_REDIRECT_HOPS + 1):
            allowed, block_reason, dns_failed = await _validate_target_ssrf(current_url)
            if not allowed:
                ssrf_blocked = True
                if block_reason:
                    risk_flags.append(block_reason)
                final_url = current_url
                break

            if dns_failed:
                timed_out_or_unreachable = True
                final_url = current_url
                break

            try:
                response = await _fetch_single_hop(client, current_url)
            except (httpx.HTTPError, ValueError):
                timed_out_or_unreachable = True
                final_url = current_url
                break

            status_code = response.status_code
            location = response.headers.get("location") if hasattr(response, "headers") else None
            history_len = len(getattr(response, "history", []) or [])

            if status_code in (301, 302, 303, 307, 308) and location:
                next_url = urljoin(current_url, location.strip())
                redirect_count += 1
                final_url = next_url
                if hop >= MAX_REDIRECT_HOPS:
                    risk_flags.append(f"Excessive redirects ({redirect_count} hops)")
                    break
                current_url = next_url
                continue

            if getattr(response, "url", None):
                final_url = str(response.url)
            else:
                final_url = current_url
            redirect_count = max(redirect_count, history_len)
            break

        parsed_final = urlsplit(final_url)
        is_https = parsed_final.scheme.lower() == "https"
        final_domain = _extract_domain(final_url) or original_domain
        has_obfuscation = any("obfuscation" in f.lower() for f in risk_flags)
        is_trusted = (
            (is_trusted_cloud_domain(original_domain) or is_trusted_cloud_domain(final_domain))
            and not has_obfuscation
            and not ssrf_blocked
        )

        # Merge lexical flags from final destination URL if redirected
        if final_url != request_url and not ssrf_blocked:
            risk_flags.extend(_collect_lexical_flags(final_url, final_domain))

        if is_trusted:
            # Remove any generic HTTP/TLD flags for trusted cloud domains; keep informational note when redirected/walled
            risk_flags = [
                f for f in risk_flags if "insecure http" not in f.lower()
            ]
            if timed_out_or_unreachable or status_code in (401, 403) or redirect_count > 0:
                risk_flags.append(TRUSTED_CLOUD_NOTE)
        elif not ssrf_blocked:
            if timed_out_or_unreachable:
                risk_flags.append("Destination URL unreachable or timed out")
            elif is_https and status_code in (401, 403):
                risk_flags.append(f"HTTPS login wall or access restricted (HTTP {status_code})")

            if redirect_count >= 3:
                risk_flags.append(f"Excessive redirects ({redirect_count} hops)")

        if ssrf_blocked or is_trusted:
            domain_age_days = None
            vt_malicious = None if ssrf_blocked else await _lookup_virustotal_malicious(final_url, client)
        else:
            domain_age_days, vt_malicious = await asyncio.gather(
                _lookup_domain_age_days(final_domain),
                _lookup_virustotal_malicious(final_url, client),
            )

    if not ssrf_blocked and not is_trusted and domain_age_days is not None and domain_age_days < 30:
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
