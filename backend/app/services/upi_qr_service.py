import re
from decimal import Decimal, InvalidOperation
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from app.schemas.common import HIGH_RISK_THRESHOLD, SUSPICIOUS_THRESHOLD, score_to_verdict
from app.schemas.qr import QRAnalyzeResponse, UPIInfo
from app.services.url_intel_service import inspect_url, score_url_telemetry

URL_IN_TEXT_RE = re.compile(r"(https?://[^\s<>\"')\]]+)", re.IGNORECASE)
DOMAIN_ONLY_RE = re.compile(r"^www\.[a-z0-9.-]+\.[a-z]{2,}(?:/.*)?$", re.IGNORECASE)
VPA_RE = re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$")
HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-zA-Z][a-zA-Z0-9-]*\b[^>]*>", re.IGNORECASE)

STANDARD_UPI_LIMIT_INR = Decimal("100000")
CRITICAL_UPI_PARAMS: frozenset[str] = frozenset({"pa", "am"})
OTHER_UPI_PARAMS: frozenset[str] = frozenset({"pn", "tn", "tr", "cu", "mc"})

PERSONAL_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "okicici",
        "okaxis",
        "okhdfcbank",
        "oksbi",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "upi",
        "apl",
        "fbl",
    }
)

AUTHORITY_RE = re.compile(
    r"\b(?:"
    r"bank|sbi|hdfc|icici|axis|kotak|pnb|bob|rbi|"
    r"electricity\s+board|electricity\s+dept|power\s+board|power\s+department|"
    r"kyc\s+team|kyc\s+desk|kyc\s+dept|"
    r"income\s+tax|customs|police|cbi|trai|"
    r"courier|india\s+post|fedex|dhl|bluedart|"
    r"government|govt"
    r")\b",
    re.IGNORECASE,
)

URGENCY_RE = re.compile(
    r"\b(?:"
    r"urgent|immediately|tonight|today\s+only|last\s+chance|final\s+warning|"
    r"pay\s+now|act\s+now|"
    r"within\s+\d+\s+(?:min|mins|minute|minutes|hour|hours|hr|hrs)|"
    r"expire|expiring|expires"
    r")\b",
    re.IGNORECASE,
)

THREAT_RE = re.compile(
    r"\b(?:"
    r"power\s+cut|disconnect|disconnection|electricity\s+cut|"
    r"account\s+blocked|blocked|suspended|deactivated|freeze|frozen|"
    r"penalty|legal\s+action|arrest|police\s+case"
    r")\b",
    re.IGNORECASE,
)

KYC_REWARD_RE = re.compile(
    r"\b(?:"
    r"kyc|verify|verification|unblock|update\s+pan|"
    r"refund|cashback|reward|prize|lottery|won|claim|voucher|gift|otp|pin"
    r")\b",
    re.IGNORECASE,
)


DISALLOWED_URL_SCHEMES: frozenset[str] = frozenset(
    {
        "file",
        "ftp",
        "ftps",
        "gopher",
        "javascript",
        "data",
        "vbscript",
        "ldap",
        "ldaps",
        "dict",
        "jar",
        "php",
        "sftp",
        "ssh",
        "telnet",
        "smb",
        "ws",
        "wss",
    }
)


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def _classify_payload(payload: str) -> Literal["upi", "url", "text"]:
    parsed = urlsplit(payload)
    scheme = parsed.scheme.lower()
    if scheme == "upi":
        return "upi"
    if (
        scheme in ("http", "https")
        or scheme in DISALLOWED_URL_SCHEMES
        or "://" in payload
        or DOMAIN_ONLY_RE.match(payload.lower())
    ):
        return "url"
    return "text"


def _first_non_empty(values_by_key: dict[str, list[str]], key: str) -> str | None:
    for value in values_by_key.get(key, []):
        if value:
            return value
    return None


def _is_personal_vpa(vpa: str) -> bool:
    if "@" not in vpa:
        return False
    local_part, handle = vpa.lower().split("@", 1)
    return handle in PERSONAL_UPI_HANDLES or bool(re.match(r"^\d{8,}$", local_part))


def _upi_action_advice(verdict: str, red_flags: list[str]) -> str:
    if verdict == "High Risk":
        return (
            "Do NOT authorize this payment or enter your UPI PIN. Scanning a QR code only "
            "debits money—never receives refunds or KYC verification. Report fraud at 1930 or "
            "cybercrime.gov.in."
        )
    if verdict == "Suspicious" or red_flags:
        return (
            "Suspicious indicators detected. Verify the payee directly through an official "
            "channel before proceeding, and confirm the recipient name and amount inside your UPI "
            "app before entering your PIN."
        )
    return (
        "Confirm the payee name and payment amount on your UPI app screen before entering your "
        "UPI PIN."
    )


def _url_action_advice(verdict: str, red_flags: list[str]) -> str:
    if verdict == "High Risk":
        return (
            "Do NOT open this link or submit personal credentials, OTPs, or banking details. "
            "If you already interacted or lost money, call 1930 or report at cybercrime.gov.in."
        )
    if verdict == "Suspicious":
        return (
            "Proceed with caution—verify the sender and domain independently via an official "
            "website or app before clicking or signing in."
        )
    if red_flags:
        return (
            "Verify the sender and destination domain carefully before opening this link."
        )
    return (
        "No scam or security risks detected. Still verify the domain before entering sensitive "
        "information."
    )


def _format_duplicate_values(values: list[str]) -> str:
    unique = list(dict.fromkeys(values))
    return ", ".join(repr(val) if val else "<blank>" for val in unique)


def _parse_upi_amount(raw_amount: str) -> tuple[Decimal | None, str | None, int, bool, bool]:
    """
    Strictly validate a non-empty UPI `am` string via Decimal without crashing.
    Returns (parsed_decimal, flag_message, score_points, escalate_suspicious, is_extreme_or_invalid).
    Blank `am=` strings are ignored cleanly.
    """
    trimmed = raw_amount.strip()
    if not trimmed:
        return None, None, 0, False, False

    cleaned = trimmed.replace(",", "")
    try:
        numeric = Decimal(cleaned)
    except InvalidOperation:
        return (
            None,
            f"Invalid non-numeric pre-filled UPI amount ({trimmed!r})",
            SUSPICIOUS_THRESHOLD,
            True,
            True,
        )

    if not numeric.is_finite():
        return (
            None,
            f"Invalid non-finite pre-filled UPI amount ({trimmed!r})",
            SUSPICIOUS_THRESHOLD,
            True,
            True,
        )

    if numeric <= 0:
        return (
            numeric,
            f"Invalid pre-filled UPI amount ({trimmed!r}): amount must be greater than zero",
            SUSPICIOUS_THRESHOLD,
            True,
            True,
        )

    if numeric > STANDARD_UPI_LIMIT_INR:
        return (
            numeric,
            (
                f"Pre-filled amount (INR {numeric:,.0f}) exceeds the standard general UPI "
                "transaction limit of INR 1,00,000 (higher limits are permitted only for select "
                "merchant categories)"
            ),
            45,
            True,
            True,
        )

    if numeric >= Decimal("10000"):
        return numeric, f"Pre-filled high payment amount (INR {numeric:,.0f})", 35, False, False

    if numeric >= Decimal("2000"):
        return numeric, None, 20, False, False

    return numeric, None, 0, False, False


def _analyze_upi_payload(raw_payload: str) -> QRAnalyzeResponse:
    cleaned = raw_payload.strip()
    parsed = urlsplit(cleaned)

    values_by_key: dict[str, list[str]] = {}
    for raw_key, raw_val in parse_qsl(parsed.query, keep_blank_values=True):
        key = raw_key.lower()
        values_by_key.setdefault(key, []).append(raw_val.strip())

    vpa = _first_non_empty(values_by_key, "pa") or ""
    payee_name = _first_non_empty(values_by_key, "pn")
    amount = _first_non_empty(values_by_key, "am")
    note = _first_non_empty(values_by_key, "tn")

    suspicious_flags: list[str] = []
    risk_score = 0
    escalate_suspicious = False
    has_critical_signal = False
    has_other_duplicate = False
    has_extreme_or_invalid_amount = False

    host_or_action = parsed.netloc.lower() or parsed.path.lower()
    if parsed.scheme.lower() != "upi" or host_or_action != "pay":
        suspicious_flags.append("Unexpected UPI URI action (expected upi://pay)")
        risk_score += 30
        has_critical_signal = True

    # Detect HTTP / UPI Parameter Pollution via duplicate keys
    duplicates = {k: vals for k, vals in values_by_key.items() if len(vals) > 1}
    has_critical_pollution = False

    for dup_key, dup_vals in duplicates.items():
        conflicting = len(set(dup_vals)) > 1
        formatted_vals = _format_duplicate_values(dup_vals)

        if dup_key in CRITICAL_UPI_PARAMS:
            has_critical_pollution = True
            has_critical_signal = True
            if conflicting:
                suspicious_flags.append(
                    f"Critical tampering / parameter pollution: duplicate '{dup_key}' parameter "
                    f"with conflicting values ({formatted_vals})"
                )
            else:
                suspicious_flags.append(
                    f"Critical tampering / parameter pollution: duplicate '{dup_key}' parameter "
                    f"({len(dup_vals)} occurrences)"
                )
            risk_score += 85
        elif dup_key in OTHER_UPI_PARAMS or dup_key:
            has_other_duplicate = True
            if conflicting:
                suspicious_flags.append(
                    f"Suspicious duplicate UPI parameter '{dup_key}' with conflicting values "
                    f"({formatted_vals})"
                )
                risk_score += 35
            else:
                suspicious_flags.append(
                    f"Suspicious duplicate UPI parameter '{dup_key}' ({len(dup_vals)} occurrences)"
                )
                risk_score += 25

    all_vpas = [val for val in values_by_key.get("pa", []) if val]
    vpa_invalid = not all_vpas or any(not VPA_RE.match(candidate) for candidate in all_vpas)
    if vpa_invalid:
        suspicious_flags.append("Missing or malformed UPI VPA address")
        risk_score += 35

    all_payees = [val for val in values_by_key.get("pn", []) if val]
    all_notes = [val for val in values_by_key.get("tn", []) if val]

    if any(HTML_TAG_RE.search(val) for val in all_payees):
        suspicious_flags.append("Suspicious HTML/script markup detected in payee name ('pn')")
        risk_score += SUSPICIOUS_THRESHOLD
        escalate_suspicious = True
        has_critical_signal = True

    if any(HTML_TAG_RE.search(val) for val in all_notes):
        suspicious_flags.append("Suspicious HTML/script markup detected in transaction note ('tn')")
        risk_score += SUSPICIOUS_THRESHOLD
        escalate_suspicious = True
        has_critical_signal = True

    normalized_payees = [_normalize_text(val) for val in all_payees if val]
    normalized_notes = [_normalize_text(val) for val in all_notes if val]
    combined_meta = _normalize_text(" ".join([*normalized_payees, *normalized_notes]))

    has_authority = bool(AUTHORITY_RE.search(combined_meta))
    has_urgency = bool(URGENCY_RE.search(combined_meta))
    has_threat = bool(THREAT_RE.search(combined_meta))
    has_kyc_reward = bool(KYC_REWARD_RE.search(combined_meta))

    if has_authority:
        if all_vpas and any(_is_personal_vpa(candidate) for candidate in all_vpas):
            suspicious_flags.append(
                "Payee or note references an authority/institution while using a personal VPA"
            )
            risk_score += 35
        else:
            suspicious_flags.append("Payee or note references a sensitive authority or institution")
            risk_score += 20

    if has_urgency:
        suspicious_flags.append("Urgency or time-pressure wording detected in UPI metadata")
        risk_score += 30

    if has_threat:
        suspicious_flags.append(
            "Threat or coercion wording (cut, block, legal action) detected in UPI metadata"
        )
        risk_score += 35

    if has_kyc_reward:
        suspicious_flags.append(
            "KYC, verification, or reward/cashback lure wording detected in UPI metadata"
        )
        risk_score += 30

    if URL_IN_TEXT_RE.search(combined_meta):
        suspicious_flags.append("URL embedded inside UPI metadata")
        risk_score += 25
        has_critical_signal = True

    valid_positive_amount = False
    for raw_am in values_by_key.get("am", []):
        parsed_am, amount_flag, amount_points, amount_escalate, is_extreme_invalid = (
            _parse_upi_amount(raw_am)
        )
        if parsed_am is not None and parsed_am > 0:
            valid_positive_amount = True
        if amount_flag:
            suspicious_flags.append(amount_flag)
            risk_score += amount_points
        if amount_escalate:
            escalate_suspicious = True
        if is_extreme_invalid:
            has_extreme_or_invalid_amount = True

    has_coercion_or_lure = has_urgency or has_threat or has_kyc_reward

    # High Risk combo: Authority/institution + (urgency OR threat OR KYC OR reward) + am > 0
    if has_authority and has_coercion_or_lure and valid_positive_amount:
        suspicious_flags.append(
            "Authority/institution name combined with urgency/threat/KYC wording and a pre-filled "
            "payment amount"
        )
        risk_score = max(risk_score, 85)
    if escalate_suspicious or suspicious_flags:
        risk_score = max(risk_score, SUSPICIOUS_THRESHOLD)

    if has_critical_pollution:
        risk_score = max(85, risk_score)

    if (
        has_authority
        and not has_coercion_or_lure
        and not has_critical_signal
        and not has_other_duplicate
        and not has_extreme_or_invalid_amount
        and not vpa_invalid
    ):
        # Authority name alone with neutral note must stay strictly below High Risk
        risk_score = min(risk_score, HIGH_RISK_THRESHOLD - 5)

    risk_score = min(100, max(0, risk_score))
    verdict = score_to_verdict(risk_score)
    deduped_flags = list(dict.fromkeys(suspicious_flags))
    action_advice = _upi_action_advice(verdict, deduped_flags)

    return QRAnalyzeResponse(
        payload_type="upi",
        risk_score=risk_score,
        verdict=verdict,
        red_flags=deduped_flags,
        upi_info=UPIInfo(
            vpa=vpa,
            payee_name=payee_name,
            amount=amount,
            note=note,
            suspicious_flags=deduped_flags,
        ),
        url_telemetry=None,
        action_advice=action_advice,
    )


async def _analyze_text_payload(raw_payload: str) -> QRAnalyzeResponse:
    red_flags: list[str] = []
    risk_score = 0
    url_telemetry = None

    embedded_urls = URL_IN_TEXT_RE.findall(raw_payload)
    if embedded_urls:
        url_telemetry = await inspect_url(embedded_urls[0])
        risk_score += score_url_telemetry(url_telemetry)
        red_flags.extend(url_telemetry.risk_flags)

    normalized = _normalize_text(raw_payload)
    signal_hits = sum(
        1
        for pattern in (AUTHORITY_RE, URGENCY_RE, THREAT_RE, KYC_REWARD_RE)
        if pattern.search(normalized)
    )
    if signal_hits >= 2:
        red_flags.append("Multiple social-engineering urgency/lure keywords detected in QR text")
        risk_score += 40
    elif signal_hits == 1:
        red_flags.append("Potential social-engineering keyword detected in QR text")
        risk_score += 20

    risk_score = min(100, max(0, risk_score))
    verdict = score_to_verdict(risk_score)
    deduped_flags = list(dict.fromkeys(red_flags))

    advice = (
        "Avoid acting on unsolicited QR text instructions or clicking embedded links. Report "
        "scams at 1930 or cybercrime.gov.in."
        if verdict == "High Risk"
        else "Verify the source of this QR text before trusting phone numbers, IDs, or instructions."
        if verdict == "Suspicious" or deduped_flags
        else "QR payload contains plain text with no detected scam indicators."
    )

    return QRAnalyzeResponse(
        payload_type="text",
        risk_score=risk_score,
        verdict=verdict,
        red_flags=deduped_flags,
        upi_info=None,
        url_telemetry=url_telemetry,
        action_advice=advice,
    )


async def analyze_qr_payload(raw_payload: str) -> QRAnalyzeResponse:
    """Analyze a decoded QR payload (UPI URI, URL, or raw text) safely."""
    cleaned = raw_payload.strip()
    payload_type = _classify_payload(cleaned)

    if payload_type == "upi":
        return _analyze_upi_payload(cleaned)

    if payload_type == "url":
        telemetry = await inspect_url(cleaned)
        risk_score = min(100, max(0, score_url_telemetry(telemetry)))
        verdict = score_to_verdict(risk_score)
        red_flags = list(telemetry.risk_flags)
        return QRAnalyzeResponse(
            payload_type="url",
            risk_score=risk_score,
            verdict=verdict,
            red_flags=red_flags,
            upi_info=None,
            url_telemetry=telemetry,
            action_advice=_url_action_advice(verdict, red_flags),
        )

    return await _analyze_text_payload(cleaned)
