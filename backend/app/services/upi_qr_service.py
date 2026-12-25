import re
from typing import Literal
from urllib.parse import parse_qs, urlparse

from app.schemas.common import score_to_verdict
from app.schemas.qr import QRAnalyzeResponse, UPIInfo
from app.services.url_intel_service import inspect_url, score_url_telemetry

URL_IN_TEXT_RE = re.compile(r"(https?://[^\s<>\"')\]]+)", re.IGNORECASE)
DOMAIN_ONLY_RE = re.compile(r"^www\.[a-z0-9.-]+\.[a-z]{2,}(?:/.*)?$", re.IGNORECASE)
VPA_RE = re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$")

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

IMPERSONATION_KEYWORDS: tuple[str, ...] = (
    "bank",
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "rbi",
    "kyc",
    "customs",
    "courier",
    "fedex",
    "dhl",
    "bluedart",
    "support",
    "helpdesk",
    "refund",
    "govt",
    "government",
    "income tax",
    "police",
    "cbi",
    "trai",
    "electricity",
    "verification",
)

URGENCY_LURE_KEYWORDS: tuple[str, ...] = (
    "urgent",
    "immediately",
    "kyc",
    "verify",
    "claim",
    "refund",
    "cashback",
    "reward",
    "prize",
    "lottery",
    "penalty",
    "fine",
    "customs",
    "parcel",
    "blocked",
    "suspended",
    "expire",
    "receive",
    "collect",
    "otp",
    "pin",
)


def _classify_payload(payload: str) -> Literal["upi", "url", "text"]:
    lower = payload.lower()
    if lower.startswith("upi://") or lower.startswith("upi:"):
        return "upi"
    if lower.startswith("http://") or lower.startswith("https://") or DOMAIN_ONLY_RE.match(lower):
        return "url"
    return "text"


def _get_query_param(params: dict[str, list[str]], key: str) -> str | None:
    values = params.get(key)
    if not values:
        return None
    value = values[0].strip()
    return value or None


def _is_personal_vpa(vpa: str) -> bool:
    if "@" not in vpa:
        return False
    local_part, handle = vpa.lower().split("@", 1)
    return handle in PERSONAL_UPI_HANDLES or bool(re.match(r"^\d{8,}$", local_part))


def _upi_action_advice(verdict: str) -> str:
    if verdict == "High Risk":
        return (
            "Do NOT authorize this payment or enter your UPI PIN. Scanning a QR code only "
            "debits money—never receives refunds or KYC verification. Report fraud at 1930 or "
            "cybercrime.gov.in."
        )
    if verdict == "Suspicious":
        return (
            "Verify the payee directly through an official number before scanning, and confirm "
            "the recipient name and amount in your UPI app prior to entering your PIN."
        )
    return (
        "No obvious UPI manipulation signals detected. Confirm the payee name and amount on "
        "your UPI app screen before entering your PIN."
    )


def _url_action_advice(verdict: str) -> str:
    if verdict == "High Risk":
        return (
            "Do NOT open this link or submit personal credentials or banking details. If you "
            "already interacted or lost money, call 1930 or report at cybercrime.gov.in."
        )
    if verdict == "Suspicious":
        return (
            "Proceed with caution—verify the domain independently via an official website or app "
            "before signing in or sharing sensitive information."
        )
    return "Link shows standard security signals, but still verify the domain before signing in."


def _analyze_upi_payload(raw_payload: str) -> QRAnalyzeResponse:
    parsed = urlparse(raw_payload)
    params = parse_qs(parsed.query, keep_blank_values=False)

    vpa = _get_query_param(params, "pa") or ""
    payee_name = _get_query_param(params, "pn")
    amount = _get_query_param(params, "am")
    note = _get_query_param(params, "tn")

    suspicious_flags: list[str] = []
    risk_score = 0

    if not vpa or not VPA_RE.match(vpa):
        suspicious_flags.append("Missing or malformed UPI VPA address")
        risk_score += 35

    payee_lower = (payee_name or "").lower()
    if payee_lower and any(kw in payee_lower for kw in IMPERSONATION_KEYWORDS):
        if vpa and _is_personal_vpa(vpa):
            suspicious_flags.append(
                "Payee name impersonates a bank, courier, or authority using a personal VPA"
            )
            risk_score += 45
        else:
            suspicious_flags.append("Payee name references a sensitive authority or institution")
            risk_score += 20

    if amount is not None:
        try:
            numeric_amount = float(amount)
            if numeric_amount >= 10000:
                suspicious_flags.append(f"Pre-filled high payment amount (INR {numeric_amount:,.0f})")
                risk_score += 35
            elif numeric_amount >= 2000:
                suspicious_flags.append(f"Pre-filled payment amount (INR {numeric_amount:,.0f})")
                risk_score += 20
            elif numeric_amount <= 0:
                suspicious_flags.append("Invalid pre-filled UPI amount")
                risk_score += 10
        except ValueError:
            suspicious_flags.append("Non-numeric pre-filled UPI amount")
            risk_score += 15

    combined_meta = f"{payee_name or ''} {note or ''}".lower()
    matched_lures = [kw for kw in URGENCY_LURE_KEYWORDS if kw in combined_meta]
    if matched_lures:
        suspicious_flags.append(
            "Urgency or deceptive reward/KYC wording in UPI note or payee metadata"
        )
        risk_score += 30

    if URL_IN_TEXT_RE.search(combined_meta):
        suspicious_flags.append("URL embedded inside UPI metadata")
        risk_score += 25

    risk_score = min(100, risk_score)
    verdict = score_to_verdict(risk_score)

    return QRAnalyzeResponse(
        payload_type="upi",
        risk_score=risk_score,
        verdict=verdict,
        red_flags=suspicious_flags,
        upi_info=UPIInfo(
            vpa=vpa,
            payee_name=payee_name,
            amount=amount,
            note=note,
            suspicious_flags=suspicious_flags,
        ),
        url_telemetry=None,
        action_advice=_upi_action_advice(verdict),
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

    lower = raw_payload.lower()
    matched_keywords = [kw for kw in URGENCY_LURE_KEYWORDS if kw in lower]
    if len(matched_keywords) >= 2:
        red_flags.append("Multiple social-engineering urgency/lure keywords detected in QR text")
        risk_score += 40
    elif matched_keywords:
        red_flags.append("Potential social-engineering keyword detected in QR text")
        risk_score += 20

    risk_score = min(100, risk_score)
    verdict = score_to_verdict(risk_score)

    advice = (
        "Avoid acting on unsolicited QR text instructions or clicking embedded links. Report "
        "scams at 1930 or cybercrime.gov.in."
        if verdict == "High Risk"
        else "Verify the source of this QR text before trusting phone numbers, IDs, or instructions."
        if verdict == "Suspicious"
        else "QR payload contains plain text with no detected scam indicators."
    )

    return QRAnalyzeResponse(
        payload_type="text",
        risk_score=risk_score,
        verdict=verdict,
        red_flags=list(dict.fromkeys(red_flags)),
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
        risk_score = score_url_telemetry(telemetry)
        verdict = score_to_verdict(risk_score)
        return QRAnalyzeResponse(
            payload_type="url",
            risk_score=risk_score,
            verdict=verdict,
            red_flags=list(telemetry.risk_flags),
            upi_info=None,
            url_telemetry=telemetry,
            action_advice=_url_action_advice(verdict),
        )

    return await _analyze_text_payload(cleaned)
