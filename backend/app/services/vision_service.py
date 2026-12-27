import asyncio
import base64
import inspect
import json
import re
from typing import Any

from groq import AsyncGroq

from app.core.config import settings
from app.schemas.common import URLTelemetry, score_to_verdict
from app.schemas.scam import ScamAnalyzeResponse
from app.services.url_intel_service import (
    inspect_url,
    is_valid_url_candidate,
    score_url_telemetry,
    strip_trailing_url_punctuation,
)

HTTP_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
UPI_URI_RE = re.compile(r"upi://pay\?[^\s<>\"')\]]+", re.IGNORECASE)
UPI_VPA_RE = re.compile(r"\b[a-zA-Z0-9._-]+@[a-zA-Z]{2,}\b")

_WRAPPED_URL_CONTINUE_RE = re.compile(
    r"(https?://[^\s<>\"')\]]+(?:/|\?|=|&|-|_|\.|%))\s*\r?\n\s*([^\s<>\"')\]]+)",
    re.IGNORECASE,
)

SYSTEM_PROMPT = """You are VigilAI, an Indian cybersecurity and anti-scam analyst.
Analyze the provided message or screenshot for phishing, social engineering, UPI fraud,
delivery/customs scams, fake job offers, KYC/bank impersonation, or investment scams.

CRITICAL ANALYSIS RULES:
1. Rejoin wrapped URLs: In chat screenshots, long URLs often wrap across multiple lines. Rejoin split URL segments into a single complete URL before placing them in `extracted_urls`. Never emit truncated URL fragments.
2. Distinguish chat bubble direction: In WhatsApp/SMS screenshots, right-side green/tinted outgoing bubbles are messages sent BY the user, while left-side incoming bubbles are received FROM another person. Do not misclassify the user's own outgoing chat as an incoming scam unless coercion or attacker traps are clearly present.
3. Require explicit malicious or social-engineering cues for High Risk (70-100): Only assign 70-100 when there is clear urgency/threats, authority/brand impersonation, OTP/PIN/KYC/credential demands, suspicious lookalike domains (e.g., amazon-win-today.in, sbi-kyc.xyz), fake prizes/lotteries, or unsolicited payment/QR collect requests.
4. Avoid false positives on benign content: Score normal personal chats, bank balance or error screenshots shared between contacts, legitimate PDFs, personal emails, and shared Google Sheets/Docs/OneDrive links without coercion cues as Safe (0-30) or low Suspicious (35-55), and note "Unverified context — confirm with sender" instead of labeling them fraud.
5. Recognize verified business trust signals: Treat official verified business indicators in screenshots (such as WhatsApp/RCS verified checkmarks with a "Business Account" label, official TRAI SMS headers, and standard "Reply STOP" opt-out footers) as trust signals; score routine promotional or wallet-credit alerts from verified business accounts as Safe (0-30) unless there is an external suspicious URL or an OTP/PIN/KYC demand.
6. Handle cropped email or newsletter screenshots carefully: When the sender address (`From:`) and hidden button/link destinations are not visible, do not assign an overly low score solely because of an "Unsubscribe" link or corporate footer; note in `red_flags` and `action_advice` to verify the sender domain and actual destination URL before clicking (score around 20-35 for promotional bulk emails with marketing urgency badges such as "FEW SPOTS LEFT", unless explicit phishing or credential-theft cues push it higher).

Return ONLY a valid JSON object matching this exact schema:
{
  "extracted_text": "string - full visible text from screenshot or submitted text",
  "scam_category": "string - e.g. 'UPI Fraud', 'Delivery Scam', 'Job Offer', 'Phishing', 'KYC Scam', or 'Safe'",
  "red_flags": ["string - concise social-engineering or technical red flags"],
  "extracted_urls": ["string - all complete URLs, shortened links, or upi:// URIs found"],
  "extracted_upi_ids": ["string - any standalone UPI VPAs like name@okicici"],
  "risk_score": 0,
  "action_advice": "string - clear next-step guidance tailored to India (for High Risk, mention helpline 1930 and cybercrime.gov.in)"
}

Scoring guide for risk_score (integer 0-100):
- 0-34: Safe (legitimate communication, normal personal chats, shared productivity docs without coercion)
- 35-69: Suspicious (unverified context, mild warning signs, or ambiguous links without strong coercion)
- 70-100: High Risk (clear scam, fake KYC/courier/bank/UPI collect trap, lookalike phishing domain)
"""


def get_groq_client() -> AsyncGroq:
    """Return an AsyncGroq client using configured credentials."""
    api_key = settings.groq_api_key.strip()
    if not api_key:
        raise RuntimeError("GROQ_API_KEY is not configured")
    return AsyncGroq(api_key=api_key)


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def _parse_groq_json(raw_content: str | None) -> dict[str, Any]:
    if not raw_content:
        raise ValueError("Groq returned an empty response")
    cleaned = _strip_json_fences(raw_content)
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError("Groq response JSON is not an object")
    return parsed


def _rejoin_wrapped_urls(text: str) -> str:
    """Rejoin URLs split across line breaks at URL delimiter boundaries."""
    updated = text
    for _ in range(4):
        next_text = _WRAPPED_URL_CONTINUE_RE.sub(r"\1\2", updated)
        if next_text == updated:
            break
        updated = next_text
    return updated


def _is_inspectable_web_url(candidate: str) -> bool:
    lower = candidate.strip().lower()
    if lower.startswith("upi://"):
        return False
    return is_valid_url_candidate(candidate)


def _collect_extracted_items(
    ai_payload: dict[str, Any], seed_text: str, extracted_text: str
) -> tuple[list[str], list[str], list[str]]:
    raw_urls: list[str] = []
    for item in ai_payload.get("extracted_urls", []) or []:
        if isinstance(item, str) and item.strip():
            cleaned = strip_trailing_url_punctuation(item)
            if cleaned.lower().startswith("upi://") or is_valid_url_candidate(cleaned):
                raw_urls.append(cleaned)

    combined_text = _rejoin_wrapped_urls(f"{seed_text}\n{extracted_text}")
    for match in HTTP_URL_RE.findall(combined_text):
        cleaned = strip_trailing_url_punctuation(match)
        if is_valid_url_candidate(cleaned):
            raw_urls.append(cleaned)
    for match in UPI_URI_RE.findall(combined_text):
        raw_urls.append(match.rstrip(".,;"))

    deduped_urls = list(dict.fromkeys(raw_urls))
    web_urls = [url for url in deduped_urls if _is_inspectable_web_url(url)]

    upi_ids: list[str] = []
    for item in ai_payload.get("extracted_upi_ids", []) or []:
        if isinstance(item, str) and item.strip():
            upi_ids.append(item.strip())
    for match in UPI_VPA_RE.findall(combined_text):
        domain_part = match.split("@", 1)[1]
        if "." not in domain_part:
            upi_ids.append(match)

    deduped_upi = list(dict.fromkeys(upi_ids))
    return deduped_urls, web_urls, deduped_upi


def _has_severe_url_risk(report: URLTelemetry, url_score: int) -> bool:
    """True when objective URL intelligence demonstrates high confidence risk."""
    if report.virustotal_malicious is not None and report.virustotal_malicious > 0:
        return True
    return url_score >= 70


def _combine_risk_score(ai_score: int, url_reports: list[URLTelemetry]) -> int:
    """Combine AI and URL risk scores without letting minor URL warnings force High Risk."""
    bounded_ai = min(100, max(0, ai_score))
    if not url_reports:
        return bounded_ai

    scored_reports = [(report, score_url_telemetry(report)) for report in url_reports]
    max_url_score = max(score for _, score in scored_reports)
    has_severe = any(_has_severe_url_risk(report, score) for report, score in scored_reports)

    if has_severe:
        combined = max(bounded_ai, max_url_score)
        if bounded_ai >= 35 and max_url_score >= 35:
            combined = min(100, combined + 10)
        return combined

    if bounded_ai < 35:
        # AI considers message Safe and there is no severe URL threat (no VT hits / <70 score).
        if max_url_score < 35:
            return max(bounded_ai, max_url_score)
        blended = round(bounded_ai * 0.4 + max_url_score * 0.6)
        return min(55, max(bounded_ai, blended))

    combined = max(bounded_ai, max_url_score)
    if max_url_score >= 35:
        combined = min(100, combined + 10)
    return combined


def _ensure_action_advice(advice: str, verdict: str) -> str:
    cleaned = advice.strip()
    if not cleaned:
        if verdict == "High Risk":
            cleaned = (
                "Do not click links, share OTPs/PINs, or send money. Block the sender immediately."
            )
        elif verdict == "Suspicious":
            cleaned = (
                "Unverified context — confirm directly with the sender through official channels "
                "before clicking links or taking action."
            )
        else:
            cleaned = "No scam indicators detected. Remain cautious with unsolicited links or payments."

    if verdict == "High Risk" and "1930" not in cleaned and "cybercrime.gov.in" not in cleaned.lower():
        cleaned = (
            f"{cleaned.rstrip('.')}."
            " Report cyber fraud immediately by calling 1930 or visiting cybercrime.gov.in."
        )
    return cleaned


async def _build_scam_response(
    ai_payload: dict[str, Any], seed_text: str = ""
) -> ScamAnalyzeResponse:
    extracted_text = str(ai_payload.get("extracted_text") or seed_text).strip()
    scam_category = str(ai_payload.get("scam_category") or "Unknown").strip()

    red_flags = [
        str(flag).strip()
        for flag in (ai_payload.get("red_flags") or [])
        if isinstance(flag, str) and flag.strip()
    ]

    extracted_urls, web_urls, upi_ids = _collect_extracted_items(
        ai_payload, seed_text=seed_text, extracted_text=extracted_text
    )

    if upi_ids:
        red_flags.append(f"Extracted UPI ID(s): {', '.join(upi_ids)}")

    url_reports: list[URLTelemetry] = []
    if web_urls:
        url_reports = list(await asyncio.gather(*(inspect_url(url) for url in web_urls)))
        for report in url_reports:
            red_flags.extend(report.risk_flags)

    try:
        raw_score = int(ai_payload.get("risk_score", 0))
    except (TypeError, ValueError):
        raw_score = 0

    final_score = _combine_risk_score(raw_score, url_reports)
    verdict = score_to_verdict(final_score)

    if verdict != "Safe" and scam_category.lower() == "safe":
        scam_category = "Phishing" if url_reports else "Suspicious Activity"

    advice = _ensure_action_advice(str(ai_payload.get("action_advice") or ""), verdict)

    return ScamAnalyzeResponse(
        risk_score=final_score,
        verdict=verdict,
        scam_category=scam_category,
        extracted_text=extracted_text,
        red_flags=list(dict.fromkeys(red_flags)),
        extracted_urls=extracted_urls,
        url_reports=url_reports,
        action_advice=advice,
    )


async def _run_groq_analysis(
    messages: list[dict[str, Any]], model: str, seed_text: str = ""
) -> ScamAnalyzeResponse:
    client = get_groq_client()
    try:
        completion = await client.chat.completions.create(
            model=model,
            temperature=0.1,
            response_format={"type": "json_object"},
            messages=messages,  # type: ignore[arg-type]
        )
    finally:
        close_fn = getattr(client, "close", None)
        if inspect.iscoroutinefunction(close_fn):
            await close_fn()

    ai_payload = _parse_groq_json(completion.choices[0].message.content)
    return await _build_scam_response(ai_payload, seed_text=seed_text)


async def analyze_scam_text(text: str, channel: str = "whatsapp") -> ScamAnalyzeResponse:
    """Analyze suspicious message text with the configured Groq text model and URL telemetry."""
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"Channel: {channel}\nMessage text:\n{text}",
        },
    ]
    return await _run_groq_analysis(messages, model=settings.GROQ_TEXT_MODEL, seed_text=text)


async def analyze_scam_image(
    image_bytes: bytes, content_type: str, channel: str = "screenshot"
) -> ScamAnalyzeResponse:
    """Analyze an uploaded screenshot with the configured Groq vision model and URL telemetry."""
    encoded = base64.b64encode(image_bytes).decode("ascii")
    data_url = f"data:{content_type};base64,{encoded}"

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": [
                {
                    "type": "text",
                    "text": (
                        f"Channel: {channel}. Extract all visible text, hidden URLs, and UPI "
                        "IDs from this screenshot and evaluate for scam risk."
                    ),
                },
                {
                    "type": "image_url",
                    "image_url": {"url": data_url},
                },
            ],
        },
    ]
    return await _run_groq_analysis(messages, model=settings.GROQ_VISION_MODEL)
