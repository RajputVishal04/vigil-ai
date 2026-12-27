import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.main import app
from app.schemas.common import URLTelemetry
from app.services import url_intel_service, vision_service

client = TestClient(app)


def _mock_groq_client(response_payload: dict):
    captured: dict = {}

    async def _fake_create(**kwargs):
        captured.update(kwargs)
        content = json.dumps(response_payload)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content))]
        )

    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=AsyncMock(side_effect=_fake_create)))
    )
    return fake_client, captured


def test_scam_analyze_text_phishing_with_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": "Your IndiaPost parcel is held. Pay Rs 49 at https://indiapost-fee.xyz/pay",
        "scam_category": "Delivery Scam",
        "red_flags": ["Impersonates IndiaPost customs fee", "Urgent payment request"],
        "extracted_urls": ["https://indiapost-fee.xyz/pay"],
        "extracted_upi_ids": [],
        "risk_score": 82,
        "action_advice": "Do not pay or click the link. Report to 1930 or cybercrime.gov.in.",
    }
    fake_client, captured = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    fake_telemetry = URLTelemetry(
        original_url="https://indiapost-fee.xyz/pay",
        final_url="https://indiapost-fee.xyz/pay",
        redirect_count=0,
        is_https=True,
        domain="indiapost-fee.xyz",
        domain_age_days=5,
        virustotal_malicious=2,
        risk_flags=[
            "Suspicious TLD on destination domain (indiapost-fee.xyz)",
            "Newly registered domain (5 days old)",
            "Flagged malicious by 2 VirusTotal engines",
        ],
    )
    monkeypatch.setattr(vision_service, "inspect_url", AsyncMock(return_value=fake_telemetry))

    response = client.post(
        "/api/v1/scam/analyze-text",
        json={
            "text": "Your IndiaPost parcel is held. Pay Rs 49 at https://indiapost-fee.xyz/pay",
            "channel": "sms",
        },
    )
    assert response.status_code == 200
    assert captured["model"] == settings.GROQ_TEXT_MODEL

    data = response.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 82
    assert data["scam_category"] == "Delivery Scam"
    assert "https://indiapost-fee.xyz/pay" in data["extracted_urls"]
    assert len(data["url_reports"]) == 1
    assert data["url_reports"][0]["domain"] == "indiapost-fee.xyz"
    assert "1930" in data["action_advice"]


def test_scam_analyze_text_url_intel_escalates_verdict(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": "Check your account here: https://mybank-verify.xyz/auth",
        "scam_category": "Safe",
        "red_flags": [],
        "extracted_urls": ["https://mybank-verify.xyz/auth"],
        "extracted_upi_ids": [],
        "risk_score": 15,
        "action_advice": "Looks normal.",
    }
    fake_client, _ = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    malicious_telemetry = URLTelemetry(
        original_url="https://mybank-verify.xyz/auth",
        final_url="http://mybank-verify.xyz/auth",
        redirect_count=3,
        is_https=False,
        domain="mybank-verify.xyz",
        domain_age_days=2,
        virustotal_malicious=3,
        risk_flags=[
            "Insecure HTTP connection (no HTTPS)",
            "Newly registered domain (2 days old)",
            "Flagged malicious by 3 VirusTotal engines",
        ],
    )
    monkeypatch.setattr(vision_service, "inspect_url", AsyncMock(return_value=malicious_telemetry))

    response = client.post(
        "/api/v1/scam/analyze-text",
        json={"text": "Check your account here: https://mybank-verify.xyz/auth"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert data["scam_category"] != "Safe"
    assert "1930" in data["action_advice"]


def test_scam_analyze_text_missing_groq_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "")
    response = client.post(
        "/api/v1/scam/analyze-text",
        json={"text": "Hello, meeting is at 4 PM."},
    )
    assert response.status_code == 503


def test_scam_analyze_image_valid_png(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": "Congrats! Scan & pay Rs 1 to claim cashback via scammer@ybl",
        "scam_category": "UPI Fraud",
        "red_flags": ["Cashback lure requesting UPI payment", "Suspicious personal UPI ID"],
        "extracted_urls": [],
        "extracted_upi_ids": ["scammer@ybl"],
        "risk_score": 88,
        "action_advice": "Never pay to receive cashback.",
    }
    fake_client, captured = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-content"
    response = client.post(
        "/api/v1/scam/analyze-image",
        files={"file": ("screenshot.png", png_bytes, "image/png")},
        data={"channel": "whatsapp"},
    )
    assert response.status_code == 200
    assert captured["model"] == settings.GROQ_VISION_MODEL

    user_content = captured["messages"][1]["content"]
    assert user_content[1]["type"] == "image_url"
    assert user_content[1]["image_url"]["url"].startswith("data:image/png;base64,")

    data = response.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] == 88
    assert data["scam_category"] == "UPI Fraud"
    assert any("scammer@ybl" in flag for flag in data["red_flags"])
    assert "1930" in data["action_advice"]


def test_scam_analyze_image_rejects_non_image():
    response = client.post(
        "/api/v1/scam/analyze-image",
        files={"file": ("notes.pdf", b"%PDF-1.4", "application/pdf")},
    )
    assert response.status_code == 400


def test_scam_analyze_image_rejects_oversized_file():
    oversized = b"a" * (5 * 1024 * 1024 + 1)
    response = client.post(
        "/api/v1/scam/analyze-image",
        files={"file": ("huge.png", oversized, "image/png")},
    )
    assert response.status_code == 413


def test_scam_analyze_image_rejects_empty_file():
    response = client.post(
        "/api/v1/scam/analyze-image",
        files={"file": ("empty.png", b"", "image/png")},
    )
    assert response.status_code == 400


def test_default_groq_models(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("GROQ_TEXT_MODEL", raising=False)
    monkeypatch.delenv("GROQ_VISION_MODEL", raising=False)
    default_settings = Settings(_env_file=None)
    assert default_settings.GROQ_TEXT_MODEL == "openai/gpt-oss-120b"
    assert default_settings.GROQ_VISION_MODEL == "qwen/qwen3.8-27b"


def test_scam_forwarded_onedrive_and_google_sheets_safe(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    monkeypatch.setattr(settings, "virustotal_api_key", "")

    wrapped_text = (
        "Hey team, forwarded Q4 budget sheet and deck:\n"
        "https://docs.google.com/spreadsheets/d/\n"
        "1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit\n"
        "Backup OneDrive: https://1drv.ms/x/s!Ag8xK92"
    )
    ai_json = {
        "extracted_text": wrapped_text,
        "scam_category": "Safe",
        "red_flags": [],
        # Intentionally include a truncated fragment alongside the wrapped text to test filtering + rejoining
        "extracted_urls": ["https://docs.google."],
        "extracted_upi_ids": [],
        "risk_score": 12,
        "action_advice": "Shared productivity links look normal. Confirm with the sender if unexpected.",
    }
    fake_client, _ = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    class _CloudHttpClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            if "1drv.ms" in url:
                history = [
                    httpx.Response(status_code=302, request=httpx.Request("GET", url))
                    for _ in range(4)
                ]
                return httpx.Response(
                    status_code=200,
                    request=httpx.Request("GET", "https://onedrive.live.com/view.aspx?id=42"),
                    history=history,
                )
            return httpx.Response(
                status_code=401,
                request=httpx.Request("GET", url),
            )

    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _CloudHttpClient)
    monkeypatch.setattr(vision_service, "inspect_url", url_intel_service.inspect_url)

    response = client.post(
        "/api/v1/scam/analyze-text",
        json={"text": wrapped_text, "channel": "whatsapp"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "Safe"
    assert data["risk_score"] < 35
    assert "https://docs.google." not in data["extracted_urls"]
    assert (
        "https://docs.google.com/spreadsheets/d/1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms/edit"
        in data["extracted_urls"]
    )
    assert "https://1drv.ms/x/s!Ag8xK92" in data["extracted_urls"]
    assert all(report["domain"] in ("docs.google.com", "onedrive.live.com") for report in data["url_reports"])


def test_scam_benign_outgoing_bank_balance_screenshot(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": "Sent you my bank balance PDF and error screenshot, please check",
        "scam_category": "Safe",
        "red_flags": [],
        "extracted_urls": [],
        "extracted_upi_ids": [],
        "risk_score": 18,
        "action_advice": "Unverified context — confirm with sender if unexpected.",
    }
    fake_client, captured = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png"
    response = client.post(
        "/api/v1/scam/analyze-image",
        files={"file": ("chat.png", png_bytes, "image/png")},
        data={"channel": "whatsapp"},
    )
    assert response.status_code == 200
    system_msg = captured["messages"][0]["content"]
    assert "right-side green/tinted outgoing bubbles" in system_msg
    assert "Rejoin wrapped URLs" in system_msg

    data = response.json()
    assert data["verdict"] in ("Safe", "Suspicious")
    assert data["risk_score"] <= 55


def test_scam_minor_url_warning_cannot_override_safe_ai_into_high_risk(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": "Read my new portfolio blog at http://myportfolio.example/post",
        "scam_category": "Safe",
        "red_flags": [],
        "extracted_urls": ["http://myportfolio.example/post"],
        "extracted_upi_ids": [],
        "risk_score": 10,
        "action_advice": "No scam indicators detected.",
    }
    fake_client, _ = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    mild_telemetry = URLTelemetry(
        original_url="http://myportfolio.example/post",
        final_url="http://myportfolio.example/post",
        redirect_count=0,
        is_https=False,
        domain="myportfolio.example",
        domain_age_days=20,
        virustotal_malicious=None,
        risk_flags=[
            "Insecure HTTP connection (no HTTPS)",
            "Newly registered domain (20 days old)",
        ],
    )
    monkeypatch.setattr(vision_service, "inspect_url", AsyncMock(return_value=mild_telemetry))

    response = client.post(
        "/api/v1/scam/analyze-text",
        json={"text": "Read my new portfolio blog at http://myportfolio.example/post"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] != "High Risk"
    assert data["risk_score"] <= 55


@pytest.mark.parametrize(
    ("text", "url", "final_url", "category", "ai_score", "vt_hits"),
    [
        (
            "IndiaPost parcel held at customs. Update address urgently at https://bit.ly/indiapost-kyc",
            "https://bit.ly/indiapost-kyc",
            "http://indiapost-kyc.xyz/pay",
            "Delivery Scam",
            86,
            3,
        ),
        (
            "Congratulations! You won an Amazon voucher. Claim now at https://amazon-win-today.in/claim",
            "https://amazon-win-today.in/claim",
            "https://amazon-win-today.in/claim",
            "Phishing",
            88,
            1,
        ),
    ],
)
def test_scam_real_phishing_still_high_risk(
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    url: str,
    final_url: str,
    category: str,
    ai_score: int,
    vt_hits: int,
):
    monkeypatch.setattr(settings, "groq_api_key", "test-groq-key")
    ai_json = {
        "extracted_text": text,
        "scam_category": category,
        "red_flags": ["Impersonation and urgent call-to-action", "Suspicious phishing domain"],
        "extracted_urls": [url],
        "extracted_upi_ids": [],
        "risk_score": ai_score,
        "action_advice": "Do not click the link or pay.",
    }
    fake_client, _ = _mock_groq_client(ai_json)
    monkeypatch.setattr(vision_service, "get_groq_client", lambda: fake_client)

    phishing_telemetry = URLTelemetry(
        original_url=url,
        final_url=final_url,
        redirect_count=2,
        is_https=final_url.startswith("https://"),
        domain=final_url.split("/")[2],
        domain_age_days=3,
        virustotal_malicious=vt_hits,
        risk_flags=[
            "Newly registered domain (3 days old)",
            f"Flagged malicious by {vt_hits} VirusTotal engines",
        ],
    )
    monkeypatch.setattr(vision_service, "inspect_url", AsyncMock(return_value=phishing_telemetry))

    response = client.post("/api/v1/scam/analyze-text", json={"text": text})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert "1930" in data["action_advice"]
    assert "cybercrime.gov.in" in data["action_advice"]
