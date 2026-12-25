import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.main import app
from app.schemas.common import URLTelemetry
from app.services import vision_service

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
