from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.services import url_intel_service

client = TestClient(app)


def _mock_httpx_client_factory(
    final_url: str,
    redirect_count: int = 0,
    vt_malicious: int | None = None,
):
    class _FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            if "virustotal.com" in url:
                if vt_malicious is None:
                    return httpx.Response(status_code=429, request=httpx.Request("GET", url))
                return httpx.Response(
                    status_code=200,
                    json={"data": {"attributes": {"last_analysis_stats": {"malicious": vt_malicious}}}},
                    request=httpx.Request("GET", url),
                )

            history = [
                httpx.Response(status_code=302, request=httpx.Request("GET", url))
                for _ in range(redirect_count)
            ]
            return httpx.Response(
                status_code=200,
                request=httpx.Request("GET", final_url),
                history=history,
            )

    return _FakeAsyncClient


def test_qr_analyze_upi_phishing():
    payload = (
        "upi://pay?pa=9876543210@okicici&pn=HDFC%20KYC%20Helpdesk"
        "&am=15000&tn=Urgent%20KYC%20verify%20to%20claim%20refund"
    )
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert data["upi_info"]["vpa"] == "9876543210@okicici"
    assert data["upi_info"]["payee_name"] == "HDFC KYC Helpdesk"
    assert data["upi_info"]["amount"] == "15000"
    assert data["upi_info"]["note"] == "Urgent KYC verify to claim refund"
    assert len(data["red_flags"]) >= 3
    assert "1930" in data["action_advice"]
    assert "cybercrime.gov.in" in data["action_advice"]


def test_qr_analyze_upi_safe_merchant():
    payload = "upi://pay?pa=raju.tea@okicici&pn=Raju%20Tea%20Stall&am=25&tn=Masala%20Chai"
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "Safe"
    assert data["risk_score"] == 0
    assert data["red_flags"] == []


def test_qr_analyze_normal_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(
        url_intel_service.httpx,
        "AsyncClient",
        _mock_httpx_client_factory("https://docs.python.org/3/", redirect_count=0),
    )
    old_date = datetime.now(timezone.utc) - timedelta(days=3650)
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(return_value={"creation_date": old_date}),
    )

    response = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://docs.python.org/3/"})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "Safe"
    assert data["risk_score"] == 0
    assert data["url_telemetry"]["is_https"] is True
    assert data["url_telemetry"]["domain"] == "docs.python.org"
    assert data["url_telemetry"]["domain_age_days"] >= 3649
    assert data["url_telemetry"]["virustotal_malicious"] is None


def test_qr_analyze_malicious_shortened_url(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "test-vt-key")
    monkeypatch.setattr(
        url_intel_service.httpx,
        "AsyncClient",
        _mock_httpx_client_factory(
            "http://sbi-kyc-update.xyz/login",
            redirect_count=3,
            vt_malicious=4,
        ),
    )
    recent_date = datetime.now(timezone.utc) - timedelta(days=4)
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(return_value={"creation_date": [recent_date]}),
    )

    response = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://bit.ly/3fakekyc"})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    telemetry = data["url_telemetry"]
    assert telemetry["final_url"] == "http://sbi-kyc-update.xyz/login"
    assert telemetry["redirect_count"] == 3
    assert telemetry["is_https"] is False
    assert telemetry["domain_age_days"] == 4
    assert telemetry["virustotal_malicious"] == 4
    assert len(data["red_flags"]) >= 4


def test_qr_analyze_whois_failure_safe_fallback(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(
        url_intel_service.httpx,
        "AsyncClient",
        _mock_httpx_client_factory("https://example.org/", redirect_count=0),
    )
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(side_effect=RuntimeError("WHOIS timeout")),
    )

    response = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://example.org/"})
    assert response.status_code == 200
    data = response.json()
    assert data["payload_type"] == "url"
    assert data["url_telemetry"]["domain_age_days"] is None
    assert data["verdict"] == "Safe"


def test_qr_analyze_raw_text():
    response = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "VigilAI Office Guest WiFi Pass: Welcome2026"},
    )
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "text"
    assert data["verdict"] == "Safe"
    assert data["risk_score"] == 0
    assert data["upi_info"] is None
    assert data["url_telemetry"] is None


def test_qr_analyze_rejects_whitespace():
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": "   "})
    assert response.status_code == 422
