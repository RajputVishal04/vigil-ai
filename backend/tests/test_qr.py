import socket
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.schemas.common import HIGH_RISK_THRESHOLD, SUSPICIOUS_THRESHOLD, score_to_verdict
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


def test_qr_analyze_trusted_cloud_onedrive_and_login_wall(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")

    class _CloudClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            history = [
                httpx.Response(status_code=302, request=httpx.Request("GET", url))
                for _ in range(4)
            ]
            return httpx.Response(
                status_code=403,
                request=httpx.Request("GET", "https://onedrive.live.com/view.aspx?resid=123"),
                history=history,
            )

    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _CloudClient)

    response = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://1drv.ms/x/s!Ag8x"})
    assert response.status_code == 200
    data = response.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "Safe"
    assert data["risk_score"] == 0
    assert data["red_flags"] == [url_intel_service.TRUSTED_CLOUD_NOTE]


@pytest.mark.anyio
async def test_inspect_url_https_timeout_and_truncated_fragment(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")

    class _TimeoutClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            raise httpx.ReadTimeout("Timed out", request=httpx.Request("GET", url))

    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _TimeoutClient)
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(side_effect=RuntimeError("skip")),
    )

    timeout_telemetry = await url_intel_service.inspect_url("https://portal.example.com/login")
    assert url_intel_service.score_url_telemetry(timeout_telemetry) <= 10

    truncated_telemetry = await url_intel_service.inspect_url("https://docs.google.")
    assert truncated_telemetry.risk_flags == []
    assert url_intel_service.score_url_telemetry(truncated_telemetry) == 0


def test_qr_analyze_duplicate_pa_parameter_pollution():
    payload = "upi://pay?pa=shop@okicici&pa=scammer@okaxis&pn=Local%20Shop&am=100"
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any(
        "duplicate 'pa'" in flag.lower() and "shop@okicici" in flag and "scammer@okaxis" in flag
        for flag in data["red_flags"]
    )


def test_qr_analyze_uppercase_upi_scheme_and_params():
    payload = "  UPI://PAY?PA=ramesh9821@okaxis&PN=SBI%20KYC&AM=4999&TN=Urgent  "
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert data["upi_info"]["vpa"] == "ramesh9821@okaxis"
    assert data["upi_info"]["payee_name"] == "SBI KYC"
    assert data["upi_info"]["amount"] == "4999"
    assert data["upi_info"]["note"] == "Urgent"
    assert len(data["red_flags"]) >= 3


def test_qr_analyze_mixed_case_duplicate_pa_pollution():
    payload = "upi://pay?pa=merchant@okicici&PA=scammer@okaxis&pn=Merchant&am=50"
    response = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert response.status_code == 200

    data = response.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any("duplicate 'pa'" in flag.lower() for flag in data["red_flags"])


def test_qr_analyze_duplicate_am_and_other_upi_params():
    dup_am = "upi://pay?pa=merchant@okicici&am=10&AM=5000"
    res_am = client.post("/api/v1/qr/analyze", json={"raw_payload": dup_am})
    assert res_am.status_code == 200
    assert res_am.json()["verdict"] == "High Risk"
    assert res_am.json()["risk_score"] >= 85
    assert any("duplicate 'am'" in flag.lower() for flag in res_am.json()["red_flags"])

    dup_other = "upi://pay?pa=merchant@okicici&pn=Cafe&pn=Coffee&tr=TX1&tr=TX2&cu=INR&mc=5411"
    res_other = client.post("/api/v1/qr/analyze", json={"raw_payload": dup_other})
    assert res_other.status_code == 200
    data_other = res_other.json()
    assert data_other["verdict"] in ("Suspicious", "High Risk")
    assert any("duplicate upi parameter 'pn'" in flag.lower() for flag in data_other["red_flags"])
    assert any("duplicate upi parameter 'tr'" in flag.lower() for flag in data_other["red_flags"])


def test_qr_analyze_extreme_and_edge_amounts():
    extreme_payload = "upi://pay?pa=merchant@okicici&pn=Electronics%20Store&am=99999999"
    res_extreme = client.post("/api/v1/qr/analyze", json={"raw_payload": extreme_payload})
    assert res_extreme.status_code == 200
    data_extreme = res_extreme.json()
    assert data_extreme["payload_type"] == "upi"
    assert data_extreme["verdict"] in ("Suspicious", "High Risk")
    assert any(
        "standard general upi transaction limit" in flag.lower()
        and "merchant categories" in flag.lower()
        for flag in data_extreme["red_flags"]
    )
    assert "no obvious upi manipulation signals detected" not in data_extreme["action_advice"].lower()

    res_comma = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "upi://pay?pa=merchant@okicici&am=1,50,000"},
    )
    assert res_comma.status_code == 200
    assert res_comma.json()["verdict"] in ("Suspicious", "High Risk")
    assert res_comma.json()["risk_score"] >= SUSPICIOUS_THRESHOLD


@pytest.mark.parametrize("invalid_am", ["-500", "0", "0.00", "abc", "NaN", "Inf", "-Inf"])
def test_qr_analyze_invalid_amounts_escalate_to_suspicious(invalid_am: str):
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": f"upi://pay?pa=merchant@okicici&pn=Shop&am={invalid_am}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] in ("Suspicious", "High Risk")
    assert data["risk_score"] >= SUSPICIOUS_THRESHOLD
    assert len(data["red_flags"]) >= 1
    assert data["upi_info"]["suspicious_flags"] == data["red_flags"]
    assert "no obvious upi manipulation signals detected" not in data["action_advice"].lower()


def test_qr_analyze_invalid_amount_preserves_high_risk():
    payload = (
        "upi://pay?pa=9876543210@okicici&pn=HDFC%20KYC%20Desk"
        "&am=-500&tn=Urgent%20KYC%20verify"
    )
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 70
    assert any("amount" in flag.lower() for flag in data["red_flags"])


def test_qr_analyze_blank_am_preserves_behavior():
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "upi://pay?pa=merchant@okicici&pn=Raju%20Tea%20Stall&am="},
    )
    assert res.status_code == 200
    data = res.json()
    _assert_safe_upi_consistency(data)
    assert data["risk_score"] == 0
    assert data["upi_info"]["amount"] is None


@pytest.mark.parametrize(
    ("query", "expected_field"),
    [
        ("pa=merchant@okicici&pn=<script>alert(1)</script>&am=50", "payee name"),
        ("pa=merchant@okicici&pn=%3Cscript%3Ealert(1)%3C/script%3E&am=50", "payee name"),
        ("pa=merchant@okicici&pn=Shop&am=50&tn=<img src=x onerror=alert(1)>", "transaction note"),
        ("pa=merchant@okicici&pn=Shop&pn=<ScRiPt>bad</ScRiPt>&am=50", "payee name"),
    ],
)
def test_qr_analyze_html_script_tags_in_pn_and_tn(query: str, expected_field: str):
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": f"upi://pay?{query}"})
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] in ("Suspicious", "High Risk")
    assert data["risk_score"] >= SUSPICIOUS_THRESHOLD
    assert any(
        "html/script markup" in flag.lower() and expected_field in flag.lower()
        for flag in data["red_flags"]
    )
    assert data["upi_info"]["suspicious_flags"] == data["red_flags"]
    assert "no obvious upi manipulation signals detected" not in data["action_advice"].lower()


def test_qr_analyze_math_comparison_not_flagged_as_html():
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "upi://pay?pa=merchant@okicici&pn=Book%20Store&am=250&tn=Price%20%3C%20500"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "Safe"
    assert data["risk_score"] == 0
    assert data["red_flags"] == []


def test_qr_analyze_blank_fields_and_invalid_vpa():
    blank_payload = "upi://pay?pa=&pn=&am="
    res_blank = client.post("/api/v1/qr/analyze", json={"raw_payload": blank_payload})
    assert res_blank.status_code == 200
    data_blank = res_blank.json()
    assert data_blank["payload_type"] == "upi"
    assert data_blank["verdict"] == "Suspicious"
    assert data_blank["upi_info"]["vpa"] == ""
    assert data_blank["upi_info"]["payee_name"] is None
    assert data_blank["upi_info"]["amount"] is None
    assert "no obvious upi manipulation signals detected" not in data_blank["action_advice"].lower()

    invalid_vpa_payload = "upi://pay?pa=invalid-upi-id"
    res_invalid = client.post("/api/v1/qr/analyze", json={"raw_payload": invalid_vpa_payload})
    assert res_invalid.status_code == 200
    data_invalid = res_invalid.json()
    assert data_invalid["payload_type"] == "upi"
    assert data_invalid["verdict"] == "Suspicious"
    assert data_invalid["upi_info"]["vpa"] == "invalid-upi-id"
    assert "no obvious upi manipulation signals detected" not in data_invalid["action_advice"].lower()


def _assert_safe_upi_consistency(data: dict) -> None:
    assert data["verdict"] == "Safe"
    assert data["verdict"] == score_to_verdict(data["risk_score"])
    assert data["risk_score"] < SUSPICIOUS_THRESHOLD
    assert data["red_flags"] == []
    assert data["upi_info"]["suspicious_flags"] == []
    advice_lower = data["action_advice"].lower()
    assert "suspicious indicators detected" not in advice_lower
    assert "high risk" not in advice_lower
    assert "manipulation signals detected" not in advice_lower
    assert "pin" in advice_lower


@pytest.mark.parametrize(
    "query",
    [
        "pa=powerhelp@okaxis&pn=Electricity%20Board&am=1850&tn=Power%20cut%20tonight%20pay%20now",
        "pa=helpdesk@okaxis&pn=Bank%20KYC%20Team&am=1&tn=KYC%20Verify%20Urgent",
        "pa=fraud@okaxis&pn=Electricity%20Board&am=1&tn=Power%20cut%20tonight",
        "pa=scam@ybl&pn=Power%20Department&am=1&tn=Pay%20within%2030%20mins%20to%20avoid%20disconnection",
        "pa=alert@okicici&pn=KYC%20Desk&am=1&tn=Update%20PAN%20immediately%20or%20account%20blocked",
        "pa=tax@oksbi&pn=Income%20Tax&am=50&tn=Final%20warning%20legal%20action%20and%20arrest",
        "pa=prize@axl&pn=India%20Post&am=1&tn=Claim%20reward%20voucher%20today%20only",
    ],
)
def test_qr_analyze_authority_coercion_small_amount_combo_high_risk(query: str):
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": f"upi://pay?{query}"})
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "upi"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert data["verdict"] == score_to_verdict(data["risk_score"])
    assert any("combined with urgency/threat/kyc wording" in f.lower() for f in data["red_flags"])
    assert data["upi_info"]["suspicious_flags"] == data["red_flags"]
    assert "1930" in data["action_advice"]
    assert "cybercrime.gov.in" in data["action_advice"]


@pytest.mark.parametrize(
    ("vpa", "am"),
    [
        ("billdesk@okaxis", "1850"),
        ("ramesh9821@okaxis", "1850"),
        ("bescom.bill@okaxis", "15000"),
    ],
)
def test_qr_analyze_authority_alone_neutral_note_not_high_risk(vpa: str, am: str):
    payload = f"upi://pay?pa={vpa}&pn=Electricity%20Board&am={am}&tn=Monthly%20bill"
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "upi"
    assert data["risk_score"] < HIGH_RISK_THRESHOLD
    assert data["risk_score"] >= SUSPICIOUS_THRESHOLD
    assert data["verdict"] == "Suspicious"
    assert data["verdict"] == score_to_verdict(data["risk_score"])
    assert len(data["red_flags"]) >= 1
    assert "no manipulation signals" not in data["action_advice"].lower()


def test_qr_analyze_word_boundaries_and_consistency_safe_cases():
    for pn, am, tn in [
        ("Riverbank Cafe", "450", "Coffee and snacks"),
        ("Orbit Travels", "450", "Cab booking"),
        ("Turbine Repairs", "450", "Service fee"),
        ("Book Store", "2500", "Books"),
    ]:
        res = client.post(
            "/api/v1/qr/analyze",
            json={"raw_payload": f"upi://pay?pa=shop@okicici&pn={pn}&am={am}&tn={tn}"},
        )
        assert res.status_code == 200
        _assert_safe_upi_consistency(res.json())


def test_qr_analyze_non_empty_flags_never_pair_with_safe_or_no_signals():
    for payload in [
        "upi://pay?pa=shop@okicici&pn=Shop&am=100&tn=Urgent",
        "upi://pay?pa=merchant@hdfc&pn=Electricity%20Board&am=100&tn=Monthly%20bill",
        "upi://pay?pa=shop@okicici&pn=Shop&am=100&tn=Claim%20cashback",
    ]:
        res = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
        assert res.status_code == 200
        data = res.json()
        assert len(data["red_flags"]) >= 1
        assert data["risk_score"] >= SUSPICIOUS_THRESHOLD
        assert data["verdict"] != "Safe"
        assert data["verdict"] == score_to_verdict(data["risk_score"])
        assert "no manipulation signals" not in data["action_advice"].lower()


def test_qr_analyze_duplicate_tn_urgency_and_threat_inspected():
    payload = (
        "upi://pay?pa=alert@okaxis&pn=Help&am=100"
        "&tn=Order%20note&tn=Pay%20within%2015%20minutes%20or%20police%20case"
    )
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": payload})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= HIGH_RISK_THRESHOLD
    assert data["verdict"] == score_to_verdict(data["risk_score"])
    assert any("urgency" in f.lower() for f in data["red_flags"])
    assert any("threat" in f.lower() for f in data["red_flags"])


def _unreachable_dns_and_http(monkeypatch: pytest.MonkeyPatch):
    def _raise_gaierror(*args, **kwargs):
        raise socket.gaierror("Name resolution failed")

    class _ErrorClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            raise httpx.ConnectError("Unreachable", request=httpx.Request("GET", url))

    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(socket, "getaddrinfo", _raise_gaierror)
    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _ErrorClient)
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(side_effect=RuntimeError("WHOIS unreachable")),
    )


def test_qr_url_shortener_unreachable_still_suspicious(monkeypatch: pytest.MonkeyPatch):
    _unreachable_dns_and_http(monkeypatch)
    res = client.post("/api/v1/qr/analyze", json={"raw_payload": "http://bit.ly/3fake-track"})
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] in ("Suspicious", "High Risk")
    assert data["risk_score"] >= SUSPICIOUS_THRESHOLD
    assert "no scam or security risks detected" not in data["action_advice"].lower()


def test_qr_url_brand_impersonation_unreachable_high_risk(monkeypatch: pytest.MonkeyPatch):
    _unreachable_dns_and_http(monkeypatch)
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "https://paytm.com.verify-account.example/login"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any("brand impersonation" in f.lower() for f in data["red_flags"])
    assert "1930" in data["action_advice"]


def test_qr_url_apk_download_unreachable_high_risk(monkeypatch: pytest.MonkeyPatch):
    _unreachable_dns_and_http(monkeypatch)
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "https://files.example.org/app/update.apk"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any(".apk" in f.lower() for f in data["red_flags"])
    assert "1930" in data["action_advice"]


def test_qr_url_combined_phishing_signals_unreachable_high_risk(monkeypatch: pytest.MonkeyPatch):
    _unreachable_dns_and_http(monkeypatch)
    res = client.post(
        "/api/v1/qr/analyze",
        json={"raw_payload": "http://sbi-kyc-verify.example/otp"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert "1930" in data["action_advice"]


def test_qr_url_unreachable_never_lowers_risk_score(monkeypatch: pytest.MonkeyPatch):
    target = "https://paytm.com.verify-account.example/login"

    # Reachable public fetch
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(
        url_intel_service.httpx,
        "AsyncClient",
        _mock_httpx_client_factory(target, redirect_count=0),
    )
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(return_value={"creation_date": datetime.now(timezone.utc) - timedelta(days=365)}),
    )
    res_reachable = client.post("/api/v1/qr/analyze", json={"raw_payload": target})
    assert res_reachable.status_code == 200

    # Unreachable fetch
    _unreachable_dns_and_http(monkeypatch)
    res_unreachable = client.post("/api/v1/qr/analyze", json={"raw_payload": target})
    assert res_unreachable.status_code == 200
    assert res_unreachable.json()["risk_score"] >= res_reachable.json()["risk_score"]


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://127.0.0.1:8000/api/v1/health",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.5:8000",
        "file:///etc/passwd",
    ],
)
def test_qr_ssrf_blocks_direct_internal_and_disallowed_schemes(
    monkeypatch: pytest.MonkeyPatch, ssrf_url: str
):
    fetched_urls: list[str] = []

    class _TrackingClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            fetched_urls.append(url)
            return httpx.Response(status_code=200, request=httpx.Request("GET", url))

    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _TrackingClient)

    res = client.post("/api/v1/qr/analyze", json={"raw_payload": ssrf_url})
    assert res.status_code == 200
    data = res.json()
    assert data["payload_type"] == "url"
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any("ssrf blocked" in f.lower() for f in data["red_flags"])
    assert fetched_urls == []


def test_qr_ssrf_blocks_redirect_to_loopback_and_ipv4_mapped_dns(monkeypatch: pytest.MonkeyPatch):
    fetched_urls: list[str] = []

    class _RedirectClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def get(self, url: str, **kwargs):
            fetched_urls.append(url)
            return httpx.Response(
                status_code=302,
                headers={"Location": "http://127.0.0.1:8000/secret"},
                request=httpx.Request("GET", url),
            )

    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(url_intel_service.httpx, "AsyncClient", _RedirectClient)
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(side_effect=RuntimeError("skip")),
    )

    res = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://public.example.org/go"})
    assert res.status_code == 200
    data = res.json()
    assert data["verdict"] == "High Risk"
    assert data["risk_score"] >= 85
    assert any("ssrf blocked" in f.lower() for f in data["red_flags"])
    assert fetched_urls == ["https://public.example.org/go"]
    assert "http://127.0.0.1:8000/secret" not in fetched_urls

    # Also test DNS resolving to IPv4-mapped IPv6 loopback (::ffff:127.0.0.1)
    fetched_urls.clear()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::ffff:127.0.0.1", 443, 0, 0))
        ],
    )
    res_v6 = client.post("/api/v1/qr/analyze", json={"raw_payload": "https://rebind.example.org/"})
    assert res_v6.status_code == 200
    assert res_v6.json()["verdict"] == "High Risk"
    assert fetched_urls == []


def test_qr_safe_wikipedia_and_official_brand_domains(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(
        url_intel_service.whois,
        "whois",
        MagicMock(return_value={"creation_date": datetime.now(timezone.utc) - timedelta(days=3650)}),
    )

    for safe_url in (
        "https://www.wikipedia.org",
        "https://paytm.com",
        "https://sbi.co.in",
        "https://onlinesbi.sbi",
        "https://amazon.in",
        "https://i.airtel.in",
    ):
        monkeypatch.setattr(
            url_intel_service.httpx,
            "AsyncClient",
            _mock_httpx_client_factory(safe_url, redirect_count=0),
        )
        res = client.post("/api/v1/qr/analyze", json={"raw_payload": safe_url})
        assert res.status_code == 200
        data = res.json()
        assert data["verdict"] == "Safe"
        assert data["risk_score"] == 0
        assert data["red_flags"] == []
        assert "no scam or security risks detected" in data["action_advice"].lower()
