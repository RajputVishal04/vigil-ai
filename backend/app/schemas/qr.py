from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import URLTelemetry, Verdict


class QRAnalyzeRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    raw_payload: str = Field(..., min_length=1, description="Decoded QR string payload")


class UPIInfo(BaseModel):
    vpa: str = ""
    payee_name: str | None = None
    amount: str | None = None
    note: str | None = None
    suspicious_flags: list[str] = Field(default_factory=list)


class QRAnalyzeResponse(BaseModel):
    payload_type: Literal["upi", "url", "text"]
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    red_flags: list[str] = Field(default_factory=list)
    upi_info: UPIInfo | None = None
    url_telemetry: URLTelemetry | None = None
    action_advice: str
