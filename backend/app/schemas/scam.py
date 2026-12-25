from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import URLTelemetry, Verdict


class ScamTextRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    text: str = Field(..., min_length=1, description="Suspicious message text to inspect")
    channel: str = Field(default="whatsapp", min_length=1)


class ScamAnalyzeResponse(BaseModel):
    risk_score: int = Field(..., ge=0, le=100)
    verdict: Verdict
    scam_category: str
    extracted_text: str
    red_flags: list[str] = Field(default_factory=list)
    extracted_urls: list[str] = Field(default_factory=list)
    url_reports: list[URLTelemetry] = Field(default_factory=list)
    action_advice: str
