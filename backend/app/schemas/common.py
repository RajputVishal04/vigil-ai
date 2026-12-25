from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["Safe", "Suspicious", "High Risk"]


def score_to_verdict(score: int) -> Verdict:
    """Map a 0-100 risk score to a normalized severity verdict."""
    if score >= 70:
        return "High Risk"
    if score >= 35:
        return "Suspicious"
    return "Safe"


class URLTelemetry(BaseModel):
    original_url: str
    final_url: str
    redirect_count: int = Field(default=0, ge=0)
    is_https: bool
    domain: str
    domain_age_days: int | None = None
    virustotal_malicious: int | None = None
    risk_flags: list[str] = Field(default_factory=list)
