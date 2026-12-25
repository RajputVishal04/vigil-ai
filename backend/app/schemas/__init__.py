from app.schemas.common import URLTelemetry, Verdict, score_to_verdict
from app.schemas.qr import QRAnalyzeRequest, QRAnalyzeResponse, UPIInfo
from app.schemas.scam import ScamAnalyzeResponse, ScamTextRequest

__all__ = [
    "QRAnalyzeRequest",
    "QRAnalyzeResponse",
    "ScamAnalyzeResponse",
    "ScamTextRequest",
    "UPIInfo",
    "URLTelemetry",
    "Verdict",
    "score_to_verdict",
]
