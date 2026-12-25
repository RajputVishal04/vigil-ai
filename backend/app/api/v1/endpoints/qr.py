from fastapi import APIRouter

from app.schemas.qr import QRAnalyzeRequest, QRAnalyzeResponse
from app.services.upi_qr_service import analyze_qr_payload

router = APIRouter()


@router.post("/analyze", response_model=QRAnalyzeResponse, summary="Analyze QR payload")
async def analyze_qr(request: QRAnalyzeRequest) -> QRAnalyzeResponse:
    """Inspect a decoded QR payload (UPI URI, URL, or raw text) for fraud risks."""
    return await analyze_qr_payload(request.raw_payload)
