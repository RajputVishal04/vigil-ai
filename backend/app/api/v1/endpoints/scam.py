from typing import NoReturn

from fastapi import APIRouter, File, Form, HTTPException, UploadFile, status
from groq import GroqError, RateLimitError

from app.schemas.scam import ScamAnalyzeResponse, ScamTextRequest
from app.services.vision_service import analyze_scam_image, analyze_scam_text

MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_IMAGE_TYPES: frozenset[str] = frozenset(
    {
        "image/jpeg",
        "image/jpg",
        "image/png",
        "image/webp",
        "image/gif",
        "image/heic",
        "image/heif",
    }
)

router = APIRouter()


def _raise_upstream_error(exc: Exception) -> NoReturn:
    if isinstance(exc, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    if isinstance(exc, RateLimitError):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="AI analysis rate limit exceeded. Please try again shortly.",
        ) from exc
    if isinstance(exc, GroqError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"AI service error: {exc}",
        ) from exc
    if isinstance(exc, ValueError):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Invalid AI response format: {exc}",
        ) from exc
    raise exc


@router.post(
    "/analyze-text",
    response_model=ScamAnalyzeResponse,
    summary="Analyze suspicious message text",
)
async def analyze_text(request: ScamTextRequest) -> ScamAnalyzeResponse:
    """Analyze text messages for phishing, UPI fraud, and social-engineering risks."""
    try:
        return await analyze_scam_text(text=request.text, channel=request.channel)
    except (RuntimeError, GroqError, ValueError) as exc:
        _raise_upstream_error(exc)


@router.post(
    "/analyze-image",
    response_model=ScamAnalyzeResponse,
    summary="Analyze suspicious screenshot image",
)
async def analyze_image(
    file: UploadFile = File(...),
    channel: str = Form(default="screenshot"),
) -> ScamAnalyzeResponse:
    """Analyze an uploaded screenshot (max 5 MB) with multimodal AI and URL intel."""
    content_type = (file.content_type or "").lower()
    if content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Please upload a JPEG, PNG, WebP, GIF, or HEIC image.",
        )

    image_bytes = await file.read(MAX_IMAGE_BYTES + 1)
    if not image_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded image file is empty.",
        )
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Image size exceeds the 5 MB limit.",
        )

    try:
        return await analyze_scam_image(
            image_bytes=image_bytes,
            content_type=content_type,
            channel=channel,
        )
    except (RuntimeError, GroqError, ValueError) as exc:
        _raise_upstream_error(exc)
