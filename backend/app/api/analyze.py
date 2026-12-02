"""
POST /api/analyze/text — analyse a plain-text message.
POST /api/analyze/image — OCR a screenshot then analyse.
POST /api/analyze/url  — structural + threat-intel URL check.
"""

import logging
import io
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from app.api.pipeline import analyse_text, analyse_url
from app.core.config import settings
from app.core.schemas import AnalysisResponse

logger = logging.getLogger(__name__)

ALLOWED_IMAGE_TYPES = {"image/png", "image/jpeg", "image/webp"}
MAX_IMAGE_BYTES = settings.max_upload_bytes


# ---------------------------------------------------------------------------
# Rate limiting — every analysis may call a paid/quota-limited AI API, so
# limit how often one client can trigger it. In-memory, per client IP.
# ---------------------------------------------------------------------------

_request_log: dict[str, deque[float]] = defaultdict(deque)


def rate_limit(request: Request) -> None:
    limit = settings.rate_limit_per_minute
    if limit <= 0:
        return
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    window = _request_log[client]
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= limit:
        retry_after = int(60 - (now - window[0])) + 1
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please wait a moment and try again.",
            headers={"Retry-After": str(retry_after)},
        )
    window.append(now)


router = APIRouter(dependencies=[Depends(rate_limit)])


# ---------------------------------------------------------------------------
# POST /api/analyze/text
# ---------------------------------------------------------------------------

class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


@router.post("/analyze/text", response_model=AnalysisResponse)
async def analyze_text_endpoint(body: TextRequest) -> AnalysisResponse:
    """Analyse a plain-text message for scam and phishing indicators."""
    return await analyse_text(body.text)


# ---------------------------------------------------------------------------
# POST /api/analyze/image
# ---------------------------------------------------------------------------

class ImageAnalysisResult(BaseModel):
    extracted_text: str
    char_count: int
    ocr_confidence: str
    analysis: AnalysisResponse


@router.post("/analyze/image", response_model=ImageAnalysisResult)
async def analyze_image_endpoint(
    file: UploadFile = File(...),
) -> ImageAnalysisResult:
    """
    Accept an image upload, extract text with Tesseract OCR,
    then run the full analysis pipeline on the extracted text.
    """
    # Validate content type
    if file.content_type not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Please upload a PNG, JPG, or WEBP image.",
        )

    # Read and validate size — read at most one byte past the limit so a huge
    # upload is rejected without loading all of it into memory
    image_bytes = await file.read(MAX_IMAGE_BYTES + 1)
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File is too large. Maximum allowed size is {settings.max_upload_mb} MB.",
        )

    # OCR is slow and CPU-bound — run it off the event loop so other
    # requests are not blocked while it works
    extracted_text, confidence = await run_in_threadpool(_run_ocr, image_bytes)

    # Keep within the same limit as the text tab
    extracted_text = extracted_text[:5000]

    if not extracted_text.strip():
        raise HTTPException(
            status_code=422,
            detail="Could not extract any text from this image. "
                   "Please try a clearer screenshot or paste the text directly.",
        )

    # Run analysis on extracted text
    analysis = await analyse_text(extracted_text)

    return ImageAnalysisResult(
        extracted_text=extracted_text,
        char_count=len(extracted_text),
        ocr_confidence=confidence,
        analysis=analysis,
    )


def _run_ocr(image_bytes: bytes) -> tuple[str, str]:
    """
    Run Tesseract OCR on image bytes.
    Returns (extracted_text, confidence_label).
    Falls back gracefully if pytesseract is not installed.
    """
    try:
        import pytesseract
        from PIL import Image

        image = Image.open(io.BytesIO(image_bytes))
        # Convert to RGB to handle RGBA PNGs
        if image.mode not in ("RGB", "L"):
            image = image.convert("RGB")

        text = pytesseract.image_to_string(image)

        # Get confidence data
        data = pytesseract.image_to_data(
            image, output_type=pytesseract.Output.DICT
        )
        confidences = [
            int(c) for c in data["conf"]
            if str(c).lstrip("-").isdigit() and int(c) >= 0
        ]
        avg_conf = sum(confidences) / len(confidences) if confidences else 0
        confidence = "high" if avg_conf > 70 else "moderate" if avg_conf > 40 else "low"

        return text.strip(), confidence

    except ImportError:
        logger.warning("pytesseract or Pillow not installed — OCR unavailable")
        raise HTTPException(
            status_code=503,
            detail=(
                "OCR service is not available on this server. "
                "Please paste the message text directly into the text tab."
            ),
        )
    except Exception as e:
        logger.error("OCR error: %s", e)
        raise HTTPException(
            status_code=422,
            detail="Could not process this image. It may be corrupted or unreadable.",
        )


# ---------------------------------------------------------------------------
# POST /api/analyze/url
# ---------------------------------------------------------------------------

class UrlRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2000)


class UrlAnalysisResult(BaseModel):
    analysis: AnalysisResponse


@router.post("/analyze/url", response_model=AnalysisResponse)
async def analyze_url_endpoint(body: UrlRequest) -> AnalysisResponse:
    """
    Analyse a URL for structural red flags and check against
    Google Safe Browsing. Never fetches the target URL.
    """
    return await analyse_url(body.url.strip())
