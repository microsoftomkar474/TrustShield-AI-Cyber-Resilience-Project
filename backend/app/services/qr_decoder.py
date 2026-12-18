"""
TrustShield AI — Cyber Resilience Backend
QR Decoder Service

Extracts QR payloads from images (PNG/JPG/JPEG/WEBP) and PDF documents.
Never opens, fetches, or executes decoded payloads.
"""
import io
from pathlib import Path
from PIL import Image
from pyzbar.pyzbar import decode
from pdf2image import convert_from_path

ALLOWED_IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_PDF_EXT = {".pdf"}
MAX_FILE_SIZE = 20 * 1024 * 1024  # 20MB
MAX_PDF_PAGES = 20
PDF_DPI = 200


def validate_qr_file(filename: str, file_size: int) -> tuple[bool, str]:
    """Validate extension and size before decoding."""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXT | ALLOWED_PDF_EXT:
        return False, f"Unsupported format: {ext}. Allowed: png, jpg, jpeg, webp, pdf"
    if file_size > MAX_FILE_SIZE:
        return False, f"File too large. Max {MAX_FILE_SIZE // (1024 * 1024)}MB"
    return True, "ok"


def decode_image_bytes(file_bytes: bytes) -> list[dict]:
    """Decode all QR codes from an image byte buffer."""
    try:
        img = Image.open(io.BytesIO(file_bytes))
        results = decode(img)
        return [
            {
                "index": i,
                "payload": r.data.decode("utf-8", errors="replace"),
                "source_page": None,
            }
            for i, r in enumerate(results)
        ]
    except Exception as e:
        return [{"index": 0, "payload": None, "error": str(e), "source_page": None}]


def decode_pdf_bytes(file_bytes: bytes) -> list[dict]:
    """Convert PDF pages to images, decode QR codes from each page."""
    try:
        pages = convert_from_path(io.BytesIO(file_bytes), dpi=PDF_DPI)
    except Exception as e:
        return [{"index": 0, "payload": None, "error": f"pdf_open_failed: {e}", "source_page": None}]

    if len(pages) > MAX_PDF_PAGES:
        pages = pages[:MAX_PDF_PAGES]

    out = []
    for page_no, page_img in enumerate(pages, start=1):
        for i, r in enumerate(decode(page_img)):
            out.append(
                {
                    "index": i,
                    "payload": r.data.decode("utf-8", errors="replace"),
                    "source_page": page_no,
                }
            )
    if not out:
        return [{"index": 0, "payload": None, "error": "no_qr_detected", "source_page": None}]
    return out