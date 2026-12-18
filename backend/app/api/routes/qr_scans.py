"""
TrustShield AI — Cyber Resilience Backend
QR Scan Route

POST /api/v1/cyber/scan/qr
Accepts image (PNG/JPG/JPEG/WEBP) or PDF upload containing QR codes.
"""
from fastapi import APIRouter, UploadFile, File, HTTPException
from app.services.qr_scanner import scan_qr_file

router = APIRouter()


@router.post(
    "/scan/qr",
    summary="Scan a QR code from an image or PDF",
    description="Upload a PNG/JPG/JPEG/WEBP image or a PDF. Returns QR payloads and risk analysis.",
)
async def create_qr_scan(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided")
    contents = await file.read()
    if len(contents) == 0:
        raise HTTPException(status_code=400, detail="Empty file")
    return scan_qr_file(file.filename, contents)