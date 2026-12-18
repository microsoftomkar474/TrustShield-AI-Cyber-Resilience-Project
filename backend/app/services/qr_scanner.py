"""
TrustShield AI — Cyber Resilience Backend
QR Scanner Orchestrator (Phase 1 — unified 0-100 scoring)
"""
import uuid
from datetime import datetime, timezone
from app.services.qr_decoder import decode_image_bytes, decode_pdf_bytes, validate_qr_file
from app.services.qr_payload_parser import classify_payload, analyze_qr_payload, score_to_label
from app.services.url_analyzer import URLAnalyzer
from app.services.risk_assessment import RiskAssessor

_url_analyzer = URLAnalyzer()
_risk_assessor = RiskAssessor()

LIMITATIONS_TEXT = (
    "QR decoding may fail on low-quality images or scanned PDFs. "
    "URL-type payloads are analysed using the existing rule-based URL analyzer. "
    "Non-URL payloads receive heuristic classification only. "
    "No detection is 100% accurate; unknown payloads are not automatically malicious."
)

_LABEL_PRIORITY = {"High": 4, "Medium": 3, "Low": 2, "Safe": 1}


def _empty_error(report_id: str, generated_at: str, filename: str, size: int, err: str) -> dict:
    return {
        "report_id": report_id,
        "generated_at": generated_at,
        "scan_type": "QR",
        "status": "error",
        "module": "cyber_resilience",
        "file_info": {"filename": filename, "size_bytes": size},
        "qr_detected": False,
        "qr_count": 0,
        "results": [],
        "overall_label": "Safe",
        "overall_score": 0,
        "label": "Safe",
        "score": 0,
        "error": err,
        "error_message": "Could not read a QR code. Try a clearer image.",
        "limitations": LIMITATIONS_TEXT,
    }


def scan_qr_file(filename: str, file_bytes: bytes) -> dict:
    report_id = f"TS-QR-{uuid.uuid4().hex[:8].upper()}"
    generated_at = datetime.now(timezone.utc).isoformat()

    ok, msg = validate_qr_file(filename, len(file_bytes))
    if not ok:
        return _empty_error(report_id, generated_at, filename, len(file_bytes), msg)

    ext = filename.lower().rsplit(".", 1)[-1]
    decoded = decode_pdf_bytes(file_bytes) if ext == "pdf" else decode_image_bytes(file_bytes)
    valid = [d for d in decoded if d.get("payload") is not None]
    errors = [d for d in decoded if d.get("payload") is None]

    if not valid:
        return _empty_error(
            report_id, generated_at, filename, len(file_bytes),
            errors[0]["error"] if errors else "no_qr_detected",
        )

    results = []
    overall_label = "Safe"
    overall_score = 0

    for d in valid:
        ptype = classify_payload(d["payload"])
        analyzed = analyze_qr_payload(d["payload"], ptype, _url_analyzer, _risk_assessor)
        analyzed["index"] = d["index"]
        analyzed["source_page"] = d["source_page"]
        results.append(analyzed)

        rlabel = analyzed["risk_level"]
        rscore = analyzed["risk_score"] or 0
        if _LABEL_PRIORITY.get(rlabel, 0) > _LABEL_PRIORITY.get(overall_label, 0):
            overall_label = rlabel
            overall_score = rscore
        elif rlabel == overall_label and rscore > overall_score:
            overall_score = rscore

    return {
        "report_id": report_id,
        "generated_at": generated_at,
        "scan_type": "QR",
        "status": "success",
        "module": "cyber_resilience",
        "file_info": {"filename": filename, "size_bytes": len(file_bytes)},
        "qr_detected": True,
        "qr_count": len(results),
        "results": results,
        "overall_label": overall_label,
        "overall_score": overall_score,
        "label": overall_label,
        "score": overall_score,
        "limitations": LIMITATIONS_TEXT,
    }