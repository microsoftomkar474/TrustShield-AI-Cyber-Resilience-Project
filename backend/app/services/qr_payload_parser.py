"""
TrustShield AI — Cyber Resilience Backend
QR Payload Parser & Analyzer Service (Phase 3, 4, 5)

- Parses UPI payments into plain fields: pa (payee ID), pn (payee name), am (amount), tn (note)
- Every risk point comes from a named indicator in score_breakdown
- Unified 0-100 integer score and unified labels: Safe / Low / Medium / High
- URL payloads reuse existing URLAnalyzer + RiskAssessor
"""
import re
from urllib.parse import urlparse, parse_qs


# ============================================================
# Unified label thresholds (0-100)
# ============================================================
def score_to_label(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 45:
        return "Medium"
    if score >= 25:
        return "Low"
    return "Safe"


def _normalize_url_score(raw_score: float) -> int:
    try:
        s = float(raw_score)
    except (TypeError, ValueError):
        return 0
    if s <= 1.0:
        s = s * 100.0
    return max(0, min(100, int(round(s))))


def _normalize_url_label(label) -> str:
    val = label.value if hasattr(label, "value") else str(label)
    val = val.upper()
    if val == "HIGH":
        return "High"
    if val == "MEDIUM":
        return "Medium"
    if val == "LOW":
        return "Low"
    return "Safe"


def _ind(code: str, description: str, contribution: str, points: int, matched: str = "") -> dict:
    return {
        "code": code,
        "description": description,
        "risk_contribution": contribution,
        "points": points,
        "matched_text": matched,
    }


def classify_payload(payload: str) -> str:
    p = payload.strip()
    if re.match(r"^https?://", p, re.I):
        return "url"
    if p.lower().startswith("upi://"):
        return "payment"
    if p.lower().startswith("wifi:"):
        return "wifi"
    if p.lower().startswith(("mecard:", "begin:vcard")):
        return "contact"
    if p.lower().startswith("tel:"):
        return "phone"
    if p.lower().startswith("mailto:"):
        return "email"
    if re.match(r"^[a-z][a-z0-9+.-]*://", p, re.I):
        return "deep_link"

    if re.match(r"^www\.[a-z0-9-]+\.[a-z]{2,}(/.*)?$", p, re.I):
        return "url"
    if re.match(
        r"^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)*\.[a-z]{2,}(:\d+)?(/.*)?$",
        p,
        re.I,
    ):
        return "url"

    return "plain_text"


def _parse_upi(payload: str) -> dict:
    """
    Parse UPI URI into plain fields: pa, pn, am, tn.
    Returns dict with parsed_fields and malformed flags.
    """
    parsed = urlparse(payload.strip())
    qs = parse_qs(parsed.query)

    def first(key: str) -> str:
        vals = qs.get(key) or qs.get(key.upper()) or []
        return vals[0].strip() if vals else ""

    pa = first("pa")
    pn = first("pn")
    am_raw = first("am")
    tn = first("tn")

    amount_display = "Not set"
    amount_valid = False
    if am_raw:
        try:
            am_val = float(am_raw)
            if am_val > 0:
                amount_display = f"₹{am_val:g}"
                amount_valid = True
            else:
                amount_display = f"Invalid ({am_raw})"
        except ValueError:
            amount_display = f"Invalid ({am_raw})"

    return {
        "pa": pa or "Missing",
        "pn": pn or "Not provided",
        "am": amount_display,
        "tn": tn or "Not provided",
        "has_pa": bool(pa),
        "has_pn": bool(pn),
        "has_am": bool(am_raw),
        "amount_valid": amount_valid,
        "raw_am": am_raw,
    }


def _analyze_upi_payment(payload: str) -> dict:
    fields = _parse_upi(payload)
    indicators = []
    total_points = 0

    # 1. Always: payment request detected (+30)
    indicators.append(_ind(
        "PAYMENT_REQUEST",
        "Payment request detected — this QR asks you to send money.",
        "MEDIUM",
        30,
        payload[:100],
    ))
    total_points += 30

    # 2. Unverified payee (+20 base)
    payee_label = fields["pn"] if fields["has_pn"] else fields["pa"]
    indicators.append(_ind(
        "PAYEE_UNVERIFIED",
        f"Payee ({payee_label}) cannot be confirmed from the QR alone.",
        "MEDIUM",
        20,
        fields["pa"],
    ))
    total_points += 20

    # 3. Brand name with random-looking payee ID (+15)
    brand_names = {
        "paytm", "phonepe", "gpay", "googlepay", "amazonpay",
        "bhim", "bharatpe", "mobikwik", "freecharge", "slice",
    }
    pn_lower = fields["pn"].lower().strip() if fields["has_pn"] else ""
    local_id = fields["pa"].split("@")[0] if fields["has_pa"] else ""
    has_random_id = bool(re.search(r"[0-9]{3,}", local_id) or len(local_id) >= 12)

    if pn_lower in brand_names and has_random_id:
        indicators.append(_ind(
            "BRAND_RANDOM_ID",
            f"Payee name says '{fields['pn']}' but payee ID looks random. Anyone can type any name in a QR.",
            "MEDIUM",
            15,
            f"{fields['pn']} / {fields['pa']}",
        ))
        total_points += 15

    # 4. Amount is pre-filled (+10)
    if fields["has_am"] and fields["amount_valid"]:
        indicators.append(_ind(
            "PREFILLED_AMOUNT",
            f"Payment amount is pre-filled ({fields['am']}). Check that this matches what you intend to pay.",
            "LOW",
            10,
            fields["raw_am"],
        ))
        total_points += 10

    # 5. Missing or malformed fields (+15)
    if not fields["has_pa"] or not fields["has_pn"] or (fields["has_am"] and not fields["amount_valid"]):
        missing = []
        if not fields["has_pa"]:
            missing.append("payee ID (pa)")
        if not fields["has_pn"]:
            missing.append("payee name (pn)")
        if fields["has_am"] and not fields["amount_valid"]:
            missing.append("amount (am)")
        indicators.append(_ind(
            "MALFORMED_UPI_FIELDS",
            f"QR is missing or has invalid fields: {', '.join(missing)}.",
            "MEDIUM",
            15,
            "",
        ))
        total_points += 15

    score = min(100, total_points)
    label = score_to_label(score)

    return {
        "payload_type": "payment",
        "extracted": payload[:500],
        "parsed_fields": fields,
        "risk_level": label,
        "risk_score": score,
        "score_breakdown": [
            {
                "code": i["code"],
                "description": i["description"],
                "points": i["points"],
                "severity": i["risk_contribution"],
            }
            for i in indicators
        ],
        "indicators": indicators,
        "url_analysis": None,
        "unclassified": False,
        "recommendations": [
            "Check that the payee name in your UPI app matches the person or shop. Do not pay if it does not match.",
            "Scanning a QR to pay sends money. You never need to scan a QR to receive money.",
            "Never share your OTP, PIN, or CVV.",
        ],
    }


def analyze_qr_payload(payload: str, payload_type: str, url_analyzer, risk_assessor) -> dict:
    if payload_type == "url":
        analysis_url = payload.strip()
        if not re.match(r"^https?://", analysis_url, re.I):
            analysis_url = "https://" + analysis_url

        indicators_obj, parsed_components = url_analyzer.analyse(analysis_url)
        label, raw_score = risk_assessor.assess_url(
            indicators_obj,
            threat_intel_confirmed=False,
            ti_lookup_statuses=None,
        )
        recommendations = risk_assessor.get_url_recommendations(label, indicators_obj)

        score_100 = _normalize_url_score(raw_score)
        unified_label = _normalize_url_label(label)

        indicator_dicts = []
        breakdown = []
        for ind in indicators_obj:
            d = ind.model_dump() if hasattr(ind, "model_dump") else ind.dict()
            indicator_dicts.append(d)
            breakdown.append({
                "code": d.get("code", "URL_INDICATOR"),
                "description": d.get("description", ""),
                "points": None,
                "severity": d.get("risk_contribution", ""),
            })

        return {
            "payload_type": "url",
            "extracted": payload[:500],
            "parsed_fields": None,
            "risk_level": unified_label,
            "risk_score": score_100,
            "score_breakdown": breakdown,
            "indicators": indicator_dicts,
            "url_analysis": {
                "url": payload,
                "parsed_components": parsed_components,
                "indicators": indicator_dicts,
            },
            "recommendations": recommendations,
            "unclassified": False,
        }

    if payload_type == "payment":
        return _analyze_upi_payment(payload)

    if payload_type in ("wifi", "contact", "phone", "email"):
        ind = _ind(
            f"{payload_type.upper()}_PAYLOAD",
            f"QR contains {payload_type} information only",
            "LOW",
            10,
            payload[:100],
        )
        return {
            "payload_type": payload_type,
            "extracted": payload[:500],
            "parsed_fields": None,
            "risk_level": score_to_label(10),
            "risk_score": 10,
            "score_breakdown": [
                {"code": ind["code"], "description": ind["description"],
                 "points": ind["points"], "severity": ind["risk_contribution"]}
            ],
            "indicators": [ind],
            "url_analysis": None,
            "recommendations": ["Informational only — no action taken automatically."],
            "unclassified": False,
        }

    if payload_type == "deep_link":
        indicators = [
            _ind("DEEP_LINK", "QR contains an application deep link", "MEDIUM", 30, payload[:100]),
            _ind("APP_NOT_LAUNCHED", "Application was not launched automatically", "LOW", 10, ""),
        ]
        score = 40
        return {
            "payload_type": "deep_link",
            "extracted": payload[:500],
            "parsed_fields": None,
            "risk_level": score_to_label(score),
            "risk_score": score,
            "score_breakdown": [
                {"code": i["code"], "description": i["description"],
                 "points": i["points"], "severity": i["risk_contribution"]}
                for i in indicators
            ],
            "indicators": indicators,
            "url_analysis": None,
            "recommendations": ["Do not open if you do not trust the source."],
            "unclassified": False,
        }

    ind = _ind(
        "UNRECOGNIZED_PAYLOAD",
        "Payload format not recognized as URL, payment, or contact",
        "UNKNOWN",
        0,
        payload[:100],
    )
    return {
        "payload_type": "plain_text",
        "extracted": payload[:500],
        "parsed_fields": None,
        "risk_level": "Safe",
        "risk_score": 0,
        "score_breakdown": [
            {"code": ind["code"], "description": ind["description"],
             "points": 0, "severity": "UNKNOWN"}
        ],
        "indicators": [ind],
        "url_analysis": None,
        "recommendations": ["Plain text payload — no security check available."],
        "unclassified": True,
    }