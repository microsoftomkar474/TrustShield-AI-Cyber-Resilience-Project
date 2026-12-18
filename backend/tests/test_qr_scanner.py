"""
TrustShield AI — Cyber Resilience Backend
QR Scanner Tests (Phase 1-5)
"""
import io
import qrcode
from app.services.qr_decoder import decode_image_bytes, validate_qr_file
from app.services.qr_scanner import scan_qr_file


def make_qr_png(payload: str) -> bytes:
    buf = io.BytesIO()
    qrcode.make(payload).save(buf, format="PNG")
    return buf.getvalue()


def test_validate_accepts_png():
    assert validate_qr_file("test.png", 1000)[0]


def test_validate_accepts_pdf():
    assert validate_qr_file("doc.pdf", 1000)[0]


def test_validate_rejects_mp4():
    ok, msg = validate_qr_file("video.mp4", 1000)
    assert not ok and "Unsupported" in msg


def test_validate_rejects_oversize():
    ok, msg = validate_qr_file("big.png", 999_999_999)
    assert not ok and "too large" in msg.lower()


def test_decode_benign_url():
    d = decode_image_bytes(make_qr_png("https://www.wikipedia.org"))
    assert d[0]["payload"] == "https://www.wikipedia.org"


def test_scan_plain_text_safe():
    r = scan_qr_file("plain.png", make_qr_png("Hello World"))
    assert r["qr_detected"] is True
    assert r["overall_label"] == "Safe"
    assert r["results"][0]["unclassified"] is True


def test_scan_phishing_ip_url_high():
    r = scan_qr_file("phish.png", make_qr_png("http://192.168.1.1/login"))
    assert r["qr_detected"] is True
    assert r["overall_label"] in ("High", "Medium")


def test_scan_wifi_safe():
    r = scan_qr_file("wifi.png", make_qr_png("WIFI:S:Test;T:WPA;P:pass;;"))
    assert r["overall_label"] == "Safe"


def test_scan_payment_test_payload_medium():
    payload = "upi://pay?pa=paytmqrrghj4qidme@paytm&pn=Paytm"
    r = scan_qr_file("pay.png", make_qr_png(payload))
    assert r["qr_detected"] is True
    assert r["overall_label"] == "Medium"
    result = r["results"][0]
    fields = result["parsed_fields"]
    assert fields["pa"] == "paytmqrrghj4qidme@paytm"
    assert fields["pn"] == "Paytm"
    assert fields["am"] == "Not set"
    codes = [i["code"] for i in result["indicators"]]
    assert "PAYMENT_REQUEST" in codes
    assert "PAYEE_UNVERIFIED" in codes
    assert "BRAND_RANDOM_ID" in codes


def test_scan_payment_prefilled_amount():
    payload = "upi://pay?pa=unknown@upi&am=5000&pn=Shop"
    r = scan_qr_file("pay.png", make_qr_png(payload))
    result = r["results"][0]
    assert result["parsed_fields"]["am"] == "₹5000"
    codes = [i["code"] for i in result["indicators"]]
    assert "PREFILLED_AMOUNT" in codes


def test_scan_short_url_hidden_destination():
    r = scan_qr_file("short.png", make_qr_png("https://bit.ly/abc123"))
    result = r["results"][0]
    assert result["payload_type"] == "url"
    codes = [i["code"] for i in result["indicators"]]
    assert any("SHORT" in c.upper() for c in codes)


def test_scan_corrupted_image_handled():
    r = scan_qr_file("broken.png", b"not an image")
    assert r["qr_detected"] is False
    assert r.get("error_message") == "Could not read a QR code. Try a clearer image."