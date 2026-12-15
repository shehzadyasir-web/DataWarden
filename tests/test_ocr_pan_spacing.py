"""OCR output sometimes loses a space inside a card number; the detector rejects odd groupings on purpose."""
from __future__ import annotations

import io
import shutil

import pytest

from dlp import detectors, extract as X
from dlp.ocr_preprocess import repair_ocr_pan_spacing


def test_collapsed_space_in_a_valid_pan_is_respaced():
    assert detectors.detect_credit_card("Card number: 4111 111111111111") == []          # the detector alone misses it
    fixed = repair_ocr_pan_spacing("Card number: 4111 111111111111")
    assert fixed == "Card number: 4111 1111 1111 1111"
    assert detectors.detect_credit_card(fixed) == ["4111111111111111"]


@pytest.mark.parametrize("text", [
    "ref 4111 111111111112",            # Luhn-invalid
    "call 0123 456789012",              # no issuer prefix / not Luhn
    "order 1234 567890123456",          # no issuer prefix
    "4111 1111 1111 1111",              # already standard: untouched
    "iban GB82 WEST 1234 5698 7654 32",
    "id 35202-1234567-1",
    "year 2026 12 15 and 4111",
])
def test_not_a_pan_or_already_fine_is_left_alone(text):
    assert repair_ocr_pan_spacing(text) == text


@pytest.mark.skipif(not (shutil.which("tesseract") and shutil.which("fc-list")), reason="needs tesseract + fonts")
def test_dejavu_56px_card_image_is_detected_end_to_end():
    from PIL import Image, ImageDraw, ImageFont
    import glob
    paths = glob.glob("/usr/share/fonts/**/DejaVuSans.ttf", recursive=True)
    if not paths:
        pytest.skip("DejaVu font not installed")
    img = Image.new("RGB", (1100, 200), "white")
    ImageDraw.Draw(img).text((30, 50), "Card number: 4111 1111 1111 1111", fill="black", font=ImageFont.truetype(paths[0], 56))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    got = X.extract("card.png", buf.getvalue())
    assert got.method == "ocr" and detectors.detect_credit_card(got.text) == ["4111111111111111"], got.text
