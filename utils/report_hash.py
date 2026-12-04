"""
utils/report_hash.py — Quantum Vault GCC
Deterministic verification hash and QR code generation for PDF reports.

Sprint 14: QR Verification.
"""

import hashlib
from io import BytesIO


def generate_report_hash(scan_id: str) -> str:
    """
    Generate a deterministic 32-character SHA-256 hex hash for a scan_id.

    The hash is one-way — it cannot be reversed to recover scan_id.
    Used as the verification token embedded in PDF QR codes and stored
    in Firestore alongside the scan document.

    Args:
        scan_id: Firestore document ID for the scan.

    Returns:
        32-character lowercase hex string.
    """
    return hashlib.sha256(
        f"qvgcc-verify-{scan_id}".encode()
    ).hexdigest()[:32]


def generate_qr_image(url: str) -> bytes:
    """
    Generate a QR code PNG as raw bytes suitable for embedding in a PDF.

    The QR is rendered with cyan ink on the dark dashboard background
    to match the Quantum Vault GCC visual identity.

    Args:
        url: Full URL to encode, e.g. ``https://qv.deltasense.net/verify/{hash}``.

    Returns:
        PNG image bytes.
    """
    import qrcode  # type: ignore[import-untyped]

    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=4,
        border=2,
    )
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(
        fill_color="#00D4FF",   # cyan accent
        back_color="#0A0E1A",   # dark background
    )
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
