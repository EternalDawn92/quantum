"""
reporter/pdf_generator.py — Quantum Vault GCC
Professional 4-page dark-themed PDF compliance report generator.

The output is board-ready: a Saudi bank CISO can present it directly
to their board or to a SAMA examiner.

Pages:
  1 — Cover         (risk score circle, target, scan metadata)
  2 — Executive Summary (AI narrative, stat cards, harvest-now explanation)
  3 — Findings      (one card per finding, risk score bar)
  4 — Compliance & Remediation (SAMA table, migration roadmap)

Sprint 4 deliverable.
"""

from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from reportlab.lib.pagesizes import A4
from reportlab.lib.colors import HexColor
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, Frame
from reportlab.pdfbase.pdfmetrics import stringWidth

import config
from mapper.sama_controls import SAMA_CONTROLS

logger = logging.getLogger(__name__)

# ── Colour palette ─────────────────────────────────────────────────────────────
BG       = HexColor("#0A0E1A")
SURFACE  = HexColor("#111827")
SURFACE2 = HexColor("#1C2333")
ACCENT   = HexColor("#00D4FF")
ACCENT2  = HexColor("#7C3AED")
ACCENT3  = HexColor("#10B981")
GOLD     = HexColor("#F59E0B")
RED      = HexColor("#EF4444")
WHITE    = HexColor("#F9FAFB")
MUTED    = HexColor("#6B7280")
BORDER   = HexColor("#1F2D40")

# Severity → colour
SEV_COLOR: dict[str, HexColor] = {
    "CRITICAL": RED,
    "HIGH":     GOLD,
    "MEDIUM":   HexColor("#FBBF24"),
    "LOW":      ACCENT3,
    "INFO":     MUTED,
}

# ReportLab built-in fonts only
F_REG  = "Helvetica"
F_BOLD = "Helvetica-Bold"
F_ITAL = "Helvetica-Oblique"

PAGE_W, PAGE_H = A4          # 595.27 x 841.89 pts
ML = 32                       # left/right margin
MB = 36                       # bottom margin
CW = PAGE_W - 2 * ML         # content width


# ── PDFGenerator ──────────────────────────────────────────────────────────────

class PDFGenerator:
    """
    Generates a professional 4-page PDF compliance audit report.

    Designed for a Saudi bank CISO to present to their board.
    Dark theme with cyan/red/gold severity accents and full SAMA / NCA
    regulatory cross-references.

    Example::

        gen  = PDFGenerator()
        path = gen.generate(audit_results)
        print(f"Report saved: {path}")
    """

    # ── Public API ─────────────────────────────────────────────────────────────

    def generate(self, audit_results: dict) -> Path:
        """
        Build the PDF from the full audit pipeline results dict.

        Args:
            audit_results: Dict returned by ``audit.run_audit()``, containing
                           ``target``, ``scan_time``, ``findings``,
                           ``risk_score``, ``summary``, and
                           ``parsed_certificates``.

        Returns:
            :class:`~pathlib.Path` to the saved PDF in ``config.OUTPUTS_DIR``.
        """
        target       = audit_results.get("target", "unknown")
        scan_time    = audit_results.get("scan_time", datetime.utcnow().isoformat())
        findings     = audit_results.get("findings", [])
        risk_score   = audit_results.get("risk_score", 0)
        summary      = audit_results.get("summary", {})
        parsed_certs = audit_results.get("parsed_certificates", [])
        scan_id      = audit_results.get("scan_id", "")

        narrative = self._fetch_narrative(findings, target)

        ts          = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        safe_target = target.replace(".", "_")
        filename    = f"audit_{safe_target}_{ts}.pdf"
        path        = config.OUTPUTS_DIR / filename

        c = canvas.Canvas(str(path), pagesize=A4)
        c.setTitle(f"Quantum Vault GCC — Audit: {target}")
        c.setAuthor("Quantum Vault GCC")
        c.setSubject("Post-Quantum Cryptographic Compliance Audit")

        playbook = audit_results.get("_playbook")

        self._page_cover(c, target, scan_time, findings, risk_score, summary, scan_id)
        c.showPage()

        self._page_exec_summary(c, target, findings, summary, narrative, parsed_certs)
        c.showPage()

        self._page_findings(c, findings, risk_score)
        c.showPage()

        self._page_compliance(c, findings)

        if playbook is not None:
            c.showPage()
            self._add_playbook_page(c, playbook)

        c.save()
        logger.info("PDF saved: %s", path)
        return path

    # ── Shared drawing utilities ───────────────────────────────────────────────

    def _bg(self, c: canvas.Canvas) -> None:
        """Fill the page with the dark background and a subtle dot grid."""
        c.setFillColor(BG)
        c.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)

        dot_col = HexColor("#141C2E")
        c.setFillColor(dot_col)
        spacing = 24
        r       = 0.9
        cols    = int(PAGE_W / spacing) + 2
        rows    = int(PAGE_H / spacing) + 2
        for xi in range(cols):
            for yi in range(rows):
                c.circle(xi * spacing + 4, yi * spacing + 4, r, fill=1, stroke=0)

    def _accent_bar(self, c: canvas.Canvas, h: float = 4) -> None:
        """Draw the full-width cyan accent bar at the very top of the page."""
        c.setFillColor(ACCENT)
        c.rect(0, PAGE_H - h, PAGE_W, h, fill=1, stroke=0)

    def _risk_color(self, score: int) -> HexColor:
        """Return the risk-band colour for *score*."""
        if score < 50:
            return RED
        if score < 70:
            return GOLD
        if score < 85:
            return HexColor("#FBBF24")
        return ACCENT3

    def _risk_label(self, score: int) -> str:
        """Return the risk-band label string for *score*."""
        if score < 50:
            return "CRITICAL RISK"
        if score < 70:
            return "HIGH RISK"
        if score < 85:
            return "MEDIUM RISK"
        return "LOW RISK"

    def _txt(self, c: canvas.Canvas, text: str, x: float, y: float,
             font: str = F_REG, size: float = 10,
             color: HexColor = WHITE, align: str = "left") -> None:
        """Draw a single-line text string with the given styling."""
        c.setFont(font, size)
        c.setFillColor(color)
        if align == "center":
            c.drawCentredString(x, y, text)
        elif align == "right":
            c.drawRightString(x, y, text)
        else:
            c.drawString(x, y, text)

    def _section_header(self, c: canvas.Canvas, num: str, title: str,
                         y: float) -> float:
        """
        Draw a numbered section header and return the y-coordinate below it.

        Args:
            c:     Active canvas.
            num:   Two-digit number string, e.g. ``"01"``.
            title: Section title text.
            y:     Top y-coordinate for the header.

        Returns:
            y-coordinate immediately below the divider line.
        """
        # Number chip
        chip_w, chip_h = 26, 16
        c.setFillColor(ACCENT)
        c.roundRect(ML, y - chip_h + 2, chip_w, chip_h, 3, fill=1, stroke=0)
        c.setFont(F_BOLD, 8)
        c.setFillColor(BG)
        c.drawCentredString(ML + chip_w / 2, y - chip_h + 6, num)

        # Title
        c.setFont(F_BOLD, 17)
        c.setFillColor(WHITE)
        c.drawString(ML + chip_w + 8, y - 12, title)

        # Divider
        y_line = y - chip_h - 4
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.8)
        c.line(ML, y_line, PAGE_W - ML, y_line)
        # Short cyan emphasis segment
        c.setStrokeColor(ACCENT)
        c.setLineWidth(2)
        c.line(ML, y_line, ML + 60, y_line)

        return y_line - 14

    def _page_footer(self, c: canvas.Canvas, page_num: int) -> None:
        """Draw the footer separator and page number."""
        sep_y = MB + 14
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.line(ML, sep_y, PAGE_W - ML, sep_y)
        c.setFont(F_REG, 7.5)
        c.setFillColor(MUTED)
        c.drawString(ML, MB + 3, "Quantum Vault GCC — Cryptographic Compliance Audit")
        c.drawRightString(PAGE_W - ML, MB + 3, f"Page {page_num} of 4")

    def _para_frame(self, c: canvas.Canvas, text: str, x: float, y: float,
                    w: float, h: float,
                    font: str = F_REG, size: float = 9.5,
                    leading: float = 15,
                    color: HexColor = WHITE) -> None:
        """
        Render multi-line text via a ReportLab Paragraph inside a Frame.
        Handles automatic line wrapping.

        Args:
            c:       Active canvas.
            text:    Plain text (use ``<br/>`` for forced line breaks).
            x, y:    Bottom-left corner of the frame.
            w, h:    Width and height of the frame.
            font:    Font name.
            size:    Font size in points.
            leading: Line height in points.
            color:   Text colour.
        """
        style = ParagraphStyle(
            "pf",
            fontName=font,
            fontSize=size,
            leading=leading,
            textColor=color,
        )
        para  = Paragraph(text, style)
        frame = Frame(x, y, w, h,
                      leftPadding=0, rightPadding=0,
                      topPadding=0, bottomPadding=0,
                      showBoundary=0)
        frame.addFromList([para], c)

    # ── Page 1: Cover ──────────────────────────────────────────────────────────

    def _page_cover(self, c: canvas.Canvas, target: str, scan_time: str,
                    findings: list[dict], risk_score: int,
                    summary: dict, scan_id: str = "") -> None:
        """Render the full cover page directly on the canvas."""
        self._bg(c)
        self._accent_bar(c, h=5)

        cx = PAGE_W / 2   # horizontal centre

        # ── Top decorative bracket corners ────────────────────────────────────
        bkt_y = PAGE_H - 72
        c.setStrokeColor(ACCENT)
        c.setLineWidth(1.5)
        for bx, dx in [(ML, 1), (PAGE_W - ML, -1)]:
            c.line(bx, bkt_y, bx, bkt_y - 18)
            c.line(bx, bkt_y, bx + dx * 14, bkt_y)

        # Tiny "CONFIDENTIAL" chip
        chip_w, chip_h = 90, 16
        c.setFillColor(SURFACE2)
        c.roundRect(PAGE_W - ML - chip_w, PAGE_H - 65,
                    chip_w, chip_h, 4, fill=1, stroke=0)
        c.setFont(F_BOLD, 7)
        c.setFillColor(ACCENT)
        c.drawCentredString(PAGE_W - ML - chip_w / 2, PAGE_H - 65 + 5,
                            "CONFIDENTIAL")

        # ── Company name block ────────────────────────────────────────────────
        name_y = PAGE_H - 148

        # Eyebrow label
        c.setFont(F_BOLD, 8)
        c.setFillColor(ACCENT)
        c.drawCentredString(cx, name_y + 20, "POST-QUANTUM SECURITY PLATFORM")

        # Main wordmark
        c.setFont(F_BOLD, 38)
        c.setFillColor(WHITE)
        c.drawCentredString(cx, name_y - 8, "QUANTUM VAULT GCC")

        # Cyan underline
        uw = 330
        c.setStrokeColor(ACCENT)
        c.setLineWidth(2)
        c.line(cx - uw / 2, name_y - 20, cx + uw / 2, name_y - 20)

        # Subtitle
        c.setFont(F_REG, 13)
        c.setFillColor(ACCENT)
        c.drawCentredString(cx, name_y - 40,
                            "Post-Quantum Cryptographic Compliance Audit")

        # ── Target info card ──────────────────────────────────────────────────
        info_y     = name_y - 82
        card_w     = 340
        card_h     = 56
        card_x     = cx - card_w / 2

        c.setFillColor(SURFACE)
        c.roundRect(card_x, info_y - card_h, card_w, card_h, 7, fill=1, stroke=0)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.6)
        c.roundRect(card_x, info_y - card_h, card_w, card_h, 7, fill=0, stroke=1)

        c.setFont(F_BOLD, 8)
        c.setFillColor(MUTED)
        c.drawCentredString(cx, info_y - 10, "TARGET DOMAIN")

        c.setFont(F_BOLD, 17)
        c.setFillColor(ACCENT)
        c.drawCentredString(cx, info_y - 28, target)

        try:
            dt_str = datetime.fromisoformat(scan_time).strftime("%B %d, %Y  %H:%M UTC")
        except Exception:
            dt_str = scan_time
        c.setFont(F_REG, 8)
        c.setFillColor(MUTED)
        c.drawCentredString(cx, info_y - 42, f"Scan Date:  {dt_str}")

        # ── Risk score circle ─────────────────────────────────────────────────
        circ_cx = cx
        circ_cy = PAGE_H / 2 - 32
        outer_r = 84
        inner_r = 69
        band_col   = self._risk_color(risk_score)
        band_label = self._risk_label(risk_score)

        # Glow halo
        c.setFillColor(HexColor("#111C2E"))
        c.circle(circ_cx, circ_cy, outer_r + 8, fill=1, stroke=0)

        # Outer ring
        c.setStrokeColor(band_col)
        c.setLineWidth(3.5)
        c.circle(circ_cx, circ_cy, outer_r, fill=0, stroke=1)

        # Inner filled disc
        c.setFillColor(SURFACE)
        c.circle(circ_cx, circ_cy, inner_r, fill=1, stroke=0)

        # Score numeral
        c.setFont(F_BOLD, 54)
        c.setFillColor(band_col)
        c.drawCentredString(circ_cx, circ_cy + 6, str(risk_score))

        # "/ 100" below numeral
        c.setFont(F_REG, 11)
        c.setFillColor(MUTED)
        c.drawCentredString(circ_cx, circ_cy - 16, "/ 100")

        # Risk band label below circle
        c.setFont(F_BOLD, 13)
        c.setFillColor(band_col)
        c.drawCentredString(circ_cx, circ_cy - outer_r - 22, band_label)

        c.setFont(F_REG, 8)
        c.setFillColor(MUTED)
        c.drawCentredString(circ_cx, circ_cy - outer_r - 36, "QUANTUM RISK SCORE")

        # ── Mini stats strip below circle ─────────────────────────────────────
        sev    = summary.get("severity_counts", {})
        total  = summary.get("total_findings", len(findings))
        crit_n = sev.get("CRITICAL", 0)
        high_n = sev.get("HIGH", 0)

        stats = [
            (str(total),  "TOTAL",    WHITE),
            (str(crit_n), "CRITICAL", RED),
            (str(high_n), "HIGH",     GOLD),
        ]
        sw  = 94
        gap = 12
        tot_w = len(stats) * sw + (len(stats) - 1) * gap
        sx0 = cx - tot_w / 2
        sy  = circ_cy - outer_r - 60

        for i, (val, lbl, col) in enumerate(stats):
            bx = sx0 + i * (sw + gap)
            c.setFillColor(SURFACE2)
            c.roundRect(bx, sy - 30, sw, 34, 4, fill=1, stroke=0)
            c.setFont(F_BOLD, 22)
            c.setFillColor(col)
            c.drawCentredString(bx + sw / 2, sy - 9, val)
            c.setFont(F_BOLD, 6.5)
            c.setFillColor(MUTED)
            c.drawCentredString(bx + sw / 2, sy - 24, lbl)

        # ── QR verification code (bottom-right) ───────────────────────────────
        if scan_id:
            try:
                from io import BytesIO
                from reportlab.lib.utils import ImageReader
                from utils.report_hash import generate_report_hash, generate_qr_image

                scan_hash   = generate_report_hash(scan_id)
                verify_url  = f"https://qv.deltasense.net/verify/{scan_hash}"
                qr_bytes    = generate_qr_image(verify_url)
                qr_image    = ImageReader(BytesIO(qr_bytes))

                qr_x, qr_y, qr_size = PAGE_W - 90, 70, 60
                c.drawImage(qr_image, qr_x, qr_y, qr_size, qr_size)

                qr_cx = qr_x + qr_size / 2
                c.setFont(F_REG, 7)
                c.setFillColor(MUTED)
                c.drawCentredString(qr_cx, qr_y - 10, "Scan to verify authenticity")

                c.setFont(F_REG, 6)
                c.setFillColor(HexColor("#374151"))
                c.drawCentredString(qr_cx, qr_y - 20, f"ID: {scan_hash[:12]}...")
            except Exception as exc:
                logger.warning("QR generation skipped: %s", exc)

        # ── Bottom confidential bar ────────────────────────────────────────────
        bar_h = 34
        c.setFillColor(SURFACE)
        c.rect(0, 0, PAGE_W, bar_h, fill=1, stroke=0)
        c.setStrokeColor(ACCENT)
        c.setLineWidth(1)
        c.line(0, bar_h, PAGE_W, bar_h)

        c.setFont(F_BOLD, 8)
        c.setFillColor(MUTED)
        c.drawCentredString(cx, 13,
                            "CONFIDENTIAL  --  FOR AUTHORIZED PERSONNEL ONLY")

        # Accent dots on bar
        c.setFillColor(ACCENT)
        for px in [ML, cx - 70, cx + 70, PAGE_W - ML]:
            c.circle(px, bar_h / 2, 2, fill=1, stroke=0)

    # ── Page 2: Executive Summary ──────────────────────────────────────────────

    def _page_exec_summary(self, c: canvas.Canvas, target: str,
                            findings: list[dict], summary: dict,
                            narrative: str, parsed_certs: list[dict]) -> None:
        """Render the executive summary page."""
        self._bg(c)
        self._accent_bar(c, h=3)
        self._page_footer(c, 2)

        y = PAGE_H - 52
        y = self._section_header(c, "01", "EXECUTIVE SUMMARY", y)
        y -= 6

        # ── AI narrative card ─────────────────────────────────────────────────
        narr_h = 108
        c.setFillColor(SURFACE)
        c.roundRect(ML, y - narr_h, CW, narr_h, 6, fill=1, stroke=0)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.roundRect(ML, y - narr_h, CW, narr_h, 6, fill=0, stroke=1)
        # Left purple accent stripe
        c.setFillColor(ACCENT2)
        c.roundRect(ML, y - narr_h, 4, narr_h, 3, fill=1, stroke=0)
        c.rect(ML + 2, y - narr_h, 2, narr_h, fill=1, stroke=0)

        safe_narr = narrative.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        safe_narr = safe_narr.replace("\n\n", "<br/><br/>").replace("\n", " ")
        self._para_frame(c, safe_narr,
                         ML + 12, y - narr_h + 8,
                         CW - 20, narr_h - 16,
                         size=10.5, leading=16,
                         color=HexColor("#D1D5DB"))

        y -= narr_h + 18

        # ── 4-stat cards ──────────────────────────────────────────────────────
        sev    = summary.get("severity_counts", {})
        total  = summary.get("total_findings", len(findings))
        crit_n = sev.get("CRITICAL", 0)
        high_n = sev.get("HIGH", 0)

        days_str = "N/A"
        for cert in parsed_certs:
            if cert.get("is_leaf", False):
                dl = cert.get("days_until_expiry")
                if dl is not None:
                    days_str = str(max(0, dl))
                break
        # Fallback: first cert if no leaf found
        if days_str == "N/A" and parsed_certs:
            dl = parsed_certs[0].get("days_until_expiry")
            if dl is not None:
                days_str = str(max(0, dl))

        stat_items = [
            (str(total),  "Total Findings",     WHITE),
            (str(crit_n), "Critical Issues",    RED),
            (str(high_n), "High Issues",        GOLD),
            (days_str,    "Days to Cert Expiry", ACCENT),
        ]
        card_w = (CW - 3 * 9) / 4
        card_h = 90

        for i, (val, lbl, col) in enumerate(stat_items):
            bx = ML + i * (card_w + 9)
            # Card
            c.setFillColor(SURFACE)
            c.roundRect(bx, y - card_h, card_w, card_h, 6, fill=1, stroke=0)
            c.setStrokeColor(BORDER)
            c.setLineWidth(0.4)
            c.roundRect(bx, y - card_h, card_w, card_h, 6, fill=0, stroke=1)
            # Top colour tab
            c.setFillColor(col)
            c.roundRect(bx, y - 4, card_w, 4, 2, fill=1, stroke=0)
            # Value
            c.setFont(F_BOLD, 34)
            c.setFillColor(col)
            c.drawCentredString(bx + card_w / 2, y - 46, val)
            # Label
            c.setFont(F_REG, 8.5)
            c.setFillColor(MUTED)
            c.drawCentredString(bx + card_w / 2, y - 66, lbl)

        y -= card_h + 22

        # ── "What This Means" ─────────────────────────────────────────────────
        c.setFont(F_BOLD, 12)
        c.setFillColor(WHITE)
        c.drawString(ML, y, "What This Means")
        c.setStrokeColor(ACCENT)
        c.setLineWidth(1.5)
        c.line(ML, y - 6, ML + 136, y - 6)
        y -= 20

        harvest_body = (
            "Adversaries executing a 'Harvest Now, Decrypt Later' strategy are "
            "actively collecting encrypted financial data today. When "
            "cryptographically-relevant quantum computers become operational "
            "— projected between 2028 and 2031 — all data encrypted with RSA, "
            "ECC, or DH-based algorithms will be retroactively decryptable. "
            "Financial institutions transmitting customer data, transaction "
            "records, or inter-bank communications under these algorithms face "
            "material regulatory and reputational risk under SAMA and NCA "
            "frameworks. Post-quantum migration must begin now."
        )
        safe_hb = harvest_body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        wtm_h = 70
        self._para_frame(c, safe_hb,
                         ML, y - wtm_h, CW, wtm_h,
                         size=9, leading=14,
                         color=HexColor("#C9D1DC"))
        y -= wtm_h + 10

        # ── Regulatory framework note ─────────────────────────────────────────
        note_h = 46
        c.setFillColor(HexColor("#0F1726"))
        c.roundRect(ML, y - note_h, CW, note_h, 5, fill=1, stroke=0)
        c.setFillColor(ACCENT2)
        c.roundRect(ML, y - note_h, 4, note_h, 3, fill=1, stroke=0)
        c.rect(ML + 2, y - note_h, 2, note_h, fill=1, stroke=0)

        c.setFont(F_BOLD, 8)
        c.setFillColor(ACCENT2)
        c.drawString(ML + 12, y - 12, "Regulatory Framework")

        c.setFont(F_REG, 7.5)
        c.setFillColor(HexColor("#A0AABB"))
        c.drawString(ML + 12, y - 25,
                     "SAMA Cybersecurity Framework (Domains 2, 4, 5)   "
                     "NCA ECC-1:2018 (Sections 2.3, 2.4)")
        c.drawString(ML + 12, y - 37,
                     "NIST FIPS 203 (ML-KEM)   "
                     "NIST FIPS 204 (ML-DSA)   "
                     "NIST FIPS 205 (SLH-DSA)")

        # ── Certificate chain analysis ─────────────────────────────────────────
        if parsed_certs:
            y -= note_h + 26

            c.setFont(F_BOLD, 11)
            c.setFillColor(WHITE)
            c.drawString(ML, y, "Certificate Chain Analysis")
            c.setStrokeColor(ACCENT)
            c.setLineWidth(1.2)
            c.line(ML, y - 6, ML + 210, y - 6)
            y -= 24

            # Column x-positions and header labels
            col_x = [ML, ML + 178, ML + 270, ML + 340, ML + 410]
            hdr_labels = ["COMMON NAME", "ALGORITHM", "KEY SIZE", "DAYS LEFT", "ISSUER"]
            hdr_h = 20
            c.setFillColor(SURFACE2)
            c.rect(ML, y - hdr_h, CW, hdr_h, fill=1, stroke=0)
            for i, hdr in enumerate(hdr_labels):
                c.setFont(F_BOLD, 7)
                c.setFillColor(ACCENT)
                c.drawString(col_x[i] + 5, y - hdr_h + 7, hdr)
            c.setStrokeColor(BORDER)
            c.setLineWidth(0.4)
            c.rect(ML, y - hdr_h, CW, hdr_h, fill=0, stroke=1)
            y -= hdr_h

            row_h = 22
            for idx, cert in enumerate(parsed_certs[:5]):
                subject    = cert.get("subject", {}) or {}
                cn         = str(subject.get("common_name", "Unknown"))[:36]
                alg        = str(cert.get("key_algorithm", "?"))
                key_size   = str(cert.get("key_size", "?"))
                days       = cert.get("days_until_expiry")
                days_str   = str(max(0, int(days))) if days is not None else "?"
                issuer_d   = cert.get("issuer", {}) or {}
                issuer_cn  = str(issuer_d.get("common_name", "?"))[:30]
                is_vul     = cert.get("quantum_vulnerable", False)

                row_bg = SURFACE if idx % 2 == 0 else HexColor("#0F1520")
                c.setFillColor(row_bg)
                c.rect(ML, y - row_h, CW, row_h, fill=1, stroke=0)

                stripe_col = RED if is_vul else ACCENT3
                c.setFillColor(stripe_col)
                c.rect(ML, y - row_h, 3, row_h, fill=1, stroke=0)

                c.setStrokeColor(BORDER)
                c.setLineWidth(0.3)
                c.rect(ML, y - row_h, CW, row_h, fill=0, stroke=1)

                days_col = RED if (days is not None and int(days) < 90) else MUTED
                row_vals = [cn, alg, key_size, days_str, issuer_cn]
                row_cols = [WHITE, RED if is_vul else ACCENT, MUTED, days_col, MUTED]
                row_fonts = [F_BOLD, F_BOLD, F_REG, F_REG, F_REG]
                for i, (val, col_c, fn) in enumerate(zip(row_vals, row_cols, row_fonts)):
                    c.setFont(fn, 7.5)
                    c.setFillColor(col_c)
                    max_ch = max(4, int((col_x[i + 1] - col_x[i] if i < 4 else 80) / 4.5))
                    disp = val[:max_ch - 2] + ".." if len(val) > max_ch else val
                    c.drawString(col_x[i] + 6, y - row_h + 7, disp)

                y -= row_h

    # ── Page 3: Findings ───────────────────────────────────────────────────────

    def _page_findings(self, c: canvas.Canvas, findings: list[dict],
                       risk_score: int) -> None:
        """Render the findings cards page."""
        self._bg(c)
        self._accent_bar(c, h=3)
        self._page_footer(c, 3)

        y = PAGE_H - 52
        y = self._section_header(c, "02", "FINDINGS", y)
        y -= 6

        score_bar_reserved = 52   # space at bottom for the risk bar

        if not findings:
            c.setFont(F_BOLD, 12)
            c.setFillColor(ACCENT3)
            c.drawCentredString(PAGE_W / 2, y - 50,
                                "No vulnerabilities found  --  target appears quantum-safe.")
        else:
            card_h = 92
            gap    = 9
            # Stripe left edge
            stripe_w = 6

            for finding in findings:
                if y - card_h < MB + score_bar_reserved + 10:
                    break   # No more room above score bar

                sev     = finding.get("severity", "INFO")
                alg     = finding.get("algorithm", "Unknown")
                cat     = finding.get("category", "")
                repl    = finding.get("replacement") or ""
                sama    = finding.get("sama_controls", [])
                nca     = finding.get("nca_controls", [])
                fid     = finding.get("id", "")
                sev_col = SEV_COLOR.get(sev, MUTED)
                card_y  = y - card_h

                # Card background
                c.setFillColor(SURFACE)
                c.roundRect(ML, card_y, CW, card_h, 5, fill=1, stroke=0)
                c.setStrokeColor(BORDER)
                c.setLineWidth(0.4)
                c.roundRect(ML, card_y, CW, card_h, 5, fill=0, stroke=1)

                # Left severity stripe (rounded on the left only)
                c.setFillColor(sev_col)
                c.roundRect(ML, card_y, stripe_w, card_h, 3, fill=1, stroke=0)
                c.rect(ML + stripe_w - 3, card_y, 3, card_h, fill=1, stroke=0)

                tx = ML + stripe_w + 12   # Text start x

                # ── Severity badge ────────────────────────────────────────────
                bw, bh = 68, 16
                bx     = tx
                by     = card_y + card_h - bh - 10   # badge bottom-left y

                c.setFillColor(sev_col)
                c.roundRect(bx, by, bw, bh, 3, fill=1, stroke=0)
                c.setFont(F_BOLD, 7.5)
                c.setFillColor(BG)
                c.drawCentredString(bx + bw / 2, by + 5, sev)

                # ── Algorithm name (beside badge) ─────────────────────────────
                alg_x = bx + bw + 10
                c.setFont(F_BOLD, 14)
                c.setFillColor(WHITE)
                c.drawString(alg_x, card_y + card_h - 20, alg)

                # ── Category label ────────────────────────────────────────────
                cat_label = cat.replace("_", " ").title()
                c.setFont(F_REG, 8)
                c.setFillColor(MUTED)
                c.drawString(tx, card_y + card_h - 44, cat_label)

                # ── Replacement arrow ─────────────────────────────────────────
                if repl:
                    c.setFont(F_REG, 8.5)
                    c.setFillColor(MUTED)
                    c.drawString(tx, card_y + 32, "Replace with:")
                    c.setFont(F_BOLD, 9.5)
                    c.setFillColor(ACCENT)
                    rw = stringWidth("Replace with:  ", F_REG, 8.5)
                    c.drawString(tx + rw, card_y + 32, repl)

                # ── Controls row ──────────────────────────────────────────────
                sama_txt = ("SAMA: " + ", ".join(sama)) if sama else ""
                nca_txt  = ("NCA: "  + ", ".join(nca))  if nca  else ""
                ctrl_str = "   |   ".join(filter(None, [sama_txt, nca_txt]))
                c.setFont(F_REG, 7.5)
                c.setFillColor(MUTED)
                c.drawString(tx, card_y + 14, ctrl_str)

                # ── Finding ID (top-right) ────────────────────────────────────
                c.setFont(F_REG, 7)
                c.setFillColor(MUTED)
                c.drawRightString(ML + CW - 10, card_y + card_h - 10, fid)

                y -= card_h + gap

        # ── Risk score bar ─────────────────────────────────────────────────────
        bar_y   = MB + score_bar_reserved - 10
        bar_h   = 22
        fill_p  = min(risk_score / 100.0, 1.0)
        bc      = self._risk_color(risk_score)
        bl      = self._risk_label(risk_score)

        # Track
        c.setFillColor(SURFACE2)
        c.roundRect(ML, bar_y, CW, bar_h, 5, fill=1, stroke=0)

        # Fill
        fill_w = CW * fill_p
        if fill_w > 10:
            c.setFillColor(bc)
            c.roundRect(ML, bar_y, fill_w, bar_h, 5, fill=1, stroke=0)

        # Label centred across the full bar (not just the filled portion)
        c.setFont(F_BOLD, 8.5)
        c.setFillColor(WHITE)
        c.drawCentredString(ML + CW / 2,
                            bar_y + bar_h / 2 - 4,
                            f"RISK SCORE  {risk_score} / 100  ——  {bl}")

    # ── Page 4: Compliance & Remediation ──────────────────────────────────────

    def _page_compliance(self, c: canvas.Canvas, findings: list[dict]) -> None:
        """Render the SAMA compliance table and migration roadmap page."""
        self._bg(c)
        self._accent_bar(c, h=3)

        # Custom footer with NIST reference
        sep_y = MB + 14
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.line(ML, sep_y, PAGE_W - ML, sep_y)
        c.setFont(F_ITAL, 7)
        c.setFillColor(MUTED)
        c.drawCentredString(PAGE_W / 2, MB + 3,
                            "Generated by Quantum Vault GCC  --  "
                            "Powered by NIST FIPS 203 / FIPS 204 / FIPS 205")

        y = PAGE_H - 52

        # ── 03 COMPLIANCE STATUS ──────────────────────────────────────────────
        y = self._section_header(c, "03", "COMPLIANCE STATUS", y)
        y -= 8

        # Aggregate violated controls
        violated: set[str] = set()
        ctrl_count: dict[str, int] = {}
        for f in findings:
            for cid in f.get("sama_controls", []):
                violated.add(cid)
                ctrl_count[cid] = ctrl_count.get(cid, 0) + 1

        # Column layout  [Control ID | Title | Domain | Status | Findings]
        col_w = [56, 168, 118, 72, 56]
        t_w   = sum(col_w)
        cx_   = [ML]
        for w in col_w[:-1]:
            cx_.append(cx_[-1] + w)

        hdr_h = 22
        row_h = 20

        # Table header
        c.setFillColor(SURFACE2)
        c.rect(ML, y - hdr_h, t_w, hdr_h, fill=1, stroke=0)
        hdrs = ["Control ID", "Title", "Domain / Subdomain", "Status", "Findings"]
        for i, h_txt in enumerate(hdrs):
            c.setFont(F_BOLD, 7.5)
            c.setFillColor(ACCENT)
            c.drawString(cx_[i] + 4, y - hdr_h + 7, h_txt)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.rect(ML, y - hdr_h, t_w, hdr_h, fill=0, stroke=1)
        y -= hdr_h

        for ctrl_id, ctrl in SAMA_CONTROLS.items():
            is_viol = ctrl_id in violated
            cnt     = ctrl_count.get(ctrl_id, 0)

            row_bg = HexColor("#1C0D0D") if is_viol else HexColor("#0D1A11")
            c.setFillColor(row_bg)
            c.rect(ML, y - row_h, t_w, row_h, fill=1, stroke=0)
            c.setStrokeColor(BORDER)
            c.setLineWidth(0.3)
            c.rect(ML, y - row_h, t_w, row_h, fill=0, stroke=1)

            # Left status indicator strip
            strip_col = RED if is_viol else ACCENT3
            c.setFillColor(strip_col)
            c.rect(ML, y - row_h, 3, row_h, fill=1, stroke=0)

            status_txt = "VIOLATED"  if is_viol else "COMPLIANT"
            status_col = RED         if is_viol else ACCENT3
            id_col     = RED         if is_viol else ACCENT

            row_data = [
                (ctrl_id,                                    F_BOLD,  id_col,     8),
                (ctrl.get("title", ""),                      F_REG,   WHITE,      7.5),
                (ctrl.get("subdomain", "").split("—")[-1].strip(), F_REG, MUTED, 7),
                (status_txt,                                 F_BOLD,  status_col, 7.5),
                (str(cnt) if cnt else "—",                   F_REG,   MUTED,      8),
            ]
            for i, (txt, fn, fc, fs) in enumerate(row_data):
                c.setFont(fn, fs)
                c.setFillColor(fc)
                max_ch = max(4, int(col_w[i] / (fs * 0.48)))
                disp   = txt[:max_ch - 2] + ".." if len(txt) > max_ch else txt
                c.drawString(cx_[i] + 5, y - row_h + 6, disp)

            y -= row_h

        y -= 20

        # ── 04 MIGRATION ROADMAP ──────────────────────────────────────────────
        y = self._section_header(c, "04", "MIGRATION ROADMAP", y)
        y -= 8

        EFFORT: dict[str, str] = {
            "certificate":  "High",
            "key_exchange": "High",
            "tls_version":  "Low",
            "cipher_suite": "Medium",
        }
        EFFORT_COL: dict[str, HexColor] = {
            "Low": ACCENT3, "Medium": GOLD, "High": RED,
        }

        roadmap = [
            f for f in findings
            if f.get("severity") in ("CRITICAL", "HIGH") and f.get("replacement")
        ]
        roadmap.sort(key=lambda f: 0 if f.get("severity") == "CRITICAL" else 1)

        item_h = 28

        for idx, f in enumerate(roadmap, start=1):
            if y - item_h < MB + 28:
                break

            sev     = f.get("severity", "HIGH")
            alg     = f.get("algorithm", "Unknown")
            repl    = f.get("replacement", "—")
            cat     = f.get("category", "")
            effort  = EFFORT.get(cat, "Medium")
            sc      = SEV_COLOR.get(sev, MUTED)
            ec      = EFFORT_COL.get(effort, MUTED)

            row_bg = SURFACE2 if idx % 2 == 0 else SURFACE
            c.setFillColor(row_bg)
            c.roundRect(ML, y - item_h, CW, item_h, 4, fill=1, stroke=0)

            # Priority circle
            pr = 9
            px = ML + 16
            py = y - item_h / 2
            c.setFillColor(sc)
            c.circle(px, py, pr, fill=1, stroke=0)
            c.setFont(F_BOLD, 8)
            c.setFillColor(BG)
            c.drawCentredString(px, py - 3, str(idx))

            # Algorithm name + severity
            c.setFont(F_BOLD, 10.5)
            c.setFillColor(WHITE)
            c.drawString(ML + 32, y - 11, alg)
            c.setFont(F_BOLD, 7)
            c.setFillColor(sc)
            c.drawString(ML + 32, y - 22, sev)

            # Arrow + replacement
            mid = ML + CW * 0.39
            c.setFont(F_REG, 9)
            c.setFillColor(MUTED)
            c.drawString(mid, y - 15, "->")
            c.setFont(F_BOLD, 10)
            c.setFillColor(ACCENT)
            c.drawString(mid + 14, y - 15, repl)

            # Effort badge
            eb_w = 58
            eb_x = ML + CW - eb_w - 6
            c.setFillColor(SURFACE)
            c.roundRect(eb_x, y - item_h + 5, eb_w, 16, 4, fill=1, stroke=0)
            c.setFont(F_BOLD, 7)
            c.setFillColor(ec)
            c.drawCentredString(eb_x + eb_w / 2, y - item_h + 10,
                                f"Effort: {effort}")

            y -= item_h

    # ── Page 5: Migration Playbook ─────────────────────────────────────────────

    def _add_playbook_page(self, c: canvas.Canvas, playbook: Any) -> None:
        """Render Page 5 — Migration Playbook summary table."""
        from datetime import datetime as _dt

        _RISK_COLORS: dict[str, HexColor] = {
            "LOW":       ACCENT3,
            "MEDIUM":    GOLD,
            "HIGH":      HexColor("#F97316"),
            "VERY_HIGH": RED,
        }
        _ORANGE = HexColor("#F97316")

        # ── Resolve playbook fields (object or dict) ──────────────────────────
        if isinstance(playbook, dict):
            detected_stack   = playbook.get("detected_stack", "UNKNOWN")
            stack_confidence = playbook.get("stack_confidence", "LOW")
            generated_at     = playbook.get("generated_at", "")
            sama_controls    = playbook.get("sama_controls_remediated", [])
            total_weeks      = playbook.get("total_estimated_weeks", 0)
            phases_sorted    = sorted(
                playbook.get("phases", []), key=lambda p: p.get("phase_number", 0)
            )
        else:
            detected_stack   = getattr(playbook, "detected_stack", "UNKNOWN")
            stack_confidence = getattr(playbook, "stack_confidence", "LOW")
            generated_at     = getattr(playbook, "generated_at", "")
            sama_controls    = getattr(playbook, "sama_controls_remediated", [])
            total_weeks      = getattr(playbook, "total_estimated_weeks", 0)
            phases_sorted    = playbook.phases_in_order()

        def _phase_attr(phase: Any, key: str, default: Any = "") -> Any:
            return phase.get(key, default) if isinstance(phase, dict) else getattr(phase, key, default)

        has_phase5 = any(_phase_attr(p, "phase_number", 0) == 5 for p in phases_sorted)

        try:
            gen_date = _dt.fromisoformat(generated_at).strftime("%Y-%m-%d")
        except Exception:
            gen_date = generated_at[:10] if generated_at else "—"

        # ── Background + accent bar ───────────────────────────────────────────
        self._bg(c)
        self._accent_bar(c, h=3)

        y = PAGE_H - 52
        y = self._section_header(c, "05", "MIGRATION PLAYBOOK", y)

        # "Page 5 of 5" top-right (aligned with the section header row)
        self._txt(c, "Page 5 of 5",
                  PAGE_W - ML, PAGE_H - 52 - 12,
                  font=F_REG, size=8, color=MUTED, align="right")

        y -= 4

        # ── Stack detection block ─────────────────────────────────────────────
        block_h = 22
        c.setFillColor(SURFACE)
        c.roundRect(ML, y - block_h, CW, block_h, 4, fill=1, stroke=0)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.4)
        c.roundRect(ML, y - block_h, CW, block_h, 4, fill=0, stroke=1)

        row_y = y - block_h + 7
        x_cur = ML + 10
        prefix = "Detected Stack: "
        c.setFont(F_REG, 9)
        c.setFillColor(MUTED)
        c.drawString(x_cur, row_y, prefix)
        x_cur += stringWidth(prefix, F_REG, 9)
        c.setFont(F_BOLD, 9)
        c.setFillColor(ACCENT)
        c.drawString(x_cur, row_y, detected_stack)
        x_cur += stringWidth(detected_stack, F_BOLD, 9)
        suffix = f"   |   Confidence: {stack_confidence}   |   Generated: {gen_date}"
        c.setFont(F_REG, 9)
        c.setFillColor(MUTED)
        c.drawString(x_cur, row_y, suffix)

        y -= block_h + 14

        # ── Phase summary table ───────────────────────────────────────────────
        # Columns: # | Phase Name | Effort | Risk | Downtime | Weeks
        col_widths = [24, CW - 24 - 52 - 58 - 60 - 40, 52, 58, 60, 40]
        col_x_pos: list[float] = [ML]
        for w in col_widths[:-1]:
            col_x_pos.append(col_x_pos[-1] + w)

        hdrs = ["#", "Phase Name", "Effort", "Risk", "Downtime", "Weeks"]
        hdr_h = 20
        c.setFillColor(SURFACE2)
        c.rect(ML, y - hdr_h, CW, hdr_h, fill=1, stroke=0)
        for i, hdr in enumerate(hdrs):
            c.setFont(F_BOLD, 7.5)
            c.setFillColor(ACCENT)
            c.drawString(col_x_pos[i] + 4, y - hdr_h + 7, hdr)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.4)
        c.rect(ML, y - hdr_h, CW, hdr_h, fill=0, stroke=1)
        y -= hdr_h

        row_h = 22
        for idx, phase in enumerate(phases_sorted):
            num      = _phase_attr(phase, "phase_number", 0)
            name     = str(_phase_attr(phase, "name", ""))
            effort   = str(_phase_attr(phase, "effort", ""))
            risk     = str(_phase_attr(phase, "risk", ""))
            downtime = bool(_phase_attr(phase, "downtime_required", False))
            weeks    = int(_phase_attr(phase, "estimated_weeks", 0))

            risk_col    = _RISK_COLORS.get(risk, MUTED)
            down_col    = _ORANGE if downtime else ACCENT3
            down_txt    = "Yes" if downtime else "No"
            row_bg      = SURFACE if idx % 2 == 0 else HexColor("#0F1520")

            c.setFillColor(row_bg)
            c.rect(ML, y - row_h, CW, row_h, fill=1, stroke=0)
            c.setStrokeColor(BORDER)
            c.setLineWidth(0.3)
            c.rect(ML, y - row_h, CW, row_h, fill=0, stroke=1)

            row_vals  = [str(num), name, effort, risk, down_txt, f"{weeks}w"]
            row_fnts  = [F_BOLD, F_BOLD, F_REG, F_BOLD, F_BOLD, F_REG]
            row_clrs  = [WHITE, WHITE, MUTED, risk_col, down_col, MUTED]
            for i, (val, fn, fc) in enumerate(zip(row_vals, row_fnts, row_clrs)):
                max_ch = max(4, int(col_widths[i] / 4.5))
                disp   = val[:max_ch - 2] + ".." if len(val) > max_ch else val
                c.setFont(fn, 8 if i == 0 else 7.5)
                c.setFillColor(fc)
                c.drawString(col_x_pos[i] + 4, y - row_h + 7, disp)

            y -= row_h

        y -= 16

        # ── SAMA controls pills ───────────────────────────────────────────────
        c.setFont(F_BOLD, 9)
        c.setFillColor(WHITE)
        c.drawString(ML, y, "SAMA Controls Addressed by This Playbook")
        y -= 16

        pill_h = 16
        pill_x = ML
        for ctrl in sama_controls:
            pill_w = stringWidth(ctrl, F_BOLD, 7) + 14
            if pill_x + pill_w > ML + CW:
                pill_x = ML
                y -= pill_h + 4
            c.setFillColor(SURFACE2)
            c.roundRect(pill_x, y - pill_h, pill_w, pill_h, 4, fill=1, stroke=0)
            c.setStrokeColor(ACCENT)
            c.setLineWidth(0.5)
            c.roundRect(pill_x, y - pill_h, pill_w, pill_h, 4, fill=0, stroke=1)
            c.setFont(F_BOLD, 7)
            c.setFillColor(ACCENT)
            c.drawCentredString(pill_x + pill_w / 2, y - pill_h + 5, ctrl)
            pill_x += pill_w + 6

        y -= pill_h + 18

        # ── Timeline block ────────────────────────────────────────────────────
        tl_lines = 2 + (1 if has_phase5 else 0)
        tl_h     = 14 + tl_lines * 14
        c.setFillColor(SURFACE)
        c.roundRect(ML, y - tl_h, CW, tl_h, 5, fill=1, stroke=0)
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.4)
        c.roundRect(ML, y - tl_h, CW, tl_h, 5, fill=0, stroke=1)
        c.setFillColor(ACCENT)
        c.roundRect(ML, y - tl_h, 4, tl_h, 3, fill=1, stroke=0)
        c.rect(ML + 2, y - tl_h, 2, tl_h, fill=1, stroke=0)

        c.setFont(F_BOLD, 10)
        c.setFillColor(WHITE)
        c.drawString(ML + 12, y - 14,
                     f"Estimated migration timeline: {total_weeks} weeks (critical path)")
        c.setFont(F_REG, 8)
        c.setFillColor(HexColor("#A0AABB"))
        c.drawString(ML + 12, y - 28,
                     "Phases 2–4 may run in parallel after Phase 1 completes.")
        if has_phase5:
            c.drawString(ML + 12, y - 42,
                         "Phase 5 (Islamic Finance Signing) requires Sharia board approval.")

        # ── Footer ────────────────────────────────────────────────────────────
        footer_y = MB + 14
        c.setStrokeColor(BORDER)
        c.setLineWidth(0.5)
        c.line(ML, footer_y, PAGE_W - ML, footer_y)
        footer_txt = (
            "This playbook was auto-generated by Quantum Vault GCC based on cryptographic "
            "scan findings. Phase timelines are estimates. "
            "Engage a qualified implementation partner for production migration."
        )
        self._para_frame(c, footer_txt,
                         ML, MB - 2, CW, 16,
                         font=F_ITAL, size=6.5, leading=10, color=MUTED)

    # ── AI narrative helper ────────────────────────────────────────────────────

    def _fetch_narrative(self, findings: list[dict], target: str) -> str:
        """
        Fetch the AI-generated executive summary narrative.

        Falls back to a hard-coded template if the AI call fails,
        so PDF generation always succeeds even without a Groq key.

        Args:
            findings: List of Finding dicts.
            target:   Domain that was scanned.

        Returns:
            Narrative string for the executive summary section.
        """
        try:
            from ai_client import generate_risk_narrative
            return generate_risk_narrative(findings, target)
        except Exception as exc:
            logger.warning("AI narrative unavailable (%s) — using fallback.", exc)
            crit_n = sum(1 for f in findings if f.get("severity") == "CRITICAL")
            high_n = sum(1 for f in findings if f.get("severity") == "HIGH")
            return (
                f"This audit identified {crit_n} critical and {high_n} high-severity "
                f"cryptographic vulnerabilities on {target}. The algorithms detected — "
                "primarily RSA and Elliptic Curve Cryptography — are broken by Shor's "
                "algorithm on a cryptographically-relevant quantum computer. "
                "Encrypted traffic intercepted today can be stored and decrypted once "
                "quantum hardware matures, a threat known as 'Harvest Now, Decrypt Later'. "
                "Immediate migration planning to NIST-standardised post-quantum algorithms "
                "(ML-KEM-768 for key exchange, ML-DSA-65 for signatures) is required to "
                "maintain SAMA and NCA regulatory compliance and safeguard customer data."
            )
