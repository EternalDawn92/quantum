"""
mapper/enricher.py — Quantum Vault GCC
Enriches classified Finding objects with human-readable SAMA and NCA violation
text so the PDF generator (Sprint 4) can render them directly without any
additional control lookups.

Sprint 3 deliverable.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from mapper.sama_controls import format_violation_text as sama_violation
from mapper.nca_controls import format_violation_text as nca_violation

if TYPE_CHECKING:
    from analyzer.classifier import Finding

logger = logging.getLogger(__name__)


class FindingEnricher:
    """
    Adds human-readable regulatory violation text to each Finding.

    For every Finding produced by the Classifier, FindingEnricher resolves
    each control ID in sama_controls and nca_controls to full violation prose
    and writes two new fields:

        sama_violation_text  — one paragraph per SAMA control, joined with " | "
        nca_violation_text   — one paragraph per NCA control, joined with " | "

    This keeps all regulatory text in the mapper layer and out of the
    Classifier and PDF generator.

    Example:
        enricher = FindingEnricher()
        findings = enricher.enrich(findings)
        # findings[0].sama_violation_text is now populated
    """

    def enrich(self, findings: list) -> list:
        """
        Enrich a list of Finding objects with full SAMA and NCA violation text.

        Iterates every Finding and populates sama_violation_text and
        nca_violation_text by resolving each control ID through the
        sama_controls and nca_controls modules respectively.

        Findings with empty control lists receive a default fallback message
        rather than an empty string so no field is ever blank in the PDF.

        Args:
            findings: List of Finding dataclass instances from Classifier.classify().

        Returns:
            The same list with sama_violation_text and nca_violation_text
            populated on every Finding in-place.

        Raises:
            TypeError: If findings is not a list.
        """
        if not isinstance(findings, list):
            raise TypeError(f"findings must be a list, got {type(findings).__name__}")

        enriched_count = 0
        skipped_info   = 0

        for finding in findings:
            # INFO findings have no controls — leave as empty / N/A
            if finding.severity == "INFO":
                finding.sama_violation_text = "No violation — algorithm is quantum-safe."
                finding.nca_violation_text  = "No violation — algorithm is quantum-safe."
                skipped_info += 1
                continue

            # ── SAMA violation text ────────────────────────────────────────────
            sama_parts: list[str] = []
            for ctrl_id in finding.sama_controls:
                text = sama_violation(ctrl_id)
                sama_parts.append(text)

            if sama_parts:
                finding.sama_violation_text = " | ".join(sama_parts)
            else:
                finding.sama_violation_text = (
                    "Violates SAMA Cybersecurity Framework — Cryptographic Controls (Domain 4.3). "
                    "Quantum-vulnerable cryptographic algorithm detected. Immediate review required."
                )

            # ── NCA violation text ─────────────────────────────────────────────
            nca_parts: list[str] = []
            for ctrl_id in finding.nca_controls:
                text = nca_violation(ctrl_id)
                nca_parts.append(text)

            if nca_parts:
                finding.nca_violation_text = " | ".join(nca_parts)
            else:
                finding.nca_violation_text = (
                    "Violates NCA ECC-1:2018 — Cryptography and Key Management (Section 2.4). "
                    "Non-compliant cryptographic algorithm in use. Remediation required."
                )

            enriched_count += 1
            logger.debug(
                "Enriched finding %s (%s): SAMA=%d controls, NCA=%d controls",
                finding.id,
                finding.algorithm,
                len(finding.sama_controls),
                len(finding.nca_controls),
            )

        logger.info(
            "Enrichment complete — %d findings enriched, %d INFO skipped",
            enriched_count,
            skipped_info,
        )
        return findings
