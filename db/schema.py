"""
db/schema.py — Quantum Vault GCC
Firestore collection schemas as TypedDicts.

This file is **reference documentation only** — no code here runs at startup.
Import these types in other modules for IDE autocompletion and ``mypy`` checks.

Firestore project: quantum-vault-gcc
Region:           me-central1 (Middle East — Saudi Arabia proximity)

─────────────────────────────────────────────────────────────────────────────
COLLECTION: scans
─────────────────────────────────────────────────────────────────────────────
Path:   /scans/{scan_id}
Index:  user_id ASC + scan_time DESC  (composite — required for get_scans query)

Example document
────────────────
{
  "scan_id":        "abc123xyz",
  "user_id":        "firebase-uid-001",
  "target":         "example.com",
  "scan_time":      "2026-05-27T15:41:46+00:00",
  "risk_score":     15,
  "finding_count":  6,
  "critical_count": 4,
  "high_count":     1,
  "status":         "complete",
  "report_filename":"audit_example_com_20260527_154146.pdf",
  "findings": [
    {
      "id":                  "CERT-001",
      "category":            "certificate",
      "algorithm":           "RSA-4096",
      "quantum_vulnerable":  true,
      "severity":            "CRITICAL",
      "description":         "RSA-4096 public key — quantum-vulnerable ...",
      "remediation":         "Replace with ML-DSA-65 ...",
      "replacement":         "ML-DSA-65",
      "sama_controls":       ["4.3.1", "4.3.5"],
      "nca_controls":        ["2-4-1", "2-4-2"],
      "sama_violation_text": "SAMA Domain 4 — ...",
      "nca_violation_text":  "NCA ECC-1:2018 2-4-1 — ...",
      "raw_data":            {}
    }
    // … more findings
  ]
}

─────────────────────────────────────────────────────────────────────────────
NOTE ON report_filename / report_url
─────────────────────────────────────────────────────────────────────────────
Sprint 7: report_filename is the local PDF filename (outputs/ directory).
          report_url is the local /report/<filename> download path.
Sprint 8: After OSS upload, report_url is updated to the full Alibaba OSS URL:
          https://{bucket}.{endpoint}/reports/{filename}
          report_filename remains the bare PDF filename for legacy compatibility.
"""

from typing import Any

from typing_extensions import NotRequired, TypedDict


class FindingDoc(TypedDict, total=False):
    """One finding entry inside the ``findings`` array of a :class:`ScanDocument`."""

    id: str                       # e.g. "CERT-001", "TLS-001", "KEX-001"
    category: str                 # "certificate" | "key_exchange" | "tls_version" | "cipher_suite"
    algorithm: str                # e.g. "RSA-4096", "ECDHE", "P-256"
    quantum_vulnerable: bool
    severity: str                 # CRITICAL | HIGH | MEDIUM | LOW | INFO
    description: str
    remediation: str
    replacement: str              # e.g. "ML-KEM-768" — empty string if not applicable
    sama_controls: list[str]      # e.g. ["4.3.1", "4.3.2"]
    nca_controls: list[str]       # e.g. ["2-4-1"]
    sama_violation_text: str      # Human-readable SAMA violation description
    nca_violation_text: str       # Human-readable NCA violation description
    raw_data: dict[str, Any]      # Original scanner output fields


class MigrationPhaseDict(TypedDict):
    """Serialised form of a single migration phase inside a PlaybookDict."""

    phase_number: int
    name: str
    target_component: str
    description: str
    actions: list[str]
    algorithms_addressed: list[str]
    sama_controls: list[str]
    nca_controls: list[str]
    effort: str
    risk: str
    downtime_required: bool
    estimated_weeks: int
    depends_on: list[int]
    verification_commands: list[str]
    rollback_procedure: str


class PlaybookDict(TypedDict):
    """Serialised PlaybookOutput stored on a ScanDocument (Sprint 16)."""

    bank_domain: str
    detected_stack: str
    stack_confidence: str
    phases: list[MigrationPhaseDict]
    findings_addressed: list[str]
    sama_controls_remediated: list[str]
    nca_controls_remediated: list[str]
    total_estimated_weeks: int
    generated_at: str


class ScanDocument(TypedDict, total=False):
    """
    Firestore document in the ``scans`` collection.

    ``scan_id`` is the Firestore auto-generated document ID; it is written
    back into the document body by :func:`db.scans.save_scan` so the document
    is self-referential.

    Fields marked as ``Optional`` may be absent on older documents or on
    documents that were created with ``generate_report=False``.
    """

    scan_id: str              # Firestore document ID
    user_id: str              # Firebase Auth UID of the scan owner
    target: str               # Domain scanned, e.g. "example.com"
    scan_time: str            # ISO-8601 UTC timestamp, e.g. "2026-05-27T15:41:46+00:00"
    risk_score: int           # 0–100 integer risk score
    finding_count: int        # Total number of findings
    critical_count: int       # Number of CRITICAL-severity findings
    high_count: int           # Number of HIGH-severity findings
    status: str               # "pending" | "complete" | "error"
    report_filename: str      # Bare PDF filename, e.g. "audit_example_com_20260527_154146.pdf"
    report_url: str           # Always empty in Firestore (Sprint 14+) — signed URLs are generated fresh per request
    scan_hash: str            # 32-char SHA-256 hex token for QR verification (Sprint 14)
    findings: list[FindingDoc]  # Full findings array — excluded from list-view responses
    playbook: NotRequired[PlaybookDict]  # Migration playbook — added in Sprint 16
