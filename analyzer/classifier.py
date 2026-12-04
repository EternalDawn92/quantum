"""
analyzer/classifier.py — Quantum Vault GCC
Converts raw TLS scanner output and parsed certificate data into structured
Finding objects with severity ratings, regulatory control mappings, and
post-quantum migration recommendations.

Sprint 2 deliverable.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

import config
from analyzer import vulnerability_db

logger = logging.getLogger(__name__)


# ── Finding Dataclass ─────────────────────────────────────────────────────────

@dataclass
class Finding:
    """
    Structured representation of a single cryptographic vulnerability finding.

    Each Finding maps one detected cryptographic issue to its severity,
    applicable SAMA and NCA regulatory controls, and recommended post-quantum
    migration path.

    Attributes:
        id:               Unique finding ID (e.g. "CERT-001", "KEX-002")
        category:         Source category: certificate | key_exchange |
                          tls_version | cipher_suite
        algorithm:        Detected algorithm or protocol identifier
        quantum_vulnerable: True if broken by Shor's or Grover's algorithm
        severity:         CRITICAL | HIGH | MEDIUM | LOW | INFO
        description:      Human-readable finding description
        remediation:      Specific remediation guidance
        replacement:      Recommended post-quantum algorithm replacement
        sama_controls:    Applicable SAMA Cybersecurity Framework control IDs
        nca_controls:     Applicable NCA ECC-1:2018 control IDs
        raw_data:         Original scanner data that produced this finding
    """

    id: str
    category: str
    algorithm: str
    quantum_vulnerable: bool
    severity: str
    description: str
    remediation: str
    replacement: Optional[str]
    sama_controls: list[str]
    nca_controls: list[str]
    raw_data: dict = field(default_factory=dict)
    # Sprint 3: populated by mapper.enricher.FindingEnricher
    sama_violation_text: str = ""
    nca_violation_text: str = ""


# ── Curve Name Normalisation ──────────────────────────────────────────────────

_CURVE_ALIASES: dict[str, str] = {
    "prime256v1":      "P-256",
    "secp256r1":       "P-256",
    "secp384r1":       "P-384",
    "secp521r1":       "P-521",
    "secp256k1":       "P-256",
    "x25519":          "X25519",
    "x448":            "X448",
    "ed25519":         "Ed25519",
    "ed448":           "Ed448",
    "brainpoolp256r1": "P-256",
    "brainpoolp384r1": "P-384",
    "brainpoolp512r1": "P-521",
}

# Algorithms that are named curves — used to pick the right table description
_CURVE_NAMES: frozenset[str] = frozenset(
    {"P-256", "P-384", "P-521", "X25519", "X448", "Ed25519", "Ed448"}
)


def _normalise_curve(curve: str) -> str:
    """
    Normalise a raw curve name from sslyze to its canonical form for DB lookup.

    Args:
        curve: Raw curve string from sslyze (e.g. "prime256v1", "X25519")

    Returns:
        Canonical curve name (e.g. "P-256", "X25519").
    """
    return _CURVE_ALIASES.get(curve.lower(), curve)


# ── Classifier ────────────────────────────────────────────────────────────────


class Classifier:
    """
    Converts raw TLS scanner output into structured Finding objects.

    Operates in two passes:
      1. Deterministic lookup against vulnerability_db  (zero API cost)
      2. AI fallback via ai_client for DB misses only  (Groq API call)

    Each classify() call resets internal state so the same Classifier
    instance can be safely reused across multiple audit runs.

    Example:
        classifier = Classifier()
        findings   = classifier.classify(tls_data, parsed_certs)
        score      = classifier.score(findings)
    """

    def __init__(self) -> None:
        """Initialise the Classifier with clean counter state."""
        self._log = logging.getLogger(__name__)
        self._counter: dict[str, int] = {}

    # ── Public API ────────────────────────────────────────────────────────────

    def classify(
        self,
        scan_result: dict,
        parsed_certificates: Optional[list[dict]] = None,
    ) -> list[Finding]:
        """
        Convert raw TLS scanner output into a sorted list of Finding objects.

        Processes four data sources in order:
          1. Certificate chain   — one Finding per unique public-key algorithm
          2. Key exchange        — one Finding per KE algorithm + per curve
          3. TLS protocol versions — one Finding for each deprecated version
          4. Cipher suites       — one Finding per unique weak component

        Deduplicates so no (category, algorithm) pair appears twice.
        Results are sorted CRITICAL → HIGH → MEDIUM → LOW → INFO.

        Args:
            scan_result:         ScanResult dict from TLSScanner.scan().
            parsed_certificates: CertInfo list from CertParser.parse_chain().
                                 Pass None to skip certificate classification.

        Returns:
            List of Finding objects sorted by severity, highest first.

        Raises:
            ValueError: If scan_result is None or empty.
        """
        if not scan_result:
            raise ValueError("scan_result must be a non-empty dict")

        self._counter = {}          # Reset IDs for deterministic output
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()   # (category, algorithm) dedup guard

        # 1 ─ Certificates ───────────────────────────────────────────────────
        if parsed_certificates:
            findings.extend(self._classify_certificates(parsed_certificates, seen))

        # 2 ─ Key Exchange ───────────────────────────────────────────────────
        findings.extend(
            self._classify_key_exchange(scan_result.get("key_exchange", {}), seen)
        )

        # 3 ─ TLS Versions ───────────────────────────────────────────────────
        findings.extend(
            self._classify_tls_versions(scan_result.get("tls_versions", []), seen)
        )

        # 4 ─ Cipher Suites ──────────────────────────────────────────────────
        findings.extend(
            self._classify_cipher_suites(
                scan_result.get("cipher_suites", []),
                scan_result.get("tls_versions", []),
                seen,
            )
        )

        findings.sort(
            key=lambda f: config.SEVERITY_ORDER.get(f.severity, 0),
            reverse=True,
        )

        self._log.info(
            "Classification complete — %d findings  "
            "(%d CRITICAL  %d HIGH  %d MEDIUM  %d LOW)",
            len(findings),
            sum(1 for f in findings if f.severity == "CRITICAL"),
            sum(1 for f in findings if f.severity == "HIGH"),
            sum(1 for f in findings if f.severity == "MEDIUM"),
            sum(1 for f in findings if f.severity == "LOW"),
        )
        return findings

    def score(self, findings: list[Finding]) -> int:
        """
        Calculate an overall quantum risk score from 0–100.

        Starts at 100 and deducts per severity level up to a per-severity cap
        so no single category can zero the score on its own.

        Scoring table (from config.RISK_DEDUCTIONS / RISK_MAX_DEDUCTION):
            CRITICAL: -25 each, max -75 total
            HIGH:     -10 each, max -30 total
            MEDIUM:    -5 each, max -15 total
            LOW:       -2 each, max -10 total
            INFO:       0

        Args:
            findings: List of Finding objects from classify().

        Returns:
            Integer score 0–100 where 100 = fully quantum-safe.
        """
        accumulated: dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
        }

        for finding in findings:
            sev = finding.severity
            if sev not in accumulated:
                continue
            per_finding = config.RISK_DEDUCTIONS.get(sev, 0)
            cap = config.RISK_MAX_DEDUCTION.get(sev, 0)
            headroom = cap - accumulated[sev]
            if headroom > 0:
                accumulated[sev] += min(per_finding, headroom)

        total_deduction = sum(accumulated.values())
        final = max(0, config.RISK_SCORE_MAX - total_deduction)

        self._log.info(
            "Risk score: %d / 100  "
            "(deductions — CRITICAL:%d  HIGH:%d  MEDIUM:%d  LOW:%d)",
            final,
            accumulated["CRITICAL"],
            accumulated["HIGH"],
            accumulated["MEDIUM"],
            accumulated["LOW"],
        )
        return final

    # ── Private: Certificate Classification ──────────────────────────────────

    def _classify_certificates(
        self,
        parsed_certificates: list[dict],
        seen: set[tuple[str, str]],
    ) -> list[Finding]:
        """
        Create Findings from parsed certificate chain metadata.

        One Finding per unique public-key algorithm across the whole chain
        (avoids repeating RSA-4096 three times for a 3-cert chain).
        Expired leaf certificates produce an additional HIGH-severity finding.

        Certificates use asymmetric signing — the replacement is always
        ML-DSA (not ML-KEM key exchange), even if the DB entry says ML-KEM.

        Args:
            parsed_certificates: CertInfo list from CertParser.parse_chain().
            seen:                (category, algorithm) dedup set; mutated.

        Returns:
            List of certificate-related Finding objects.
        """
        findings: list[Finding] = []
        seen_algs: set[str] = set()   # Dedup within this method

        total_certs = len(parsed_certificates)

        for cert in parsed_certificates:
            alg      = cert.get("public_key_algorithm", "UNKNOWN")
            is_leaf  = cert.get("is_leaf", False)
            cn       = cert.get("subject_cn", "Unknown")
            key_size = cert.get("public_key_size", 0)
            days_left = cert.get("days_until_expiry", 9999)
            is_expired = cert.get("is_expired", False)

            # ── Expired leaf certificate (one finding per expired leaf) ───────
            if is_expired and is_leaf:
                exp_key = ("certificate_expired", cn)
                if exp_key not in seen:
                    seen.add(exp_key)
                    db_entry = vulnerability_db.lookup(alg) or {}
                    findings.append(Finding(
                        id=self._next_id("CERT"),
                        category="certificate",
                        algorithm=alg,
                        quantum_vulnerable=db_entry.get("quantum_vulnerable", False),
                        severity="HIGH",
                        description=(
                            f"Leaf certificate for '{cn}' is EXPIRED "
                            f"({abs(days_left)} day(s) past expiry). "
                            "Expired certificates break TLS validation and violate "
                            "SAMA PKI management requirements (Control 4.3.5)."
                        ),
                        remediation=(
                            "Renew the certificate immediately. Provision an "
                            "ML-DSA-65 signed certificate during renewal to achieve "
                            "post-quantum compliance in one step."
                        ),
                        replacement="ML-DSA-65",
                        sama_controls=["4.3.5"],
                        nca_controls=["2-4-1", "2-3-1"],
                        raw_data=dict(cert),
                    ))

            # ── Algorithm finding — deduplicated across chain ─────────────────
            if alg in seen_algs:
                continue
            seen_algs.add(alg)

            alg_key = ("certificate", alg)
            if alg_key in seen:
                continue
            seen.add(alg_key)

            db_entry = self._db_or_ai(alg, context={"category": "certificate"})
            severity = db_entry.get("severity", "CRITICAL")

            # Cert keys sign data → replacement must be an ML-DSA scheme
            replacement = db_entry.get("replacement", "ML-DSA-65")
            if isinstance(replacement, str) and replacement.startswith("ML-KEM"):
                replacement = "ML-DSA-65"

            # Always include 4.3.5 (PKI / certificate lifecycle) for cert findings
            sama_controls = list(db_entry.get("sama_controls", ["4.3.1"]))
            if "4.3.5" not in sama_controls:
                sama_controls.append("4.3.5")

            if severity == "INFO":
                findings.append(Finding(
                    id=self._next_id("CERT"),
                    category="certificate",
                    algorithm=alg,
                    quantum_vulnerable=False,
                    severity="INFO",
                    description=(
                        f"Certificate for '{cn}' uses {alg} ({key_size}-bit) — quantum-safe."
                    ),
                    remediation="No action required.",
                    replacement=None,
                    sama_controls=[],
                    nca_controls=[],
                    raw_data=dict(cert),
                ))
                continue

            chain_note = (
                f" All {total_certs} certificate(s) in the chain use this algorithm."
                if total_certs > 1 else ""
            )

            findings.append(Finding(
                id=self._next_id("CERT"),
                category="certificate",
                algorithm=alg,
                quantum_vulnerable=db_entry.get("quantum_vulnerable", True),
                severity=severity,
                description=(
                    f"Certificate for '{cn}' uses {alg} ({key_size}-bit). "
                    f"{db_entry.get('reason', 'Quantum-vulnerable.')}{chain_note}"
                ),
                remediation=(
                    f"Replace {alg} certificate with {replacement} signed certificate. "
                    f"Migrate PKI to post-quantum infrastructure. "
                    f"Harvest risk: {db_entry.get('harvest_risk', 'HIGH')}. "
                    f"Timeline: {db_entry.get('timeline', '2028-2031')}."
                ),
                replacement=replacement,
                sama_controls=sama_controls,
                nca_controls=list(db_entry.get("nca_controls", ["2-4-1"])),
                raw_data=dict(cert),
            ))

        return findings

    # ── Private: Key Exchange Classification ─────────────────────────────────

    def _classify_key_exchange(
        self,
        ke: dict,
        seen: set[tuple[str, str]],
    ) -> list[Finding]:
        """
        Create Findings for key exchange algorithms and elliptic curves.

        Processes ke["algorithms"] (e.g. ECDH, DHE, RSA) and ke["curves"]
        (e.g. prime256v1, X25519) separately.  Curve names are normalised
        to canonical form before DB lookup (prime256v1 → P-256).

        Args:
            ke:   KeyExchangeSummary dict from scan_result["key_exchange"].
            seen: (category, algorithm) dedup set; mutated.

        Returns:
            List of key-exchange-related Finding objects.
        """
        findings: list[Finding] = []

        # — KE algorithms (ECDH, DHE, RSA static, ...) ───────────────────────
        for alg in ke.get("algorithms", []):
            key = ("key_exchange", alg)
            if key in seen:
                continue
            seen.add(key)

            db_entry = self._db_or_ai(alg, context={"category": "key_exchange"})
            if db_entry.get("severity") == "INFO":
                continue

            findings.append(Finding(
                id=self._next_id("KEX"),
                category="key_exchange",
                algorithm=alg,
                quantum_vulnerable=db_entry.get("quantum_vulnerable", True),
                severity=db_entry.get("severity", "CRITICAL"),
                description=(
                    f"Key exchange uses {alg}. "
                    f"{db_entry.get('reason', 'Quantum-vulnerable key exchange.')}"
                ),
                remediation=(
                    f"Replace {alg} key exchange with "
                    f"{db_entry.get('replacement', 'ML-KEM-768')}. "
                    f"Timeline: {db_entry.get('timeline', '2028-2031')}."
                ),
                replacement=db_entry.get("replacement", "ML-KEM-768"),
                sama_controls=list(db_entry.get("sama_controls", ["4.3.1", "4.3.2"])),
                nca_controls=list(db_entry.get("nca_controls", ["2-4-1"])),
                raw_data={"algorithm": alg, "full_ke": ke},
            ))

        # — Curves (prime256v1 → P-256, X25519, ...) ─────────────────────────
        for raw_curve in ke.get("curves", []):
            normalised = _normalise_curve(raw_curve)
            key = ("key_exchange", normalised)
            if key in seen:
                continue
            seen.add(key)

            db_entry = self._db_or_ai(
                normalised,
                context={"category": "key_exchange_curve", "raw_curve": raw_curve},
            )
            if db_entry.get("severity") == "INFO":
                continue

            findings.append(Finding(
                id=self._next_id("KEX"),
                category="key_exchange",
                algorithm=normalised,
                quantum_vulnerable=db_entry.get("quantum_vulnerable", True),
                severity=db_entry.get("severity", "CRITICAL"),
                description=(
                    f"Key exchange curve {normalised} is in use "
                    f"(reported as '{raw_curve}'). "
                    f"{db_entry.get('reason', 'Broken by Shor algorithm.')}"
                ),
                remediation=(
                    f"Replace curve {normalised} with "
                    f"{db_entry.get('replacement', 'ML-KEM-768')} "
                    "via post-quantum key encapsulation."
                ),
                replacement=db_entry.get("replacement", "ML-KEM-768"),
                sama_controls=list(db_entry.get("sama_controls", ["4.3.1"])),
                nca_controls=list(db_entry.get("nca_controls", ["2-4-1"])),
                raw_data={"curve": raw_curve, "normalised": normalised},
            ))

        return findings

    # ── Private: TLS Version Classification ──────────────────────────────────

    def _classify_tls_versions(
        self,
        tls_versions: list[dict],
        seen: set[tuple[str, str]],
    ) -> list[Finding]:
        """
        Create Findings for deprecated TLS protocol versions still supported.

        Only TLS 1.0 and TLS 1.1 are flagged (MEDIUM severity).
        TLS 1.2 and 1.3 are current standards and produce no finding.

        Args:
            tls_versions: List of TLSVersionInfo dicts from scan_result.
            seen:         (category, algorithm) dedup set; mutated.

        Returns:
            List of TLS-version-related Finding objects.
        """
        findings: list[Finding] = []

        _DEPRECATED: dict[str, str] = {
            "TLS 1.0": "TLS_1_0",
            "TLS 1.1": "TLS_1_1",
        }

        for version_info in tls_versions:
            version = version_info.get("version", "")
            if not version_info.get("supported", False):
                continue
            db_key = _DEPRECATED.get(version)
            if not db_key:
                continue

            key = ("tls_version", version)
            if key in seen:
                continue
            seen.add(key)

            db_entry = vulnerability_db.lookup(db_key)
            if db_entry is None:
                self._log.error(
                    "TLS DB key '%s' missing from vulnerability_db.py", db_key
                )
                continue

            n_ciphers = len(version_info.get("accepted_cipher_suites", []))

            findings.append(Finding(
                id=self._next_id("TLS"),
                category="tls_version",
                algorithm=version,
                quantum_vulnerable=False,
                severity=db_entry.get("severity", "MEDIUM"),
                description=(
                    f"{version} is enabled and accepts {n_ciphers} cipher suite(s). "
                    f"{db_entry.get('reason', 'Deprecated protocol.')}"
                ),
                remediation=(
                    f"Disable {version}. Enforce TLS 1.3 as the minimum accepted version. "
                    f"Timeline: {db_entry.get('timeline', 'Immediate')}."
                ),
                replacement=db_entry.get("replacement", "TLS 1.3"),
                sama_controls=list(db_entry.get("sama_controls", ["4.3.2"])),
                nca_controls=list(db_entry.get("nca_controls", ["2-4-1"])),
                raw_data=dict(version_info),
            ))

        return findings

    # ── Private: Cipher Suite Classification ─────────────────────────────────

    def _classify_cipher_suites(
        self,
        cipher_suites: list[str],
        tls_versions: list[dict],
        seen: set[tuple[str, str]],
    ) -> list[Finding]:
        """
        Detect weak symmetric components within accepted cipher suite names.

        Scans accepted cipher names for AES-128, 3DES, RC4, and DES patterns.
        Creates one Finding per unique weak component (not per cipher suite).
        Patterns are checked most-specific-first so AES-128-GCM is matched
        before bare AES-128.

        TLS 1.3 AES-256/ChaCha20 suite names are skipped — they are safe.

        Args:
            cipher_suites: Flat deduplicated list of accepted cipher suite names.
            tls_versions:  TLSVersionInfo list (used to annotate findings with
                           the TLS version context where each cipher appears).
            seen:          (category, algorithm) dedup set; mutated.

        Returns:
            List of cipher-suite-related Finding objects.
        """
        findings: list[Finding] = []

        # Map: TLS version name → list of accepted cipher suite names
        version_cipher_map: dict[str, list[str]] = {
            v["version"]: v.get("accepted_cipher_suites", [])
            for v in tls_versions
            if v.get("supported")
        }

        # (substr_to_match_in_upper_name, canonical_key_for_db)
        # Ordered most-specific → least-specific
        _PATTERNS: list[tuple[str, str]] = [
            ("AES_128_GCM", "AES-128-GCM"),
            ("AES_128_CBC", "AES-128-CBC"),
            ("AES_128",     "AES-128"),
            ("3DES",        "3DES"),
            ("RC4",         "RC4"),
            ("_DES_",       "DES"),
        ]

        classified: set[str] = set()  # Canonical components already handled

        for cipher_name in cipher_suites:
            upper = cipher_name.upper()

            # TLS 1.3 strong ciphers — skip entirely
            if upper.startswith("TLS_AES_256") or upper.startswith("TLS_CHACHA20"):
                continue

            # Sprint 5 hardening: wrap per-cipher processing in try/except so
            # an unexpected sslyze cipher name format never aborts classification.
            try:
                for pattern, canonical in _PATTERNS:
                    if pattern not in upper:
                        continue

                    if canonical in classified:
                        break  # This component already has a Finding — next cipher

                    classified.add(canonical)
                    seen.add(("cipher_suite", canonical))
                    # Prevent the bare AES-128 pattern firing after a GCM/CBC match
                    if canonical in ("AES-128-GCM", "AES-128-CBC"):
                        classified.add("AES-128")
                        seen.add(("cipher_suite", "AES-128"))

                    db_entry = self._db_or_ai(
                        canonical,
                        context={"category": "cipher_suite", "example": cipher_name},
                    )
                    if db_entry.get("severity") == "INFO":
                        break

                    # Which TLS versions have cipher suites containing this component?
                    tls_context = [
                        ver
                        for ver, ciphers in version_cipher_map.items()
                        if any(pattern in c.upper() for c in ciphers)
                    ]
                    tls_label = ", ".join(tls_context) if tls_context else "negotiated TLS"

                    # Upgrade replacement to match cipher mode context
                    replacement = db_entry.get("replacement", "AES-256")
                    if replacement == "AES-256" and "GCM" in upper:
                        replacement = "AES-256-GCM"

                    # SAMA 4.3.3 = Encryption at rest/transit (symmetric)
                    sama = list(db_entry.get("sama_controls", ["4.3.1"]))
                    if canonical.startswith("AES-128"):
                        sama = ["4.3.3"]

                    findings.append(Finding(
                        id=self._next_id("CIPHER"),
                        category="cipher_suite",
                        algorithm=canonical,
                        quantum_vulnerable=db_entry.get("quantum_vulnerable", False),
                        severity=db_entry.get("severity", "HIGH"),
                        description=(
                            f"{canonical} cipher suites accepted ({tls_label}). "
                            f"{db_entry.get('reason', 'Weakened by Grover algorithm.')}"
                        ),
                        remediation=(
                            f"Disable all {canonical} cipher suites. "
                            f"Configure {replacement} as minimum. "
                            f"Timeline: {db_entry.get('timeline', '2028-2032')}."
                        ),
                        replacement=replacement,
                        sama_controls=sama,
                        nca_controls=list(db_entry.get("nca_controls", ["2-4-2"])),
                        raw_data={"cipher_suite": cipher_name, "component": canonical},
                    ))
                    break  # One finding per cipher suite (most specific match wins)

            except Exception as exc:
                # Unknown or malformed cipher name — log as INFO, never crash
                self._log.warning(
                    "Could not classify cipher suite '%s': %s — logging as INFO",
                    cipher_name, exc,
                )
                info_key = ("cipher_suite", cipher_name)
                if info_key not in seen:
                    seen.add(info_key)
                    findings.append(Finding(
                        id=self._next_id("CIPHER"),
                        category="cipher_suite",
                        algorithm=cipher_name,
                        quantum_vulnerable=False,
                        severity="INFO",
                        description=(
                            f"Cipher suite '{cipher_name}' could not be automatically "
                            "classified. Manual review recommended."
                        ),
                        remediation="Verify cipher suite against SAMA-approved algorithm list.",
                        replacement=None,
                        sama_controls=["4.3.3"],
                        nca_controls=["2-4-2"],
                        raw_data={"cipher_suite": cipher_name, "error": str(exc)},
                    ))

        return findings

    # ── Private: Helpers ─────────────────────────────────────────────────────

    def _next_id(self, prefix: str) -> str:
        """
        Generate the next sequential Finding ID for a given prefix.

        Args:
            prefix: ID prefix string, e.g. "CERT", "KEX", "TLS", "CIPHER".

        Returns:
            ID string such as "CERT-001", "KEX-003".
        """
        n = self._counter.get(prefix, 0) + 1
        self._counter[prefix] = n
        return f"{prefix}-{n:03d}"

    def _db_or_ai(self, algorithm: str, context: Optional[dict] = None) -> dict:
        """
        Look up algorithm in vulnerability_db; call AI classifier on DB miss.

        Implements cost-discipline: DB lookup is free; AI is billed.
        The AI import is deferred so groq is only imported when genuinely needed.

        Args:
            algorithm: Algorithm identifier to classify.
            context:   Optional context dict forwarded to the AI classifier.

        Returns:
            Classification dict with at minimum:
              quantum_vulnerable, severity, reason, replacement,
              harvest_risk, timeline, sama_controls, nca_controls.
        """
        entry = vulnerability_db.lookup(algorithm)
        if entry is not None:
            return entry

        self._log.info(
            "Algorithm '%s' not in vulnerability_db — querying AI classifier",
            algorithm,
        )
        try:
            from ai_client import classify_algorithm as ai_classify  # type: ignore
            return ai_classify(algorithm, context=context)
        except Exception as exc:
            self._log.error(
                "AI classification failed for '%s': %s — using conservative fallback",
                algorithm, exc,
            )
            return {
                "quantum_vulnerable": True,
                "severity": "HIGH",
                "reason": (
                    f"Algorithm '{algorithm}' could not be classified automatically. "
                    "Manual review required."
                ),
                "replacement": "Consult post-quantum cryptography specialist",
                "harvest_risk": "UNKNOWN",
                "timeline": "Unknown",
                "sama_controls": ["4.3.1"],
                "nca_controls": ["2-4-1"],
            }
