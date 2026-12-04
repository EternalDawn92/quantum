"""
scanner/cert_parser.py — Quantum Vault GCC
Certificate detail extraction module.

Takes PEM-encoded certificates (from TLSScanner output) and extracts
structured cryptographic metadata for downstream vulnerability classification.

The public_key_algorithm field is normalised so that vulnerability_db.lookup()
can match it directly:
  - RSA keys    → "RSA-{key_size}"  e.g. "RSA-2048"
  - EC keys     → "ECDSA"           (cert EC keys are signing keys)
  - Ed25519     → "Ed25519"
  - Ed448       → "Ed448"
  - X25519/448  → "X25519" / "X448"
  - DSA         → "DSA"
"""

import logging
from datetime import datetime, timezone
from typing import Optional, TypedDict

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    rsa,
    x25519,
    x448,
)
from cryptography.x509 import ExtensionNotFound, SubjectAlternativeName
from cryptography.x509.oid import NameOID

import config

logger = logging.getLogger(__name__)


# ── Output Type Definition ─────────────────────────────────────────────────────


class CertInfo(TypedDict):
    """
    Structured cryptographic metadata for a single certificate.
    Produced by CertParser.parse() and consumed by the Sprint 2 Classifier.
    """

    # Identity
    subject_cn: str          # Common Name of the certificate subject
    subject_org: str         # Organisation field of the subject (empty if absent)
    issuer_cn: str           # Common Name of the issuing CA
    issuer_org: str          # Organisation of the issuing CA (empty if absent)

    # Validity
    valid_from: str          # ISO 8601 UTC — certificate not-before date
    valid_to: str            # ISO 8601 UTC — certificate not-after date
    days_until_expiry: int   # Negative if certificate has already expired
    is_expired: bool         # True if the certificate is past its not-after date

    # Cryptographic fields (critical for Sprint 2 classifier)
    public_key_algorithm: str  # Normalised for vulnerability_db.lookup()
    public_key_size: int       # Key size in bits
    signature_algorithm: str   # e.g. "sha256WithRSAEncryption"
    serial_number: str         # Certificate serial number (decimal string)

    # Extensions
    san_domains: list[str]   # Subject Alternative Names (DNS entries only)

    # Quantum classification (pre-computed against config.QUANTUM_VULNERABLE_ALGORITHMS)
    quantum_vulnerable: bool  # True if public key algorithm is quantum-vulnerable

    # Chain position (carried forward from TLSScanner output)
    chain_index: int          # 0 = leaf, 1+ = intermediate/root
    is_leaf: bool             # True when chain_index == 0


# ── Parser ─────────────────────────────────────────────────────────────────────


class CertParser:
    """
    Extracts structured cryptographic metadata from a single PEM certificate.

    Designed to consume the 'certificates' list in a TLSScanner ScanResult —
    each entry carries the PEM string plus chain metadata.

    Args:
        pem: PEM-encoded certificate string (including BEGIN/END header lines).

    Example:
        parser = CertParser(pem_string)
        info   = parser.parse()
        print(info["public_key_algorithm"])  # "RSA-2048"
    """

    def __init__(self, pem: str) -> None:
        """
        Load and parse the PEM certificate at construction time.

        Args:
            pem: Full PEM certificate string.

        Raises:
            ValueError: If the PEM data cannot be decoded as an X.509 certificate.
        """
        self._pem = pem
        self._log = logging.getLogger(__name__)
        try:
            self._cert: x509.Certificate = x509.load_pem_x509_certificate(
                pem.encode("ascii")
            )
        except Exception as exc:
            raise ValueError(f"Failed to load PEM certificate: {exc}") from exc

    # ── Public API ─────────────────────────────────────────────────────────────

    def parse(self, chain_index: int = 0, is_leaf: bool = True) -> CertInfo:
        """
        Extract all cryptographic metadata from the loaded certificate.

        Args:
            chain_index: Position in the certificate chain (0 = leaf).
            is_leaf:     True when this is the end-entity certificate.

        Returns:
            CertInfo TypedDict with all fields populated.

        Raises:
            RuntimeError: If a critical field cannot be extracted.
        """
        public_key = self._cert.public_key()
        public_key_algorithm = self._get_public_key_algorithm(public_key)
        public_key_size = self._get_public_key_size(public_key)
        signature_algorithm = self._get_signature_algorithm(public_key)

        now = datetime.now(timezone.utc)

        # Use UTC-aware attributes (cryptography >= 42); fall back for older versions
        not_after = (
            self._cert.not_valid_after_utc
            if hasattr(self._cert, "not_valid_after_utc")
            else self._cert.not_valid_after.replace(tzinfo=timezone.utc)
        )
        not_before = (
            self._cert.not_valid_before_utc
            if hasattr(self._cert, "not_valid_before_utc")
            else self._cert.not_valid_before.replace(tzinfo=timezone.utc)
        )

        days_until_expiry = (not_after - now).days
        is_expired = days_until_expiry < 0

        # Quantum vulnerability pre-check
        quantum_vulnerable = self._is_quantum_vulnerable(public_key_algorithm)

        info: CertInfo = {
            "subject_cn":           self._get_attr(self._cert.subject, NameOID.COMMON_NAME),
            "subject_org":          self._get_attr(self._cert.subject, NameOID.ORGANIZATION_NAME),
            "issuer_cn":            self._get_attr(self._cert.issuer,  NameOID.COMMON_NAME),
            "issuer_org":           self._get_attr(self._cert.issuer,  NameOID.ORGANIZATION_NAME),
            "valid_from":           not_before.isoformat(),
            "valid_to":             not_after.isoformat(),
            "days_until_expiry":    days_until_expiry,
            "is_expired":           is_expired,
            "public_key_algorithm": public_key_algorithm,
            "public_key_size":      public_key_size,
            "signature_algorithm":  signature_algorithm,
            "serial_number":        str(self._cert.serial_number),
            "san_domains":          self._get_san_domains(),
            "quantum_vulnerable":   quantum_vulnerable,
            "chain_index":          chain_index,
            "is_leaf":              is_leaf,
        }

        self._log.debug(
            "Parsed cert[%d]: cn=%s alg=%s bits=%d expired=%s qvuln=%s",
            chain_index,
            info["subject_cn"],
            public_key_algorithm,
            public_key_size,
            is_expired,
            quantum_vulnerable,
        )

        if is_leaf and quantum_vulnerable:
            self._log.warning(
                "LEAF CERT IS QUANTUM-VULNERABLE: %s uses %s (%d-bit) — "
                "recommend migration to post-quantum algorithm",
                info["subject_cn"], public_key_algorithm, public_key_size,
            )

        return info

    @classmethod
    def parse_chain(cls, certificates: list[dict]) -> list[CertInfo]:
        """
        Parse all certificates in a TLSScanner ScanResult['certificates'] list.

        Iterates over every entry, constructs a CertParser from the 'pem' field,
        and calls parse() with chain position metadata.

        Args:
            certificates: The 'certificates' list from a TLSScanner ScanResult.

        Returns:
            List of CertInfo dicts, one per certificate, in chain order.

        Raises:
            RuntimeError: If any certificate in the chain cannot be parsed.
        """
        log = logging.getLogger(__name__)
        results: list[CertInfo] = []

        if not certificates:
            log.warning("parse_chain called with empty certificate list")
            return results

        log.info("Parsing certificate chain — %d certificates", len(certificates))

        for cert_entry in certificates:
            idx = cert_entry.get("chain_index", 0)
            is_leaf = cert_entry.get("is_leaf", idx == 0)
            pem = cert_entry.get("pem", "")

            if not pem:
                raise RuntimeError(
                    f"Certificate at chain_index {idx} has no PEM data"
                )

            try:
                parser = cls(pem)
                info = parser.parse(chain_index=idx, is_leaf=is_leaf)
                results.append(info)
            except Exception as exc:
                # Sprint 5 hardening: log loudly but continue with remaining certs.
                # A single malformed cert must not abort the entire audit.
                msg = f"Failed to parse certificate at chain_index {idx}: {exc} — skipping"
                log.error(msg)
                # Do not raise — continue to next cert in chain

        log.info(
            "Chain parsed — %d/%d quantum-vulnerable certs",
            sum(1 for c in results if c["quantum_vulnerable"]),
            len(results),
        )
        return results

    # ── Private helpers ────────────────────────────────────────────────────────

    def _get_public_key_algorithm(self, public_key: object) -> str:
        """
        Return a normalised public key algorithm string for vulnerability DB lookup.

        RSA keys include the key size (e.g. "RSA-2048") so vulnerability_db.lookup()
        finds the most specific entry. EC certificate keys are labelled "ECDSA"
        because they are used exclusively for signing in X.509 certificates.

        Args:
            public_key: A cryptography public key object.

        Returns:
            Normalised algorithm name string.
        """
        if isinstance(public_key, rsa.RSAPublicKey):
            # "RSA-2048" matches both the specific and generic DB entries
            return f"RSA-{public_key.key_size}"

        if isinstance(public_key, ec.EllipticCurvePublicKey):
            # Certificate EC keys sign data → ECDSA for the vulnerability DB
            return "ECDSA"

        if isinstance(public_key, ed25519.Ed25519PublicKey):
            return "Ed25519"

        if isinstance(public_key, ed448.Ed448PublicKey):
            return "Ed448"

        if isinstance(public_key, x25519.X25519PublicKey):
            return "X25519"

        if isinstance(public_key, x448.X448PublicKey):
            return "X448"

        if isinstance(public_key, dsa.DSAPublicKey):
            return "DSA"

        # Unknown type — return class name so classifier can flag for AI review
        return type(public_key).__name__

    def _get_public_key_size(self, public_key: object) -> int:
        """
        Return the public key size in bits.

        For RSA and DSA, uses the key_size attribute directly.
        For EC, key_size gives the field size (e.g. 256 for P-256).
        For Ed25519/Ed448/X25519/X448, returns the conventional bit length.

        Args:
            public_key: A cryptography public key object.

        Returns:
            Key size in bits. Returns 0 if size cannot be determined.
        """
        if isinstance(public_key, (rsa.RSAPublicKey, dsa.DSAPublicKey, ec.EllipticCurvePublicKey)):
            return public_key.key_size

        if isinstance(public_key, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey)):
            return 256  # 32-byte keys, conventionally 256 bits

        if isinstance(public_key, (ed448.Ed448PublicKey, x448.X448PublicKey)):
            return 448  # 57-byte keys, conventionally 448 bits

        self._log.warning(
            "Cannot determine key size for key type: %s", type(public_key).__name__
        )
        return 0

    def _get_signature_algorithm(self, public_key: object) -> str:
        """
        Build a human-readable signature algorithm name from the certificate fields.

        Combines the hash algorithm (from cert.signature_hash_algorithm) with the
        key type to produce names like "sha256WithRSAEncryption" or "ecdsa-with-SHA256".

        Args:
            public_key: The certificate's public key object (used to determine key type).

        Returns:
            Signature algorithm string, e.g. "sha256WithRSAEncryption".
        """
        hash_alg = self._cert.signature_hash_algorithm
        hash_name = hash_alg.name if hash_alg else "unknown"

        if isinstance(public_key, rsa.RSAPublicKey):
            return f"{hash_name}WithRSAEncryption"

        if isinstance(public_key, ec.EllipticCurvePublicKey):
            return f"ecdsa-with-{hash_name.upper()}"

        if isinstance(public_key, dsa.DSAPublicKey):
            return f"dsa-with-{hash_name.upper()}"

        if isinstance(public_key, ed25519.Ed25519PublicKey):
            return "Ed25519"  # Self-describing — no separate hash

        if isinstance(public_key, ed448.Ed448PublicKey):
            return "Ed448"

        return hash_name

    def _get_san_domains(self) -> list[str]:
        """
        Extract DNS Subject Alternative Names from the certificate extensions.

        Args: None (operates on self._cert).

        Returns:
            List of DNS SAN strings. Empty list if the extension is absent.
        """
        try:
            san_ext = self._cert.extensions.get_extension_for_class(
                SubjectAlternativeName
            )
            return [
                name.value
                for name in san_ext.value
                if isinstance(name, x509.DNSName)
            ]
        except ExtensionNotFound:
            return []
        except Exception as exc:
            self._log.warning("Failed to parse SAN extension: %s", exc)
            return []

    def _get_attr(self, name: x509.Name, oid: object) -> str:
        """
        Safely extract a single string attribute from an x509.Name object.

        Args:
            name: x509.Name instance (e.g. cert.subject or cert.issuer).
            oid:  NameOID constant for the attribute to retrieve.

        Returns:
            Attribute value string, or empty string if the attribute is absent.
        """
        try:
            return name.get_attributes_for_oid(oid)[0].value
        except (IndexError, Exception):
            return ""

    def _is_quantum_vulnerable(self, algorithm: str) -> bool:
        """
        Check whether an algorithm is in the quantum-vulnerable set from config.

        Checks the exact algorithm string first, then the base algorithm name
        (prefix before the first '-') to catch variants like "RSA-8192" that
        are not individually listed in QUANTUM_VULNERABLE_ALGORITHMS.

        Args:
            algorithm: Public key algorithm string, e.g. "RSA-2048" or "ECDSA".

        Returns:
            True if the algorithm is quantum-vulnerable.
        """
        if algorithm in config.QUANTUM_VULNERABLE_ALGORITHMS:
            return True
        # Check base name: "RSA-8192" → "RSA" — still quantum-vulnerable
        base = algorithm.split("-")[0]
        return base in config.QUANTUM_VULNERABLE_ALGORITHMS
