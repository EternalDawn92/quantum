"""
scanner/tls_scanner.py — Quantum Vault GCC
TLS/SSL scanning module using sslyze.

Probes a target hostname for:
  - Supported TLS protocol versions (1.0 – 1.3)
  - Accepted and rejected cipher suites per version
  - Key exchange algorithms and parameters in use
  - Full certificate chain (PEM-encoded, ready for CertParser)

Output is a fully JSON-serialisable ScanResult TypedDict, passed downstream
to the Classifier in Sprint 2.
"""

import concurrent.futures
import logging
from datetime import datetime, timezone
from typing import Any, Optional, TypedDict

from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from sslyze import ScanCommand, Scanner, ServerNetworkLocation, ServerScanRequest

import config  # noqa: F401 — triggers logging.basicConfig via side-effect

logger = logging.getLogger(__name__)

# ── OpenSSL NID → Curve Name Mapping ──────────────────────────────────────────
# sslyze returns curve as an integer OpenSSL NID when ephemeral_key is present.
# We map the most common NIDs to human-readable names for the vulnerability DB.
_OPENSSL_NID_TO_CURVE: dict[int, str] = {
    409:  "secp112r1",
    410:  "secp112r2",
    411:  "secp128r1",
    412:  "secp128r2",
    413:  "secp160k1",
    414:  "secp160r1",
    415:  "prime256v1",   # P-256 / secp256r1  ← most common
    716:  "secp521r1",    # P-521
    715:  "secp384r1",    # P-384
    714:  "secp256k1",
    1034: "X25519",       # RFC 7748  ← common in TLS 1.3
    1035: "X448",         # RFC 7748
    1087: "brainpoolP256r1",
    1088: "brainpoolP384r1",
    1089: "brainpoolP512r1",
}


# ── Output Type Definitions ────────────────────────────────────────────────────


class TLSVersionInfo(TypedDict):
    """Scan result for a single TLS protocol version."""

    version: str                        # e.g. "TLS 1.2"
    supported: bool                     # True if at least one cipher suite accepted
    accepted_cipher_suites: list[str]   # Names of accepted cipher suites
    rejected_cipher_suites: list[str]   # Names of rejected cipher suites


class KeyExchangeSummary(TypedDict):
    """Aggregated key exchange details discovered across all accepted cipher suites."""

    algorithms: list[str]   # e.g. ["ECDH", "RSA"]   — used for vulnerability lookup
    curves: list[str]       # e.g. ["prime256v1", "x25519"]
    key_sizes: list[int]    # e.g. [256, 2048]  bits


class ScanResult(TypedDict):
    """
    Complete output of a TLSScanner.scan() call.
    Fully JSON-serialisable; passed directly to the Classifier (Sprint 2).
    """

    target: str                         # Hostname scanned
    port: int                           # Port scanned
    scan_time: str                      # ISO 8601 UTC timestamp
    tls_versions: list[TLSVersionInfo]  # One entry per TLS version probed
    cipher_suites: list[str]            # Deduplicated accepted cipher suite names
    key_exchange: KeyExchangeSummary    # Aggregated key exchange findings
    certificates: list[dict]            # PEM certs + metadata for CertParser
    errors: list[str]                   # Non-fatal errors encountered during scan


# ── Scanner ────────────────────────────────────────────────────────────────────


class TLSScanner:
    """
    Performs deep TLS/SSL scanning using sslyze.

    Probes the target for supported TLS protocol versions, accepted cipher
    suites, key exchange algorithms, and extracts the full certificate chain.

    Each public method is idempotent — calling scan() twice returns two
    independent results with their own timestamps.

    Args:
        hostname: Target domain or IP address (e.g. 'example.com').
        port:     TLS port to scan. Defaults to 443.

    Example:
        scanner = TLSScanner("example.com")
        result  = scanner.scan()
        print(result["tls_versions"])
    """

    # Ordered from oldest → newest so the report reads chronologically
    _TLS_VERSION_COMMANDS: list[tuple[str, ScanCommand]] = [
        ("TLS 1.0", ScanCommand.TLS_1_0_CIPHER_SUITES),
        ("TLS 1.1", ScanCommand.TLS_1_1_CIPHER_SUITES),
        ("TLS 1.2", ScanCommand.TLS_1_2_CIPHER_SUITES),
        ("TLS 1.3", ScanCommand.TLS_1_3_CIPHER_SUITES),
    ]

    def __init__(self, hostname: str, port: int = 443) -> None:
        """
        Initialise the scanner for a target host.

        Args:
            hostname: Target domain or IP (e.g. 'www.example.org').
            port:     Port to probe. Defaults to 443.
        """
        self.hostname = hostname
        self.port = port
        self._log = logging.getLogger(f"{__name__}.{hostname}")

    # ── Public API ─────────────────────────────────────────────────────────────

    def scan(self) -> ScanResult:
        """
        Execute a full TLS scan and return structured findings.

        Queues sslyze scan commands for all TLS versions and certificate info,
        waits for results, then parses them into a clean ScanResult.

        Returns:
            ScanResult dict with tls_versions, cipher_suites, key_exchange,
            certificates, and any non-fatal errors.

        Raises:
            RuntimeError: If sslyze cannot initialise or queue the scan request.
        """
        self._log.info("Starting TLS scan → %s:%d", self.hostname, self.port)

        result: ScanResult = {
            "target":       self.hostname,
            "port":         self.port,
            "scan_time":    datetime.now(timezone.utc).isoformat(),
            "tls_versions": [],
            "cipher_suites": [],
            "key_exchange": {"algorithms": [], "curves": [], "key_sizes": []},
            "certificates": [],
            "errors":       [],
        }

        # Build the scan request -------------------------------------------------
        server_location = ServerNetworkLocation(
            hostname=self.hostname,
            port=self.port,
        )

        commands: set[ScanCommand] = {cmd for _, cmd in self._TLS_VERSION_COMMANDS}
        commands.add(ScanCommand.CERTIFICATE_INFO)

        scan_request = ServerScanRequest(
            server_location=server_location,
            scan_commands=commands,
        )

        # Run the scan -----------------------------------------------------------
        # Try the native sslyze timeout first; fall back to thread-based timeout
        # so scans always terminate within SCAN_TIMEOUT_SECONDS regardless of
        # the sslyze version deployed.
        timeout_s = float(config.SCAN_TIMEOUT_SECONDS)
        try:
            scanner = Scanner(per_server_scan_timeout=timeout_s)
        except TypeError:
            self._log.warning(
                "sslyze Scanner does not support per_server_scan_timeout — "
                "enforcing %ss timeout via thread", timeout_s
            )
            scanner = Scanner()

        def _execute_scan() -> list[Any]:
            scanner.queue_scans([scan_request])
            return list(scanner.get_results())

        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(_execute_scan)
                scan_results = future.result(timeout=timeout_s)
            for server_scan_result in scan_results:
                self._process_server_result(server_scan_result, result)
        except concurrent.futures.TimeoutError:
            msg = (
                f"TLS scan timed out after {int(timeout_s)}s for "
                f"{self.hostname}:{self.port} — target may be unreachable or slow."
            )
            self._log.error(msg)
            result["errors"].append(msg)
        except (ConnectionError, OSError, TimeoutError) as exc:
            msg = (
                f"Connection failed to {self.hostname}:{self.port} — {exc}. "
                f"Target may be unreachable or blocking scans."
            )
            self._log.error(msg)
            result["errors"].append(msg)
        except Exception as exc:
            msg = f"TLS scan interrupted for {self.hostname}: {exc}"
            self._log.error(msg)
            result["errors"].append(msg)

        self._log.info(
            "Scan complete — %d TLS versions, %d accepted ciphers, "
            "%d certificates, %d errors",
            len(result["tls_versions"]),
            len(result["cipher_suites"]),
            len(result["certificates"]),
            len(result["errors"]),
        )
        return result

    # ── Private helpers ────────────────────────────────────────────────────────

    def _process_server_result(
        self,
        server_result: Any,
        result: ScanResult,
    ) -> None:
        """
        Dispatch parsing of a single sslyze ServerScanResult.

        If the server was unreachable (scan_result is None), records the
        connectivity error and returns early. Otherwise delegates to the
        cipher-suite and certificate parsers.

        Args:
            server_result: Raw sslyze ServerScanResult object.
            result:        ScanResult dict to populate in-place.
        """
        if server_result.scan_result is None:
            # sslyze sets scan_result to None on connectivity failure
            trace = getattr(server_result, "connectivity_error_trace", None)
            msg = str(trace) if trace else "Server unreachable — no connectivity trace available"
            self._log.error("Connectivity failure: %s", msg)
            result["errors"].append(f"Connectivity failure: {msg}")
            return

        scan_result = server_result.scan_result
        self._log.debug("sslyze scan_result received — parsing cipher suites and certs")

        self._parse_cipher_suites(scan_result, result)
        self._parse_certificates(scan_result, result)

    def _parse_cipher_suites(
        self,
        scan_result: Any,
        result: ScanResult,
    ) -> None:
        """
        Extract TLS version support and cipher suite details from sslyze output.

        For each TLS version probed, records whether it is supported plus the
        accepted and rejected cipher suite names. Also aggregates unique key
        exchange algorithms, curves, and key sizes across all accepted ciphers.

        Populates result['tls_versions'], result['cipher_suites'], and
        result['key_exchange'] in-place.

        Args:
            scan_result: sslyze AllScanCommandsAttempted object.
            result:      ScanResult dict to populate.
        """
        all_accepted: set[str] = set()
        ke_algorithms: set[str] = set()
        ke_curves: set[str] = set()
        ke_key_sizes: set[int] = set()

        for version_name, command in self._TLS_VERSION_COMMANDS:
            # sslyze attribute name matches the ScanCommand value string
            # e.g. ScanCommand.TLS_1_2_CIPHER_SUITES → "tls_1_2_cipher_suites"
            attempt = getattr(scan_result, command.value, None)

            if attempt is None or attempt.result is None:
                # Command failed or was not scheduled (e.g. server refused probe)
                error_detail = ""
                if attempt and getattr(attempt, "error_trace", None):
                    error_detail = f" — {attempt.error_trace}"
                msg = f"{version_name}: scan command did not complete{error_detail}"
                self._log.warning(msg)
                result["errors"].append(msg)

                result["tls_versions"].append(TLSVersionInfo(
                    version=version_name,
                    supported=False,
                    accepted_cipher_suites=[],
                    rejected_cipher_suites=[],
                ))
                continue

            cipher_result = attempt.result
            accepted_names: list[str] = [
                c.cipher_suite.name for c in cipher_result.accepted_cipher_suites
            ]
            rejected_names: list[str] = [
                c.cipher_suite.name for c in cipher_result.rejected_cipher_suites
            ]
            supported = len(accepted_names) > 0

            self._log.debug(
                "%s → supported=%s, %d accepted, %d rejected",
                version_name, supported, len(accepted_names), len(rejected_names),
            )

            result["tls_versions"].append(TLSVersionInfo(
                version=version_name,
                supported=supported,
                accepted_cipher_suites=accepted_names,
                rejected_cipher_suites=rejected_names,
            ))

            all_accepted.update(accepted_names)

            # Extract key exchange parameters from each accepted cipher
            for accepted_cipher in cipher_result.accepted_cipher_suites:
                self._extract_key_exchange(
                    accepted_cipher, ke_algorithms, ke_curves, ke_key_sizes
                )

        result["cipher_suites"] = sorted(all_accepted)
        result["key_exchange"] = KeyExchangeSummary(
            algorithms=sorted(ke_algorithms),
            curves=sorted(ke_curves),
            key_sizes=sorted(ke_key_sizes),
        )

    def _extract_key_exchange(
        self,
        accepted_cipher: Any,
        ke_algorithms: set[str],
        ke_curves: set[str],
        ke_key_sizes: set[int],
    ) -> None:
        """
        Pull key exchange details out of a single accepted cipher suite entry.

        Prefers the ephemeral_key field (populated by sslyze for TLS 1.2 and
        earlier). Falls back to inferring the algorithm from the cipher suite
        name string for TLS 1.3 ciphers and static-RSA suites.

        Args:
            accepted_cipher: sslyze AcceptedCipherSuite object.
            ke_algorithms:   Mutable set to add algorithm name into.
            ke_curves:       Mutable set to add curve name into.
            ke_key_sizes:    Mutable set to add key size (bits) into.
        """
        ephemeral_key = getattr(accepted_cipher, "ephemeral_key", None)

        if ephemeral_key is not None:
            # sslyze provides structured key exchange info
            type_name: Optional[str] = getattr(ephemeral_key, "type_name", None)
            size: Optional[int]      = getattr(ephemeral_key, "size", None)
            curve_raw                = getattr(ephemeral_key, "curve", None)

            if type_name:
                ke_algorithms.add(type_name)
            if size:
                ke_key_sizes.add(size)
            if curve_raw is not None:
                # sslyze returns curve as an OpenSSL NID integer; resolve to name
                if isinstance(curve_raw, int):
                    curve_name = _OPENSSL_NID_TO_CURVE.get(curve_raw, f"NID-{curve_raw}")
                else:
                    curve_name = str(curve_raw)
                ke_curves.add(curve_name)
        else:
            # Infer from cipher suite name (covers TLS 1.3 + static RSA)
            inferred = self._infer_key_exchange_from_cipher(
                accepted_cipher.cipher_suite.name
            )
            if inferred:
                ke_algorithms.add(inferred)

    def _infer_key_exchange_from_cipher(self, cipher_name: str) -> Optional[str]:
        """
        Infer key exchange algorithm from a cipher suite name string.

        Used as a fallback when sslyze does not populate ephemeral_key.
        TLS 1.3 cipher names (e.g. TLS_AES_256_GCM_SHA384) mandate ECDHE
        but do not encode the KE in the name, so those are mapped to ECDH.

        Args:
            cipher_name: Cipher suite name, e.g. 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'.

        Returns:
            Normalised key exchange algorithm string, or None if unrecognised.
        """
        upper = cipher_name.upper()

        if "ECDHE" in upper or "ECDH" in upper:
            return "ECDH"
        if "DHE" in upper or "_DH_" in upper:
            return "DH"
        if "RSA" in upper:
            return "RSA"
        # TLS 1.3 cipher names — KE is always ECDHE, name just shows AEAD/hash
        if upper.startswith("TLS_AES") or upper.startswith("TLS_CHACHA"):
            return "ECDH"

        self._log.debug("Could not infer key exchange from cipher name: %s", cipher_name)
        return None

    def _parse_certificates(
        self,
        scan_result: Any,
        result: ScanResult,
    ) -> None:
        """
        Extract and serialise the certificate chain from sslyze output.

        Serialises each certificate to PEM format and attaches basic metadata
        (CN, validity window, serial number) so callers can do a quick check
        without going through CertParser. The full PEM string is passed to
        CertParser for deep extraction in Sprint 1.

        Populates result['certificates'] in-place.

        Args:
            scan_result: sslyze AllScanCommandsAttempted object.
            result:      ScanResult dict to populate.
        """
        attempt = getattr(scan_result, "certificate_info", None)

        if attempt is None or attempt.result is None:
            error_detail = ""
            if attempt and getattr(attempt, "error_trace", None):
                error_detail = f" — {attempt.error_trace}"
            msg = f"Certificate info scan did not complete{error_detail}"
            self._log.warning(msg)
            result["errors"].append(msg)
            return

        cert_info = attempt.result

        if not cert_info.certificate_deployments:
            result["errors"].append("No certificate deployments found in sslyze result")
            return

        # Use the first (and usually only) SNI-based deployment
        deployment = cert_info.certificate_deployments[0]
        chain = deployment.received_certificate_chain

        self._log.debug("Certificate chain length: %d", len(chain))

        for idx, cert in enumerate(chain):
            try:
                pem_str = cert.public_bytes(Encoding.PEM).decode("ascii")

                # Validity timestamps — use UTC-aware attributes (cryptography ≥42)
                not_before = (
                    cert.not_valid_before_utc.isoformat()
                    if hasattr(cert, "not_valid_before_utc")
                    else str(cert.not_valid_before)
                )
                not_after = (
                    cert.not_valid_after_utc.isoformat()
                    if hasattr(cert, "not_valid_after_utc")
                    else str(cert.not_valid_after)
                )

                cert_entry: dict = {
                    "chain_index":    idx,
                    "is_leaf":        idx == 0,
                    "pem":            pem_str,           # Full PEM for CertParser
                    "subject_cn":     self._get_cn(cert.subject),
                    "issuer_cn":      self._get_cn(cert.issuer),
                    "not_valid_before": not_before,
                    "not_valid_after":  not_after,
                    "serial_number":  str(cert.serial_number),
                }

                result["certificates"].append(cert_entry)
                self._log.debug(
                    "Cert[%d]: subject=%s issuer=%s",
                    idx, cert_entry["subject_cn"], cert_entry["issuer_cn"],
                )

            except Exception as exc:
                msg = f"Failed to serialise certificate at chain index {idx}: {exc}"
                self._log.error(msg)
                result["errors"].append(msg)
                raise RuntimeError(msg) from exc  # Fail loudly per CLAUDE.md

    def _get_cn(self, name: Any) -> str:
        """
        Extract the Common Name (CN) attribute from an x509 Name object.

        Args:
            name: cryptography.x509.Name instance (subject or issuer field).

        Returns:
            CN string, or empty string if the attribute is absent.
        """
        try:
            return name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        except (IndexError, Exception):
            return ""
