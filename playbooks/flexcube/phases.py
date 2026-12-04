from __future__ import annotations
"""Static FLEXCUBE migration phase definitions — pure data, no logic."""
from typing import List

from playbooks.base import MigrationPhase

_QUANTUM_VULNERABLE_PREFIXES = {
    "RSA", "ECDH", "ECDHE", "ECDSA", "DH", "DHE",
    "P-256", "P-384", "P-521", "X25519", "X448", "Ed25519", "Ed448",
}


def _filter_algos(relevant_findings: List[str], prefixes: set) -> List[str]:
    """Return algorithms from relevant_findings that start with any of the given prefixes."""
    result = []
    for alg in relevant_findings:
        for prefix in prefixes:
            if alg.upper() == prefix.upper() or alg.upper().startswith(prefix.upper() + "-"):
                result.append(alg)
                break
    return result


def get_flexcube_phases(relevant_findings: List[str]) -> List[MigrationPhase]:
    """Return all five FLEXCUBE migration phases with algorithms filtered to those found in scan."""
    all_vulnerable = [
        a for a in relevant_findings
        if any(
            a.upper() == p.upper() or a.upper().startswith(p.upper() + "-")
            for p in _QUANTUM_VULNERABLE_PREFIXES
        )
    ]

    phase1 = MigrationPhase(
        phase_number=1,
        name="JDK 25+ and WebLogic Upgrade",
        target_component="Oracle WebLogic Application Server",
        description=(
            "Upgrade the Java runtime to JDK 25+ and Oracle WebLogic to 14.1.2+ on all "
            "FLEXCUBE application nodes. JDK 25 unlocks native ML-KEM and ML-DSA via JSSE/JCA. "
            "WebLogic 14.1.2+ is required for full JDK 25 compatibility. This is the prerequisite "
            "for all subsequent phases."
        ),
        actions=[
            "Inventory all FLEXCUBE WebLogic nodes and current JDK/WebLogic versions",
            (
                "Verify Oracle support matrix: FLEXCUBE 14.x requires WebLogic 14.1.2+ "
                "for JDK 25 compatibility"
            ),
            "Test FLEXCUBE on JDK 25 in non-production WebLogic domain",
            "Schedule maintenance window — FLEXCUBE requires full domain restart for JDK upgrade",
            "Upgrade JDK to 25+ on all managed servers in WebLogic domain",
            "Upgrade WebLogic to 14.1.2+ if not already at that version",
            "Verify ML-KEM key generation via keytool",
            "Run FLEXCUBE regression test suite (FCUBS test scripts)",
            (
                "Verify Oracle Wallet remains accessible post-upgrade: "
                "orapki wallet display -wallet /path/to/wallet"
            ),
        ],
        algorithms_addressed=all_vulnerable or relevant_findings,
        sama_controls=["4.3.1", "4.3.2", "4.3.3", "4.3.5", "5.1"],
        nca_controls=["2-4-1", "2-4-2", "2-4-3"],
        effort="LOW",
        risk="MEDIUM",
        downtime_required=True,
        estimated_weeks=3,
        depends_on=[],
        verification_commands=[
            "java -version",
            "orapki wallet display -wallet $ORACLE_WALLET_PATH",
            "echo 'WebLogic domain admin console: verify managed server JDK version'",
        ],
        rollback_procedure=(
            "Revert JDK symlink. Restore previous WebLogic domain configuration from backup. "
            "FLEXCUBE requires full domain restart. Allow 45-60 minutes for full rollback."
        ),
    )

    p2_algos = _filter_algos(
        relevant_findings,
        {"RSA", "ECDSA", "ECDH", "ECDHE", "P-256", "P-384", "P-521"},
    )

    phase2 = MigrationPhase(
        phase_number=2,
        name="Oracle Wallet PQC Key Migration",
        target_component="Oracle Wallet (orapki) — Certificate Store",
        description=(
            "Migrate TLS certificates and private keys from classical RSA/ECDSA to ML-DSA-65 "
            "in Oracle Wallet. Oracle Wallet is FLEXCUBE's proprietary PKCS12-based key store, "
            "managed via orapki. Until Oracle ships native orapki PQC support, use a bridge "
            "approach: generate PQC keys in standard PKCS12 (via JDK 25 keytool), then import "
            "into Oracle Wallet. Run old and new certificates in parallel during transition."
        ),
        actions=[
            "Check Oracle Wallet current contents: orapki wallet display -wallet $ORACLE_WALLET_PATH",
            "Generate ML-DSA-65 key pair in standard PKCS12 using JDK 25 keytool",
            "Export new PQC certificate to PEM format",
            (
                "Import PQC certificate into Oracle Wallet: "
                "orapki wallet add -wallet $WALLET -trusted_cert -cert pqc_cert.pem"
            ),
            "Configure WebLogic SSL to use new PQC certificate as primary",
            "Keep RSA certificate as fallback during 30-day transition",
            "Update Oracle Advanced Security TDE wallet with AES-256 keys (upgrade from AES-128 where applicable)",
            "Test FCUBS Gateway connectivity with new wallet credentials",
            "Update certificate expiry monitoring for new PQC certificates",
        ],
        algorithms_addressed=p2_algos,
        sama_controls=["4.3.1", "4.3.5"],
        nca_controls=["2-4-2", "2-4-3"],
        effort="HIGH",
        risk="HIGH",
        downtime_required=True,
        estimated_weeks=3,
        depends_on=[1],
        verification_commands=[
            "orapki wallet display -wallet $ORACLE_WALLET_PATH",
            "openssl s_client -connect {domain}:443 2>&1 | grep 'Server public key'",
            "echo 'Verify ML-DSA certificate appears in wallet display output'",
        ],
        rollback_procedure=(
            "Remove PQC certificate from Oracle Wallet: orapki wallet remove. "
            "WebLogic SSL reverts to RSA certificate on next restart. Allow 30 minutes."
        ),
    )

    p3_algos = _filter_algos(
        relevant_findings,
        {"ECDH", "ECDHE", "X25519", "DHE", "DH", "AES-128"},
    )

    phase3 = MigrationPhase(
        phase_number=3,
        name="FCUBS API Gateway TLS 1.3 + Hybrid Key Exchange",
        target_component="FCUBS Gateway (SOAP/REST API Layer)",
        description=(
            "Upgrade the FCUBS Gateway to TLS 1.3 with hybrid post-quantum key exchange "
            "(X25519MLKEM768). FLEXCUBE 14.x deployments use either SOAP or REST gateways "
            "depending on version. Older installs (pre-14.x) may use Basic Auth over TLS — "
            "in these cases securing the TLS channel is the primary defense. Disable TLS 1.0/1.1 "
            "and enforce AES-256 session ciphers."
        ),
        actions=[
            "Identify FCUBS Gateway version and auth mechanism (Basic Auth vs token-based)",
            (
                "Configure WebLogic SSL: enable TLS 1.3, set cipher preference to X25519MLKEM768"
            ),
            "Disable TLS 1.0 and TLS 1.1 in WebLogic SSL configuration",
            (
                "Update cipher suite to prefer TLS_AES_256_GCM_SHA384 over TLS_AES_128_GCM_SHA256"
            ),
            "If Oracle Access Manager in use: verify OAM supports TLS 1.3",
            "Test FCUBS SOAP gateway: run existing integration test suite",
            "Test FCUBS REST gateway if present: verify API calls succeed",
            (
                "For Basic Auth deployments: document upgrade path to token-based auth as "
                "follow-on work (outside scope of PQC migration)"
            ),
            "Update load balancer upstream to use hybrid TLS when connecting to FCUBS Gateway",
        ],
        algorithms_addressed=p3_algos,
        sama_controls=["4.3.2", "4.3.5", "5.1"],
        nca_controls=["2-4-1", "2-4-3"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=False,
        estimated_weeks=2,
        depends_on=[2],
        verification_commands=[
            "openssl s_client -connect {domain}:443 -tls1_3 2>&1 | grep Protocol",
            "openssl s_client -connect {domain}:443 -tls1_1 2>&1 | grep 'handshake failure'",
            "sslyze --tlsv1_3 {domain}",
        ],
        rollback_procedure=(
            "Revert WebLogic SSL configuration to previous settings. Restart WebLogic managed "
            "server. No wallet changes required for this phase."
        ),
    )

    p4_algos = _filter_algos(relevant_findings, {"AES-128"})

    phase4 = MigrationPhase(
        phase_number=4,
        name="Oracle Advanced Queuing Encryption Upgrade",
        target_component="Oracle AQ (Inter-service Message Bus)",
        description=(
            "Upgrade Oracle Advanced Queuing message encryption from AES-128 to AES-256. "
            "Oracle AQ is FLEXCUBE's inter-service message bus — the equivalent of the OFS "
            "connector in T24. While AES-256 is not post-quantum safe against Grover's algorithm, "
            "it provides 128-bit post-quantum security (Grover halves key space: 256-bit AES → "
            "128-bit effective post-quantum). This is the maximum available protection for "
            "symmetric encryption. Also hardens Oracle DB TDE to AES-256."
        ),
        actions=[
            (
                "Inventory Oracle AQ queues used by FLEXCUBE and current encryption configuration"
            ),
            (
                "Verify Oracle DB version supports AES-256 for AQ encryption "
                "(Oracle DB 12.2+ required)"
            ),
            (
                "Update Oracle Advanced Security configuration: set "
                "SQLNET.ENCRYPTION_TYPES_SERVER = (AES256)"
            ),
            "Rotate AQ encryption keys to AES-256",
            "Update Oracle TDE tablespace encryption to AES-256 where AES-128 is in use",
            "Test all FLEXCUBE inter-service message flows post-change",
            "Verify Oracle DB alert log for encryption-related errors",
            "Schedule key rotation policy: AES-256 TDE keys rotate annually",
        ],
        algorithms_addressed=p4_algos,
        sama_controls=["4.3.2", "4.3.3", "4.3.1"],
        nca_controls=["2-4-1", "2-4-2"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=True,
        estimated_weeks=2,
        depends_on=[2],
        verification_commands=[
            (
                "sqlplus / as sysdba <<EOF\n"
                "  SELECT * FROM v$encryption_wallet;\n"
                "  SELECT tablespace_name, encrypted FROM dba_tablespaces;\n"
                "EOF"
            ),
            "echo 'Verify ENCRYPTED=YES and algorithm=AES256 in output'",
        ],
        rollback_procedure=(
            "Revert SQLNET.ORA encryption settings. Restart Oracle listener. AQ queues resume "
            "previous encryption. Allow 20 minutes. Note: TDE tablespace encryption changes are "
            "NOT easily reversible — plan this phase carefully."
        ),
    )

    p5_algos = _filter_algos(
        relevant_findings,
        {"ECDSA", "Ed25519", "Ed448", "P-256", "P-384", "P-521"},
    )

    phase5 = MigrationPhase(
        phase_number=5,
        name="FCUBS Digital Signature Module — ML-DSA Migration",
        target_component="FLEXCUBE Core — Digital Signature Module",
        description=(
            "Migrate the FCUBS built-in Digital Signature module from ECDSA to ML-DSA-65. "
            "Unlike T24 where signing is handled by the external TSig™ plugin, FLEXCUBE's signing "
            "is embedded in the FCUBS core and requires an Oracle patch or version upgrade to "
            "support new signature algorithms. Coordinate with Oracle Support for an approved "
            "migration path. Hybrid signing (ECDSA + ML-DSA-65 dual signatures) must be "
            "implemented at the application layer during the transition window. Islamic finance "
            "contract signing (Murabaha, Ijarah, Sukuk) is covered by this phase."
        ),
        actions=[
            (
                "Open Oracle Support SR (Service Request) for FCUBS Digital Signature PQC "
                "migration — request ML-DSA-65 roadmap"
            ),
            (
                "Verify FLEXCUBE version supports dual-signature mode "
                "(requires FCUBS 14.5+ with Oracle patch)"
            ),
            (
                "Implement hybrid signing wrapper at FCUBS application layer: "
                "sign with ECDSA and ML-DSA-65 simultaneously"
            ),
            "Update FLEXCUBE signature verification to accept either algorithm during transition",
            "Test on Islamic finance product flows: Murabaha, Ijarah, Sukuk, Wakala",
            (
                "For GCC Islamic banking deployments: obtain Sharia board written approval "
                "for ML-DSA-65 as valid digital signature format"
            ),
            (
                "Migrate historic long-lived contract signatures: Sukuk and Ijarah archives "
                "(harvest-now-decrypt-later targets)"
            ),
            "After full counterparty upgrade: deprecate ECDSA from new contract signing flows",
            "Update FCUBS signature audit trail to record algorithm used per signature",
        ],
        algorithms_addressed=p5_algos,
        sama_controls=["4.3.3", "4.3.1", "2.1"],
        nca_controls=["2-4-2", "2-3-1", "2-3-2"],
        effort="VERY_HIGH",
        risk="VERY_HIGH",
        downtime_required=True,
        estimated_weeks=10,
        depends_on=[1, 2],
        verification_commands=[
            "echo 'Verification requires Oracle-provided FCUBS test suite'",
            (
                "echo 'Manual: create test transaction, verify dual signatures "
                "in FCUBS audit trail'"
            ),
            "echo 'Check Oracle SR status for PQC patch confirmation'",
        ],
        rollback_procedure=(
            "Disable ML-DSA signing in FCUBS configuration. Revert to ECDSA-only. All "
            "transactions signed during hybrid period remain valid (ECDSA signature preserved). "
            "Coordinate with Oracle Support before rollback if Oracle patch was applied."
        ),
    )

    return [phase1, phase2, phase3, phase4, phase5]
