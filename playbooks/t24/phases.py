from __future__ import annotations
"""Static T24 migration phase definitions — pure data, no logic."""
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


def get_t24_phases(relevant_findings: List[str]) -> List[MigrationPhase]:
    """Return all five T24 migration phases with algorithms filtered to those found in scan."""
    all_vulnerable = [
        a for a in relevant_findings
        if any(
            a.upper() == p.upper() or a.upper().startswith(p.upper() + "-")
            for p in _QUANTUM_VULNERABLE_PREFIXES
        )
    ]

    phase1 = MigrationPhase(
        phase_number=1,
        name="JDK Upgrade to 25+",
        target_component="JBoss/WildFly Java Runtime",
        description=(
            "Upgrade the Java runtime on all T24 application nodes to JDK 25 or higher. "
            "This unlocks native ML-KEM and ML-DSA support via JSSE/JCA (JEP 496, JEP 497) "
            "and is required before all subsequent phases. PKCS12 keystores already support "
            "PQC key types without format changes."
        ),
        actions=[
            "Inventory all T24 application server nodes and their current JDK versions",
            "Test T24 application compatibility on JDK 25 in non-production environment",
            "Schedule maintenance window for production JDK upgrade",
            "Upgrade JBoss/WildFly to version 32+ for full JDK 25 compatibility",
            (
                "Verify ML-KEM key generation: keytool -genkeypair -alias test-mlkem "
                "-keyalg ML-KEM -keysize 768 -keystore test.p12 -storetype PKCS12"
            ),
            (
                "Verify ML-DSA key generation: keytool -genkeypair -alias test-mldsa "
                "-keyalg ML-DSA -keysize 65 -keystore test.p12 -storetype PKCS12"
            ),
            "Run full T24 regression test suite post-upgrade",
            "Document new JDK version in configuration management system",
        ],
        algorithms_addressed=all_vulnerable or relevant_findings,
        sama_controls=["4.3.1", "4.3.2", "4.3.3", "4.3.5", "5.1"],
        nca_controls=["2-4-1", "2-4-2", "2-4-3"],
        effort="LOW",
        risk="LOW",
        downtime_required=True,
        estimated_weeks=2,
        depends_on=[],
        verification_commands=[
            "java -version",
            (
                "keytool -genkeypair -alias test-mlkem -keyalg ML-KEM -keysize 768 "
                "-keystore /tmp/test.p12 -storetype PKCS12 -storepass testpass -noprompt"
            ),
            "echo 'ML-KEM key generation: success'",
        ],
        rollback_procedure=(
            "Revert JDK symlink to previous version. T24 application server does not "
            "require restart if JDK symlink is reverted before next restart."
        ),
    )

    p2_algos = _filter_algos(
        relevant_findings, {"RSA", "ECDH", "ECDHE", "P-256", "P-384", "P-521", "X25519", "X448"}
    )

    phase2 = MigrationPhase(
        phase_number=2,
        name="Hybrid TLS 1.3 at Load Balancer",
        target_component="Application Delivery Controller (ADC)",
        description=(
            "Configure hybrid post-quantum TLS 1.3 at the ADC layer using X25519MLKEM768 — "
            "a combination of classical ECDHE and ML-KEM. Existing clients that do not support "
            "PQC continue to negotiate classical algorithms automatically. No downtime required. "
            "This secures all external client connections against harvest-now-decrypt-later attacks."
        ),
        actions=[
            "Confirm ADC vendor and version support for TLS 1.3 hybrid key exchange",
            "Generate new ML-KEM-768 capable TLS certificate using JDK 25 keytool",
            "Configure ADC cipher suite preference list: X25519MLKEM768 first, X25519 as fallback",
            "Enable TLS 1.3 as minimum version on all external VIPs",
            "Disable TLS 1.0 and TLS 1.1 on all listeners",
            "Test with openssl s_client: verify TLS 1.3 negotiation",
            "Verify classical client fallback still connects successfully",
            "Update certificate monitoring to track new PQC certificate expiry",
        ],
        algorithms_addressed=p2_algos,
        sama_controls=["4.3.2", "4.3.5", "5.1"],
        nca_controls=["2-4-1", "2-4-3"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=False,
        estimated_weeks=2,
        depends_on=[1],
        verification_commands=[
            "openssl s_client -connect {domain}:443 -tls1_3 2>&1 | grep 'Protocol'",
            "openssl s_client -connect {domain}:443 2>&1 | grep 'Server public key'",
            "sslyze --tlsv1_3 {domain}",
        ],
        rollback_procedure=(
            "Revert ADC cipher suite list to previous configuration. Remove X25519MLKEM768 "
            "from preferred cipher list. No backend changes required."
        ),
    )

    p3_algos = _filter_algos(relevant_findings, {"RSA", "ECDSA", "Ed25519", "Ed448"})

    phase3 = MigrationPhase(
        phase_number=3,
        name="Keycloak ML-DSA JWT Signing Keys",
        target_component="Keycloak Authentication Server (IRIS API Auth)",
        description=(
            "Replace RSA-based JWT signing keys (RS256) in Keycloak with ML-DSA-65 keys. "
            "All IRIS API authentication tokens will be signed with a quantum-safe algorithm. "
            "Requires Keycloak 24+ and BouncyCastle PQC provider 1.77+. Run old and new keys "
            "in parallel during transition period to avoid invalidating active sessions."
        ),
        actions=[
            "Verify Keycloak version is 24+ (required for PQC key provider support)",
            "Add BouncyCastle PQC provider JAR (bcprov-jdk18on-177.jar) to Keycloak providers directory",
            "Generate ML-DSA-65 key pair in Keycloak realm keystore (PKCS12)",
            (
                "Add ML-DSA key as active signing key in Keycloak realm with priority 200 "
                "(higher than existing RS256 key at default priority 100)"
            ),
            "Keep RS256 key active for verification of existing tokens during 30-day transition window",
            "Test IRIS API authentication with new ML-DSA JWT tokens",
            "Verify all T24 microservices accept ML-DSA-signed JWT",
            (
                "After 30 days, deactivate RS256 signing key "
                "(keep for verification of any long-lived tokens)"
            ),
            "Monitor Keycloak logs for JWT validation failures",
        ],
        algorithms_addressed=p3_algos,
        sama_controls=["4.3.1", "2.1"],
        nca_controls=["2-3-1", "2-3-2", "2-4-1"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=False,
        estimated_weeks=2,
        depends_on=[1],
        verification_commands=[
            (
                "curl -s https://{domain}/auth/realms/{realm}/protocol/openid-connect/certs "
                "| python3 -c \"import json,sys; keys=json.load(sys.stdin)['keys']; "
                "[print(k['alg']) for k in keys]\""
            ),
            "echo 'Verify ML-DSA appears in the key algorithms list above'",
        ],
        rollback_procedure=(
            "Lower ML-DSA key priority below RS256 in Keycloak realm. RS256 key resumes "
            "as active signing key immediately. No service restart required."
        ),
    )

    p4_algos = _filter_algos(relevant_findings, {"ECDH", "ECDHE", "DHE", "DH", "AES-128"})

    phase4 = MigrationPhase(
        phase_number=4,
        name="OFS Connector TLS Upgrade",
        target_component="Temenos Connector Server (tCS) — Inter-service",
        description=(
            "Upgrade the Temenos Connector (OFS) SSL/TLS configuration. Retire SSL v3 and "
            "TLS 1.0. Configure TLS 1.3 minimum with hybrid key exchange. Update IBM MQ channel "
            "cipher specifications if MQ transport is in use. This secures inter-service "
            "communication and OFS message bus traffic. Requires a maintenance window as OFS "
            "connections must be drained before reconfiguration."
        ),
        actions=[
            "Inventory all active OFS connector channels and their current TLS/SSL versions",
            "Identify any legacy T24 modules with hardcoded SSL v3 or TLS 1.0",
            "Schedule maintenance window — drain active OFS connections",
            "Update tCS SSL configuration: set minimum TLS version to 1.3",
            "Configure cipher suite: TLS_AES_256_GCM_SHA384 (AES-256 upgrade from AES-128)",
            "If IBM MQ in use: update channel cipher spec to ANY_TLS13_OR_HIGHER",
            "Update AES-128 symmetric keys in OFS message encryption to AES-256",
            "Test all OFS message flows post-reconfiguration",
            "Verify no legacy SSL v3 connections remain: run sslyze against internal OFS endpoints",
            "Update monitoring to alert on any TLS < 1.3 connection attempts",
        ],
        algorithms_addressed=p4_algos,
        sama_controls=["4.3.2", "4.3.1", "5.1"],
        nca_controls=["2-4-1", "2-4-2"],
        effort="HIGH",
        risk="HIGH",
        downtime_required=True,
        estimated_weeks=3,
        depends_on=[1],
        verification_commands=[
            "openssl s_client -connect {ofs_endpoint}:{port} -ssl3 2>&1 | grep 'ssl handshake failure'",
            "openssl s_client -connect {ofs_endpoint}:{port} -tls1_3 2>&1 | grep 'Protocol'",
            "echo 'SSL v3 should fail, TLS 1.3 should succeed'",
        ],
        rollback_procedure=(
            "Restore previous tCS SSL configuration file from backup. Restart Temenos Connector "
            "Server service. Verify OFS message flows resume. Full rollback requires approximately 30 minutes."
        ),
    )

    p5_algos = _filter_algos(relevant_findings, {"ECDSA", "Ed25519", "Ed448", "P-256", "P-384", "P-521"})

    phase5 = MigrationPhase(
        phase_number=5,
        name="Transaction Signing Migration (TSig™ / Islamic Finance)",
        target_component="Digital Signature Module (TSig™) — Sharia Contracts",
        description=(
            "Migrate Islamic finance transaction signing from ECDSA to ML-DSA-65. Affects all "
            "Murabaha, Musharaka, Ijarah, Sukuk, and Wakala contracts. A hybrid signing approach "
            "is mandatory during transition: both ECDSA and ML-DSA-65 signatures are issued and "
            "stored per transaction, ensuring existing counterparty systems continue to validate "
            "while PQC-capable systems use the quantum-safe signature. Requires Sharia board "
            "review of digital signature format changes before production deployment. This is the "
            "highest-risk phase and must not begin until Phase 4 is complete."
        ),
        actions=[
            (
                "PREREQUISITE: Obtain Sharia board written approval for ML-DSA-65 as an acceptable "
                "digital signature format for Islamic finance contracts under jurisdiction"
            ),
            "Engage TSig vendor (BanKCube) to confirm ML-DSA-65 support roadmap",
            "Deploy hybrid signing: configure TSig to issue ECDSA + ML-DSA-65 dual signatures per transaction",
            "Update transaction schema to store both signature types in record",
            "Verify dual signatures on: Murabaha, Musharaka, Ijarah, Sukuk, Wakala contract types",
            "Coordinate with counterparty banks on ML-DSA signature validation support timeline",
            (
                "Migrate long-lived contract archive: re-sign historic Sukuk and Ijarah contracts "
                "with ML-DSA-65 (critical — these are harvest-now-decrypt-later targets)"
            ),
            "Configure signatory matrix to require ML-DSA-65 for new contracts after sunset date",
            "After all counterparties upgraded: remove ECDSA signature from new contract flows",
            "Update TSig Web Service transport certificate to ML-DSA TLS",
        ],
        algorithms_addressed=p5_algos,
        sama_controls=["4.3.3", "4.3.1", "2.1"],
        nca_controls=["2-4-2", "2-3-1", "2-3-2"],
        effort="HIGH",
        risk="VERY_HIGH",
        downtime_required=True,
        estimated_weeks=8,
        depends_on=[1, 4],
        verification_commands=[
            "echo 'Verification requires TSig vendor integration test suite'",
            (
                "echo 'Manual check: create test Murabaha contract, verify both ECDSA and "
                "ML-DSA-65 signatures present in transaction record'"
            ),
            "echo 'Run counterparty signature validation test with pilot bank'",
        ],
        rollback_procedure=(
            "Disable ML-DSA-65 in TSig signatory matrix config. Revert to ECDSA-only signing. "
            "All contracts signed during hybrid period remain valid — ECDSA signature is still "
            "present. Coordinate with Sharia board if rollback extends beyond pilot period."
        ),
    )

    return [phase1, phase2, phase3, phase4, phase5]
