from __future__ import annotations
"""Static iMAL (Azentio) migration phase definitions — pure data, no logic."""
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


def get_imal_phases(relevant_findings: List[str]) -> List[MigrationPhase]:
    """Return all five iMAL migration phases with algorithms filtered to those found in scan."""
    all_vulnerable = [
        a for a in relevant_findings
        if any(
            a.upper() == p.upper() or a.upper().startswith(p.upper() + "-")
            for p in _QUANTUM_VULNERABLE_PREFIXES
        )
    ]

    phase1 = MigrationPhase(
        phase_number=1,
        name="JDK 25+ Upgrade (App Server Agnostic)",
        target_component="Java EE Application Server (JBoss / WebLogic / Tomcat)",
        description=(
            "Upgrade the Java runtime to JDK 25+ on all iMAL application nodes. iMAL deploys "
            "on any Java EE container — the specific app server (JBoss, Oracle WebLogic, Apache "
            "Tomcat) was chosen at implementation time and varies by bank. JDK 25 unlocks native "
            "ML-KEM and ML-DSA via JSSE/JCA regardless of which app server is in use. Identify "
            "the deployed app server first — key storage format and TLS configuration instructions "
            "in subsequent phases depend on this. PKCS12 keystores are compatible with all major "
            "Java EE containers and support PQC key types without format changes after JDK 25 upgrade."
        ),
        actions=[
            (
                "Identify the Java EE application server used in this iMAL deployment "
                "(JBoss/WildFly, Oracle WebLogic, Apache Tomcat, or other) — "
                "check server startup logs or HTTP Server header"
            ),
            (
                "Inventory all iMAL application nodes and their current JDK versions: "
                "java -version on each node"
            ),
            (
                "Check iMAL version: R14+ recommended before JDK 25 upgrade — "
                "older versions may require Azentio patch"
            ),
            (
                "Test iMAL application on JDK 25 in non-production environment "
                "matching the production app server type"
            ),
            "Schedule maintenance window — iMAL requires full application server restart for JDK upgrade",
            "Upgrade JDK to 25+ on all iMAL application server nodes",
            (
                "Verify ML-KEM key generation: keytool -genkeypair -alias test-mlkem "
                "-keyalg ML-KEM -keysize 768 -keystore test.p12 -storetype PKCS12"
            ),
            (
                "Verify ML-DSA key generation: keytool -genkeypair -alias test-mldsa "
                "-keyalg ML-DSA -keysize 65 -keystore test.p12 -storetype PKCS12"
            ),
            "Run iMAL smoke test: login, create test customer, run basic Murabaha transaction",
            "Document which app server is deployed — this determines Phase 2 certificate store instructions",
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
                "keytool -genkeypair -alias test-mlkem -keyalg ML-KEM "
                "-keysize 768 -keystore /tmp/test.p12 -storetype PKCS12 "
                "-storepass testpass -noprompt"
            ),
            "echo 'ML-KEM key generation: success'",
        ],
        rollback_procedure=(
            "Revert JDK symlink to previous version. Restart the iMAL application server. "
            "iMAL does not require database changes for JDK rollback."
        ),
    )

    p2_algos = _filter_algos(
        relevant_findings,
        {"RSA", "ECDSA", "ECDH", "ECDHE", "P-256", "P-384", "P-521", "X25519"},
    )

    phase2 = MigrationPhase(
        phase_number=2,
        name="Hybrid TLS 1.3 + API Auth Key Migration",
        target_component="Load Balancer / App Server SSL + OAuth2 / WS-Security Auth Layer",
        description=(
            "Two-part phase. First: configure hybrid TLS 1.3 (X25519MLKEM768) at the load "
            "balancer and app server SSL layer. Second: migrate API authentication tokens to "
            "quantum-safe signing keys. iMAL modern deployments (R13+) support OAuth2 with JWT; "
            "older deployments use WS-Security SAML tokens. Both use RSA or ECDSA for token "
            "signing — quantum-vulnerable. Note: the certificate store location depends on app "
            "server — JBoss uses PKCS12/JKS, WebLogic uses Oracle Wallet, Tomcat uses JKS. "
            "Instructions below cover the PKCS12/JKS path (most common for iMAL); adapt for "
            "Oracle Wallet if WebLogic is detected (see FLEXCUBE Phase 2 playbook for "
            "Oracle Wallet procedure)."
        ),
        actions=[
            "--- PART A: TLS EDGE ---",
            (
                "Generate new ML-DSA-65 TLS certificate using JDK 25 keytool "
                "for the iMAL app server"
            ),
            (
                "Import PQC certificate into app server keystore "
                "(PKCS12 for JBoss/Tomcat; Oracle Wallet for WebLogic)"
            ),
            (
                "Configure load balancer cipher preference: X25519MLKEM768 first, "
                "X25519 as fallback for legacy clients"
            ),
            "Enable TLS 1.3 minimum on all iMAL-facing listeners",
            "Disable TLS 1.0 and TLS 1.1",
            "Test with openssl s_client: verify TLS 1.3 negotiation",
            "--- PART B: API AUTH ---",
            (
                "Identify iMAL authentication mechanism: check if deployment uses "
                "OAuth2/JWT (R13+ deployments) or WS-Security SAML (older deployments)"
            ),
            (
                "FOR OAuth2/JWT: generate ML-DSA-65 signing key, configure as active "
                "token signing key in the OAuth2 server, maintain RSA key for 30-day transition"
            ),
            (
                "FOR WS-Security SAML: update SAML token signing certificate to ML-DSA-65; "
                "update WS-Security policy files in iMAL service endpoints to accept ML-DSA signatures"
            ),
            "Test iMAL login flow and API calls with new token signing key",
            "Verify iMAL mobile banking (iMobile) continues to authenticate",
        ],
        algorithms_addressed=p2_algos,
        sama_controls=["4.3.2", "4.3.5", "2.1"],
        nca_controls=["2-4-1", "2-4-3", "2-3-1"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=False,
        estimated_weeks=3,
        depends_on=[1],
        verification_commands=[
            "openssl s_client -connect {domain}:443 -tls1_3 2>&1 | grep Protocol",
            "openssl s_client -connect {domain}:443 2>&1 | grep 'Server public key'",
            "sslyze --tlsv1_3 {domain}",
            "echo 'Verify TLS 1.3 in protocol output above'",
        ],
        rollback_procedure=(
            "Revert app server SSL configuration to previous certificate. "
            "For OAuth2: lower ML-DSA key priority below RSA key. "
            "For WS-Security: restore previous WS-Security policy files from backup. "
            "No database changes required."
        ),
    )

    p3_algos = _filter_algos(
        relevant_findings,
        {"RSA", "ECDSA", "Ed25519", "Ed448", "P-256", "P-384", "P-521"},
    )

    phase3 = MigrationPhase(
        phase_number=3,
        name="WS-Security XML Signature Algorithm Upgrade",
        target_component="Apache Santuario / iMAL SOAP Inter-Service Layer",
        description=(
            "Migrate iMAL's WS-Security XML Digital Signatures from RSA-SHA256 or ECDSA to "
            "ML-DSA-65. iMAL uses SOAP web services secured with WS-Security, which embeds XML "
            "Digital Signatures (XMLDSig via Apache Santuario) inside SOAP message bodies. Unlike "
            "JWT key rotation — which is a single config change — XMLDSig migration requires "
            "updating algorithm identifiers in WS-Security policy files for every service endpoint, "
            "upgrading Apache Santuario to a PQC-capable version, and testing every inter-service "
            "SOAP flow. This is the most technically complex phase in the iMAL playbook. Apache "
            "Santuario PQC support is currently in active development (check latest Apache release "
            "for GA status before executing this phase). A hybrid signing approach is mandatory "
            "during the transition: both RSA-SHA256 and ML-DSA-65 signatures issued per SOAP message."
        ),
        actions=[
            (
                "PREREQUISITE: Verify Apache Santuario (Java XML Security) version in iMAL "
                "deployment supports ML-DSA-65 — check https://santuario.apache.org for current "
                "PQC release status"
            ),
            (
                "If Santuario PQC not GA: engage Azentio support to obtain a patched iMAL build "
                "with PQC-capable Santuario version (this may gate this phase by 6-12 months)"
            ),
            "Inventory all iMAL SOAP service endpoints and their WS-Security policy files",
            (
                "Update WS-Security policy files to add ML-DSA-65 as accepted signature "
                "algorithm alongside RSA-SHA256"
            ),
            "Configure Apache Santuario to use ML-DSA-65 for outbound SOAP message signing",
            "Test all iMAL inter-service SOAP flows with dual signatures",
            "Verify: Murabaha contract creation flow end-to-end",
            "Verify: Ijara contract creation flow end-to-end",
            "Verify: Profit calculation engine SOAP calls",
            (
                "After 60-day parallel period: remove RSA-SHA256 from WS-Security policy files"
            ),
            (
                "Update SOAP message signature verification on all consumer services "
                "to require ML-DSA-65"
            ),
        ],
        algorithms_addressed=p3_algos,
        sama_controls=["4.3.2", "4.3.1", "5.1"],
        nca_controls=["2-4-1", "2-4-2"],
        effort="VERY_HIGH",
        risk="HIGH",
        downtime_required=True,
        estimated_weeks=6,
        depends_on=[1],
        verification_commands=[
            "echo 'Manual: capture a SOAP request/response between iMAL services using a proxy'",
            "echo 'Inspect WS-Security header in captured SOAP envelope'",
            (
                "echo 'Verify SignatureMethod Algorithm= shows ML-DSA-65 URI "
                "instead of RSA-SHA256 or ECDSA-SHA256'"
            ),
        ],
        rollback_procedure=(
            "Restore previous WS-Security policy files from backup. Restart iMAL application "
            "server. All SOAP services revert to RSA-SHA256 signing. Allow 45 minutes for "
            "full rollback and service validation."
        ),
    )

    p4_algos = _filter_algos(relevant_findings, {"AES-128"})

    phase4 = MigrationPhase(
        phase_number=4,
        name="Database Encryption Upgrade to AES-256",
        target_component="Oracle DB TDE or SAP ASE Encryption (iMAL Backend Database)",
        description=(
            "Upgrade iMAL database encryption from AES-128 to AES-256. iMAL supports two "
            "database backends: Oracle Database and SAP ASE (Sybase). Both support AES-256 TDE "
            "but via different mechanisms. AES-256 provides 128-bit post-quantum security against "
            "Grover's algorithm — the maximum available for symmetric encryption. The correct "
            "procedure depends on which database is deployed. Instructions for both are included "
            "below; execute only the one applicable to this deployment."
        ),
        actions=[
            (
                "IDENTIFY DATABASE: check iMAL configuration files for database connection string "
                "— Oracle uses jdbc:oracle:thin, SAP ASE uses jdbc:sybase:Tds"
            ),
            "--- FOR ORACLE DATABASE ---",
            "Check current TDE status: SELECT * FROM v$encryption_wallet;",
            "Verify Oracle DB version supports AES-256 TDE (12.2+)",
            (
                "Rotate TDE master encryption key to AES-256: "
                "ADMINISTER KEY MANAGEMENT SET KEY USING TAG 'PQC-migration' "
                "FORCE KEYSTORE IDENTIFIED BY <wallet_password>"
            ),
            (
                "Re-encrypt iMAL tablespaces to AES-256: "
                "ALTER TABLESPACE imal_data ENCRYPTION ONLINE USING 'AES256' ENCRYPT;"
            ),
            "Update SQLNET.ORA: SQLNET.ENCRYPTION_TYPES_SERVER=(AES256)",
            "--- FOR SAP ASE (Sybase) ---",
            "Check current encryption: sp_encryption 'status'",
            "Verify SAP ASE version supports AES-256 (ASE 16.0 SP03+)",
            "Enable AES-256 encryption: sp_encryption 'default', 'AES256'",
            "Re-encrypt iMAL databases with new key size",
            "Verify encryption: sp_encryption 'status' shows AES256",
            "--- BOTH DATABASES ---",
            "Test full iMAL transaction flow post-database change",
            "Verify Murabaha and Ijara transactions commit correctly",
            "Schedule annual key rotation policy",
        ],
        algorithms_addressed=p4_algos,
        sama_controls=["4.3.3", "4.3.1"],
        nca_controls=["2-4-1", "2-4-2"],
        effort="MEDIUM",
        risk="MEDIUM",
        downtime_required=True,
        estimated_weeks=2,
        depends_on=[1],
        verification_commands=[
            "echo 'FOR ORACLE: sqlplus / as sysdba'",
            (
                "echo 'SELECT tablespace_name, encrypted FROM dba_tablespaces "
                "WHERE encrypted=YES;'"
            ),
            "echo 'FOR SAP ASE: sp_encryption status'",
            "echo 'Verify AES256 appears in output'",
        ],
        rollback_procedure=(
            "FOR ORACLE: TDE tablespace re-encryption is NOT easily reversible — plan this phase "
            "carefully with a full database backup before execution. "
            "FOR SAP ASE: revert sp_encryption default to previous setting; existing encrypted "
            "data remains accessible. Both: allow 30-60 minutes for rollback."
        ),
    )

    p5_algos = _filter_algos(
        relevant_findings,
        {"ECDSA", "RSA", "Ed25519", "Ed448", "P-256", "P-384", "P-521"},
    )

    phase5 = MigrationPhase(
        phase_number=5,
        name="Islamic Contract Signing Migration + AAOIFI Re-certification Pathway",
        target_component="iMAL Core Transaction Signing — Islamic Finance Contracts (Vendor-Gated)",
        description=(
            "Migrate iMAL's core Islamic finance transaction signing from RSA/ECDSA to ML-DSA-65. "
            "Unlike T24 (external TSig™ plugin) or FLEXCUBE (Oracle-patched module), iMAL's "
            "transaction signing is embedded in the iMAL core application built by Azentio "
            "(formerly Path Solutions). This migration is VENDOR-GATED: the bank cannot perform "
            "it unilaterally. It requires: (1) Azentio to release an iMAL version with ML-DSA-65 "
            "signing support, (2) potential AAOIFI re-certification since iMAL holds the world's "
            "only AAOIFI certificate for an Islamic core banking platform — changes to signing "
            "mechanisms may require Azentio to seek re-certification from AAOIFI before Islamic "
            "finance contracts signed with the new algorithm are considered Sharia-compliant. "
            "Long-lived contracts (Sukuk, Ijara, Musharaka) signed under RSA/ECDSA today are "
            "harvest-now-decrypt-later targets. This phase cannot begin until Azentio publishes "
            "an iMAL PQC signing roadmap. Initiate vendor engagement immediately — lead time is "
            "12-24 months."
        ),
        actions=[
            (
                "IMMEDIATE ACTION: Open a formal support case with Azentio requesting iMAL PQC "
                "signing roadmap and ML-DSA-65 support timeline — do not wait for other phases "
                "to complete"
            ),
            (
                "Request Azentio provide confirmation of planned AAOIFI re-certification scope "
                "for PQC signature algorithm changes"
            ),
            (
                "Share NIST FIPS 204 (ML-DSA) documentation with Azentio if not already in "
                "their roadmap"
            ),
            (
                "Obtain Sharia board written approval for ML-DSA-65 as an acceptable digital "
                "signature format under jurisdiction — this runs in parallel with Azentio engagement"
            ),
            (
                "WHEN Azentio releases PQC-capable iMAL version: deploy to non-production and "
                "test Islamic finance product flows"
            ),
            (
                "Implement hybrid signing in PQC iMAL release: both ECDSA and ML-DSA-65 "
                "signatures per transaction"
            ),
            (
                "Test dual-signature contracts: Murabaha, Ijara, Musharaka, Sukuk, "
                "Wakala, Istisna"
            ),
            (
                "Coordinate long-lived contract archive migration: re-sign existing Sukuk and "
                "Ijara contracts with ML-DSA-65"
            ),
            "After AAOIFI re-certification confirmed: deprecate ECDSA from new contract signing",
            (
                "Update iMAL audit trail to record which algorithm was used per contract signature"
            ),
        ],
        algorithms_addressed=p5_algos,
        sama_controls=["4.3.3", "4.3.1", "2.1"],
        nca_controls=["2-4-2", "2-3-1", "2-3-2"],
        effort="VERY_HIGH",
        risk="VERY_HIGH",
        downtime_required=True,
        estimated_weeks=16,
        depends_on=[1, 3],
        verification_commands=[
            "echo 'Verification requires Azentio-provided iMAL PQC test suite'",
            (
                "echo 'Manual: create test Murabaha contract, inspect database record for "
                "both ECDSA and ML-DSA-65 signature fields'"
            ),
            "echo 'Verify AAOIFI re-certification letter received before production go-live'",
        ],
        rollback_procedure=(
            "Disable ML-DSA-65 signing in iMAL PQC release configuration. Revert to "
            "ECDSA-only contract signing. All contracts signed during hybrid period remain valid "
            "— ECDSA signature is preserved. Coordinate with Azentio support and Sharia board "
            "before any rollback in production. Allow 3-5 business days for full "
            "vendor-coordinated rollback."
        ),
    )

    return [phase1, phase2, phase3, phase4, phase5]
