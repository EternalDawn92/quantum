"""
mapper/nca_controls.py — Quantum Vault GCC
Maps cryptographic findings to NCA Essential Cybersecurity Controls (ECC-1:2018).
Source: National Cybersecurity Authority — ECC-1:2018 (Saudi Arabia)
"""

# ── NCA CONTROL REFERENCE ──────────────────────────────────────────────────────
NCA_CONTROLS: dict[str, dict] = {
    "2-4-1": {
        "domain":      "2 — Cybersecurity Defence",
        "subdomain":   "2.4 — Cryptography and Key Management",
        "title":       "Cryptographic Standards",
        "description": "The organization shall use approved cryptographic standards for protecting "
                       "confidentiality, integrity, and authenticity of information. Cryptographic "
                       "algorithms must be compliant with recognized international standards (NIST, "
                       "ISO/IEC) and must meet minimum key length requirements appropriate to the "
                       "sensitivity of the information being protected.",
        "quantum_relevance": "RSA, ECC, and DH algorithms are rendered insecure by Shor's algorithm "
                             "on a sufficiently powerful quantum computer. Continued use violates the "
                             "requirement for approved cryptographic standards under NCA ECC-1:2018. "
                             "Migration to NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) required.",
    },
    "2-4-2": {
        "domain":      "2 — Cybersecurity Defence",
        "subdomain":   "2.4 — Cryptography and Key Management",
        "title":       "Key Management",
        "description": "The organization shall establish and implement a key management lifecycle "
                       "covering key generation, distribution, storage, usage, revocation, and "
                       "destruction. Cryptographic keys must be protected throughout their lifecycle "
                       "and key management practices must be documented and enforced.",
        "quantum_relevance": "Asymmetric key pairs (RSA, ECDSA, ECDH) used in key exchange and "
                             "digital signatures are vulnerable to quantum attacks. Key management "
                             "policy must be updated to include post-quantum key types (ML-KEM, "
                             "ML-DSA) and their respective lifecycle management requirements.",
    },
    "2-4-3": {
        "domain":      "2 — Cybersecurity Defence",
        "subdomain":   "2.4 — Cryptography and Key Management",
        "title":       "Certificate Management",
        "description": "The organization shall manage digital certificates throughout their "
                       "lifecycle including issuance, renewal, revocation, and expiry monitoring. "
                       "All certificates must use approved algorithms with adequate key lengths. "
                       "Expired or weak certificates must not be used in production systems.",
        "quantum_relevance": "Digital certificates relying on RSA or ECDSA signing algorithms are "
                             "quantum-vulnerable. All certificates in the chain must be re-issued "
                             "with ML-DSA (CRYSTALS-Dilithium) or SLH-DSA (SPHINCS+) signatures "
                             "to achieve long-term compliance with this control.",
    },
    "2-3-1": {
        "domain":      "2 — Cybersecurity Defence",
        "subdomain":   "2.3 — Identity and Access Management",
        "title":       "Identity Management",
        "description": "The organization shall manage digital identities of users, devices, and "
                       "services. Identity verification must rely on cryptographically secure "
                       "mechanisms. PKI-based identity systems must use approved algorithms to "
                       "ensure non-repudiation and authenticity.",
        "quantum_relevance": "PKI-backed identities using RSA or ECDSA certificates are "
                             "susceptible to quantum forgery attacks. Quantum adversaries could "
                             "impersonate entities by breaking the underlying signature scheme. "
                             "Post-quantum certificates (ML-DSA) are required to maintain "
                             "identity assurance guarantees.",
    },
    "2-3-2": {
        "domain":      "2 — Cybersecurity Defence",
        "subdomain":   "2.3 — Identity and Access Management",
        "title":       "Access Control for Privileged Accounts",
        "description": "The organization shall apply strict access controls to privileged accounts "
                       "and system administrators. Authentication for privileged access must use "
                       "cryptographically strong mechanisms resistant to known attack techniques.",
        "quantum_relevance": "Privileged access tokens, certificates, and session keys protected by "
                             "quantum-vulnerable algorithms (RSA, ECDH) are at elevated risk of "
                             "harvest-now-decrypt-later attacks. Post-quantum authentication "
                             "mechanisms are required to safeguard privileged access channels.",
    },
}


def get_control(control_id: str) -> dict:
    """
    Returns the full NCA control definition for a given control ID.

    Args:
        control_id: NCA control identifier (e.g. "2-4-1")

    Returns:
        Control definition dict, or empty dict if not found.
    """
    return NCA_CONTROLS.get(control_id, {})


def get_controls_for_finding(finding_type: str) -> list[str]:
    """
    Returns relevant NCA control IDs for a given finding type.

    Args:
        finding_type: Category of finding (e.g. "key_exchange", "certificate", "tls_version")

    Returns:
        List of applicable NCA control IDs.
    """
    mapping: dict[str, list[str]] = {
        "key_exchange":  ["2-4-1", "2-4-2"],
        "certificate":   ["2-4-3", "2-4-1", "2-3-1"],
        "tls_version":   ["2-4-1"],
        "cipher_suite":  ["2-4-1", "2-4-2"],
        "symmetric":     ["2-4-1"],
        "signature":     ["2-4-3", "2-3-1"],
        "expired_cert":  ["2-4-3", "2-3-1"],
        "privileged":    ["2-3-2"],
        "identity":      ["2-3-1"],
    }
    return mapping.get(finding_type, ["2-4-1"])


def format_violation_text(control_id: str) -> str:
    """
    Returns a formatted violation description for a PDF report.

    Args:
        control_id: NCA control identifier (e.g. "2-4-1")

    Returns:
        Human-readable violation text string.
    """
    ctrl = get_control(control_id)
    if not ctrl:
        return f"Potential violation of NCA ECC-1:2018 Control {control_id}"
    return (
        f"Violates NCA {ctrl['subdomain']} — Control {control_id}: {ctrl['title']}. "
        f"{ctrl['quantum_relevance']}"
    )
