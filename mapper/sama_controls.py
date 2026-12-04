"""
sama_controls.py — Quantum Vault GCC
Maps cryptographic findings to SAMA Cybersecurity Framework controls.
Source: SAMA Cybersecurity Framework (v1.0)
"""

# ── SAMA CONTROL REFERENCE ────────────────────────────────────────────────────
SAMA_CONTROLS: dict[str, dict] = {
    "4.3.1": {
        "domain":      "4 — Cybersecurity Processes and Technology",
        "subdomain":   "4.3 — Cryptographic Controls",
        "title":       "Cryptographic Key Management",
        "description": "The organization shall establish and maintain a cryptographic key management "
                       "policy covering key generation, distribution, storage, retirement, and destruction. "
                       "All cryptographic algorithms in use must meet industry-accepted standards.",
        "quantum_relevance": "RSA, ECC, and DH key exchange mechanisms are quantum-vulnerable and "
                             "will violate this control once Q-Day is reached.",
    },
    "4.3.2": {
        "domain":      "4 — Cybersecurity Processes and Technology",
        "subdomain":   "4.3 — Cryptographic Controls",
        "title":       "Data Encryption in Transit",
        "description": "Sensitive data transmitted over networks must be encrypted using approved "
                       "cryptographic standards. TLS 1.2 minimum, TLS 1.3 recommended.",
        "quantum_relevance": "TLS sessions using RSA or ECDHE key exchange are subject to "
                             "harvest-now-decrypt-later attacks. Post-quantum TLS key exchange required.",
    },
    "4.3.3": {
        "domain":      "4 — Cybersecurity Processes and Technology",
        "subdomain":   "4.3 — Cryptographic Controls",
        "title":       "Data Encryption at Rest",
        "description": "Sensitive data stored in databases, files, and backups must be encrypted "
                       "with approved algorithms. AES-256 minimum.",
        "quantum_relevance": "AES-128 weakened by Grover's algorithm. AES-256 required minimum.",
    },
    "4.3.5": {
        "domain":      "4 — Cybersecurity Processes and Technology",
        "subdomain":   "4.3 — Cryptographic Controls",
        "title":       "Certificate and PKI Management",
        "description": "Digital certificates must use approved algorithms with adequate key lengths. "
                       "Certificate lifecycle management must be maintained. Weak or expired "
                       "certificates are prohibited.",
        "quantum_relevance": "All RSA and ECDSA-signed certificates are quantum-vulnerable. "
                             "Certificates signed with ML-DSA required for long-term security.",
    },
    "2.1": {
        "domain":      "2 — Cybersecurity Leadership and Governance",
        "subdomain":   "2.1 — Cybersecurity Strategy",
        "title":       "Cybersecurity Risk Management",
        "description": "The organization shall identify, assess, and treat cybersecurity risks, "
                       "including emerging threats such as quantum computing.",
        "quantum_relevance": "Quantum threat must be included in organizational risk register. "
                             "SAMA expects evidence of quantum risk assessment.",
    },
    "2.3": {
        "domain":      "2 — Cybersecurity Leadership and Governance",
        "subdomain":   "2.3 — Third-Party Cybersecurity",
        "title":       "Third-Party Cryptographic Requirements",
        "description": "All third-party vendors and service providers must meet the organization's "
                       "cryptographic standards. Vendor cryptographic posture must be assessed.",
        "quantum_relevance": "Third-party systems using quantum-vulnerable encryption extend the "
                             "organization's quantum risk surface.",
    },
    "5.1": {
        "domain":      "5 — Cybersecurity Resilience",
        "subdomain":   "5.1 — Cybersecurity Monitoring",
        "title":       "Cryptographic Asset Monitoring",
        "description": "The organization shall maintain an inventory of all cryptographic assets "
                       "and monitor for changes to cryptographic configurations.",
        "quantum_relevance": "Continuous monitoring of quantum-vulnerable assets is required to "
                             "track migration progress and detect regression.",
    },
}


def get_control(control_id: str) -> dict:
    """
    Returns the full SAMA control definition for a given control ID.

    Args:
        control_id: SAMA control identifier (e.g. "4.3.1")

    Returns:
        Control definition dict, or empty dict if not found
    """
    return SAMA_CONTROLS.get(control_id, {})


def get_controls_for_finding(finding_type: str) -> list[str]:
    """
    Returns relevant SAMA control IDs for a given finding type.

    Args:
        finding_type: Category of finding (e.g. "key_exchange", "certificate", "tls_version")

    Returns:
        List of applicable SAMA control IDs
    """
    mapping = {
        "key_exchange":  ["4.3.1", "4.3.2"],
        "certificate":   ["4.3.5", "4.3.1"],
        "tls_version":   ["4.3.2"],
        "cipher_suite":  ["4.3.1", "4.3.2"],
        "symmetric":     ["4.3.3"],
        "signature":     ["4.3.5", "4.3.2"],
        "expired_cert":  ["4.3.5"],
        "risk_general":  ["2.1"],
        "third_party":   ["2.3"],
        "monitoring":    ["5.1"],
    }
    return mapping.get(finding_type, ["4.3.1"])


def format_violation_text(control_id: str) -> str:
    """
    Returns a formatted violation description for a PDF report.

    Args:
        control_id: SAMA control identifier

    Returns:
        Human-readable violation text
    """
    ctrl = get_control(control_id)
    if not ctrl:
        return f"Potential violation of SAMA Control {control_id}"
    return (
        f"Violates SAMA {ctrl['subdomain']} — Control {control_id}: {ctrl['title']}. "
        f"{ctrl['quantum_relevance']}"
    )
