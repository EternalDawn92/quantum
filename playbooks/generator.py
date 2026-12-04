from __future__ import annotations
"""Public-facing orchestrator for migration playbook generation."""
import logging
from datetime import datetime, timezone
from typing import Any, List, Optional

from playbooks.base import MigrationPhase, PlaybookOutput
from playbooks.stack_detector import StackDetectionResult, StackDetectorInput, detect_stack
from playbooks.t24.playbook import T24PlaybookGenerator
from playbooks.flexcube.playbook import FLEXCUBEPlaybookGenerator
from playbooks.imal.playbook import iMALPlaybookGenerator

logger = logging.getLogger(__name__)


def generate_playbook(
    domain: str,
    findings: List[Any],
    scan_metadata: dict = None,
) -> PlaybookOutput:
    """Detect the banking stack from scan metadata and route to the correct playbook generator."""
    scan_metadata = scan_metadata or {}
    parsed_certs = scan_metadata.get("parsed_certificates", []) or []
    first_cert = parsed_certs[0] if parsed_certs else {}

    detector_input = StackDetectorInput(
        domain=domain,
        tls_cert_cn=first_cert.get("subject_cn", "") or first_cert.get("common_name", "") or "",
        tls_cert_issuer_org=(
            first_cert.get("issuer_org", "") or first_cert.get("issuer_organization", "") or ""
        ),
        tls_cert_issuer_cn=(
            first_cert.get("issuer_cn", "") or first_cert.get("issuer_common_name", "") or ""
        ),
        server_headers=scan_metadata.get("server_headers", {}) or {},
        detected_urls=scan_metadata.get("detected_urls", []) or [],
        findings=findings,
    )

    detection = detect_stack(detector_input)

    if detection.detected_stack == "T24":
        generator = T24PlaybookGenerator(findings)
        return generator.generate(domain, detection)
    elif detection.detected_stack == "FLEXCUBE":
        generator = FLEXCUBEPlaybookGenerator(findings)
        return generator.generate(domain, detection)
    elif detection.detected_stack == "iMAL":
        generator = iMALPlaybookGenerator(findings)
        return generator.generate(domain, detection)
    else:
        return _generate_unknown_playbook(domain, findings, detection)


def _generate_unknown_playbook(
    domain: str,
    findings: List[Any],
    detection: StackDetectionResult,
) -> PlaybookOutput:
    """Return a generic assessment playbook when the banking stack cannot be identified."""
    algorithms: List[str] = []
    sama_set: set = set()
    nca_set: set = set()

    for f in findings:
        alg = getattr(f, "algorithm", None) or getattr(f, "algorithm_name", None)
        if alg:
            algorithms.append(str(alg))
        sama_set.update(getattr(f, "sama_controls", None) or [])
        nca_set.update(getattr(f, "nca_controls", None) or [])

    findings_addressed: List[str] = []
    for f in findings:
        fid = getattr(f, "id", None)
        if fid:
            findings_addressed.append(str(fid))
        else:
            alg = getattr(f, "algorithm", None) or getattr(f, "algorithm_name", None)
            if alg:
                findings_addressed.append(str(alg))

    sama_list = sorted(sama_set) if sama_set else ["4.3.1"]
    nca_list = sorted(nca_set) if nca_set else ["2-4-1"]

    phase = MigrationPhase(
        phase_number=1,
        name="Cryptographic Inventory and PQC Readiness Assessment",
        target_component="All Systems",
        description=(
            "Banking stack could not be automatically identified. A manual cryptographic "
            "inventory is required to map findings to specific system components before "
            "migration phases can be defined. Contact Quantum Vault GCC for a custom "
            "migration assessment."
        ),
        actions=[
            "Engage Quantum Vault GCC for a custom migration assessment",
            "Inventory all systems handling cryptographic operations",
            "Map each cryptographic algorithm to the system component that uses it",
            "Prioritise quantum-vulnerable algorithms in active use",
            "Define migration phases based on system topology",
        ],
        algorithms_addressed=algorithms,
        sama_controls=sama_list,
        nca_controls=nca_list,
        effort="MEDIUM",
        risk="LOW",
        downtime_required=False,
        estimated_weeks=4,
        depends_on=[],
        verification_commands=[
            "echo 'Verification performed by Quantum Vault GCC assessment team'",
        ],
        rollback_procedure="No system changes made in this phase — no rollback required.",
    )

    return PlaybookOutput(
        bank_domain=domain,
        detected_stack="UNKNOWN",
        stack_confidence=detection.confidence,
        phases=[phase],
        findings_addressed=findings_addressed,
        sama_controls_remediated=sama_list,
        nca_controls_remediated=nca_list,
        total_estimated_weeks=4,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )
