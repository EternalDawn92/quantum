from __future__ import annotations
"""Standalone test for the playbooks module.

Run with: python -m playbooks.test_playbook
Both T24 and FLEXCUBE tests must pass.
"""
from collections import namedtuple

from playbooks.generator import generate_playbook

MockFinding = namedtuple("MockFinding", ["id", "algorithm", "sama_controls", "nca_controls"])


def test_t24_detection() -> None:
    """T24 stack detection and playbook generation."""
    findings = [
        MockFinding(id="CERT-001", algorithm="RSA-2048",    sama_controls=["4.3.1", "4.3.5"], nca_controls=["2-4-1"]),
        MockFinding(id="KEX-001",  algorithm="ECDHE",       sama_controls=["4.3.1", "4.3.2"], nca_controls=["2-4-1"]),
        MockFinding(id="KEX-002",  algorithm="X25519",      sama_controls=["4.3.1"],           nca_controls=["2-4-1"]),
        MockFinding(id="CS-001",   algorithm="AES-128-GCM", sama_controls=["4.3.3"],           nca_controls=["2-4-2"]),
    ]

    scan_metadata = {
        "server_headers": {"Server": "JBoss"},
        "parsed_certificates": [{"subject_cn": "t24.bank-a.example"}],
        "detected_urls": [],
    }

    playbook = generate_playbook("bank-a.example", findings, scan_metadata)

    print("=== T24 Test ===")
    print(f"Stack detected:       {playbook.detected_stack}")
    print(f"Stack confidence:     {playbook.stack_confidence}")
    print(f"Number of phases:     {len(playbook.phases)}")
    print(f"Total weeks (crit):   {playbook.total_estimated_weeks}")
    print(f"SAMA controls:        {', '.join(playbook.sama_controls_remediated)}")
    print(f"NCA controls:         {', '.join(playbook.nca_controls_remediated)}")
    print()

    for phase in playbook.phases_in_order():
        print(
            f"  Phase {phase.phase_number}: {phase.name}\n"
            f"    Effort: {phase.effort}  Risk: {phase.risk}  "
            f"Downtime: {phase.downtime_required}  Weeks: {phase.estimated_weeks}"
        )
    print()

    assert playbook.detected_stack == "T24", f"Expected T24, got {playbook.detected_stack}"
    assert playbook.stack_confidence == "HIGH", f"Expected HIGH, got {playbook.stack_confidence}"
    print("T24 test: PASSED")


def test_flexcube_detection() -> None:
    """FLEXCUBE stack detection and playbook generation."""
    findings = [
        MockFinding(id="CERT-001", algorithm="RSA-2048",    sama_controls=["4.3.1", "4.3.5"], nca_controls=["2-4-1"]),
        MockFinding(id="KEX-001",  algorithm="ECDHE",       sama_controls=["4.3.1", "4.3.2"], nca_controls=["2-4-1"]),
        MockFinding(id="CS-001",   algorithm="AES-128-GCM", sama_controls=["4.3.3"],           nca_controls=["2-4-2"]),
    ]

    scan_metadata = {
        "server_headers": {
            "Server": "WebLogic Server 14.1",
            "X-Oracle-DMS-ECID": "abc123",
        },
        "parsed_certificates": [{"subject_cn": "fcubs.bank-b.example"}],
        "detected_urls": [],
    }

    playbook = generate_playbook("bank-b.example", findings, scan_metadata)

    print("=== FLEXCUBE Test ===")
    print(f"Stack detected:       {playbook.detected_stack}")
    print(f"Stack confidence:     {playbook.stack_confidence}")
    print(f"Number of phases:     {len(playbook.phases)}")
    print(f"Total weeks (crit):   {playbook.total_estimated_weeks}")
    print(f"SAMA controls:        {', '.join(playbook.sama_controls_remediated)}")
    print(f"NCA controls:         {', '.join(playbook.nca_controls_remediated)}")
    print()

    phase_numbers = {p.phase_number for p in playbook.phases}
    for phase in playbook.phases_in_order():
        print(
            f"  Phase {phase.phase_number}: {phase.name}\n"
            f"    Effort: {phase.effort}  Risk: {phase.risk}  "
            f"Downtime: {phase.downtime_required}  Weeks: {phase.estimated_weeks}"
        )
    print()

    assert playbook.detected_stack == "FLEXCUBE", f"Expected FLEXCUBE, got {playbook.detected_stack}"
    assert playbook.stack_confidence == "HIGH", f"Expected HIGH, got {playbook.stack_confidence}"
    assert 1 in phase_numbers, "Phase 1 must always be included"
    assert 5 not in phase_numbers, "Phase 5 must be excluded (no ECDSA in findings)"
    assert 2 in phase_numbers, "Phase 2 must be included (RSA finding present)"
    assert 3 in phase_numbers, "Phase 3 must be included (ECDHE finding present)"
    assert 4 in phase_numbers, "Phase 4 must be included (AES-128-GCM finding present)"
    assert len(playbook.phases) == 4, f"Expected 4 phases, got {len(playbook.phases)}"
    assert playbook.total_estimated_weeks == 8, (
        f"Expected 8 weeks critical path, got {playbook.total_estimated_weeks}"
    )
    print("FLEXCUBE test: PASSED")


def test_imal_detection() -> None:
    """iMAL stack detection and playbook generation."""
    findings = [
        MockFinding(id="CERT-001", algorithm="RSA-2048",    sama_controls=["4.3.1", "4.3.5"], nca_controls=["2-4-1"]),
        MockFinding(id="KEX-001",  algorithm="ECDHE",       sama_controls=["4.3.1", "4.3.2"], nca_controls=["2-4-1"]),
        MockFinding(id="CS-001",   algorithm="AES-128-GCM", sama_controls=["4.3.3"],           nca_controls=["2-4-2"]),
    ]

    scan_metadata = {
        "server_headers": {"Server": "Apache Tomcat/9.0.85"},
        "parsed_certificates": [{"subject_cn": "imal.bank-c.example"}],
        "detected_urls": ["/iMAL/login", "/iMAL/api/v1/customers"],
    }

    playbook = generate_playbook("bank-c.example", findings, scan_metadata)

    print("=== iMAL Test ===")
    print(f"Stack detected:       {playbook.detected_stack}")
    print(f"Stack confidence:     {playbook.stack_confidence}")
    print(f"Number of phases:     {len(playbook.phases)}")
    print(f"Total weeks (crit):   {playbook.total_estimated_weeks}")
    print(f"SAMA controls:        {', '.join(playbook.sama_controls_remediated)}")
    print(f"NCA controls:         {', '.join(playbook.nca_controls_remediated)}")
    print()

    phase_numbers = {p.phase_number for p in playbook.phases}
    for phase in playbook.phases_in_order():
        print(
            f"  Phase {phase.phase_number}: {phase.name}\n"
            f"    Effort: {phase.effort}  Risk: {phase.risk}  "
            f"Downtime: {phase.downtime_required}  Weeks: {phase.estimated_weeks}"
        )
    print()

    # Print Phase 5 first action to verify AAOIFI / vendor-gated language
    phase5 = next(p for p in playbook.phases if p.phase_number == 5)
    print(f"  Phase 5 first action: {phase5.actions[0][:80]}...")
    print()

    assert playbook.detected_stack == "iMAL", f"Expected iMAL, got {playbook.detected_stack}"
    assert playbook.stack_confidence == "HIGH", f"Expected HIGH, got {playbook.stack_confidence}"
    assert 1 in phase_numbers, "Phase 1 must always be included"
    assert 2 in phase_numbers, "Phase 2 must be included (RSA + ECDHE findings present)"
    assert 3 in phase_numbers, "Phase 3 must be included (RSA finding present)"
    assert 4 in phase_numbers, "Phase 4 must be included (AES-128-GCM finding present)"
    assert 5 in phase_numbers, "Phase 5 must be included (RSA-2048 matches Phase 5 filter)"
    assert len(playbook.phases) == 5, f"Expected 5 phases, got {len(playbook.phases)}"
    assert playbook.total_estimated_weeks == 24, (
        f"Expected 24 weeks critical path (1→3→5: 2+6+16), got {playbook.total_estimated_weeks}"
    )
    print("iMAL test: PASSED")


def main() -> None:
    test_t24_detection()
    test_flexcube_detection()
    test_imal_detection()
    print("\nAll tests passed.")


if __name__ == "__main__":
    main()
