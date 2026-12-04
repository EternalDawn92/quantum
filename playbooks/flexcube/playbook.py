from __future__ import annotations
"""Oracle FLEXCUBE migration playbook generator."""
import logging
from datetime import datetime, timezone
from typing import Any, List

from playbooks.base import MigrationPhase, PlaybookOutput
from playbooks.stack_detector import StackDetectionResult
from playbooks.flexcube.phases import get_flexcube_phases

logger = logging.getLogger(__name__)


class FLEXCUBEPlaybookGenerator:
    """Generates a migration playbook for Oracle FLEXCUBE banking stacks."""

    def __init__(self, findings: List[Any]) -> None:
        """Extract algorithm names from findings for phase filtering."""
        self.findings = findings
        self.found_algorithms: List[str] = []
        for f in findings:
            alg = getattr(f, "algorithm", None) or getattr(f, "algorithm_name", None)
            if alg:
                self.found_algorithms.append(str(alg))

    def generate(self, domain: str, detection: StackDetectionResult) -> PlaybookOutput:
        """Generate a FLEXCUBE migration playbook for the given domain and detection result."""
        all_phases = get_flexcube_phases(self.found_algorithms)

        included_phases: List[MigrationPhase] = []
        included_phase_numbers: set = set()

        for phase in all_phases:
            if phase.phase_number == 1:
                if self.findings:
                    included_phases.append(phase)
                    included_phase_numbers.add(1)
                continue
            if any(alg in self.found_algorithms for alg in phase.algorithms_addressed):
                included_phases.append(phase)
                included_phase_numbers.add(phase.phase_number)

        # Remove depends_on references to filtered-out phases
        for phase in included_phases:
            phase.depends_on = [d for d in phase.depends_on if d in included_phase_numbers]

        total_weeks = self._critical_path(included_phases)

        sama_set: set = set()
        nca_set: set = set()
        for phase in included_phases:
            sama_set.update(phase.sama_controls)
            nca_set.update(phase.nca_controls)

        findings_addressed: List[str] = []
        for f in self.findings:
            fid = getattr(f, "id", None)
            if fid:
                findings_addressed.append(str(fid))
            else:
                alg = getattr(f, "algorithm", None) or getattr(f, "algorithm_name", None)
                if alg:
                    findings_addressed.append(str(alg))

        return PlaybookOutput(
            bank_domain=domain,
            detected_stack=detection.detected_stack,
            stack_confidence=detection.confidence,
            phases=included_phases,
            findings_addressed=findings_addressed,
            sama_controls_remediated=sorted(sama_set),
            nca_controls_remediated=sorted(nca_set),
            total_estimated_weeks=total_weeks,
            generated_at=datetime.now(timezone.utc).isoformat(),
        )

    @staticmethod
    def _critical_path(phases: List[MigrationPhase]) -> int:
        """Calculate calendar duration using longest dependency chain (not sum of all phases)."""
        phase_map = {p.phase_number: p for p in phases}
        memo: dict = {}

        def longest_from(num: int) -> int:
            if num in memo:
                return memo[num]
            phase = phase_map.get(num)
            if phase is None:
                return 0
            if not phase.depends_on:
                result = phase.estimated_weeks
            else:
                result = phase.estimated_weeks + max(longest_from(d) for d in phase.depends_on)
            memo[num] = result
            return result

        if not phases:
            return 0
        return max(longest_from(p.phase_number) for p in phases)
