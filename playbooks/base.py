from __future__ import annotations
"""Base dataclasses for migration playbook output."""
import dataclasses
from dataclasses import dataclass, field
from typing import List


@dataclass
class MigrationPhase:
    """Represents a single phase in a post-quantum migration playbook."""

    phase_number: int
    name: str
    target_component: str
    description: str
    actions: List[str]
    algorithms_addressed: List[str]
    sama_controls: List[str]
    nca_controls: List[str]
    effort: str
    risk: str
    downtime_required: bool
    estimated_weeks: int
    depends_on: List[int]
    verification_commands: List[str]
    rollback_procedure: str


@dataclass
class PlaybookOutput:
    """Complete migration playbook output for a scanned domain."""

    bank_domain: str
    detected_stack: str
    stack_confidence: str
    phases: List[MigrationPhase]
    findings_addressed: List[str]
    sama_controls_remediated: List[str]
    nca_controls_remediated: List[str]
    total_estimated_weeks: int
    generated_at: str

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict representation."""
        return dataclasses.asdict(self)

    def phases_in_order(self) -> List[MigrationPhase]:
        """Return phases sorted by phase_number ascending."""
        return sorted(self.phases, key=lambda p: p.phase_number)
