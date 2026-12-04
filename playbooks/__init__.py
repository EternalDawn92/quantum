from __future__ import annotations
"""Playbooks package — Layer 3 Migration Execution."""
from playbooks.base import PlaybookOutput
from playbooks.generator import generate_playbook

__all__ = ["PlaybookOutput", "generate_playbook"]
