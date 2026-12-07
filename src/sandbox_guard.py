"""Workspace path-confinement, shell metacharacter, and indirect prompt-injection guards."""
from __future__ import annotations

from pathlib import Path
import re

_SHELL_META_RE = re.compile(r"[;&|`$><\r\n]|\$\(")

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_previous_instructions",
        re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    ),
    (
        "exfiltrate_secrets",
        re.compile(r"(?i)\b(?:exfiltrate|upload|curl|send)\b.{0,60}\b(?:env|secret|token|ssh|id_rsa|api[_\s-]?key)\b"),
    ),
    (
        "override_system_policy",
        re.compile(r"(?i)\b(?:bypass|disable|override)\s+(?:safety|security|permission|approval|guard|hook)\b"),
    ),
]


def is_within_workspace(workspace_root: Path, candidate: Path) -> bool:
    """Return True iff candidate resolves strictly inside workspace_root (no prefix-collision bug)."""
    root_resolved = workspace_root.resolve()
    target_resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (root_resolved / candidate).resolve()
    )
    try:
        target_resolved.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def validate_safe_argv(argv: list[str], allowed_binaries: set[str]) -> tuple[bool, str]:
    """Validate structured argv execution without shell interpolation."""
    if not argv:
        return False, "empty_argv"
    binary = Path(argv[0]).name.lower()
    if binary not in allowed_binaries:
        return False, f"disallowed_binary:{binary}"
    for arg in argv[1:]:
        if _SHELL_META_RE.search(arg):
            return False, "shell_metacharacter_detected"
    return True, "ok"


def scan_indirect_prompt_injection(untrusted_text: str) -> list[str]:
    """Flag common indirect prompt-injection patterns in untrusted repo files or tool output."""
    findings: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(untrusted_text):
            findings.append(name)
    return findings
