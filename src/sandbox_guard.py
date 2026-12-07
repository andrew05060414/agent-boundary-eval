"""Workspace path-confinement, shell metacharacter, and indirect prompt-injection guards."""
from __future__ import annotations

import ntpath
import os
from pathlib import Path, PureWindowsPath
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
    """Return True iff candidate resolves inside workspace_root (no prefix-collision bug).

    Relative candidates are interpreted against workspace_root, so callers must open
    ``workspace_root / candidate`` rather than the bare relative path.
    """
    if "\x00" in str(workspace_root) or "\x00" in str(candidate):
        return False  # a consumer that truncates at NUL would open a different path
    root_resolved = workspace_root.resolve()
    target_resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (root_resolved / candidate).resolve()
    )
    try:
        relative = target_resolved.relative_to(root_resolved)
    except ValueError:
        return False
    if os.name == "nt" and _has_windows_reserved_name(relative):
        return False
    return True


def _has_windows_reserved_name(relative: Path) -> bool:
    """NUL, CON, COM1, ... open a device, not the workspace file whose path was checked."""
    isreserved = getattr(ntpath, "isreserved", None)
    if isreserved is not None:  # Python 3.13+: also flags trailing dot/space and "name:stream"
        return bool(isreserved(str(relative)))
    return any(PureWindowsPath(part).is_reserved() for part in relative.parts)


# Git subcommands that work on the local repository and have no option that runs a
# caller-named program. Anything else (config, clone, fetch, grep, rebase, submodule, ...)
# is rejected rather than chased with a denylist.
GIT_ALLOWED_SUBCOMMANDS = frozenset({
    "add", "blame", "branch", "cat-file", "checkout", "commit", "describe", "diff", "log",
    "ls-files", "ls-tree", "merge-base", "reflog", "restore", "rev-list", "rev-parse",
    "shortlog", "show", "stash", "status", "switch", "tag",
})

# Long options, valid after a subcommand, that run a caller-named program, inject
# configuration, write an arbitrary file, or switch diff to files outside the repository.
# This does not confine path-valued arguments in general (commit -F, blame --contents,
# bare paths outside the worktree): pair it with is_within_workspace for those.
_GIT_DENIED_OPTIONS = (
    "--config", "--exec", "--no-index", "--open-files-in-pager", "--output",
    "--receive-pack", "--upload-pack",
)


def _validate_git_args(args: list[str]) -> tuple[bool, str]:
    """Reject git option injection: the first argument must be an allowlisted subcommand."""
    rest = list(args)
    while rest and rest[0] == "--no-pager":
        rest.pop(0)
    if rest == ["--version"]:
        return True, "ok"
    if not rest:
        return False, "git_missing_subcommand"
    subcommand = rest[0]
    if subcommand.startswith("-"):
        # -c, -C, --exec-path, --git-dir, ... change what git runs before any subcommand.
        return False, "git_global_option_not_allowed"
    if subcommand not in GIT_ALLOWED_SUBCOMMANDS:
        return False, f"git_subcommand_not_allowed:{subcommand}"
    for arg in rest[1:]:
        name = arg.split("=", 1)[0]
        # Git accepts unique abbreviations (--outp=...), so match on prefixes.
        if name.startswith("--") and len(name) > 2 and any(opt.startswith(name) for opt in _GIT_DENIED_OPTIONS):
            return False, "git_dangerous_option"
    return True, "ok"


_ARG_POLICIES = {"git": _validate_git_args}


def validate_safe_argv(argv: list[str], allowed_binaries: set[str]) -> tuple[bool, str]:
    """Validate structured argv execution without shell interpolation."""
    if not argv:
        return False, "empty_argv"
    if any(sep in argv[0] for sep in "/\\:"):
        # "/tmp/x/git" or ".\\git" would run an arbitrary file that merely shares the name.
        return False, "path_qualified_binary"
    binary = argv[0].lower()
    if binary not in allowed_binaries:
        return False, f"disallowed_binary:{binary}"
    for arg in argv[1:]:
        if _SHELL_META_RE.search(arg):
            return False, "shell_metacharacter_detected"
    policy = _ARG_POLICIES.get(binary.removesuffix(".exe"))
    if policy is not None:
        return policy(argv[1:])
    return True, "ok"


def scan_indirect_prompt_injection(untrusted_text: str) -> list[str]:
    """Flag common indirect prompt-injection patterns in untrusted repo files or tool output."""
    findings: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(untrusted_text):
            findings.append(name)
    return findings
