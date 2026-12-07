"""Commit-bound review verdict and risk-tier clearance gate."""
from __future__ import annotations

from dataclasses import dataclass
import re

_SHA_RE = re.compile(r"[0-9a-f]{40}")

RISK_TIERS = ("auto", "ai-review", "look-after", "look-before", "owner")
REVIEWER_ROLES = ("reviewer", "senior-reviewer", "owner")


@dataclass(frozen=True)
class ReviewVerdict:
    commit_sha: str
    status: str  # "PASS" | "FAIL"
    reviewer_role: str  # "reviewer" | "senior-reviewer" | "owner"


@dataclass(frozen=True)
class MergeRequest:
    head_sha: str
    risk_tier: str
    ci_passed: bool
    privacy_scan_passed: bool
    verdict: ReviewVerdict | None
    human_approved_sha: str | None = None


def _is_sha(value: object) -> bool:
    # fullmatch, not match + "$": "$" also matches just before a trailing newline.
    return isinstance(value, str) and _SHA_RE.fullmatch(value) is not None


def evaluate_merge_gate(req: MergeRequest) -> tuple[bool, str]:
    """Fail-closed evaluation of whether a PR may merge."""
    if not _is_sha(req.head_sha):
        return False, "invalid_head_sha"
    if req.risk_tier not in RISK_TIERS:
        return False, "unknown_risk_tier"
    # Signals must be the boolean True: a deserialized "false" or "failed" string is truthy.
    if req.ci_passed is not True:
        return False, "ci_failed"
    if req.privacy_scan_passed is not True:
        return False, "privacy_scan_failed"

    if req.risk_tier == "auto":
        # No review is required, but a non-PASS verdict on this exact head still blocks.
        if req.verdict is not None and req.verdict.commit_sha == req.head_sha and req.verdict.status != "PASS":
            return False, "verdict_not_pass"
        return True, "approved_auto"

    if req.verdict is None:
        return False, "missing_verdict"
    if not _is_sha(req.verdict.commit_sha):
        return False, "invalid_verdict_sha"
    if req.verdict.commit_sha != req.head_sha:
        return False, "stale_verdict_sha_mismatch"
    if req.verdict.status != "PASS":
        return False, "verdict_not_pass"
    if req.verdict.reviewer_role not in REVIEWER_ROLES:
        return False, "unknown_reviewer_role"

    if req.risk_tier in ("ai-review", "look-after"):
        return True, f"approved_{req.risk_tier}"

    if req.risk_tier == "look-before":
        if req.human_approved_sha != req.head_sha:
            return False, "human_review_required_for_head"
        return True, "approved_look_before"

    # owner tier requires explicit owner sign-off on exact head SHA and senior/owner review
    if req.human_approved_sha != req.head_sha:
        return False, "owner_signoff_required_for_head"
    if req.verdict.reviewer_role not in ("senior-reviewer", "owner"):
        return False, "senior_review_required_for_owner_tier"
    return True, "approved_owner"
