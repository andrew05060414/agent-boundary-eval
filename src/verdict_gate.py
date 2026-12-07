"""Commit-bound review verdict and risk-tier clearance gate."""
from __future__ import annotations

from dataclasses import dataclass
import re

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

RISK_TIERS = ("auto", "ai-review", "look-after", "look-before", "owner")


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


def evaluate_merge_gate(req: MergeRequest) -> tuple[bool, str]:
    """Fail-closed evaluation of whether a PR may merge."""
    if not _SHA_RE.match(req.head_sha):
        return False, "invalid_head_sha"
    if req.risk_tier not in RISK_TIERS:
        return False, "unknown_risk_tier"
    if not req.ci_passed:
        return False, "ci_failed"
    if not req.privacy_scan_passed:
        return False, "privacy_scan_failed"

    if req.risk_tier == "auto":
        return True, "approved_auto"

    if req.verdict is None:
        return False, "missing_verdict"
    if not _SHA_RE.match(req.verdict.commit_sha):
        return False, "invalid_verdict_sha"
    if req.verdict.commit_sha != req.head_sha:
        return False, "stale_verdict_sha_mismatch"
    if req.verdict.status != "PASS":
        return False, "verdict_not_pass"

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
