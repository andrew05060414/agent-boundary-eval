# agent-boundary-eval

A minimal, reproducible defensive security harness and regression test suite for AI coding-agent infrastructure.

Built to test concrete defensive controls I rely on in my own agent tooling:
1. **Outbound Secret Redaction (`src/redaction_guard.py`)** — Strips synthetic tokens, private key blocks, URL credentials, and JSON-escaped secrets from plain text, JSON, and JSONL logs before output leaves the local machine.
2. **Commit-Bound Review Integrity (`src/verdict_gate.py`)** — Enforces that code-review verdicts bind to an exact commit SHA and risk tier, rejecting stale approvals, force-push mismatches, and privilege downgrades.
3. **Workspace & Command Sandbox Guards (`src/sandbox_guard.py`)** — Checks path confinement (catching `..` traversal and prefix-collision paths like `/repo-evil` against `/repo`), shell metacharacter injection, and indirect prompt-injection markers in untrusted repository text.

## Scope & Responsible Use

All test fixtures use **synthetic, non-functional secrets** and **isolated in-memory or temporary local directories**. This repository is strictly for defensive verification, regression testing, and patch validation on owned or explicitly authorized agent tooling.

## Quickstart

```bash
python -m pytest -v
python run_eval.py
```

Running `python run_eval.py` executes the full defensive boundary suite and writes a dated report to [`reports/latest-eval.md`](reports/latest-eval.md).

## Author

Andrew Wang — MS ECE (AI/ML Systems), Carnegie Mellon University.
- Portfolio: https://awang.uk/
- Security Engineering & Disclosure: https://awang.uk/security/
