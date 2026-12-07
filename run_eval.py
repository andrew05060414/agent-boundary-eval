"""Run the agent-boundary-eval defensive suite and emit a sanitized reports/latest-eval.md."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from redaction_guard import redact_text

REPORT = ROOT / "reports" / "latest-eval.md"
_LOCAL_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s]+|/(?:Users|home)/[^\s]+")


def sanitize_output(raw: str) -> str:
    cleaned, _ = redact_text(raw)
    return _LOCAL_PATH_RE.sub("<local-path>", cleaned)


def main() -> int:
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v", "--tb=short"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    status = "PASS" if proc.returncode == 0 else f"FAIL (exit {proc.returncode})"
    sanitized = sanitize_output((proc.stdout + proc.stderr).strip())
    body = (
        f"# Latest Defensive Boundary Evaluation Report\n\n"
        f"- **Run timestamp:** {now}\n"
        f"- **Result:** {status}\n"
        f"- **Suites covered:** Outbound Secret Redaction (incl. JSON unicode-escape bypass), "
        f"Commit-Bound Review Integrity & Privacy Gate, Workspace Path Confinement (incl. prefix collision), "
        f"Argv Command-Injection Guard, Indirect Prompt-Injection Scanner\n\n"
        f"## Sanitized `pytest -v` Output\n\n"
        f"```text\n{sanitized}\n```\n"
    )
    REPORT.write_text(body, encoding="utf-8")
    print(f"Wrote {REPORT} ({status})")
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
