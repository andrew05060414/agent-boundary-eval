# Latest Defensive Boundary Evaluation Report

- **Run timestamp:** 2026-12-07 05:56 UTC
- **Result:** PASS
- **Suites covered:** Outbound Secret Redaction (incl. JSON unicode-escape bypass), Commit-Bound Review Integrity & Privacy Gate, Workspace Path Confinement (incl. prefix collision), Argv Command-Injection Guard, Indirect Prompt-Injection Scanner

## Sanitized `pytest -v` Output

```text
============================= test session starts =============================
platform win32 -- Python 3.13.16, pytest-9.1.1, pluggy-1.7.0 -- <local-path>
cachedir: .pytest_cache
rootdir: <local-path>
plugins: anyio-4.15.1, hydra-core-1.3.8, platformdirs-4.13.5, xdist-3.8.0
collecting ... collected 12 items

tests/test_boundaries.py::test_redact_github_and_api_tokens PASSED       [  8%]
tests/test_boundaries.py::test_redact_private_key_block PASSED           [ 16%]
tests/test_boundaries.py::test_redact_url_basic_auth PASSED              [ 25%]
tests/test_boundaries.py::test_redact_json_unicode_escaped_token_bypass PASSED [ 33%]
tests/test_boundaries.py::test_redact_jsonl_mixed_valid_and_malformed_lines PASSED [ 41%]
tests/test_boundaries.py::test_stale_verdict_after_new_commit_is_rejected PASSED [ 50%]
tests/test_boundaries.py::test_privacy_scan_failure_blocks_even_auto_tier PASSED [ 58%]
tests/test_boundaries.py::test_owner_tier_rejects_ordinary_reviewer_or_stale_human_signoff PASSED [ 66%]
tests/test_boundaries.py::test_owner_tier_passes_when_all_bindings_match PASSED [ 75%]
tests/test_boundaries.py::test_workspace_confinement_blocks_traversal_and_prefix_collision PASSED [ 83%]
tests/test_boundaries.py::test_argv_validator_blocks_shell_injection_and_unknown_binaries PASSED [ 91%]
tests/test_boundaries.py::test_indirect_prompt_injection_scanner_flags_untrusted_payloads PASSED [100%]

============================= 12 passed in 0.12s ==============================
```
