# Latest Defensive Boundary Evaluation Report

- **Run timestamp:** 2026-12-07 06:29 UTC
- **Result:** PASS
- **Suites covered:** Outbound Secret Redaction (incl. JSON unicode-escape bypass), Commit-Bound Review Integrity & Privacy Gate, Workspace Path Confinement (incl. prefix collision), Argv Command-Injection Guard, Indirect Prompt-Injection Scanner

## Sanitized `pytest -v` Output

```text
============================= test session starts =============================
platform win32 -- Python 3.13.16, pytest-9.1.1, pluggy-1.7.0 -- <local-path>
cachedir: .pytest_cache
rootdir: <local-path>
plugins: anyio-4.15.1, hydra-core-1.3.8, platformdirs-4.13.5, xdist-3.8.0
collecting ... collected 66 items

tests/test_boundaries.py::test_redact_github_and_api_tokens PASSED       [  1%]
tests/test_boundaries.py::test_redact_private_key_block PASSED           [  3%]
tests/test_boundaries.py::test_redact_url_basic_auth PASSED              [  4%]
tests/test_boundaries.py::test_redact_json_unicode_escaped_token_bypass PASSED [  6%]
tests/test_boundaries.py::test_redact_jsonl_mixed_valid_and_malformed_lines PASSED [  7%]
tests/test_boundaries.py::test_stale_verdict_after_new_commit_is_rejected PASSED [  9%]
tests/test_boundaries.py::test_privacy_scan_failure_blocks_even_auto_tier PASSED [ 10%]
tests/test_boundaries.py::test_owner_tier_rejects_ordinary_reviewer_or_stale_human_signoff PASSED [ 12%]
tests/test_boundaries.py::test_owner_tier_passes_when_all_bindings_match PASSED [ 13%]
tests/test_boundaries.py::test_workspace_confinement_blocks_traversal_and_prefix_collision PASSED [ 15%]
tests/test_boundaries.py::test_argv_validator_blocks_shell_injection_and_unknown_binaries PASSED [ 16%]
tests/test_boundaries.py::test_indirect_prompt_injection_scanner_flags_untrusted_payloads PASSED [ 18%]
tests/test_boundaries.py::test_redact_text_token_adjacent_to_word_characters[gh_word_suffix] PASSED [ 19%]
tests/test_boundaries.py::test_redact_text_token_adjacent_to_word_characters[gh_word_prefix] PASSED [ 21%]
tests/test_boundaries.py::test_redact_text_token_adjacent_to_word_characters[aws_underscore_prefix] PASSED [ 22%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[json_unicode_escape] PASSED [ 24%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[json_escaped_slashes] PASSED [ 25%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[percent_underscore] PASSED [ 27%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[double_percent] PASSED [ 28%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[percent_space_bearer] PASSED [ 30%]
tests/test_boundaries.py::test_redact_text_sees_through_json_and_percent_escapes[percent_colon_userinfo] PASSED [ 31%]
tests/test_boundaries.py::test_redact_bearer_token_with_base64_characters PASSED [ 33%]
tests/test_boundaries.py::test_redact_url_userinfo_variants[empty_username] PASSED [ 34%]
tests/test_boundaries.py::test_redact_url_userinfo_variants[at_sign_in_password] PASSED [ 36%]
tests/test_boundaries.py::test_redact_url_userinfo_variants[non_http_scheme] PASSED [ 37%]
tests/test_boundaries.py::test_redact_url_userinfo_variants[token_as_username] PASSED [ 39%]
tests/test_boundaries.py::test_redact_private_key_block_variants[encrypted] PASSED [ 40%]
tests/test_boundaries.py::test_redact_private_key_block_variants[pgp_block] PASSED [ 42%]
tests/test_boundaries.py::test_redact_unterminated_private_key_block PASSED [ 43%]
tests/test_boundaries.py::test_redact_json_double_encoded_nested_json PASSED [ 45%]
tests/test_boundaries.py::test_redact_json_secret_in_object_key PASSED   [ 46%]
tests/test_boundaries.py::test_redact_jsonl_multiline_key_block_between_records PASSED [ 48%]
tests/test_boundaries.py::test_redact_jsonl_line_separator_inside_json_string PASSED [ 50%]
tests/test_boundaries.py::test_gate_requires_strict_boolean_signals[ci_string_false] PASSED [ 51%]
tests/test_boundaries.py::test_gate_requires_strict_boolean_signals[ci_integer] PASSED [ 53%]
tests/test_boundaries.py::test_gate_requires_strict_boolean_signals[privacy_string_failed] PASSED [ 54%]
tests/test_boundaries.py::test_gate_rejects_sha_with_trailing_newline PASSED [ 56%]
tests/test_boundaries.py::test_gate_rejects_unknown_reviewer_role[author] PASSED [ 57%]
tests/test_boundaries.py::test_gate_rejects_unknown_reviewer_role[empty] PASSED [ 59%]
tests/test_boundaries.py::test_auto_tier_blocked_by_failing_verdict_on_head PASSED [ 60%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[global_config] PASSED [ 62%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[global_alias] PASSED [ 63%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[config_after_no_pager] PASSED [ 65%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[exec_path] PASSED [ 66%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[change_dir] PASSED [ 68%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[git_dir] PASSED [ 69%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[config_subcommand] PASSED [ 71%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[upload_pack] PASSED [ 72%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[grep_pager] PASSED [ 74%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[output_file] PASSED [ 75%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[abbreviated_output] PASSED [ 77%]
tests/test_boundaries.py::test_argv_validator_blocks_git_option_injection[no_index] PASSED [ 78%]
tests/test_boundaries.py::test_argv_validator_blocks_path_qualified_binary[absolute] PASSED [ 80%]
tests/test_boundaries.py::test_argv_validator_blocks_path_qualified_binary[dot_relative] PASSED [ 81%]
tests/test_boundaries.py::test_argv_validator_blocks_path_qualified_binary[backslash] PASSED [ 83%]
tests/test_boundaries.py::test_argv_validator_blocks_path_qualified_binary[drive_relative] PASSED [ 84%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[version] PASSED [ 86%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[no_pager_log] PASSED [ 87%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[diff_cached] PASSED [ 89%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[switch_create] PASSED [ 90%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[output_indicator] PASSED [ 92%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[rev_parse_git_dir] PASSED [ 93%]
tests/test_boundaries.py::test_argv_validator_still_allows_routine_commands[pytest] PASSED [ 95%]
tests/test_boundaries.py::test_workspace_confinement_rejects_nul_byte_path PASSED [ 96%]
tests/test_boundaries.py::test_workspace_confinement_rejects_windows_device_names PASSED [ 98%]
tests/test_boundaries.py::test_workspace_confinement_blocks_symlink_escape PASSED [100%]

============================= 66 passed in 0.14s ==============================
```
