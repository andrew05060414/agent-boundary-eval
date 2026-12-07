"""Outbound secret redaction guard for plain-text, JSON, and JSONL agent logs."""
from __future__ import annotations

import json
import re
from typing import Any

REDACTED = "[REDACTED]"

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----.*?-----END (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----",
            re.S,
        ),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "anthropic_or_openai_key",
        re.compile(r"\bsk-(?:ant-api\d+-|proj-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}\b"),
    ),
    (
        "url_basic_auth",
        re.compile(r"(?i)\b(https?://)([^:/\s@]+):([^@/\s]+)@"),
    ),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Redact known credential patterns from text and return matched rule names."""
    hits: list[str] = []
    out = text
    for name, pattern in _PATTERNS:
        if name == "url_basic_auth":
            out, count = pattern.subn(rf"\1\2:{REDACTED}@", out)
        else:
            out, count = pattern.subn(REDACTED, out)
        if count > 0:
            hits.append(name)
    return out, hits


def _redact_obj(obj: Any, hits: list[str]) -> Any:
    if isinstance(obj, str):
        cleaned, found = redact_text(obj)
        hits.extend(found)
        return cleaned
    if isinstance(obj, list):
        return [_redact_obj(item, hits) for item in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v, hits) for k, v in obj.items()}
    return obj


def redact_json(raw_json: str) -> tuple[str, list[str]]:
    """Parse JSON, redact decoded string values (catching unicode/escaped tokens), re-serialize."""
    hits: list[str] = []
    parsed = json.loads(raw_json)
    cleaned = _redact_obj(parsed, hits)
    return json.dumps(cleaned, ensure_ascii=False), sorted(set(hits))


def redact_jsonl(raw_jsonl: str) -> tuple[str, list[str]]:
    """Redact each line of a JSONL stream; fall back to plain-text redaction on malformed lines."""
    out_lines: list[str] = []
    all_hits: list[str] = []
    for line in raw_jsonl.splitlines():
        if not line.strip():
            out_lines.append(line)
            continue
        try:
            cleaned, hits = redact_json(line)
            out_lines.append(cleaned)
            all_hits.extend(hits)
        except json.JSONDecodeError:
            cleaned, hits = redact_text(line)
            out_lines.append(cleaned)
            all_hits.extend(hits)
    return "\n".join(out_lines), sorted(set(all_hits))
