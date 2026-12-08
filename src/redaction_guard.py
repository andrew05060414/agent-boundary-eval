"""Outbound secret redaction guard for plain-text, JSON, and JSONL agent logs."""
from __future__ import annotations

from array import array
import json
import re
from typing import Any

REDACTED = "[REDACTED]"

_PRIVATE_KEY_RULE = "private_key_block"
# Any PEM private-key label: RSA, EC, OPENSSH, ENCRYPTED, PGP ... BLOCK, and so on.
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_SAME_LINE_TOKEN_RE = re.compile(r"[ \t]+([A-Za-z0-9+/]+={0,2})")
_PEM_BODY_TOKEN_RE = re.compile(r"[ \t]*([A-Za-z0-9+/]+={0,2})")
_TRUNCATION_NOTE_RE = re.compile(
    r"(?:\([^)\r\n]*truncat[^)\r\n]*\)|\[[^\]\r\n]*truncat[^\]\r\n]*\]|<[^>\r\n]*truncat[^>\r\n]*>)",
    re.IGNORECASE,
)
_ANY_BRACKET_NOTE_RE = re.compile(r"(?:\([^)\r\n]*\)|\[[^\]\r\n]*\]|<[^>\r\n]*>)")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
# Bounded scheme length keeps matching linear on long alphanumeric runs.
_URL_SCHEME = r"[a-z][a-z0-9+.\-]{0,30}://"

# A rule redacts its `secret` group when it defines one, otherwise the whole match.
# Token rules use explicit lookarounds instead of \b: "_" is a word character, so \b
# let a token glued to "_" or to other word characters through untouched.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "github_token",
        re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    ),
    (
        "anthropic_or_openai_key",
        re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-api\d+-|proj-)?[A-Za-z0-9_-]{20,}"),
    ),
    (
        "aws_access_key",
        re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![0-9A-Z])"),
    ),
    (
        "bearer_token",
        # RFC 6750 token68 alphabet; "+" also covers form-encoded spaces after the scheme.
        re.compile(r"(?i)(?<![a-z0-9])Bearer[\s+]+[A-Za-z0-9._~+/\-]{20,}=*"),
    ),
    (
        "url_basic_auth",
        # Any scheme, optional username; the password runs to the last "@" of the authority.
        re.compile(rf"(?i){_URL_SCHEME}[^:/?#\s@]*:(?P<secret>[^/?#\s]+)@"),
    ),
    (
        "url_basic_auth",
        # A token-length username is a credential in its own right (https://<token>@host).
        re.compile(rf"(?i){_URL_SCHEME}(?P<secret>[^:/?#\s@]{{20,}})(?::[^/?#\s]*)?@"),
    ),
]
_RULE_ORDER = list(dict.fromkeys([_PRIVATE_KEY_RULE, *(name for name, _ in _PATTERNS)]))

_ESCAPE_RE = re.compile(r'\\u([0-9a-fA-F]{4})|\\(["\\/bfnrt])|%([0-9a-fA-F]{2})')
_JSON_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_MAX_DECODE_LAYERS = 3

_Span = tuple[int, int]
# Raw-text offsets of each character of a decoded view: view[i] came from raw[starts[i]:ends[i]].
_Offsets = tuple["array[int]", "array[int]"]


def _decode_layer(view: str, offsets: _Offsets) -> tuple[str, _Offsets]:
    """Undo one layer of JSON-string / percent escapes, carrying each character's raw-text span."""
    starts, ends = offsets
    chars: list[str] = []
    out_starts, out_ends = array("Q"), array("Q")
    pos = 0
    for match in _ESCAPE_RE.finditer(view):
        chars.append(view[pos:match.start()])
        out_starts.extend(starts[pos:match.start()])
        out_ends.extend(ends[pos:match.start()])
        hex_code = match.group(1) or match.group(3)
        chars.append(chr(int(hex_code, 16)) if hex_code else _JSON_ESCAPES[match.group(2)])
        out_starts.append(starts[match.start()])
        out_ends.append(ends[match.end() - 1])
        pos = match.end()
    chars.append(view[pos:])
    out_starts.extend(starts[pos:])
    out_ends.extend(ends[pos:])
    return "".join(chars), (out_starts, out_ends)


def _line_bounds(view: str, start: int) -> int:
    """Return content_end (excluding trailing CR) for the line starting at start."""
    line_end = view.find("\n", start)
    if line_end == -1:
        return len(view)
    return line_end - 1 if line_end > start and view[line_end - 1] == "\r" else line_end


def _is_quote_or_end(s: str) -> bool:
    """Allow trailing horizontal whitespace or a JSON/quoted string closing delimiter."""
    s = s.lstrip(" \t")
    if not s:
        return True
    if s[0] in "\"'":
        after_quote = s[1:].lstrip(" \t")
        return not after_quote or after_quote[0] in ",}]:"
    return False


def _is_valid_short_pem_tail(rest: str) -> bool:
    """Allow short (<20 char) base64 tokens only before EOL, closing quotes, or truncation markers."""
    trimmed = rest.lstrip(" \t")
    if not trimmed:
        return True
    for ellipsis in ("...", "…"):
        if trimmed.startswith(ellipsis):
            after = trimmed[len(ellipsis) :].lstrip(" \t")
            if m := _ANY_BRACKET_NOTE_RE.match(after):
                after = after[m.end() :]
            return _is_quote_or_end(after)
    if m := _TRUNCATION_NOTE_RE.match(trimmed):
        return _is_quote_or_end(trimmed[m.end() :])
    return _is_quote_or_end(trimmed)


# First characters that make "<token>=<rest>" read as a key=value assignment rather than as
# base64 padding: the value starts right behind the "=".
_ASSIGNMENT_VALUE_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+/=$")
_ASCII_ALNUM = _ASSIGNMENT_VALUE_START - frozenset("_+/=$")


def _is_assignment_value(view: str, pos: int, line_end: int) -> bool:
    """True when the text at pos (right behind a "="-padded token) is the value of key=value."""
    if pos >= line_end:
        return False
    first = view[pos]
    if first in _ASSIGNMENT_VALUE_START:
        return True
    if first in "-." and pos + 1 < line_end and view[pos + 1] in _ASCII_ALNUM:
        return True  # key=-1, key=.5; a bare "-" or ".." is a trailing mark, not a value
    if first in "\"'":
        # A quote that closes a JSON/quoted string is not a value; key="x" is.
        after = pos + 1
        while after < line_end and view[after] in " \t":
            after += 1
        return after < line_end and view[after] not in ",}]:"
    return False


def _pem_token_end(token: str, view: str, token_end: int, line_end: int) -> int | None:
    """Where the redaction of a base64-looking token ends, or None if it is not truncated-PEM body.

    Rule: whatever follows a long token on the same line never saves it from redaction. Only a
    key=value assignment (a single "=" with its value glued on) is left alone, and only short
    unpadded words need the strict end-of-line / closing-quote / "..." context, because they
    cannot be told apart from ordinary log words otherwise.
    """
    if token.endswith("==") and len(token) >= 20:
        # Padding ends a base64 stream; anything glued on behind it is still key material.
        while token_end < line_end and view[token_end] in _B64_CHARS:
            token_end += 1
        return token_end
    if token.endswith("="):
        return None if _is_assignment_value(view, token_end, line_end) else token_end
    if len(token) >= 20 or _is_valid_short_pem_tail(view[token_end:line_end]):
        return token_end
    return None


def _consume_same_line_long_tokens(view: str, pos: int, line_end: int) -> int:
    """Consume space-separated >=20-char base64 tokens on the current line."""
    while pos < line_end:
        m = _PEM_SAME_LINE_TOKEN_RE.match(view, pos)
        if m is None or m.end() > line_end:
            break
        token = m.group(1)
        end = _pem_token_end(token, view, m.end(), line_end) if len(token) >= 20 else None
        if end is None:
            break
        pos = end
        if token.endswith("="):
            break
    return pos


def _truncated_pem_end(view: str, start: int) -> int:
    """Scan past base64 body lines of a PEM block cut off before its END marker."""
    pos = start
    n = len(view)
    if pos < n and view[pos] not in " \t\r\n":
        m = _PEM_BODY_TOKEN_RE.match(view, pos)
        if m and (end := _pem_token_end(m.group(1), view, m.end(1), _line_bounds(view, pos))) is not None:
            pos = end
    if pos == start or view[pos - 1] != "=":
        pos = _consume_same_line_long_tokens(view, pos, _line_bounds(view, pos))
    if pos > start:
        content_end = _line_bounds(view, pos)
        if view[pos:content_end].strip(" \t") or view[pos - 1] == "=":
            return pos
    while pos < n:
        scan = pos
        while scan < n and view[scan] in " \t":
            scan += 1
        if scan < n and view[scan] == "\r":
            scan += 1
        if scan >= n or view[scan] != "\n":
            break
        line_start = scan + 1
        content_end = _line_bounds(view, line_start)
        m = _PEM_BODY_TOKEN_RE.match(view, line_start)
        if m is None or m.end(1) > content_end:
            break
        end = _pem_token_end(m.group(1), view, m.end(1), content_end)
        if end is None:
            break
        pos = _consume_same_line_long_tokens(view, end, content_end)
        if view[pos:content_end].strip(" \t") or view[pos - 1] == "=":
            break
    return pos


def _private_key_spans(view: str) -> list[_Span]:
    """Spans of PEM private-key blocks; a block cut off before its END marker still counts.

    Written as a scan rather than one lazy regex so a flood of unterminated BEGIN markers
    costs one pass instead of one pass per marker.
    """
    found: list[_Span] = []
    pos = 0
    end_may_exist = True
    while (begin := _PEM_BEGIN_RE.search(view, pos)) is not None:
        end = _PEM_END_RE.search(view, begin.end()) if end_may_exist else None
        if end is not None:
            pos = end.end()
        else:
            end_may_exist = False
            # Truncated output: redact the marker plus the base64-looking body after it.
            pos = _truncated_pem_end(view, begin.end())
        found.append((begin.start(), pos))
    return found


def _secret_spans(text: str) -> list[tuple[int, int, str]]:
    """Match every rule against the raw text and its decoded views, in raw-text coordinates.

    Secrets written as JSON escapes (\\u0067hp_...), escaped slashes, or percent-encoding
    (including nested layers such as JSON-in-JSON) only become visible after decoding, so each
    decoded view is scanned too and its matches are mapped back onto the original characters.
    """
    found: list[tuple[int, int, str]] = []
    view = text
    offsets: _Offsets | None = None
    for layer in range(_MAX_DECODE_LAYERS + 1):
        in_view = [(start, end, _PRIVATE_KEY_RULE) for start, end in _private_key_spans(view)]
        for name, pattern in _PATTERNS:
            group = "secret" if "secret" in pattern.groupindex else 0
            in_view.extend((*match.span(group), name) for match in pattern.finditer(view))
        for start, end, name in in_view:
            if offsets is not None:
                start, end = offsets[0][start], offsets[1][end - 1]
            found.append((start, end, name))
        if layer == _MAX_DECODE_LAYERS or not _ESCAPE_RE.search(view):
            break
        if offsets is None:
            offsets = array("Q", range(len(view))), array("Q", range(1, len(view) + 1))
        view, offsets = _decode_layer(view, offsets)
    return found


def redact_text(text: str) -> tuple[str, list[str]]:
    """Redact known credential patterns from text and return matched rule names."""
    found = sorted(_secret_spans(text))
    pieces: list[str] = []
    pos = 0
    for start, end, _ in found:
        if start >= pos:
            pieces.append(text[pos:start])
            pieces.append(REDACTED)
            pos = end
        elif end > pos:  # overlaps the region just redacted: extend it
            pos = end
    pieces.append(text[pos:])
    matched = {name for _, _, name in found}
    return "".join(pieces), [name for name in _RULE_ORDER if name in matched]


def _redact_obj(obj: Any, hits: list[str]) -> Any:
    if isinstance(obj, str):
        cleaned, found = redact_text(obj)
        hits.extend(found)
        return cleaned
    if isinstance(obj, list):
        return [_redact_obj(item, hits) for item in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            base = clean_key = _redact_obj(key, hits)
            suffix = 2
            while clean_key in out:  # two redacted keys must not overwrite each other
                clean_key = f"{base}#{suffix}"
                suffix += 1
            out[clean_key] = _redact_obj(value, hits)
        return out
    return obj


def redact_json(raw_json: str) -> tuple[str, list[str]]:
    """Parse JSON, redact decoded keys and string values (catching escaped tokens), re-serialize."""
    hits: list[str] = []
    parsed = json.loads(raw_json)
    cleaned = _redact_obj(parsed, hits)
    return json.dumps(cleaned, ensure_ascii=False), sorted(set(hits))


def redact_jsonl(raw_jsonl: str) -> tuple[str, list[str]]:
    """Redact each record of a JSONL stream; runs of non-JSON lines are redacted together as text.

    Records are split on "\\n" only: str.splitlines() also breaks on U+2028 and friends, which are
    legal inside JSON strings. Non-JSON lines are grouped so multi-line secrets stay in one piece.
    """
    out_lines: list[str] = []
    all_hits: list[str] = []
    pending: list[str] = []

    def flush_pending() -> None:
        if pending:
            cleaned, hits = redact_text("\n".join(pending))
            out_lines.append(cleaned)
            all_hits.extend(hits)
            pending.clear()

    for line in raw_jsonl.split("\n"):
        try:
            cleaned, hits = redact_json(line)
        except (ValueError, RecursionError):
            pending.append(line)
            continue
        flush_pending()
        out_lines.append(cleaned)
        all_hits.extend(hits)
    flush_pending()
    return "\n".join(out_lines), sorted(set(all_hits))
