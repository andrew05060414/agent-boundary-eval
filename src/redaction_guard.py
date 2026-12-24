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
_PEM_NON_ALPHA_RE = re.compile(r"[0-9+/]")
_TRUNCATION_KEYWORD_RE = re.compile(r"truncat|cut|omit|snip", re.IGNORECASE)
_ANY_BRACKET_NOTE_RE = re.compile(r"(?:\([^)\r\n]*\)|\[[^\]\r\n]*\]|<[^>\r\n]*>)")
_PEM_ARMOR_HEADER_RE = re.compile(
    r"(?:Version|Comment|MessageID|Hash|Charset|Proc-Type|DEK-Info):[^\"'\r\n]*"
)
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


def _is_pem_terminator(rest: str) -> bool:
    """Recognize EOL, a closing quote, or a truncation marker after an ambiguous token."""
    trimmed = rest.lstrip(" \t")
    if not trimmed:
        return True
    for ellipsis in ("...", "…"):
        if trimmed.startswith(ellipsis):
            after = trimmed[len(ellipsis) :].lstrip(" \t")
            if m := _ANY_BRACKET_NOTE_RE.match(after):
                after = after[m.end() :]
            return _is_quote_or_end(after)
    # Find the closing delimiter once, even if an unclosed note repeats the keyword.
    if m := _ANY_BRACKET_NOTE_RE.match(trimmed):
        keyword = _TRUNCATION_KEYWORD_RE.search(trimmed, 0, m.end())
        return keyword is not None and _is_quote_or_end(trimmed[m.end() :])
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
    if first == "-" and pos + 1 < line_end and view[pos + 1] in _ASCII_ALNUM:
        return True  # key=-1; a bare "-" is a trailing mark, not a value
    if first == ".":
        # key=.5, path=./logs, path=../logs; bare ".." or "..." is a truncation mark, not a value
        if pos + 1 < line_end and (view[pos + 1] in _ASCII_ALNUM or view[pos + 1] in "/\\"):
            return True
        if pos + 2 < line_end and view[pos + 1] == "." and view[pos + 2] in "/\\":
            return True
        return False
    if first == "@" and pos + 1 < line_end and (view[pos + 1] in _ASCII_ALNUM or view[pos + 1] == "_"):
        return True  # user=@alice
    if first == "~" and pos + 1 < line_end and view[pos + 1] in "/\\":
        return True  # path=~/logs
    if first in "\"'":
        # A quote that closes a JSON/quoted string is not a value; key="x" is.
        after = pos + 1
        while after < line_end and view[after] in " \t":
            after += 1
        return after < line_end and view[after] not in ",}]:"
    return False


def _is_diagnostic_or_spaced_assignment(token: str, view: str, token_end: int, line_end: int) -> bool:
    """Reject plain identifier lines like 'ConnectionRefusedError: ...' or 'someLongKey = unset'."""
    if token_end >= line_end or "+" in token or "/" in token:
        return False
    first = view[token_end]
    if first == ":":
        return token_end + 1 == line_end or view[token_end + 1] in " \t"
    if first in " \t":
        after = token_end + 1
        while after < line_end and view[after] in " \t":
            after += 1
        return after < line_end and view[after] == "="
    return False


def _has_unambiguous_double_padding(token: str) -> bool:
    return token.endswith("==") and (len(token) >= 20 or "+" in token or "/" in token)


def _pem_token_end(
    token: str, view: str, token_end: int, line_end: int, *, crossed_blank: bool = False
) -> tuple[int, bool] | None:
    """Return (end_pos, ended_with_pad) for a body token, or None for ordinary log text."""
    if _has_unambiguous_double_padding(token):
        # Padding ends a base64 stream; anything glued on behind it is still key material.
        while token_end < line_end and view[token_end] in _B64_CHARS:
            token_end += 1
        return token_end, True
    if token.endswith("="):
        if len(token) < 20 and not token.endswith("=="):
            # A short field can have any value, including whitespace or structured data.
            return (token_end, True) if _is_pem_terminator(view[token_end:line_end]) else None
        if _is_assignment_value(view, token_end, line_end):
            return None
        return token_end, True
    if len(token) >= 20:
        if not crossed_blank and _is_diagnostic_or_spaced_assignment(token, view, token_end, line_end):
            return None
        return token_end, False
    if _is_pem_terminator(view[token_end:line_end]):
        return token_end, False
    return None


def _consume_same_line_tokens(view: str, pos: int, line_end: int) -> tuple[int, bool]:
    """Consume long fragments or clearly double-padded fragments on the current line."""
    ended_with_pad = False
    while pos < line_end:
        m = _PEM_SAME_LINE_TOKEN_RE.match(view, pos)
        if m is None or m.end() > line_end:
            break
        token = m.group(1)
        if len(token) < 20 and not _has_unambiguous_double_padding(token):
            break
        matched = _pem_token_end(token, view, m.end(), line_end)
        if matched is None:
            break
        pos, ended_with_pad = matched
        if ended_with_pad:
            break
    return pos, ended_with_pad


def _next_line_start(view: str, content_end: int) -> int | None:
    """Return the start index of the line after content_end, or None at EOF."""
    n = len(view)
    if content_end >= n:
        return None
    if view[content_end] == "\r":
        return content_end + 2 if content_end + 1 < n and view[content_end + 1] == "\n" else None
    if view[content_end] == "\n":
        return content_end + 1
    return None


def _is_armor_header_line(line: str) -> bool:
    """Match an optional PGP/PEM header line without crossing quotes or BEGIN/END markers."""
    stripped = line.lstrip(" \t")
    return (
        _PEM_ARMOR_HEADER_RE.fullmatch(stripped) is not None
        and _PEM_BEGIN_RE.search(stripped) is None
        and _PEM_END_RE.search(stripped) is None
    )


def _lookahead_pem_body_line(
    view: str, probe: int, allow_armor_header: bool
) -> tuple[int, int, bool] | None:
    """Advance across blank lines (and leading armor headers) only if a valid Base64 line follows."""
    n = len(view)
    crossed_blank = False
    saw_armor_header = False
    saw_blank_after_header = False
    while probe < n:
        content_end = _line_bounds(view, probe)
        line = view[probe:content_end]
        if not line.strip(" \t"):
            crossed_blank = True
            if saw_armor_header:
                saw_blank_after_header = True
            nxt = _next_line_start(view, content_end)
            if nxt is None:
                return None
            probe = nxt
            continue
        if allow_armor_header and not saw_blank_after_header and _is_armor_header_line(line):
            saw_armor_header = True
            nxt = _next_line_start(view, content_end)
            if nxt is None:
                return None
            probe = nxt
            continue
        if saw_armor_header and not saw_blank_after_header:
            return None
        m = _PEM_BODY_TOKEN_RE.match(view, probe)
        if m is None or m.end(1) > content_end:
            return None
        token = m.group(1)
        matched = _pem_token_end(token, view, m.end(1), content_end, crossed_blank=crossed_blank)
        if matched is None:
            return None
        end, ended_with_pad = matched
        if not ended_with_pad:
            end, ended_with_pad = _consume_same_line_tokens(view, end, content_end)
        # Only alphabetic fragments can be ordinary words. Exclude the log suffix.
        if (
            crossed_blank
            and not ended_with_pad
            and len(token) >= 20
            and not _PEM_NON_ALPHA_RE.search(view, m.start(1), end)
            and not _is_pem_terminator(view[end:content_end])
        ):
            return None
        return end, content_end, ended_with_pad
    return None


def _truncated_pem_end(view: str, start: int) -> int:
    """Scan past base64 body lines of a PEM block cut off before its END marker."""
    pos = start
    n = len(view)
    has_body = False
    ended_with_pad = False
    if pos < n and view[pos] not in " \t\r\n":
        content_end = _line_bounds(view, pos)
        m = _PEM_BODY_TOKEN_RE.match(view, pos)
        if m and m.end(1) <= content_end:
            matched = _pem_token_end(m.group(1), view, m.end(1), content_end)
            if matched is not None:
                pos, ended_with_pad = matched
                has_body = True
    if not ended_with_pad:
        content_end = _line_bounds(view, pos)
        next_pos, ended_with_pad = _consume_same_line_tokens(view, pos, content_end)
        if next_pos > pos:
            pos = next_pos
            has_body = True
    if has_body and (ended_with_pad or view[pos : _line_bounds(view, pos)].strip(" \t")):
        return pos
    while pos < n:
        content_end = _line_bounds(view, pos)
        if view[pos:content_end].strip(" \t"):
            break
        probe = _next_line_start(view, content_end)
        if probe is None:
            break
        found_line = _lookahead_pem_body_line(view, probe, allow_armor_header=not has_body)
        if found_line is None:
            break
        pos, line_end, ended_with_pad = found_line
        has_body = True
        if ended_with_pad or view[pos:line_end].strip(" \t"):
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
