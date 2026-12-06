"""Wire-level parsing + encoding helpers.

Covers the parsing rules of docs/protocol.md §3 item 6 and the header encoding
of §2.2:

* ``parse_json_strict`` — decode UTF-8 and parse JSON while **rejecting duplicate
  keys**, NaN/Infinity literals, invalid UTF-8 / lone surrogates, and past-budget
  nesting (``JSONNestingTooDeep``). The protocol requires its own
  parser rather than a language-default deserializer (a default parser silently
  collapses duplicate keys, which is a signature-evasion surface).
* base64url without padding — the ``X-LLM-Signature`` header carrier (§2.2).

Pure stdlib; importable standalone in offline tests.
"""

from __future__ import annotations

import base64
import json


class JSONNestingTooDeep(ValueError):
    """Nesting exceeded the parser's recursion budget (P2c).

    A ``ValueError`` subclass so the documented ``parse_json_strict`` contract
    holds, but typed so callers (``sealing._jcs_anchor``) can map it to
    ``depth_exceeded`` instead of a generic invalid-input code.
    """


def _reject_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate object key: {key!r}")
        obj[key] = value
    return obj


def _reject_constants(name):
    # RFC 8259: NaN / Infinity / -Infinity are not valid JSON. Accepting them
    # would let a malicious origin inject values no other parser agrees on
    # (audit P2-2: they used to escape as raw ValueErrors from canonicalize).
    raise ValueError(f"invalid JSON number literal: {name}")


def _reject_lone_surrogates(value) -> None:
    """Reject lone UTF-16 surrogate code points (U+D800..U+DFFF) anywhere in *value*.

    Iterative traversal avoids recursion limits on deeply nested payloads while
    enforcing §4 item 6 against escaped surrogates (e.g. ``\\ud800``) that
    ``json.loads`` accepts on Python str objects.
    """
    stack = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            for ch in cur:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise ValueError(
                        "lone surrogate code point is not valid Unicode/JSON"
                    )
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def parse_json_strict(raw):
    """Parse ``raw`` (UTF-8 JSON) rejecting duplicate keys / invalid UTF-8.

    Raises ``ValueError`` on invalid UTF-8, duplicate keys, NaN/Infinity
    literals, malformed JSON, or nesting past the recursion budget (the last
    as :class:`JSONNestingTooDeep`).
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("parse_json_strict expects bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8: {exc}") from exc
    # Raw UTF-8 surrogate byte sequences fail decoding above; escaped
    # surrogates (e.g. \ud800) are rejected iteratively below.
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constants,
        )
    except RecursionError as exc:
        raise JSONNestingTooDeep("JSON nesting too deep") from exc
    except ValueError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc
    _reject_lone_surrogates(parsed)
    return parsed


def b64url_encode(data: bytes) -> str:
    """base64url-encode ``data`` without padding (§2.2 header form)."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode a base64url string (padding optional on input)."""
    if not isinstance(text, str):
        raise TypeError("b64url_decode expects str")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"invalid base64url: {exc}") from exc