"""Byte-level sealing (docs/protocol.md §5.2 / G22) + deterministic content-coding.

The ``response_hash`` is SHA-256 over the response body's raw UTF-8 bytes with
ONLY the top-level ``llm_signature`` member removed — **at the byte level**, never
by deserialize→re-serialize (which would drift whitespace / key order / member
order and open a tamper-escape surface where two implementations compute
different hashes). Relays add or replace that single member (§13); the client
strips it. The helpers here are the exact inverses used on both sides.

Assumption (documented): engine response bodies are compact JSON. The strip is an
exact inverse for compact bodies; whitespace-heavy bodies are best-effort.
"""

from __future__ import annotations

import json
import zlib

try:  # in-package import
    from .canonical import canonicalize_bytes
    from .errors import (
        ERR_DEPTH_EXCEEDED,
        ERR_ENCODING,
        ERR_INVALID_ENVELOPE,
        ERR_JCS,
        SignatureError,
    )
    from .hashing import sha256_hex
    from .wire import JSONNestingTooDeep, parse_json_strict
except ImportError:  # standalone (tests put the module dir on sys.path)
    from canonical import canonicalize_bytes
    from errors import (
        ERR_DEPTH_EXCEEDED,
        ERR_ENCODING,
        ERR_INVALID_ENVELOPE,
        ERR_JCS,
        SignatureError,
    )
    from hashing import sha256_hex
    from wire import JSONNestingTooDeep, parse_json_strict

LLM_SIGNATURE_MEMBER = "llm_signature"
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB bounded decompression cap

_WS = b" \t\n\r"
_COMMA = 0x2C
_COLON = 0x3A
_QUOTE = 0x22
_LBRACE = 0x7B
_RBRACE = 0x7D
_LBRACKET = 0x5B
_RBRACKET = 0x5D
_BACKSLASH = 0x5C


class _MemberSpan:
    __slots__ = ("key_start", "key_end", "value_start", "value_end")

    def __init__(self, key_start, key_end, value_start, value_end):
        self.key_start = key_start
        self.key_end = key_end
        self.value_start = value_start
        self.value_end = value_end


def _skip_ws(raw: bytes, i: int) -> int:
    n = len(raw)
    while i < n and raw[i] in _WS:
        i += 1
    return i


def _scan_string(raw: bytes, i: int) -> int:
    """raw[i] must be '\"'; return index just past the closing quote."""
    n = len(raw)
    i += 1
    while i < n:
        c = raw[i]
        if c == _BACKSLASH:
            i += 2
            continue
        if c == _QUOTE:
            return i + 1
        i += 1
    raise SignatureError(ERR_ENCODING, "unterminated JSON string")


def _scan_value(raw: bytes, i: int) -> int:
    i = _skip_ws(raw, i)
    if i >= len(raw):
        raise SignatureError(ERR_ENCODING, "unexpected end of input in value")
    c = raw[i]
    if c == _QUOTE:
        return _scan_string(raw, i)
    if c == _LBRACE:
        return _scan_container(raw, i, _LBRACE, _RBRACE)
    if c == _LBRACKET:
        return _scan_container(raw, i, _LBRACKET, _RBRACKET)
    n = len(raw)
    while i < n and raw[i] not in _WS and raw[i] not in (_COMMA, _RBRACE, _RBRACKET):
        i += 1
    return i


def _scan_container(raw: bytes, i: int, open_byte: int, close_byte: int) -> int:
    n = len(raw)
    depth = 0
    while i < n:
        c = raw[i]
        if c == _QUOTE:
            i = _scan_string(raw, i)
            continue
        if c == open_byte:
            depth += 1
        elif c == close_byte:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise SignatureError(ERR_ENCODING, "unterminated JSON container")


def _decode_key(raw: bytes, key_start: int, key_end: int) -> str:
    # Member location only (not the hashed content), so decoding the key token
    # with json for escape handling is acceptable here.
    token = raw[key_start:key_end]
    try:
        return json.loads(token.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SignatureError(ERR_ENCODING, f"invalid object key: {exc}") from exc


def _find_member(raw: bytes, member: str):
    """Return the _MemberSpan for top-level ``member``, or None if absent.

    Scans the entire top-level object so duplicate keys (including duplicate
    ``llm_signature`` or duplicate content keys) are rejected fail-closed.
    """
    i = _skip_ws(raw, 0)
    if i >= len(raw) or raw[i] != _LBRACE:
        raise SignatureError(
            ERR_INVALID_ENVELOPE, "top-level JSON value is not an object"
        )
    i = _skip_ws(raw, i + 1)
    if i < len(raw) and raw[i] == _RBRACE:
        trailing = _skip_ws(raw, i + 1)
        if trailing != len(raw):
            raise SignatureError(
                ERR_ENCODING, "trailing bytes after top-level JSON object"
            )
        return None  # empty object
    seen_keys: set[str] = set()
    found = None
    while True:
        i = _skip_ws(raw, i)
        if i >= len(raw) or raw[i] != _QUOTE:
            raise SignatureError(ERR_ENCODING, "expected object key (string)")
        key_start = i
        key_end = _scan_string(raw, i)
        i = _skip_ws(raw, key_end)
        if i >= len(raw) or raw[i] != _COLON:
            raise SignatureError(ERR_ENCODING, "expected ':' after key")
        value_start = _skip_ws(raw, i + 1)
        value_end = _scan_value(raw, value_start)
        key_name = _decode_key(raw, key_start, key_end)
        if key_name in seen_keys:
            raise SignatureError(
                ERR_INVALID_ENVELOPE,
                f"duplicate top-level object key: {key_name!r}",
            )
        seen_keys.add(key_name)
        if key_name == member:
            found = _MemberSpan(key_start, key_end, value_start, value_end)
        i = _skip_ws(raw, value_end)
        if i < len(raw) and raw[i] == _COMMA:
            i += 1
        elif i < len(raw) and raw[i] == _RBRACE:
            trailing = _skip_ws(raw, i + 1)
            if trailing != len(raw):
                raise SignatureError(
                    ERR_ENCODING, "trailing bytes after top-level JSON object"
                )
            return found
        else:
            raise SignatureError(ERR_ENCODING, "expected ',' or '}' between members")


def _top_level_object_close(raw: bytes) -> int:
    i = _skip_ws(raw, 0)
    if i >= len(raw) or raw[i] != _LBRACE:
        raise SignatureError(
            ERR_INVALID_ENVELOPE, "top-level JSON value is not an object"
        )
    return _scan_container(raw, i, _LBRACE, _RBRACE) - 1  # index of '}'


def _is_empty_object(raw: bytes, close: int) -> bool:
    i = _skip_ws(raw, 0)  # at '{'
    i = _skip_ws(raw, i + 1)
    return i >= close


def strip_top_level_member(
    raw: bytes, member: str = LLM_SIGNATURE_MEMBER, *, required: bool = False
) -> bytes:
    """Remove the top-level ``member`` (plus one adjacent comma), byte-for-byte.

    Returns ``raw`` unchanged when the member is absent and ``required`` is false.
    """
    raw = bytes(raw)
    span = _find_member(raw, member)
    if span is None:
        if required:
            raise SignatureError(
                ERR_INVALID_ENVELOPE, f"no top-level {member!r} member"
            )
        return raw
    # Remove the member plus exactly one adjacent comma (preceding preferred).
    j = span.key_start - 1
    while j >= 0 and raw[j] in _WS:
        j -= 1
    if j >= 0 and raw[j] == _COMMA:
        removal_start, removal_end = j, span.value_end
    else:
        removal_start = span.key_start
        k = span.value_end
        while k < len(raw) and raw[k] in _WS:
            k += 1
        removal_end = k + 1 if (k < len(raw) and raw[k] == _COMMA) else span.value_end
    return raw[:removal_start] + raw[removal_end:]


def set_top_level_member(raw: bytes, member: str, value_bytes: bytes) -> bytes:
    """Replace the top-level ``member`` value, or insert it before the closing brace.

    All other bytes are preserved. Used by re-signing relays (§13 step 4).
    """
    raw = bytes(raw)
    value_bytes = bytes(value_bytes)
    span = _find_member(raw, member)
    if span is not None:
        return raw[: span.value_start] + value_bytes + raw[span.value_end :]
    close = _top_level_object_close(raw)
    empty = _is_empty_object(raw, close)
    prefix = b"" if empty else b","
    key_json = json.dumps(member).encode("utf-8")
    insert = prefix + key_json + b":" + value_bytes
    return raw[:close] + insert + raw[close:]


def _decompress_bounded(
    raw: bytes, wbits: int, max_bytes: int, *, allow_concat: bool = False
) -> bytes:
    """Decompress a zlib/gzip stream with a strict output byte cap."""
    buf = raw
    chunks: list[bytes] = []
    total = 0
    while True:
        dec = zlib.decompressobj(wbits)
        remaining = max_bytes - total
        out = dec.decompress(buf, remaining + 1)
        total += len(out)
        if total > max_bytes or dec.unconsumed_tail:
            raise SignatureError(
                ERR_ENCODING,
                f"decompressed body exceeds maximum allowed size ({max_bytes} bytes)",
            )
        chunks.append(out)
        tail = dec.flush(max_bytes - total + 1)
        total += len(tail)
        if total > max_bytes:
            raise SignatureError(
                ERR_ENCODING,
                f"decompressed body exceeds maximum allowed size ({max_bytes} bytes)",
            )
        chunks.append(tail)
        if not dec.eof:
            raise SignatureError(ERR_ENCODING, "truncated compressed stream")
        if allow_concat and dec.unused_data:
            buf = dec.unused_data
            continue
        if dec.unused_data:
            raise SignatureError(ERR_ENCODING, "trailing data after compressed stream")
        break
    return b"".join(chunks)


def decode_content_encoding(
    body: bytes, encoding, *, max_bytes: int = MAX_DECOMPRESSED_BYTES
):
    """Deterministically remove a content-coding to obtain the raw JSON bytes (§5.2).

    Supports ``identity``/absent, ``gzip`` and ``deflate``, enforcing a bounded
    decompression size limit (``max_bytes``). Other encodings (e.g. ``br``)
    require a deterministic decoder and are rejected in this build.
    """
    if encoding is None:
        return body
    enc = encoding.strip().lower()
    if enc in ("", "identity"):
        return body
    if enc == "gzip":
        if not body:
            return b""
        try:
            return _decompress_bounded(
                body, 16 + zlib.MAX_WBITS, max_bytes, allow_concat=True
            )
        except (zlib.error, OSError) as exc:
            raise SignatureError(ERR_ENCODING, f"gzip decode failed: {exc}") from exc
    if enc == "deflate":
        try:
            return _decompress_bounded(body, zlib.MAX_WBITS, max_bytes)
        except (zlib.error, SignatureError) as exc:
            if isinstance(exc, SignatureError) and "exceeds maximum allowed size" in exc.message:
                raise
            try:
                return _decompress_bounded(body, -zlib.MAX_WBITS, max_bytes)
            except zlib.error as exc2:
                raise SignatureError(
                    ERR_ENCODING, f"deflate decode failed: {exc2}"
                ) from exc2
    raise SignatureError(
        ERR_ENCODING, f"unsupported Content-Encoding: {encoding!r}"
    )


def _jcs_anchor(raw: bytes) -> str:
    """jcs-mode content anchor (§5.2): strict-parse, then JCS-canonicalize.

    Non-protocol exceptions are mapped to §9 codes here (P2c / audit F9 +
    security P2-2) so that every caller catching ``SignatureError`` alone —
    relay, LiteLLM plugin, CLI verifier — reports a clean code instead of a
    raw ``ValueError`` / ``RecursionError`` escaping as an HTTP 500.
    """
    try:
        parsed = parse_json_strict(raw)
    except JSONNestingTooDeep:
        raise SignatureError(
            ERR_DEPTH_EXCEEDED, "response body nesting too deep to parse"
        ) from None
    except RecursionError as exc:  # defensive; wire maps this to JSONNestingTooDeep
        raise SignatureError(
            ERR_DEPTH_EXCEEDED, "response body nesting too deep to parse"
        ) from exc
    except ValueError as exc:
        raise SignatureError(
            ERR_INVALID_ENVELOPE, f"response body is not valid JSON: {exc}"
        ) from exc
    try:
        return sha256_hex(canonicalize_bytes(parsed))
    except RecursionError as exc:
        raise SignatureError(
            ERR_DEPTH_EXCEEDED, "response body nesting too deep to canonicalize"
        ) from exc
    except (ValueError, SignatureError) as exc:
        raise SignatureError(ERR_JCS, f"JCS canonicalization failed: {exc}") from exc


def response_hash(body: bytes, encoding=None, *, hash_mode: str = "bytes") -> str:
    """§5.2 (v0.7 / ADR-020): ``sha256`` over the body with llm_signature stripped.

    ``hash_mode`` selects how the remaining content is digested:

    - ``"bytes"`` (default, v0.6/G22): strip the single top-level
      ``llm_signature`` member at the BYTE level and hash the raw UTF-8 bytes.
      No deserialize→reserialize. This is the strongest mode and requires the
      hop to be byte-preserving.
    - ``"jcs"`` (v0.7 content anchor): strip the top-level ``llm_signature``
      member, then parse the remaining JSON and digest its RFC 8785 (JCS)
      canonical form. This survives gateways that deserialize/serialize the
      body (reordering keys, injecting empty containers) because it anchors
      CONTENT, not bytes. Any field add/remove/value change still mismatches.

    The strip only applies when the body is a top-level JSON object — the only
    place a top-level ``llm_signature`` can live. Empty or non-object bodies
    have no top-level member to strip: in ``bytes`` mode they are hashed
    as-is (so an empty body hashes to ``sha256("")`` instead of failing
    structural validation); in ``jcs`` mode they go through the same
    parse+canonicalize path, and a body that is not valid JSON raises
    ``SignatureError`` (``invalid_envelope`` / ``jcs_error`` /
    ``depth_exceeded``) instead of leaking a raw exception (P2c / audit F9).
    """
    try:  # in-package import
        from .envelope import HASH_MODE_JCS
    except ImportError:  # standalone (tests put the module dir on sys.path)
        from envelope import HASH_MODE_JCS

    raw = decode_content_encoding(body, encoding)
    i = _skip_ws(raw, 0)
    if i >= len(raw) or raw[i] != _LBRACE:
        # Non-object body: nothing to strip. bytes mode hashes raw; jcs mode
        # canonicalizes the parsed value (which for non-objects is just the
        # value itself) for a stable content anchor.
        if hash_mode == HASH_MODE_JCS:
            return _jcs_anchor(raw)
        return sha256_hex(raw)

    stripped = strip_top_level_member(raw, LLM_SIGNATURE_MEMBER, required=False)
    if hash_mode == HASH_MODE_JCS:
        return _jcs_anchor(stripped)
    return sha256_hex(stripped)