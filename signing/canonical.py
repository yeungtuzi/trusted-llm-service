"""RFC 8785 (JSON Canonicalization Scheme, JCS) for the wire protocol.

Implements the canonicalization that the signature input is built from
(docs/protocol.md §3). Rules enforced here:

* object keys sorted by **UTF-16 code unit** value (not code point) — §3.2.3;
* array element order preserved;
* strings escaped per JSON with lowercase ``\\uXXXX`` for control chars < 0x20,
  non-ASCII emitted as raw UTF-8 — §3.2.2;
* no whitespace anywhere;
* numbers: ``-0`` normalises to ``0``; integers serialize as integers.

Domain note (docs/protocol.md §3 item 5, D6/ADR-028): the protocol pins
numeric content to ``-(2**53 - 1) .. 2**53 - 1`` with **no exponent notation**,
and the signature input contains only strings and integers (hashes, key ids,
``v``, ``issued_at``). Floats therefore never appear in signed content, but
``_serialize_number`` still enforces the pinned domain rather than guessing:

* in-domain floats are serialised per the ECMAScript ``Number::toString``
  non-exponential rules (e.g. ``1e-05`` -> ``"0.00001"``, integral floats ->
  integer form), matching RFC 8785 and the JS reference implementation
  byte-for-byte;
* floats whose shortest round-trip form would require exponent notation
  (``n > 21`` or ``n <= -6`` in the ECMAScript digit/exponent normalisation),
  or whose magnitude exceeds ``2**53 - 1``, **raise** ``ValueError`` — the
  protocol forbids them (rejected as ``jcs_error``); ``repr()``-style Python
  output (``1e-07``) is never emitted.

Integer values beyond ``±(2**53 - 1)`` raise for the same reason (a JS
verifier cannot represent them exactly).

Duplicate-key rejection is a *parser* concern (wire layer), not this module:
``canonicalize`` operates on an already-decoded object.
"""

from __future__ import annotations

import math

__all__ = ["canonicalize", "canonicalize_bytes"]

# JSON-mandated single-character escapes (RFC 8259 / RFC 8785 §3.2.2).
_SIMPLE_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _utf16_code_units(text: str):
    """Yield the UTF-16 code unit values of ``text`` (RFC 8785 key ordering).

    Code points >= 0x10000 become a surrogate pair (two code units), matching
    how ECMAScript orders strings. This is what makes a key containing a
    non-BMP character sort differently from a naive code-point sort.
    """
    for ch in text:
        cp = ord(ch)
        if cp < 0x10000:
            yield cp
        else:
            adjusted = cp - 0x10000
            yield 0xD800 + (adjusted >> 10)
            yield 0xDC00 + (adjusted & 0x3FF)


def _sort_keys(keys):
    return sorted(keys, key=lambda k: tuple(_utf16_code_units(k)))


def _escape_string(text: str) -> str:
    out = ['"']
    for ch in text:
        cp = ord(ch)
        simple = _SIMPLE_ESCAPES.get(cp)
        if simple is not None:
            out.append(simple)
        elif cp < 0x20:
            # Control characters: \uXXXX with lowercase hex (matches JCS/JSON.stringify).
            out.append("\\u%04x" % cp)
        elif 0xD800 <= cp <= 0xDFFF:
            # Lone surrogate: forbidden by protocol §4 item 6 (not valid Unicode/UTF-8).
            raise ValueError("JCS: lone surrogate code point is forbidden")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _shortest_digits_exponent(value: float):
    """Shortest round-trip decimal digits and exponent (ECMA-262 normalisation).

    Returns ``(s, n)`` where ``s`` is an integer with ``10**(k-1) <= s < 10**k``
    (``k = len(str(s))``) and ``s * 10**(n - k) == value`` — the normalisation
    ECMAScript ``Number::toString`` is specified over. ``value`` must be finite
    and non-zero.
    """
    for precision in range(1, 18):
        text = "%.*e" % (precision - 1, value)  # e.g. "1.2345e+2"
        if float(text) == value:
            mantissa, _, exponent = text.partition("e")
            return int(mantissa.replace(".", "")), int(exponent) + 1
    # Unreachable for finite floats: repr() round-trips within 17 digits.
    raise ValueError(f"JCS: cannot normalise number {value!r}")  # pragma: no cover


def _serialize_number(value: float) -> str:
    if math.isnan(value) or math.isinf(value):
        raise ValueError("JCS: NaN/Infinity are not valid JSON numbers")
    if value == 0:
        return "0"  # normalises -0.0 -> "0" (protocol §3)
    sign = "-" if value < 0 else ""
    s, n = _shortest_digits_exponent(abs(value))
    k = len(str(s))
    # Protocol domain (docs/protocol.md §3 item 5; D6/ADR-028): a number whose
    # ECMAScript Number::toString form requires exponent notation (n > 21 or
    # n <= -6) is FORBIDDEN — this protocol rejects it (jcs_error) instead of
    # emitting Python-style "1e-07", which no JS verifier agrees with.
    if n > 21 or n <= -6:
        raise ValueError(
            "JCS: number requires exponential notation, forbidden by "
            "protocol §3 item 5 (D6/ADR-028)"
        )
    # Same clause: magnitudes beyond the safe integer range are forbidden
    # (a JS verifier cannot represent them exactly).
    if abs(value) > 2**53 - 1:
        raise ValueError(
            "JCS: number beyond safe integer range +/- (2**53 - 1), "
            "forbidden by protocol §3 item 5 (D6/ADR-028)"
        )
    if n >= k:
        return sign + str(s) + "0" * (n - k)  # integral form
    if n > 0:
        return sign + str(s)[:n] + "." + str(s)[n:]
    return sign + "0." + "0" * (-n) + str(s)


def _serialize(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, bool):  # pragma: no cover - caught above; defensive
        return "true" if value else "false"
    if isinstance(value, int):
        # Protocol §3 item 5 (D6/ADR-028): integers beyond ±(2**53 - 1) are
        # forbidden — a JS verifier cannot represent them exactly.
        if not -(2**53 - 1) <= value <= 2**53 - 1:
            raise ValueError(
                "JCS: integer beyond safe range +/- (2**53 - 1), forbidden "
                "by protocol §3 item 5 (D6/ADR-028)"
            )
        return str(value)
    if isinstance(value, float):
        return _serialize_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in _sort_keys(value.keys()):
            if not isinstance(key, str):
                raise TypeError(
                    "JCS: object keys must be strings, got "
                    f"{type(key).__name__}"
                )
            parts.append(_escape_string(key) + ":" + _serialize(value[key]))
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"JCS: unsupported type {type(value).__name__}")


def canonicalize(value) -> str:
    """Return the RFC 8785 canonical JSON string for ``value``."""
    return _serialize(value)


def canonicalize_bytes(value) -> bytes:
    """Return the RFC 8785 canonical JSON as UTF-8 bytes."""
    return canonicalize(value).encode("utf-8")