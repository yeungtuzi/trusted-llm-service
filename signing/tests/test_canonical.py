"""Offline vectors for the RFC 8785 canonicalizer (docs/protocol.md §3, P6).

These are the shared foundation vectors: both the Python signer and the DSH
(TypeScript) verifier must agree on them. They cover structure, string escaping,
UTF-16 key ordering (including the non-BMP case P6 calls out), integer
serialization, and -0 normalisation.
"""

import json

import pytest

from canonical import canonicalize, canonicalize_bytes


def test_empty_containers():
    assert canonicalize({}) == "{}"
    assert canonicalize([]) == "[]"


def test_scalars():
    assert canonicalize(None) == "null"
    assert canonicalize(True) == "true"
    assert canonicalize(False) == "false"
    assert canonicalize(0) == "0"
    assert canonicalize(-1) == "-1"


def test_object_keys_sorted_ascii():
    assert canonicalize({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_nested_and_array_order_preserved():
    obj = {"a": [3, 1, 2], "b": {"z": 0, "y": 0}}
    assert canonicalize(obj) == '{"a":[3,1,2],"b":{"y":0,"z":0}}'


def test_string_escaping():
    # tab, newline, quote, backslash, and a control char (< 0x20 -> \uXXXX lower).
    obj = {"a": "tab\tnl\nq\"b\\s\u0001"}
    assert canonicalize(obj) == '{"a":"tab\\tnl\\nq\\"b\\\\s\\u0001"}'


def test_non_ascii_emitted_as_raw_utf8():
    assert canonicalize("café") == '"café"'
    assert canonicalize_bytes("café") == '"café"'.encode("utf-8")


def test_utf16_key_order_non_bmp():
    # RFC 8785 orders keys by UTF-16 code units, NOT code points.
    # U+FFFD is one code unit (0xFFFD); U+1F600 is a surrogate pair
    # (0xD83D 0xDE00). Code-point order would put U+FFFD first; UTF-16 order
    # puts U+1F600 (0xD83D) first. This is the P6 non-BMP boundary case.
    obj = {"\uFFFD": 1, "\U0001F600": 2}
    assert canonicalize(obj) == '{"\U0001F600":2,"\uFFFD":1}'


def test_integer_serialization():
    obj = {"v": 1, "issued_at": 1764891234}
    assert canonicalize(obj) == '{"issued_at":1764891234,"v":1}'


def test_negative_zero_normalises():
    assert canonicalize(-0.0) == "0"
    assert canonicalize({"n": -0.0}) == '{"n":0}'


def test_simple_floats_shortest_roundtrip():
    # Floats are outside the protocol's signed domain, but in-domain values must
    # be stable + match ECMAScript Number::toString byte-for-byte (A3, wave-2):
    assert canonicalize(0.5) == "0.5"
    assert canonicalize(1.5) == "1.5"
    assert canonicalize(3.14) == "3.14"
    assert canonicalize(2.0) == "2"  # integral float -> integer form
    # Non-exponential decimal forms below 1: the ECMAScript threshold is n <= -6,
    # so 1e-5 / 1e-6 serialise as plain decimals (Python repr would say "1e-05").
    assert canonicalize(1e-5) == "0.00001"
    assert canonicalize(1e-6) == "0.000001"
    assert canonicalize(-1e-5) == "-0.00001"
    assert canonicalize(0.00123456) == "0.00123456"
    assert canonicalize(123.456) == "123.456"
    assert canonicalize(1e15) == "1000000000000000"


def test_out_of_domain_numbers_rejected():
    # Protocol §3 item 5 (D6/ADR-028): numbers requiring exponential notation
    # or beyond ±(2**53 - 1) are FORBIDDEN — canonicalization raises (mapped to
    # jcs_error by sealing._jcs_anchor) instead of emitting Python-style repr.
    for bad in (1e-7, -1e-7, 1e21, float(2**53), 1e-299):
        with pytest.raises(ValueError, match="forbidden"):
            canonicalize({"n": bad})
    # Integers beyond the safe range: a JS verifier cannot represent them.
    with pytest.raises(ValueError, match="forbidden"):
        canonicalize({"n": 2**53})
    with pytest.raises(ValueError, match="forbidden"):
        canonicalize({"n": -(2**53)})
    # Boundary values themselves remain legal.
    assert canonicalize(2**53 - 1) == "9007199254740991"
    assert canonicalize(float(2**53 - 1)) == "9007199254740991"


def test_nan_inf_rejected():
    with pytest.raises(ValueError):
        canonicalize(float("nan"))
    with pytest.raises(ValueError):
        canonicalize(float("inf"))


def test_lone_surrogate_rejected():
    with pytest.raises(ValueError, match="surrogate"):
        canonicalize("\ud800")
    with pytest.raises(ValueError, match="surrogate"):
        canonicalize({"\udfff": 1})


def test_unsupported_type_rejected():
    with pytest.raises(TypeError):
        canonicalize({"a": {1, 2, 3}})  # sets are not JSON


def test_roundtrip_stability():
    obj = {
        "z": 1,
        "a": {"q": [1, 2, {"b": "x", "a": "y"}], "p": None},
        "m": "héllo\u00e9",
    }
    first = canonicalize(obj)
    # Re-parsing the canonical form must reproduce it byte-for-byte.
    assert canonicalize(json.loads(first)) == first
    assert canonicalize_bytes(obj) == first.encode("utf-8")


def test_protocol_sign_input_shape():
    # A signature-input-shaped object (all strings/ints, as the real envelope is):
    # canonical form must be deterministic and free of floats.
    sign_input = {
        "v": 1,
        "alg": "ed25519",
        "key_id": "origin-qwen3-01",
        "role": "origin",
        "deployment_id": "qwen3-06b-cpu-01",
        "model": "qwen3-0.6b",
        "client_digest": "sha256:5f1c",
        "request_hash": "sha256:aa11",
        "nonce": "b3f1c2d4",
        "response_hash": "sha256:8a3d",
        "issued_at": 1764891234,
        "sig": "A" * 86,
    }
    out = canonicalize(sign_input)
    assert out.startswith('{"alg":"ed25519"')
    assert '"issued_at":1764891234' in out
    assert '"v":1' in out
    # Deterministic across calls.
    assert canonicalize(sign_input) == out