"""Generate ``protocol_vectors.json`` — the shared interop test corpus.

Both the Python reference verifier (this repo) and the TypeScript DSH-plugin
verifier must reproduce these byte-for-byte; that is the interoperability
contract referenced by the IETF draft.

Design notes:
* **Canonicalization** vectors carry hand-derived RFC 8785 / JCS expectations
  (ground truth), and the generator asserts the reference implementation
  matches them before writing — so a vector is never "whatever the impl did".
  The ``p6_nonbmp_utf16_order`` case is the discriminator that catches a naive
  code-point sort (a supplementary-plane char must sort before a BMP CJK char
  under UTF-16 code-unit ordering, the opposite of code-point ordering).
* **Hash** vectors use ``hashlib``/``gzip`` directly (independent of the impl).
* **Signature** vectors use fixed 32-byte seeds. Ed25519 signatures are
  deterministic, so a (seed, message, signature) triple is valid across
  implementations; ``sign_input_hex`` lets the TS side check canonicalization.

Run: ``python gen_vectors.py`` (writes ``protocol_vectors.json`` beside it).
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_DIR = os.path.dirname(HERE)
if MODULE_DIR not in sys.path:
    sys.path.insert(0, MODULE_DIR)

from canonical import canonicalize  # noqa: E402
from envelope import build_sign_input, canonical_envelope_bytes  # noqa: E402
from hashing import sha256_hex  # noqa: E402
from origin import OriginSigningConfig, RequestBinding, sign_origin_response_envelope  # noqa: E402
from registry import Registry, registry_from_dict  # noqa: E402
from relay import (  # noqa: E402
    RelaySigningConfig,
    build_relay_envelope,
    sign_relay_response_envelope,
    verify_upstream_chain,
)
from sealing import response_hash, set_top_level_member  # noqa: E402
from signing import (  # noqa: E402
    Ed25519PrivateKey,
    public_key_of,
    public_key_to_pem,
    sign_envelope,
    spki_sha256_hex,
    verify_envelope,
)
from verify import verify_response  # noqa: E402

PROTOCOL = "trusted-llm-service"
VERSION = "0.7"
NONCE = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
ISSUED_AT = 1764891234


def seed_key(seed_byte: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed_byte]) * 32)


def seed_hex(seed_byte: int) -> str:
    return (bytes([seed_byte]) * 32).hex()


# --- canonicalization (hand-derived JCS ground truth) ------------------------

# P6 discriminator code points (built via chr() to avoid literal-char ambiguity):
#   _P6_SUPP = U+10000, a supplementary char whose first UTF-16 unit is 0xD800
#   _P6_BMP  = U+E000, the first BMP code point above the surrogate range
_P6_SUPP = chr(0x10000)
_P6_BMP = chr(0xE000)

CANONICAL_CASES = [
    ("key_order_basic", "object keys sorted lexicographically",
     {"b": 1, "a": 2}, '{"a":2,"b":1}'),
    ("negative_zero", "-0 normalises to 0",
     {"a": -0.0}, '{"a":0}'),
    ("integers", "integers serialize without decimals",
     {"n": 42, "m": -7}, '{"m":-7,"n":42}'),
    ("string_quote_escape", "double quote escaped as \\\"",
     {"a": 'x"y'}, '{"a":"x\\"y"}'),
    ("control_char_escape", "control char as lowercase \\u00XX",
     {"a": "x\u0001y"}, '{"a":"x\\u0001y"}'),
    ("nested", "nested objects/arrays canonicalized recursively",
     {"b": [1, {"z": 0, "a": True}], "a": None},
     '{"a":null,"b":[1,{"a":true,"z":0}]}'),
    ("empty_containers", "empty object/array preserved",
     {"a": {}, "b": []}, '{"a":{},"b":[]}'),
    ("unicode_value_raw_utf8", "non-ASCII emitted as raw UTF-8, not \\u",
     {"a": "café"}, '{"a":"café"}'),
    ("array_order_preserved", "array element order is NOT sorted",
     [3, 1, 2], "[3,1,2]"),
    ("top_level_string", "bare string at top level",
     "hello", '"hello"'),
    ("max_safe_integer", "2^53-1 boundary serializes exactly",
     {"n": 2**53 - 1}, '{"n":9007199254740991}'),
    # A3 (wave-2): in-domain floats below 1 use the ECMAScript Number::toString
    # non-exponential rules (threshold n <= -6), NOT Python repr ("1e-05").
    ("tiny_decimal_ecma", "1e-5 serialises as plain decimal per ECMAScript rules",
     {"n": 1e-5}, '{"n":0.00001}'),
    # P6 discriminator: UTF-16 code-unit ordering vs code-point ordering.
    # "𐀀" (U+10000) begins with high surrogate 0xD800 (55296); U+E000 is the
    # first BMP code point above the surrogate range (0xE000 = 57344). UTF-16
    # compares first units 0xD800 < 0xE000, so "𐀀" sorts FIRST. A code-point
    # sort compares 0x10000 > 0xE000 and puts U+E000 first — the opposite.
    # (Everyday BMP chars like CJK/Hangul sit BELOW 0xD800, so they cannot
    # discriminate; the boundary char must be in 0xDC00..0xFFFF.)
    ("p6_nonbmp_utf16_order",
     "UTF-16 code-unit key ordering: supplementary char sorts before U+E000",
     {_P6_BMP: 2, _P6_SUPP: 1},
     '{"' + _P6_SUPP + '":1,"' + _P6_BMP + '":2}'),

]


def build_canonical_vectors():
    vectors = []
    for vid, description, value, expected in CANONICAL_CASES:
        got = canonicalize(value)
        assert got == expected, (
            f"canonical self-check failed for {vid!r}: {got!r} != {expected!r}"
        )
        vectors.append({
            "id": vid,
            "description": description,
            "input": value,
            "expected": expected,
        })
    return vectors


# --- hashing ------------------------------------------------------------------

def build_hash_vectors():
    vectors = []

    plain = b'{"model":"qwen3-0.6b","choices":[]}'
    vectors.append({
        "id": "sha256_hex_basic",
        "description": "sha256_hex prefixes the digest with sha256:",
        "body_hex": b"hello world".hex(),
        "encoding": None,
        "expected": "sha256:" + hashlib.sha256(b"hello world").hexdigest(),
    })
    vectors.append({
        "id": "response_hash_no_signature",
        "description": "response_hash of a body without llm_signature is sha256(body)",
        "body_hex": plain.hex(),
        "encoding": None,
        "expected": "sha256:" + hashlib.sha256(plain).hexdigest(),
    })

    # mtime=0: the gzip header must not embed wall-clock time, or the vector
    # file would not be byte-reproducible across regenerations (wave-2/A1 gate).
    gz = gzip.compress(plain, mtime=0)
    vectors.append({
        "id": "response_hash_gzip",
        "description": "response_hash decompresses gzip before hashing",
        "body_hex": gz.hex(),
        "encoding": "gzip",
        "expected": "sha256:" + hashlib.sha256(plain).hexdigest(),
    })

    # --- jcs (content anchor) vectors — v0.7 / ADR-020 -----------------------
    # jcs mode strips the top-level llm_signature, parses the remainder, and
    # digests its RFC 8785 canonical form. Canonicalization correctness is
    # pinned separately by the canonical vectors; here we pin the strip+parse+
    # digest composition. Expected values are derived with hashlib over
    # canonicalize(parsed_content), independent of response_hash.

    # (a) strip is exercised: the body carries a top-level llm_signature that
    #     must NOT contribute to the digest.
    jcs_content = b'{"id":"chatcmpl-1","object":"chat.completion","msg":"Hello!"}'
    jcs_body = (
        b'{"id":"chatcmpl-1","object":"chat.completion","llm_signature":"SIG",'
        b'"msg":"Hello!"}'
    )
    vectors.append({
        "id": "response_hash_jcs_strips_signature",
        "description": "jcs hash = sha256(JCS(parsed body minus top-level llm_signature))",
        "body_hex": jcs_body.hex(),
        "encoding": None,
        "hash_mode": "jcs",
        "expected": "sha256:" + hashlib.sha256(
            canonicalize(json.loads(jcs_content)).encode("utf-8")
        ).hexdigest(),
    })

    # (b) content anchor: two bodies with the same content but different byte
    #     order (and a signature member) produce the SAME jcs digest.
    jcs_reorder_a = b'{"a":1,"b":2,"llm_signature":"SIG"}'
    jcs_reorder_b = b'{"b":2,"a":1,"llm_signature":"SIG"}'
    jcs_reorder_expected = "sha256:" + hashlib.sha256(
        canonicalize({"a": 1, "b": 2}).encode("utf-8")
    ).hexdigest()
    vectors.append({
        "id": "response_hash_jcs_reorder_stable",
        "description": "jcs digest is stable across top-level key reordering (content anchor)",
        "body_hex": jcs_reorder_a.hex(),
        "encoding": None,
        "hash_mode": "jcs",
        "expected": jcs_reorder_expected,
    })
    vectors.append({
        "id": "response_hash_jcs_reorder_stable_b",
        "description": "same content, reordered bytes → identical jcs digest (pair with _reorder_stable)",
        "body_hex": jcs_reorder_b.hex(),
        "encoding": None,
        "hash_mode": "jcs",
        "expected": jcs_reorder_expected,
    })

    # (c) bytes mode is NOT reorder-stable (the v0.6 contrast, pinned so a
    #     regression cannot silently make bytes mode behave like jcs). Uses a
    #     signature-free body so the digest is purely byte-exact.
    bytes_reorder_body = b'{"b":2,"a":1}'
    vectors.append({
        "id": "response_hash_bytes_reorder_differs",
        "description": "bytes hash is byte-exact: differs from its key-reordered twin {\"a\":1,\"b\":2}",
        "body_hex": bytes_reorder_body.hex(),
        "encoding": None,
        "hash_mode": "bytes",
        "expected": "sha256:" + hashlib.sha256(bytes_reorder_body).hexdigest(),
    })

    # Cross-check against the implementation before emitting.
    for vector in vectors:
        body = bytes.fromhex(vector["body_hex"])
        if vector["id"] == "sha256_hex_basic":
            got = sha256_hex(body)
        else:
            got = response_hash(
                body, vector["encoding"], hash_mode=vector.get("hash_mode", "bytes")
            )
        assert got == vector["expected"], f"hash self-check failed: {vector['id']}"
    return vectors


# --- signing ------------------------------------------------------------------

def _origin_envelope(key_id: str, deployment_id: str):
    return {
        "v": 1,
        "alg": "ed25519",
        "key_id": key_id,
        "role": "origin",
        "deployment_id": deployment_id,
        "model": "qwen3-0.6b",
        "client_digest": sha256_hex(b"the-request-body"),
        "request_hash": sha256_hex(b"the-request-body"),
        "nonce": NONCE,
        "response_hash": sha256_hex(b"the-response-body"),
        "issued_at": ISSUED_AT,
    }


def _relay_envelope(key_id: str, deployment_id: str, parent_envelope: dict):
    envelope = _origin_envelope(key_id, deployment_id)
    envelope["role"] = "relay"
    envelope["child_hash"] = sha256_hex(b"the-response-body")
    # ADR-031 (wave-2/A1): synthetic fixture — the fictional received body is
    # b"the-response-body" and this relay declares bytes mode (no hash_mode
    # field), so child_content_hash equals the bytes digest of that body,
    # which coincides with child_hash/response_hash here.
    envelope["child_content_hash"] = sha256_hex(b"the-response-body")
    envelope["parent"] = canonicalize(parent_envelope)
    return envelope


def build_signature_vectors():
    vectors = []
    negative = []

    # Origin: sign + verify.
    origin_key = seed_key(1)
    origin_pub = public_key_of(origin_key)
    origin_env = _origin_envelope("origin-key-01", "origin-demo-01")
    origin_sig = sign_envelope(origin_env, origin_key)
    origin_sign_input = canonicalize(build_sign_input(origin_env)).encode("utf-8")
    assert verify_envelope({**origin_env, "sig": origin_sig}, origin_pub)
    vectors.append({
        "id": "ed25519_origin",
        "algorithm": "ed25519",
        "private_key_seed_hex": seed_hex(1),
        "public_key_pem": public_key_to_pem(origin_pub).decode("ascii"),
        "envelope": origin_env,
        "sign_input_hex": origin_sign_input.hex(),
        "expected_sig_b64url": origin_sig,
    })

    # Relay: signs over a parent envelope (exercises the parent/child_hash fields).
    relay_key = seed_key(2)
    relay_pub = public_key_of(relay_key)
    upstream = _origin_envelope("upstream-key-01", "upstream-demo-01")
    relay_env = _relay_envelope("relay-key-01", "relay-demo-01", upstream)
    relay_sig = sign_envelope(relay_env, relay_key)
    relay_sign_input = canonicalize(build_sign_input(relay_env)).encode("utf-8")
    assert verify_envelope({**relay_env, "sig": relay_sig}, relay_pub)
    vectors.append({
        "id": "ed25519_relay",
        "algorithm": "ed25519",
        "private_key_seed_hex": seed_hex(2),
        "public_key_pem": public_key_to_pem(relay_pub).decode("ascii"),
        "envelope": relay_env,
        "sign_input_hex": relay_sign_input.hex(),
        "expected_sig_b64url": relay_sig,
    })

    # Origin declaring hash_mode="jcs" (v0.7): hash_mode is inside the §4
    # sign-input, so this vector pins that a TS verifier must include it.
    jcs_key = seed_key(4)
    jcs_pub = public_key_of(jcs_key)
    jcs_body = b'{"id":"chatcmpl-1","object":"chat.completion","msg":"Hello!"}'
    jcs_env = _origin_envelope("origin-key-jcs-01", "origin-demo-jcs")
    jcs_env["hash_mode"] = "jcs"
    jcs_env["response_hash"] = "sha256:" + hashlib.sha256(
        canonicalize(json.loads(jcs_body)).encode("utf-8")
    ).hexdigest()
    jcs_sig = sign_envelope(jcs_env, jcs_key)
    jcs_sign_input = canonicalize(build_sign_input(jcs_env)).encode("utf-8")
    assert verify_envelope({**jcs_env, "sig": jcs_sig}, jcs_pub)
    vectors.append({
        "id": "ed25519_origin_jcs_hash_mode",
        "algorithm": "ed25519",
        "private_key_seed_hex": seed_hex(4),
        "public_key_pem": public_key_to_pem(jcs_pub).decode("ascii"),
        "envelope": jcs_env,
        "sign_input_hex": jcs_sign_input.hex(),
        "expected_sig_b64url": jcs_sig,
    })

    # Relay declaring hash_mode="jcs" + requested_model over a signed jcs origin (v0.7).
    jcs_relay_key = seed_key(5)
    jcs_relay_pub = public_key_of(jcs_relay_key)
    jcs_up_env = {**jcs_env, "sig": jcs_sig}
    jcs_relay_cfg = RelaySigningConfig(
        private_key=jcs_relay_key,
        key_id="relay-key-jcs-01",
        deployment_id="relay-demo-01",
        model="qwen3-0.6b",
        hash_mode="jcs",
    )
    jcs_relay_env = build_relay_envelope(
        upstream_envelope=jcs_up_env,
        child_hash=jcs_up_env["response_hash"],
        config=jcs_relay_cfg,
        received_body=jcs_body,
        response_body=jcs_body,
        issued_at=ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    jcs_relay_sig = sign_envelope(jcs_relay_env, jcs_relay_key)
    jcs_relay_sign_input = canonicalize(build_sign_input(jcs_relay_env)).encode("utf-8")
    assert verify_envelope({**jcs_relay_env, "sig": jcs_relay_sig}, jcs_relay_pub)
    vectors.append({
        "id": "ed25519_relay_jcs_v07",
        "algorithm": "ed25519",
        "private_key_seed_hex": seed_hex(5),
        "public_key_pem": public_key_to_pem(jcs_relay_pub).decode("ascii"),
        "envelope": jcs_relay_env,
        "sign_input_hex": jcs_relay_sign_input.hex(),
        "expected_sig_b64url": jcs_relay_sig,
    })

    # Negative: a signature over a DIFFERENT message must not verify this envelope.
    wrong_key = seed_key(3)
    tampered_env = dict(origin_env)
    tampered_env["issued_at"] = ISSUED_AT + 1  # different sign_input
    wrong_sig = sign_envelope(tampered_env, origin_key)
    assert not verify_envelope({**origin_env, "sig": wrong_sig}, origin_pub)
    negative.append({
        "id": "ed25519_rejects_foreign_signature",
        "algorithm": "ed25519",
        "public_key_pem": public_key_to_pem(origin_pub).decode("ascii"),
        "envelope": origin_env,
        "wrong_sig_b64url": wrong_sig,
    })

    return vectors, negative


# --- multi-hop chains (v0.7) --------------------------------------------------

def _registry_doc(entries):
    """Build a §8 registry JSON doc with out-of-band SPKI PEMs for interop vectors."""
    deployments = []
    for dep_id, role, model, key_id, priv in entries:
        pub = public_key_of(priv)
        deployments.append({
            "deployment_id": dep_id,
            "role": role,
            "model": model,
            "signs_every_response": True,
            "signing_keys": [
                {
                    "key_id": key_id,
                    "alg": "ed25519",
                    "spki_sha256": spki_sha256_hex(pub),
                    "valid_until": "2030-01-01T00:00:00Z",
                    "spki_pem": public_key_to_pem(pub).decode("ascii"),
                }
            ],
        })
    return {"version": 1, "deployments": deployments}


def _runtime_registry(doc: dict) -> Registry:
    from registry import registry_from_dict

    reg = registry_from_dict(doc)
    for dep in doc["deployments"]:
        rec = reg.get_deployment(dep["deployment_id"])
        for k_doc, k_obj in zip(dep["signing_keys"], rec.signing_keys):
            k_obj.spki_pem = k_doc["spki_pem"].encode("ascii")
    return reg


def build_chain_vectors():
    from datetime import datetime, timezone

    req_body = b'{"model":"qwen3-0.6b-alias","messages":[{"role":"user","content":"hi"}]}'
    origin_body_plain = (
        b'{"id":"chatcmpl-v07-1","object":"chat.completion","created":1764891234,'
        b'"model":"qwen3-0.6b","choices":[{"index":0,"message":{"role":"assistant",'
        b'"content":"Hello!"},"finish_reason":"stop"}]}'
    )
    reordered_plain = (
        b'{"model":"qwen3-0.6b","created":1764891234,"object":"chat.completion",'
        b'"id":"chatcmpl-v07-1","choices":[{"finish_reason":"stop","index":0,'
        b'"message":{"content":"Hello!","role":"assistant"}}]}'
    )
    injected_plain = (
        b'{"id":"chatcmpl-v07-1","created":1764891234,"model":"qwen3-0.6b",'
        b'"object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant",'
        b'"content":"Hello!"},"finish_reason":"stop","provider_specific_fields":{}}]}'
    )

    k_orig = seed_key(10)
    k_r1 = seed_key(11)
    k_r2 = seed_key(12)
    reg_doc = _registry_doc([
        ("origin-v07", "origin", "qwen3-0.6b", "origin-v07-k1", k_orig),
        ("relay1-v07", "relay", "qwen3-0.6b", "relay1-v07-k1", k_r1),
        ("relay2-v07", "relay", "qwen3-0.6b", "relay2-v07-k1", k_r2),
    ])
    reg = _runtime_registry(reg_doc)
    now_dt = datetime.fromtimestamp(ISSUED_AT + 10, timezone.utc)

    binding = RequestBinding(
        nonce=NONCE,
        client_digest=sha256_hex(req_body),
        request_hash=sha256_hex(req_body),
    )

    # 1) Valid 2-hop jcs chain (origin -> relay1 -> relay2)
    orig_jcs_cfg = OriginSigningConfig(
        private_key=k_orig,
        key_id="origin-v07-k1",
        deployment_id="origin-v07",
        model="qwen3-0.6b",
        hash_mode="jcs",
    )
    e_orig = sign_origin_response_envelope(
        binding=binding,
        response_body=origin_body_plain,
        config=orig_jcs_cfg,
        issued_at=ISSUED_AT,
    )
    body_orig = set_top_level_member(
        origin_body_plain, "llm_signature", canonical_envelope_bytes(e_orig)
    )
    r1_cfg = RelaySigningConfig(
        private_key=k_r1,
        key_id="relay1-v07-k1",
        deployment_id="relay1-v07",
        model="qwen3-0.6b",
        hash_mode="jcs",
    )
    e_r1 = sign_relay_response_envelope(
        upstream_envelope=e_orig,
        child_hash=e_orig["response_hash"],
        config=r1_cfg,
        received_body=origin_body_plain,
        response_body=reordered_plain,
        issued_at=ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    body_r1 = set_top_level_member(
        reordered_plain, "llm_signature", canonical_envelope_bytes(e_r1)
    )
    r2_cfg = RelaySigningConfig(
        private_key=k_r2,
        key_id="relay2-v07-k1",
        deployment_id="relay2-v07",
        model="qwen3-0.6b",
        hash_mode="jcs",
    )
    e_r2 = sign_relay_response_envelope(
        upstream_envelope=e_r1,
        child_hash=e_r1["response_hash"],
        config=r2_cfg,
        received_body=reordered_plain,
        response_body=origin_body_plain,
        issued_at=ISSUED_AT + 2,
        requested_model="qwen3-0.6b-alias",
    )
    body_r2 = set_top_level_member(
        origin_body_plain, "llm_signature", canonical_envelope_bytes(e_r2)
    )

    # 2) Valid mixed-mode chain (bytes origin + jcs relay with provider_specific_fields)
    orig_bytes_cfg = OriginSigningConfig(
        private_key=k_orig,
        key_id="origin-v07-k1",
        deployment_id="origin-v07",
        model="qwen3-0.6b",
        hash_mode="bytes",
    )
    e_orig_bytes = sign_origin_response_envelope(
        binding=binding,
        response_body=origin_body_plain,
        config=orig_bytes_cfg,
        issued_at=ISSUED_AT,
    )
    e_r1_mixed = sign_relay_response_envelope(
        upstream_envelope=e_orig_bytes,
        child_hash=e_orig_bytes["response_hash"],
        config=r1_cfg,
        received_body=origin_body_plain,
        response_body=injected_plain,
        issued_at=ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    body_r1_mixed = set_top_level_member(
        injected_plain, "llm_signature", canonical_envelope_bytes(e_r1_mixed)
    )

    # 3) Tampered final body over valid 2-hop jcs chain
    tampered_r2 = body_r2.replace(b'"Hello!"', b'"Hacked!"', 1)

    # 4) Broken 7f child_hash mismatch inside relay envelope
    e_r1_bad_child = dict(e_r1)
    e_r1_bad_child.pop("sig")
    e_r1_bad_child["child_hash"] = sha256_hex(b"not-what-origin-signed")
    e_r1_bad_child["sig"] = sign_envelope(e_r1_bad_child, k_r1)
    body_r1_bad_child = set_top_level_member(
        reordered_plain, "llm_signature", canonical_envelope_bytes(e_r1_bad_child)
    )

    vectors = [
        {
            "id": "v07_two_hop_jcs_valid",
            "description": "2-hop jcs chain (origin -> relay1 -> relay2) verifies green with origin attribution",
            "now_epoch": ISSUED_AT + 10,
            "client_nonce": NONCE,
            "request_body_hex": req_body.hex(),
            "response_body_hex": body_r2.hex(),
            "outermost_envelope": e_r2,
            "inner_response_body_hex": body_r1.hex(),
            "inner_envelope": e_r1,
            "registry": reg_doc,
            "expected_status": "valid",
            "expected_severity": "green",
            "expected_code": None,
            "expected_depth": 3,
            "expected_attribution": "origin",
        },
        {
            "id": "v07_mixed_bytes_origin_jcs_relay_valid",
            "description": "Mixed chain (bytes origin + jcs relay injecting provider_specific_fields) verifies green. ADR-031 child_content_hash anchor makes the boundary content divergence SAME-MODE attributable: the jcs relay's child_content_hash (digest of what it received) disagrees with digest(jcs, final body), so attribution fingers the injecting hop with signed_different_content → client block per ADR-023 #2 (closes the ADR-027 mode-boundary hole, P1-1/C1). The injected shape is a content-divergence stand-in (the deployed LiteLLM relay's real rewrite is normalize_litellm_artifacts, ADR-021 #1 — the deployed relay emits the verified original content, so no divergence fires in production); any content divergence at a jcs relay is treated identically",
            "now_epoch": ISSUED_AT + 10,
            "client_nonce": NONCE,
            "request_body_hex": req_body.hex(),
            "response_body_hex": body_r1_mixed.hex(),
            "outermost_envelope": e_r1_mixed,
            "inner_response_body_hex": origin_body_plain.hex(),
            "inner_envelope": e_orig_bytes,
            "registry": reg_doc,
            "expected_status": "valid",
            "expected_severity": "green",
            "expected_code": None,
            "expected_depth": 2,
            "expected_attribution": "relay",
        },
        {
            "id": "v07_two_hop_jcs_tamper_rejected",
            "description": "Content tamper on final body of 2-hop jcs chain is rejected with chain_hash_mismatch",
            "now_epoch": ISSUED_AT + 10,
            "client_nonce": NONCE,
            "request_body_hex": req_body.hex(),
            "response_body_hex": tampered_r2.hex(),
            "outermost_envelope": e_r2,
            "registry": reg_doc,
            "expected_status": "invalid",
            "expected_severity": "red",
            "expected_code": "chain_hash_mismatch",
            "expected_depth": 3,
            "expected_attribution": "unattributable",
        },
        {
            "id": "v07_relay_child_hash_mismatch_rejected",
            "description": "Relay envelope with child_hash != inner response_hash (7f) is rejected",
            "now_epoch": ISSUED_AT + 10,
            "client_nonce": NONCE,
            "request_body_hex": req_body.hex(),
            "response_body_hex": body_r1_bad_child.hex(),
            "outermost_envelope": e_r1_bad_child,
            "registry": reg_doc,
            "expected_status": "invalid",
            "expected_severity": "red",
            "expected_code": "chain_hash_mismatch",
            "expected_depth": 2,
        },
    ]

    for vec in vectors:
        res = verify_response(
            bytes.fromhex(vec["request_body_hex"]),
            bytes.fromhex(vec["response_body_hex"]),
            vec["outermost_envelope"],
            reg,
            client_nonce=vec["client_nonce"],
            replay_cache=set(),
            now=now_dt,
        )
        assert res.status == vec["expected_status"], (vec["id"], res.status, res.message)
        assert res.severity == vec["expected_severity"], (vec["id"], res.severity)
        assert res.code == vec["expected_code"], (vec["id"], res.code)
        assert res.depth == vec["expected_depth"], (vec["id"], res.depth)
        if "expected_attribution" in vec:
            assert res.attribution.verdict == vec["expected_attribution"], vec["id"]
        if "inner_envelope" in vec and vec["expected_status"] == "valid":
            up_res = verify_upstream_chain(
                bytes.fromhex(vec["inner_response_body_hex"]),
                vec["inner_envelope"],
                reg,
                replay_cache=set(),
                now=now_dt,
            )
            assert up_res.status == "valid", (vec["id"], up_res.message)

    return vectors


def main():
    canonical = build_canonical_vectors()
    hashing = build_hash_vectors()
    signature, signature_negative = build_signature_vectors()
    chain = build_chain_vectors()

    doc = {
        "protocol": PROTOCOL,
        "version": VERSION,
        "description": (
            "Interop vectors for the trusted-llm-service wire protocol. The "
            "Python reference verifier (verifier/cli.py) must reproduce every "
            "value byte-for-byte; the TypeScript DSH plugin bridges to this "
            "same verifier and must surface its verdicts unchanged "
            "(ADR-028 D5)."
        ),
        "canonical": canonical,
        "hash": hashing,
        "signature": signature,
        "signature_negative": signature_negative,
        "chain": chain,
    }
    out_path = os.path.join(HERE, "protocol_vectors.json")
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(
        f"wrote {out_path}: {len(canonical)} canonical, {len(hashing)} hash, "
        f"{len(signature)} signature (+{len(signature_negative)} negative), "
        f"{len(chain)} chain"
    )


if __name__ == "__main__":
    main()