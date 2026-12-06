"""Offline unit tests for relay-side verification and re-signing (``relay.py``)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

import chain_builder as cb
from envelope import (
    MAX_DEPTH,
    ROLE_ORIGIN,
    ROLE_RELAY,
    canonical_envelope_bytes,
    validate_envelope,
)
from errors import (
    ERR_BAD_SIGNATURE,
    ERR_CHAIN_HASH_MISMATCH,
    ERR_CHAIN_MISMATCH,
    ERR_DEPLOYMENT_MISMATCH,
    ERR_DEPLOYMENT_UNKNOWN,
    ERR_DEPTH_EXCEEDED,
    ERR_INVALID_ENVELOPE,
    ERR_ORIGIN_MISSING,
    ERR_REPLAY,
    ERR_STALE,
    ERR_UNKNOWN_FIELD,
    ERR_UNKNOWN_KEY,
    ERR_UNSUPPORTED,
    SignatureError,
)
from hashing import sha256_hex
from origin import derive_key_id
from registry import DeploymentRecord, Registry
from relay import (
    RelaySigningConfig,
    build_relay_envelope,
    resign_response_body,
    sign_relay_response_envelope,
    verify_upstream_chain,
)
from sealing import response_hash, set_top_level_member
from signing import private_key_to_pem, public_key_of, sign_envelope, verify_envelope
from test_verify import (
    MODEL,
    NONCE,
    NOW,
    ORIGIN_DEP,
    ORIGIN_KEY,
    ORIGIN_KEY_ID,
    RELAY0_DEP,
    RELAY0_KEY,
    RELAY0_KEY_ID,
    RELAY1_DEP,
    RELAY1_KEY,
    RELAY1_KEY_ID,
    REQUEST_BODY,
    RESPONSE_BODY,
)
from verify import verify_response


def _make_registry(*, include_origin=True, include_relay1=True, include_relay0=True):
    reg = Registry()
    if include_origin:
        reg.add_deployment(
            DeploymentRecord(
                deployment_id=ORIGIN_DEP,
                role=ROLE_ORIGIN,
                model=MODEL,
                signing_keys=[cb.key_record(ORIGIN_KEY_ID, ORIGIN_KEY)],
                signs_every_response=True,
            )
        )
    if include_relay1:
        reg.add_deployment(
            DeploymentRecord(
                deployment_id=RELAY1_DEP,
                role=ROLE_RELAY,
                model=MODEL,
                signing_keys=[cb.key_record(RELAY1_KEY_ID, RELAY1_KEY)],
                signs_every_response=True,
            )
        )
    if include_relay0:
        reg.add_deployment(
            DeploymentRecord(
                deployment_id=RELAY0_DEP,
                role=ROLE_RELAY,
                model=MODEL,
                signing_keys=[cb.key_record(RELAY0_KEY_ID, RELAY0_KEY)],
                signs_every_response=True,
            )
        )
    return reg


def _origin_env(*, hash_mode="jcs", body=RESPONSE_BODY, client_digest=None, request_hash=None):
    cd = client_digest or sha256_hex(REQUEST_BODY)
    rh = request_hash or sha256_hex(REQUEST_BODY)
    return cb.build_origin_envelope(
        private_key=ORIGIN_KEY,
        key_id=ORIGIN_KEY_ID,
        deployment_id=ORIGIN_DEP,
        model=MODEL,
        client_digest=cd,
        request_hash=rh,
        nonce=NONCE,
        response_body=body,
        issued_at=cb.DEFAULT_ISSUED_AT,
        hash_mode=hash_mode,
    )


def _relay1_config(hash_mode="jcs", model=MODEL):
    return RelaySigningConfig(
        private_key=RELAY1_KEY,
        key_id=RELAY1_KEY_ID,
        deployment_id=RELAY1_DEP,
        model=model,
        hash_mode=hash_mode,
    )


def _relay0_config(hash_mode="jcs", model=MODEL):
    return RelaySigningConfig(
        private_key=RELAY0_KEY,
        key_id=RELAY0_KEY_ID,
        deployment_id=RELAY0_DEP,
        model=model,
        hash_mode=hash_mode,
    )


# --- RelaySigningConfig -------------------------------------------------------

def test_relay_config_from_pem_derives_key_id_and_signs():
    pem_bytes = private_key_to_pem(RELAY1_KEY)
    cfg = RelaySigningConfig.from_pem(
        key_pem=pem_bytes.decode("ascii"),
        deployment_id=RELAY1_DEP,
        hash_mode="jcs",
    )
    assert cfg.key_id == derive_key_id(pem_bytes)
    assert cfg.hash_mode == "jcs"
    assert cfg.model is None

    cfg_explicit = RelaySigningConfig.from_pem(
        key_pem=pem_bytes,
        key_id=RELAY1_KEY_ID,
        deployment_id=RELAY1_DEP,
        model=MODEL,
    )
    assert cfg_explicit.key_id == RELAY1_KEY_ID
    assert cfg_explicit.hash_mode == "bytes"


def test_relay_config_rejects_bad_pem_hash_mode_and_alg():
    with pytest.raises((ValueError, TypeError)):
        RelaySigningConfig.from_pem(
            key_pem=b"-----BEGIN NOT A KEY-----\nAAAA\n-----END NOT A KEY-----\n",
            deployment_id=RELAY1_DEP,
        )
    with pytest.raises(SignatureError) as exc1:
        RelaySigningConfig(
            private_key=RELAY1_KEY,
            key_id=RELAY1_KEY_ID,
            deployment_id=RELAY1_DEP,
            hash_mode="sha3",
        )
    assert exc1.value.code == ERR_UNSUPPORTED

    with pytest.raises(SignatureError) as exc2:
        RelaySigningConfig(
            private_key=RELAY1_KEY,
            key_id=RELAY1_KEY_ID,
            deployment_id=RELAY1_DEP,
            alg="rsa2048",
        )
    assert exc2.value.code == ERR_UNSUPPORTED


# --- build_relay_envelope / sign_relay_response_envelope ---------------------

def test_build_and_sign_relay_envelope_invariants():
    origin_env = _origin_env(hash_mode="jcs")
    cfg = _relay1_config(hash_mode="jcs", model=None)  # falls back to upstream model
    relay_env = sign_relay_response_envelope(
        upstream_envelope=origin_env,
        child_hash=origin_env["response_hash"],
        config=cfg,
        response_body=RESPONSE_BODY,
        received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        issued_at=cb.DEFAULT_ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    validate_envelope(relay_env, require_sig=True)
    assert verify_envelope(relay_env, public_key_of(RELAY1_KEY))
    assert relay_env["role"] == ROLE_RELAY
    assert relay_env["model"] == MODEL
    assert relay_env["requested_model"] == "qwen3-0.6b-alias"
    assert relay_env["hash_mode"] == "jcs"
    assert relay_env["child_hash"] == origin_env["response_hash"]
    assert relay_env["parent"] == canonical_envelope_bytes(origin_env).decode("utf-8")


def test_build_relay_envelope_omits_optional_fields_in_bytes_mode():
    origin_env = _origin_env(hash_mode="bytes")
    cfg = _relay1_config(hash_mode="bytes")
    relay_env = build_relay_envelope(
        upstream_envelope=origin_env,
        child_hash=origin_env["response_hash"],
        config=cfg,
        response_body=RESPONSE_BODY,
        received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        issued_at=cb.DEFAULT_ISSUED_AT,
    )
    assert "requested_model" not in relay_env
    assert "hash_mode" not in relay_env


def test_build_relay_envelope_rejects_missing_upstream_sig_and_bad_parent():
    origin_env = _origin_env(hash_mode="jcs")
    unsigned = {k: v for k, v in origin_env.items() if k != "sig"}
    with pytest.raises(SignatureError) as exc1:
        build_relay_envelope(
            upstream_envelope=unsigned,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        )
    assert exc1.value.code == ERR_INVALID_ENVELOPE

    # Relay whose parent chain has no origin (nested relay -> relay missing origin)
    bad_relay_as_origin = dict(origin_env)
    bad_relay_as_origin["role"] = ROLE_RELAY
    bad_relay_as_origin["child_hash"] = origin_env["response_hash"]
    bad_relay_as_origin["parent"] = canonical_envelope_bytes(origin_env).decode("utf-8")
    # Make innermost itself have role=relay by mutating parent's role
    inner_bad = dict(origin_env)
    inner_bad["role"] = ROLE_RELAY
    with pytest.raises(SignatureError) as exc2:
        build_relay_envelope(
            upstream_envelope=inner_bad,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        )
    assert exc2.value.code == ERR_INVALID_ENVELOPE

    # Valid inner relay envelope whose parent fails structural validation (unknown field / empty dict)
    # P2c: the parent string must itself be JCS-canonical (parse_parent re-
    # canonicalizes), so build it canonical to reach the structural check.
    relay_unknown_parent_field = {
        **origin_env,
        "role": ROLE_RELAY,
        "child_hash": origin_env["response_hash"],
        "child_content_hash": response_hash(RESPONSE_BODY, hash_mode="jcs"),  # ADR-031
        "parent": canonical_envelope_bytes({"not": "an envelope"}).decode("utf-8"),
    }
    with pytest.raises(SignatureError) as exc3:
        build_relay_envelope(
            upstream_envelope=relay_unknown_parent_field,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        )
    assert exc3.value.code == ERR_UNKNOWN_FIELD

    relay_empty_parent = {
        **origin_env,
        "role": ROLE_RELAY,
        "child_hash": origin_env["response_hash"],
        "child_content_hash": response_hash(RESPONSE_BODY, hash_mode="jcs"),  # ADR-031
        "parent": "{}",
    }
    with pytest.raises(SignatureError) as exc4:
        build_relay_envelope(
            upstream_envelope=relay_empty_parent,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        )
    assert exc4.value.code == ERR_INVALID_ENVELOPE


def test_build_relay_envelope_child_hash_and_7g_and_emitted_assertions():
    origin_env = _origin_env(hash_mode="bytes")
    wrong_hash = sha256_hex(b"other")

    # 7f defense: child_hash != upstream response_hash
    with pytest.raises(SignatureError) as exc1:
        build_relay_envelope(
            upstream_envelope=origin_env,
            child_hash=wrong_hash,
            config=_relay1_config(hash_mode="jcs"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=cb.DEFAULT_ISSUED_AT,
        )
    assert exc1.value.code == ERR_CHAIN_HASH_MISMATCH

    # Malformed child_hash
    with pytest.raises(SignatureError) as exc2:
        build_relay_envelope(
            upstream_envelope=origin_env,
            child_hash="not-a-hash",
            config=_relay1_config(hash_mode="jcs"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=cb.DEFAULT_ISSUED_AT,
        )
    assert exc2.value.code == ERR_INVALID_ENVELOPE

    # 7g defense: bytes relay cannot alter response_hash relative to bytes upstream
    altered_body = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    with pytest.raises(SignatureError) as exc3:
        build_relay_envelope(
            upstream_envelope=origin_env,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(hash_mode="bytes"),
            response_body=altered_body,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=cb.DEFAULT_ISSUED_AT,
        )
    assert exc3.value.code == ERR_CHAIN_HASH_MISMATCH

    # Both response_body and mismatched emitted_response_hash
    with pytest.raises(SignatureError) as exc4:
        build_relay_envelope(
            upstream_envelope=origin_env,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(hash_mode="jcs"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            emitted_response_hash=wrong_hash,
            issued_at=cb.DEFAULT_ISSUED_AT,
        )
    assert exc4.value.code == ERR_CHAIN_HASH_MISMATCH

    # Missing both response_body and emitted_response_hash
    with pytest.raises(ValueError):
        build_relay_envelope(
            upstream_envelope=origin_env,
            child_hash=origin_env["response_hash"],
            config=_relay1_config(hash_mode="jcs"),
            issued_at=cb.DEFAULT_ISSUED_AT,
        )


def test_build_relay_envelope_issued_at_monotonicity_and_skew_clamp():
    # Upstream timestamp in the future (e.g., clock skew): issued_at=None clamps >= upstream
    future_ts = 2_500_000_000
    origin_future = cb.build_origin_envelope(
        private_key=ORIGIN_KEY,
        key_id=ORIGIN_KEY_ID,
        deployment_id=ORIGIN_DEP,
        model=MODEL,
        client_digest=sha256_hex(REQUEST_BODY),
        request_hash=sha256_hex(REQUEST_BODY),
        nonce=NONCE,
        response_body=RESPONSE_BODY,
        issued_at=future_ts,
        hash_mode="jcs",
    )
    env = build_relay_envelope(
        upstream_envelope=origin_future,
        child_hash=origin_future["response_hash"],
        config=_relay1_config(hash_mode="jcs"),
        response_body=RESPONSE_BODY,
        received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
    )
    assert env["issued_at"] == future_ts

    # Explicit non-monotonic issued_at rejected
    with pytest.raises(SignatureError) as exc1:
        build_relay_envelope(
            upstream_envelope=origin_future,
            child_hash=origin_future["response_hash"],
            config=_relay1_config(hash_mode="jcs"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=future_ts - 1,
        )
    assert exc1.value.code == ERR_STALE

    # Bool / non-positive issued_at rejected
    with pytest.raises(SignatureError) as exc2:
        build_relay_envelope(
            upstream_envelope=origin_future,
            child_hash=origin_future["response_hash"],
            config=_relay1_config(hash_mode="jcs"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=True,
        )
    assert exc2.value.code == ERR_INVALID_ENVELOPE


def test_build_relay_envelope_depth_exceeded():
    # Build MAX_DEPTH-layer chain (depth = 8), then adding one more must fail.
    relay_specs = [
        (cb.fixed_key(10 + i), f"r{i}-k", f"r-{i}") for i in range(MAX_DEPTH - 1)
    ]
    chain = cb.build_chain(
        REQUEST_BODY,
        RESPONSE_BODY,
        origin_key=ORIGIN_KEY,
        origin_key_id=ORIGIN_KEY_ID,
        origin_deployment=ORIGIN_DEP,
        model=MODEL,
        relay_specs=relay_specs,
    )
    assert len(chain["envelopes"]) == MAX_DEPTH
    with pytest.raises(SignatureError) as exc:
        build_relay_envelope(
            upstream_envelope=chain["outermost"],
            child_hash=chain["outermost"]["response_hash"],
            config=_relay1_config(hash_mode="bytes"),
            response_body=RESPONSE_BODY,
            received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
            issued_at=cb.DEFAULT_ISSUED_AT + 100,
        )
    assert exc.value.code == ERR_DEPTH_EXCEEDED


# --- verify_upstream_chain ---------------------------------------------------

def test_verify_upstream_chain_accepts_different_client_digest_and_no_request_body():
    """§4.5: relay has no client request_body and client_digest != request_hash is legal."""
    origin_env = _origin_env(
        hash_mode="jcs",
        client_digest=sha256_hex(b'{"model":"alias","drop_me":1}'),
        request_hash=sha256_hex(b'{"model":"Qwen3-0.6B"}'),
    )
    body = set_top_level_member(
        RESPONSE_BODY, "llm_signature", canonical_envelope_bytes(origin_env)
    )
    cache = set()
    res = verify_upstream_chain(
        body, origin_env, _make_registry(), replay_cache=cache, now=NOW
    )
    assert res.status == "valid"
    assert res.severity == "green"
    assert res.depth == 1
    assert res.response_hash == origin_env["response_hash"]
    assert (ORIGIN_KEY_ID, NONCE) in cache


def test_verify_upstream_chain_handles_mixed_bytes_origin_and_jcs_relay():
    origin_env = _origin_env(hash_mode="bytes")
    # Pure re-serialization (key reorder only): jcs is content-stable, so an
    # honest jcs relay survives this. (A1: content-INJECTING rewrites are a
    # protocol violation — the child_content_hash anchor exposes them; see
    # test_hash_mode's LiteLLM-rewrite test and attack-matrix S19.)
    reordered = cb.reserialize(
        RESPONSE_BODY,
        key_order=["model", "object", "id", "choices", "usage"],
    )
    relay1_env = sign_relay_response_envelope(
        upstream_envelope=origin_env,
        child_hash=origin_env["response_hash"],
        config=_relay1_config(hash_mode="jcs"),
        response_body=reordered,
        received_body=RESPONSE_BODY,  # ADR-031: bytes this hop received
        issued_at=cb.DEFAULT_ISSUED_AT + 1,
    )
    body = set_top_level_member(
        reordered, "llm_signature", canonical_envelope_bytes(relay1_env)
    )
    res = verify_upstream_chain(
        body, relay1_env, _make_registry(), replay_cache=set(), now=NOW
    )
    assert res.status == "valid"
    assert res.depth == 2
    assert res.response_hash == relay1_env["response_hash"]


def test_verify_upstream_chain_rejects_tamper_bad_sig_replay_stale_and_unknown():
    origin_env = _origin_env(hash_mode="jcs")
    reg = _make_registry()

    # None / non-dict
    assert verify_upstream_chain(RESPONSE_BODY, None, reg, now=NOW).code == ERR_INVALID_ENVELOPE

    # Tampered body -> ERR_CHAIN_HASH_MISMATCH
    tampered = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    res_tamper = verify_upstream_chain(tampered, origin_env, reg, now=NOW)
    assert res_tamper.status == "invalid"
    assert res_tamper.code == ERR_CHAIN_HASH_MISMATCH

    # Bad signature -> ERR_BAD_SIGNATURE
    forged = {**origin_env, "sig": sign_envelope({k: v for k, v in origin_env.items() if k != "sig"}, cb.fixed_key(99))}
    res_forged = verify_upstream_chain(RESPONSE_BODY, forged, reg, now=NOW)
    assert res_forged.status == "invalid"
    assert res_forged.code == ERR_BAD_SIGNATURE

    # Unknown deployment -> fail-closed invalid (does NOT mutate replay_cache)
    cache = set()
    empty_reg = Registry()
    res_unknown = verify_upstream_chain(
        RESPONSE_BODY, origin_env, empty_reg, replay_cache=cache, now=NOW
    )
    assert res_unknown.status == "invalid"
    assert res_unknown.severity == "red"
    assert res_unknown.code == ERR_DEPLOYMENT_UNKNOWN
    assert cache == set()

    # allow_unknown_deployment=True yields yellow degraded
    res_degraded = verify_upstream_chain(
        RESPONSE_BODY,
        origin_env,
        empty_reg,
        replay_cache=cache,
        now=NOW,
        allow_unknown_deployment=True,
    )
    assert res_degraded.status == "degraded"
    assert res_degraded.severity == "yellow"
    assert res_degraded.code == ERR_DEPLOYMENT_UNKNOWN

    # Unknown key -> ERR_UNKNOWN_KEY
    wrong_kid_reg = Registry([
        DeploymentRecord(
            deployment_id=ORIGIN_DEP,
            role=ROLE_ORIGIN,
            model=MODEL,
            signing_keys=[cb.key_record("other-key-id", ORIGIN_KEY)],
        )
    ])
    assert verify_upstream_chain(RESPONSE_BODY, origin_env, wrong_kid_reg, now=NOW).code == ERR_UNKNOWN_KEY

    # Role mismatch -> ERR_DEPLOYMENT_MISMATCH
    wrong_role_reg = Registry([
        DeploymentRecord(
            deployment_id=ORIGIN_DEP,
            role=ROLE_RELAY,
            model=MODEL,
            signing_keys=[cb.key_record(ORIGIN_KEY_ID, ORIGIN_KEY)],
        )
    ])
    assert verify_upstream_chain(RESPONSE_BODY, origin_env, wrong_role_reg, now=NOW).code == ERR_DEPLOYMENT_MISMATCH

    # Stale timestamp -> ERR_STALE
    future_now = NOW + timedelta(seconds=1000)
    assert verify_upstream_chain(RESPONSE_BODY, origin_env, reg, now=future_now).code == ERR_STALE

    # Replay -> ERR_REPLAY on second call
    replay_cache = set()
    assert verify_upstream_chain(RESPONSE_BODY, origin_env, reg, replay_cache=replay_cache, now=NOW).status == "valid"
    assert verify_upstream_chain(RESPONSE_BODY, origin_env, reg, replay_cache=replay_cache, now=NOW).code == ERR_REPLAY


def test_verify_upstream_chain_rejects_injected_jcs_relay_receipt():
    """ADR-031 (wave-2/A1): a jcs relay whose child_content_hash does not
    anchor the body it forwards (content-injecting rewrite) makes the chain
    non-extendable — verify_upstream_chain refuses (fail-closed at the
    relay). The CLIENT still sees such a chain as valid + attributed +
    blocked (test_hash_mode's LiteLLM-rewrite test, matrix S19); this is the
    relay-side posture: never build on a hop whose receipt record lies."""
    origin_env = _origin_env(hash_mode="bytes")
    injected = cb.reserialize(
        RESPONSE_BODY,
        key_order=["model", "object", "id", "choices", "usage"],
        inject_choices_fields={},
    )
    relay_env = sign_relay_response_envelope(
        upstream_envelope=origin_env,
        child_hash=origin_env["response_hash"],
        config=_relay1_config(hash_mode="jcs"),
        response_body=injected,
        received_body=RESPONSE_BODY,  # honest receipt record: jcs(RESPONSE_BODY)
        issued_at=cb.DEFAULT_ISSUED_AT + 1,
    )
    body = set_top_level_member(
        injected, "llm_signature", canonical_envelope_bytes(relay_env)
    )
    res = verify_upstream_chain(body, relay_env, _make_registry(), now=NOW)
    assert res.status == "invalid"
    assert res.code == ERR_CHAIN_HASH_MISMATCH


def test_verify_upstream_chain_rejects_broken_7f_and_cross_layer_mismatch():
    origin_env = _origin_env(hash_mode="jcs")
    reg = _make_registry()

    # Cross-layer nonce mismatch
    relay_bad_nonce = {
        **origin_env,
        "role": ROLE_RELAY,
        "key_id": RELAY1_KEY_ID,
        "deployment_id": RELAY1_DEP,
        "nonce": "f" * 32,
        "child_hash": origin_env["response_hash"],
        "child_content_hash": response_hash(RESPONSE_BODY, hash_mode="jcs"),  # ADR-031
        "parent": canonical_envelope_bytes(origin_env).decode("utf-8"),
    }
    relay_bad_nonce.pop("sig")
    relay_bad_nonce["sig"] = sign_envelope(relay_bad_nonce, RELAY1_KEY)
    assert verify_upstream_chain(RESPONSE_BODY, relay_bad_nonce, reg, now=NOW).code == ERR_CHAIN_MISMATCH

    # Broken 7f child_hash != inner.response_hash
    relay_bad_child = {
        **origin_env,
        "role": ROLE_RELAY,
        "key_id": RELAY1_KEY_ID,
        "deployment_id": RELAY1_DEP,
        "child_hash": sha256_hex(b"wrong"),
        "child_content_hash": response_hash(RESPONSE_BODY, hash_mode="jcs"),  # ADR-031
        "parent": canonical_envelope_bytes(origin_env).decode("utf-8"),
    }
    relay_bad_child.pop("sig")
    relay_bad_child["sig"] = sign_envelope(relay_bad_child, RELAY1_KEY)
    assert verify_upstream_chain(RESPONSE_BODY, relay_bad_child, reg, now=NOW).code == ERR_CHAIN_HASH_MISMATCH

    # Broken 7g: 2-hop bytes upstream where inner bytes relay modified response_hash
    origin_bytes = _origin_env(hash_mode="bytes")
    tampered_bytes_body = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    relay_7g_broken = {
        **origin_bytes,
        "role": ROLE_RELAY,
        "key_id": RELAY1_KEY_ID,
        "deployment_id": RELAY1_DEP,
        "child_hash": origin_bytes["response_hash"],
        "child_content_hash": response_hash(RESPONSE_BODY, hash_mode="bytes"),  # ADR-031 honest receipt record
        "response_hash": response_hash(tampered_bytes_body, hash_mode="bytes"),
        "parent": canonical_envelope_bytes(origin_bytes).decode("utf-8"),
    }
    relay_7g_broken.pop("sig")
    relay_7g_broken["sig"] = sign_envelope(relay_7g_broken, RELAY1_KEY)
    assert (
        verify_upstream_chain(
            tampered_bytes_body, relay_7g_broken, reg, now=NOW
        ).code
        == ERR_CHAIN_HASH_MISMATCH
    )


# --- resign_response_body e2e with verify_response ---------------------------

def test_resign_response_body_two_hops_verifies_green():
    origin_env = _origin_env(hash_mode="jcs")
    body_from_origin = set_top_level_member(
        RESPONSE_BODY, "llm_signature", canonical_envelope_bytes(origin_env)
    )
    reg = _make_registry()

    # Hop 1: relay1 receives origin body, verifies, re-serializes (reordered keys), re-signs jcs
    reordered = cb.reserialize(
        RESPONSE_BODY, key_order=["model", "object", "id", "choices", "usage"]
    )
    body_after_r1, relay1_env, up1 = resign_response_body(
        received_body=body_from_origin,
        upstream_envelope=origin_env,
        registry=reg,
        config=_relay1_config(hash_mode="jcs"),
        emitted_body=reordered,
        replay_cache=set(),
        now=NOW,
        issued_at=cb.DEFAULT_ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    assert up1.status == "valid"

    # Hop 2: relay0 receives relay1 body, verifies 2-hop upstream chain, injects empty
    # provider_specific_fields, re-signs jcs
    after_r0_content = cb.reserialize(
        reordered,
        key_order=["id", "created", "model", "object", "choices", "usage"],
        inject_choices_fields={},
    )
    body_after_r0, relay0_env, up2 = resign_response_body(
        received_body=body_after_r1,
        upstream_envelope=relay1_env,
        registry=reg,
        config=_relay0_config(hash_mode="jcs"),
        emitted_body=after_r0_content,
        replay_cache=set(),
        now=NOW,
        issued_at=cb.DEFAULT_ISSUED_AT + 2,
    )
    assert up2.status == "valid"
    assert up2.depth == 2

    # Client verifier verifies the final 3-layer chain
    client_res = verify_response(
        REQUEST_BODY,
        body_after_r0,
        relay0_env,
        reg,
        client_nonce=NONCE,
        replay_cache=set(),
        now=NOW,
        signs_every_response=True,
        expected_min_depth=3,
    )
    assert client_res.status == "valid", client_res.message
    assert client_res.severity == "green"
    assert client_res.depth == 3
    assert client_res.attribution.verdict == "relay"
    assert client_res.attribution.matches == [True, False, False]


def test_resign_response_body_clean_equivalent_two_hops_attribution_origin():
    """When relays normalize away gateway artifacts, all layers match -> attribution == origin."""
    origin_env = _origin_env(hash_mode="jcs")
    body_from_origin = set_top_level_member(
        RESPONSE_BODY, "llm_signature", canonical_envelope_bytes(origin_env)
    )
    reg = _make_registry()

    reordered = cb.reserialize(
        RESPONSE_BODY, key_order=["model", "object", "id", "choices", "usage"]
    )
    body_after_r1, relay1_env, _ = resign_response_body(
        received_body=body_from_origin,
        upstream_envelope=origin_env,
        registry=reg,
        config=_relay1_config(hash_mode="jcs"),
        emitted_body=reordered,
        now=NOW,
        issued_at=cb.DEFAULT_ISSUED_AT + 1,
        requested_model="qwen3-0.6b-alias",
    )
    body_after_r0, relay0_env, _ = resign_response_body(
        received_body=body_after_r1,
        upstream_envelope=relay1_env,
        registry=reg,
        config=_relay0_config(hash_mode="jcs"),
        now=NOW,
        issued_at=cb.DEFAULT_ISSUED_AT + 2,
    )
    client_res = verify_response(
        REQUEST_BODY,
        body_after_r0,
        relay0_env,
        reg,
        client_nonce=NONCE,
        replay_cache=set(),
        now=NOW,
        signs_every_response=True,
        expected_min_depth=3,
    )
    assert client_res.status == "valid"
    assert client_res.attribution.verdict == "origin"
    assert client_res.attribution.matches == [True, True, True]


def test_resign_response_body_fail_closed_on_tampered_upstream():
    origin_env = _origin_env(hash_mode="jcs")
    tampered = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    with pytest.raises(SignatureError) as exc:
        resign_response_body(
            received_body=tampered,
            upstream_envelope=origin_env,
            registry=_make_registry(),
            config=_relay1_config(hash_mode="jcs"),
            now=NOW,
        )
    assert exc.value.code == ERR_CHAIN_HASH_MISMATCH
