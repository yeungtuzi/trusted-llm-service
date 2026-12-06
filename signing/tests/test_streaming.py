"""Streaming signing tests (protocol §7 / ADR-025, gateway re-sign mode).

Offline and deterministic: synthetic SSE streams + fixed demo keys. Covers

* SSE parsing: chunks / ``[DONE]`` / comments / unknown events / CRLF, and
  fail-closed handling of corrupt or duplicated ``llm-signature`` frames;
* aggregation: closed field whitelist (litellm-style artifacts never enter
  the sealed bytes), determinism, multi-choice ordering, and
  :class:`StreamAggregationError` on inconsistent chunk sequences;
* single-hop happy path (bytes and jcs hash modes) → 🟢 valid;
* Acceptance: any tampered chunk → 🔴 (invalid, ``chain_hash_mismatch``,
  attribution unattributable, client policy blocks);
* interruption → no signature frame → :class:`StreamIncompleteError` (the
  client layer marks 🟡 "response incomplete", never 🟢);
* P7: a seal bound to another client's nonce is rejected (``request_mismatch``);
* multi-hop re-sign in the ADR-023 #1/#2 shape: a relay re-signing different
  aggregated content keeps status valid but the client policy blocks;
* ``signature_frame_bytes`` ⇄ ``parse_sse_frames`` round-trip.
"""
import copy
import json
from datetime import datetime, timezone

import pytest

import chain_builder as cb
from errors import ERR_CHAIN_HASH_MISMATCH, ERR_REQUEST_MISMATCH
from hashing import sha256_hex
from registry import DeploymentRecord, Registry
from sealing import response_hash as compute_response_hash
from streaming import (
    INCOMPLETE_REASON,
    SIGNATURE_EVENT,
    StreamAggregationError,
    StreamIncompleteError,
    aggregated_response_bytes,
    build_aggregated_response,
    parse_sse_frames,
    signature_frame_bytes,
    verify_stream_response,
)
from verify import client_block_policy

MODEL = "demo-stream-model"
NONCE = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
OTHER_NONCE = "f" * 32
ISSUED_AT = 1796558400  # frozen 2026-12-06T12:00:00Z


def _now(offset=0):
    """Timezone-aware ``now`` for verify calls (verify expects datetime, §6)."""
    return datetime.fromtimestamp(ISSUED_AT + offset, tz=timezone.utc)

REQUEST_BODY = json.dumps(
    {"model": MODEL, "messages": [{"role": "user", "content": "ping"}], "stream": True},
    separators=(",", ":"),
).encode("utf-8")
REQUEST_HASH = sha256_hex(REQUEST_BODY)  # sha256_hex already carries "sha256:" (§5)

ORIGIN_KEY = cb.fixed_key(0xA1)
ORIGIN_KID = cb.spki_sha256_hex(cb.public_key_of(ORIGIN_KEY))[:16]
RELAY_KEY = cb.fixed_key(0xB2)
RELAY_KID = cb.spki_sha256_hex(cb.public_key_of(RELAY_KEY))[:16]

ORIGIN_DEP = "origin-stream-demo"
RELAY_DEP = "relay-stream-demo"


def _chunk(content=None, *, role=None, finish=None, extra=None, index=0):
    delta = {}
    if role is not None:
        delta["role"] = role
    if content is not None:
        delta["content"] = content
    choice = {"index": index, "delta": delta, "finish_reason": finish}
    chunk = {
        "id": "chatcmpl-stream01",
        "object": "chat.completion.chunk",
        "created": ISSUED_AT,
        "model": MODEL,
        "choices": [choice],
    }
    if extra:
        chunk.update(extra)
    return chunk


CHUNKS = [
    _chunk(role="assistant", content=""),
    _chunk(content="pong"),
    _chunk(finish="stop"),
    {
        "id": "chatcmpl-stream01",
        "object": "chat.completion.chunk",
        "created": ISSUED_AT,
        "model": MODEL,
        "choices": [],
        "usage": {"prompt_tokens": 7, "completion_tokens": 1, "total_tokens": 8},
    },
]
AGGREGATED = aggregated_response_bytes(CHUNKS)

TAMPERED_CHUNKS = copy.deepcopy(CHUNKS)
TAMPERED_CHUNKS[1]["choices"][0]["delta"]["content"] = "pong!"


def _sse(chunks, envelope=None, done=True):
    out = b""
    for c in chunks:
        out += b"data: " + json.dumps(c, ensure_ascii=False).encode("utf-8") + b"\n\n"
    if envelope is not None:
        out += signature_frame_bytes(envelope)
    if done:
        out += b"data: [DONE]\n\n"
    return out


def _origin_envelope(response_body=AGGREGATED, *, issued_at=ISSUED_AT, hash_mode="bytes"):
    return cb.build_origin_envelope(
        private_key=ORIGIN_KEY,
        key_id=ORIGIN_KID,
        deployment_id=ORIGIN_DEP,
        model=MODEL,
        client_digest=REQUEST_HASH,
        request_hash=REQUEST_HASH,
        nonce=NONCE,
        response_body=response_body,
        issued_at=issued_at,
        hash_mode=hash_mode,
    )


def _registry(*records):
    reg = Registry()
    for record in records:
        reg.add_deployment(record)
    return reg


def _origin_record():
    return DeploymentRecord(
        deployment_id=ORIGIN_DEP,
        role="origin",
        model=MODEL,
        signing_keys=[cb.key_record(ORIGIN_KID, ORIGIN_KEY)],
        signs_every_response=True,
    )


def _relay_record():
    return DeploymentRecord(
        deployment_id=RELAY_DEP,
        role="relay",
        model=MODEL,
        signing_keys=[cb.key_record(RELAY_KID, RELAY_KEY)],
        signs_every_response=True,
    )


def _verify(chunks, envelope, reg, *, nonce=NONCE, now=_now(2)):
    return verify_stream_response(
        REQUEST_BODY,
        chunks,
        envelope,
        reg,
        client_nonce=nonce,
        now=now,
        signs_every_response=True,
    )


# --- 1. SSE parsing ------------------------------------------------------------


def test_parse_sse_frames_chunks_done_comments_unknown_events_crlf():
    wire = (
        b": keep-alive comment\n\n"
        + _sse(CHUNKS)
        + b"event: ping\ndata: unrelated\n\n"
    )
    parsed = parse_sse_frames(wire)
    assert parsed["chunks"] == CHUNKS
    assert parsed["done"] is True
    assert parsed["signature_envelope"] is None
    assert parsed["frame_errors"] == []

    crlf = parse_sse_frames(wire.replace(b"\n", b"\r\n"))
    assert crlf["chunks"] == CHUNKS
    assert crlf["done"] is True


def test_parse_sse_frames_corrupt_signature_frame_fails_closed():
    wire = b"event: llm-signature\ndata: {oops\n\n"
    parsed = parse_sse_frames(wire)
    assert parsed["signature_envelope"] is None
    assert parsed["frame_errors"], "a corrupt signature frame must be reported"


def test_parse_sse_frames_duplicate_signature_frames_flagged():
    envelope = _origin_envelope()
    wire = signature_frame_bytes(envelope) + signature_frame_bytes(envelope)
    parsed = parse_sse_frames(wire)
    assert parsed["signature_envelope"] == envelope
    assert any("multiple" in err for err in parsed["frame_errors"])


# --- 2. aggregation rules ------------------------------------------------------


def test_aggregation_closed_whitelist_determinism():
    agg = build_aggregated_response(CHUNKS)
    assert set(agg) == {"id", "object", "created", "model", "choices", "usage"}
    assert agg["object"] == "chat.completion"
    assert agg["choices"] == [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "pong"},
            "finish_reason": "stop",
        }
    ]
    assert agg["usage"]["total_tokens"] == 8

    # gateway/provider artifacts never enter the sealed bytes (§7)
    noisy = copy.deepcopy(CHUNKS)
    for c in noisy:
        c["provider_specific_fields"] = {"injected": True}
        c["system_fingerprint"] = "fp-123"
    assert aggregated_response_bytes(noisy) == AGGREGATED

    # key order inside chunk JSON objects is irrelevant (canonical JCS)
    reordered = [json.loads(json.dumps(c, sort_keys=True)) for c in CHUNKS]
    assert aggregated_response_bytes(reordered) == AGGREGATED
    assert aggregated_response_bytes(CHUNKS) == aggregated_response_bytes(CHUNKS)


def test_aggregation_multiple_choices_sorted_by_index():
    chunks = [
        _chunk(content="B", index=1),
        _chunk(content="A1", index=0),
        _chunk(content="A2", index=0, finish="stop"),
    ]
    agg = build_aggregated_response(chunks)
    assert [c["index"] for c in agg["choices"]] == [0, 1]
    assert agg["choices"][0]["message"] == {"role": "assistant", "content": "A1A2"}
    assert agg["choices"][0]["finish_reason"] == "stop"
    assert agg["choices"][1]["message"]["content"] == "B"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda cs: cs[1].__setitem__("id", "chatcmpl-other"),          # id drift
        lambda cs: cs[1]["choices"][0]["delta"].__setitem__("content", 42),  # non-str
        lambda cs: cs[0].__setitem__("created", ISSUED_AT + 9),        # created drift
        lambda cs: [c.pop("model") for c in cs],                     # unanchorable
    ],
)
def test_aggregation_inconsistency_raises(mutate):
    chunks = copy.deepcopy(CHUNKS)
    mutate(chunks)
    with pytest.raises(StreamAggregationError):
        build_aggregated_response(chunks)


def test_aggregation_empty_stream_raises():
    with pytest.raises(StreamAggregationError):
        build_aggregated_response([])


# --- 3. happy path -------------------------------------------------------------


def test_verify_stream_single_hop_bytes_and_jcs():
    reg = _registry(_origin_record())
    for mode in ("bytes", "jcs"):
        envelope = _origin_envelope(hash_mode=mode)
        parsed = parse_sse_frames(_sse(CHUNKS, envelope=envelope))
        assert parsed["frame_errors"] == []
        res = verify_stream_response(
            REQUEST_BODY,
            parsed["chunks"],
            parsed["signature_envelope"],
            reg,
            client_nonce=NONCE,
            now=_now(2),
            signs_every_response=True,
        )
        assert res.status == "valid", f"hash_mode={mode}: {res.message}"
        assert res.depth == 1
        assert res.layers[0].role == "origin"
        assert not client_block_policy(res).block


# --- 4. Acceptance: tampered chunk → 🔴 -----------------------------------


def test_verify_stream_tampered_chunk_invalid_unattributable_and_blocks():
    reg = _registry(_origin_record())
    envelope = _origin_envelope()  # signs the ORIGINAL aggregation
    parsed = parse_sse_frames(_sse(TAMPERED_CHUNKS, envelope=envelope))
    res = verify_stream_response(
        REQUEST_BODY,
        parsed["chunks"],
        parsed["signature_envelope"],
        reg,
        client_nonce=NONCE,
        now=_now(2),
        signs_every_response=True,
    )
    assert res.status == "invalid"
    assert res.code == ERR_CHAIN_HASH_MISMATCH
    assert res.attribution.verdict == "unattributable"
    assert client_block_policy(res).block  # client policy blocks (red)


# --- 5. interruption → 🟡 semantics ---------------------------------------------


def test_verify_stream_incomplete_raises_incomplete_reason():
    reg = _registry(_origin_record())
    parsed = parse_sse_frames(_sse(CHUNKS))  # no signature frame (interrupted)
    assert parsed["signature_envelope"] is None
    with pytest.raises(StreamIncompleteError) as excinfo:
        verify_stream_response(
            REQUEST_BODY, parsed["chunks"], None, reg, client_nonce=NONCE,
            now=_now(2),
        )
    assert INCOMPLETE_REASON in str(excinfo.value)
    assert "🟡" in INCOMPLETE_REASON  # the client policy maps this to yellow


# --- 6. P7: seal must not be usable by another client ---------------------------


def test_verify_stream_nonce_binding_rejects_other_client():
    reg = _registry(_origin_record())
    envelope = _origin_envelope()
    parsed = parse_sse_frames(_sse(CHUNKS, envelope=envelope))
    res = verify_stream_response(
        REQUEST_BODY,
        parsed["chunks"],
        parsed["signature_envelope"],
        reg,
        client_nonce=OTHER_NONCE,  # a DIFFERENT client presents this seal
        now=_now(2),
        signs_every_response=True,
    )
    assert res.status == "invalid"
    assert res.code == ERR_REQUEST_MISMATCH


# --- 7. multi-hop re-sign, ADR-023 #1/#2 shape ----------------------------------


def test_verify_stream_multihop_resign_different_content_blocks_but_valid():
    origin_env = _origin_envelope(hash_mode="jcs")  # same-mode (ADR-027): jcs origin over the ORIGINAL aggregation
    tampered_agg = aggregated_response_bytes(TAMPERED_CHUNKS)
    relay_env = cb.build_relay_envelope(
        private_key=RELAY_KEY,
        key_id=RELAY_KID,
        deployment_id=RELAY_DEP,
        model=MODEL,
        requested_model=MODEL,
        client_digest=REQUEST_HASH,
        request_hash=REQUEST_HASH,
        nonce=NONCE,
        upstream_envelope=origin_env,
        received_hash=origin_env["response_hash"],  # honest: what it received
        received_body=AGGREGATED,  # ADR-031: the bytes this relay received
        issued_at=ISSUED_AT + 1,
        hash_mode="jcs",  # jcs hop may re-serialize (7g skipped)
        emitted_response_hash=compute_response_hash(tampered_agg, hash_mode="jcs"),
    )
    reg = _registry(_origin_record(), _relay_record())
    parsed = parse_sse_frames(_sse(TAMPERED_CHUNKS, envelope=relay_env))
    res = verify_stream_response(
        REQUEST_BODY,
        parsed["chunks"],
        parsed["signature_envelope"],
        reg,
        client_nonce=NONCE,
        now=_now(3),
        signs_every_response=True,
    )
    # ADR-023 #1: the chain is cryptographically valid — status is NOT downgraded
    assert res.status == "valid"
    # ADR-023 #2 (same-mode per ADR-027): the boundary hop signed content
    # different from what it received → mandatory client block
    att = res.attribution
    assert att.signed_different_content is True
    assert att.boundary == 0
    decision = client_block_policy(res)
    assert decision.block is True
    assert decision.hop == 0


def test_verify_stream_mixed_mode_boundary_tamper_blocks():
    """ADR-031 (wave-2/A1) streaming variant: bytes origin + jcs relay over a
    tampered aggregation → the child_content_hash anchor makes the boundary
    content divergence same-mode attributable → verdict relay + client block
    (closes the ADR-027 streaming variant of P1-1/C1)."""
    origin_env = _origin_envelope()  # bytes mode over the ORIGINAL aggregation
    tampered_agg = aggregated_response_bytes(TAMPERED_CHUNKS)
    relay_env = cb.build_relay_envelope(
        private_key=RELAY_KEY,
        key_id=RELAY_KID,
        deployment_id=RELAY_DEP,
        model=MODEL,
        requested_model=MODEL,
        client_digest=REQUEST_HASH,
        request_hash=REQUEST_HASH,
        nonce=NONCE,
        upstream_envelope=origin_env,
        received_hash=origin_env["response_hash"],  # honest: what it received
        received_body=AGGREGATED,  # ADR-031: the bytes this relay received
        issued_at=ISSUED_AT + 1,
        hash_mode="jcs",
        emitted_response_hash=compute_response_hash(tampered_agg, hash_mode="jcs"),
    )
    reg = _registry(_origin_record(), _relay_record())
    parsed = parse_sse_frames(_sse(TAMPERED_CHUNKS, envelope=relay_env))
    res = verify_stream_response(
        REQUEST_BODY,
        parsed["chunks"],
        parsed["signature_envelope"],
        reg,
        client_nonce=NONCE,
        now=_now(3),
        signs_every_response=True,
    )
    assert res.status == "valid"
    att = res.attribution
    assert att.verdict == "relay"
    assert att.signed_different_content is True
    assert client_block_policy(res).block is True


def test_stream_frame_errors_never_green():
    """F3/ADR-028: frame-level errors downgrade an otherwise green chain to
    🟡 degraded — the stream was not fully honoured, so 🟢 is never claimed.
    The downgrade never fabricates a client-policy block."""
    origin_env = _origin_envelope()
    reg = _registry(_origin_record())
    parsed = parse_sse_frames(_sse(CHUNKS, envelope=origin_env))
    assert parsed["frame_errors"] == []
    # Control: no frame errors → green, exactly as before.
    res_ok = verify_stream_response(
        REQUEST_BODY, parsed["chunks"], parsed["signature_envelope"], reg,
        client_nonce=NONCE, now=_now(3), signs_every_response=True,
        frame_errors=parsed["frame_errors"],
    )
    assert res_ok.status == "valid"
    assert res_ok.severity == "green"
    # With the parser's frame_errors recorded → 🟡 degraded, errors surfaced.
    res_bad = verify_stream_response(
        REQUEST_BODY, parsed["chunks"], parsed["signature_envelope"], reg,
        client_nonce=NONCE, now=_now(3), signs_every_response=True,
        frame_errors=["multiple llm-signature frames; keeping the first"],
    )
    assert res_bad.status == "degraded"
    assert res_bad.severity == "yellow"
    assert "stream frame errors" in res_bad.message
    assert "multiple llm-signature frames" in res_bad.message
    # Yellow remains a UI concern: no fabricated block.
    assert client_block_policy(res_bad).block is False


def test_duplicate_signature_frame_keeps_first_and_errors():
    """F3: two llm-signature frames → the parser keeps the first and records
    exactly one frame error (fail-visible, never silent)."""
    env = _origin_envelope()
    raw = signature_frame_bytes(env) + signature_frame_bytes(env)
    parsed = parse_sse_frames(raw)
    assert parsed["signature_envelope"] == env
    assert len(parsed["frame_errors"]) == 1
    assert "multiple llm-signature frames" in parsed["frame_errors"][0]


# --- 8. frame round-trip ---------------------------------------------------------


def test_signature_frame_roundtrip():
    envelope = _origin_envelope(hash_mode="jcs")
    frame = signature_frame_bytes(envelope)
    assert frame.startswith(f"event: {SIGNATURE_EVENT}\ndata: ".encode("utf-8"))
    assert frame.endswith(b"\n\n")
    parsed = parse_sse_frames(frame)
    assert parsed["signature_envelope"] == envelope
    assert parsed["frame_errors"] == []