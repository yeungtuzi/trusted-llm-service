"""Attack-matrix + happy-path tests for the §6 verifier.

Covers: a compliant three-hop chain verifies green; content tamper, replay,
signature forgery, envelope strip, request mismatch, staleness, unknown/
unregistered deployments, policy violation, depth overflow, and cross-layer
inconsistency each produce the exact §9 code. Also exercises §10bis
attribution — including localizing a tamper to a specific relay hop — and
the ADR-023 client blocking policy (honest-resign tamper stays valid at the
verify layer but MUST block client-side).
"""

from datetime import datetime, timezone

import pytest

import chain_builder as cb
from envelope import (
    ROLE_ORIGIN,
    ROLE_RELAY,
    build_sign_input,
    canonical_envelope_bytes,
    parse_parent,
    validate_envelope,
)
from errors import (
    ERR_BAD_SIGNATURE,
    ERR_CHAIN_HASH_MISMATCH,
    ERR_CHAIN_MISMATCH,
    ERR_CHAIN_TRUNCATED,
    ERR_DEPLOYMENT_MISMATCH,
    ERR_DEPLOYMENT_UNKNOWN,
    ERR_DEPTH_EXCEEDED,
    ERR_INVALID_ENVELOPE,
    ERR_POLICY_VIOLATION,
    ERR_REPLAY,
    ERR_REQUEST_MISMATCH,
    ERR_STALE,
    ERR_UNKNOWN_FIELD,
    ERR_UNSUPPORTED,
    SignatureError,
)
from hashing import sha256_hex
from registry import DeploymentRecord, Registry
from sealing import response_hash, set_top_level_member
from signing import sign_envelope
from verify import _attribute, client_block_policy, format_verification, verify_response

MODEL = "qwen3-0.6b"
REQUEST_BODY = (
    b'{"model":"qwen3-0.6b","messages":[{"role":"user","content":"hi"}],'
    b'"max_tokens":16}'
)
RESPONSE_BODY = (
    b'{"id":"chatcmpl-1","object":"chat.completion","model":"qwen3-0.6b",'
    b'"choices":[{"index":0,"message":{"role":"assistant","content":"Hello!"},'
    b'"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":3,'
    b'"total_tokens":13}}'
)
ORIGIN_DEP = "origin-demo-01"
RELAY1_DEP = "relay-demo-01"
RELAY0_DEP = "relay-demo-02"
ORIGIN_KEY_ID = "origin-key-01"
RELAY1_KEY_ID = "relay1-key-01"
RELAY0_KEY_ID = "relay0-key-01"

NOW = datetime.fromtimestamp(cb.DEFAULT_ISSUED_AT, timezone.utc)
ORIGIN_KEY = cb.fixed_key(1)
RELAY1_KEY = cb.fixed_key(2)
RELAY0_KEY = cb.fixed_key(3)
NONCE = cb.DEFAULT_NONCE


def make_chain(**overrides):
    return cb.build_chain(
        REQUEST_BODY,
        RESPONSE_BODY,
        origin_key=ORIGIN_KEY,
        origin_key_id=ORIGIN_KEY_ID,
        origin_deployment=ORIGIN_DEP,
        model=MODEL,
        relay_specs=[
            (RELAY1_KEY, RELAY1_KEY_ID, RELAY1_DEP),
            (RELAY0_KEY, RELAY0_KEY_ID, RELAY0_DEP),
        ],
        **overrides,
    )


def verify(chain, **overrides):
    kwargs = dict(client_nonce=chain["nonce"], now=NOW, replay_cache=set())
    kwargs.update(overrides)
    return verify_response(
        chain["request_body"],
        chain["body"],
        chain["outermost"],
        chain["registry"],
        **kwargs,
    )


# --- happy path --------------------------------------------------------------

def test_valid_three_hop_chain():
    result = verify(make_chain())
    assert result.status == "valid"
    assert result.severity == "green"
    assert result.code is None
    assert result.depth == 3
    assert result.response_hash == response_hash(RESPONSE_BODY)
    assert len(result.layers) == 3
    assert all(layer.status == "pass" for layer in result.layers)
    assert result.attribution.verdict == "origin"
    assert result.attribution.matches == [True, True, True]


def test_format_verification_smoke():
    text = format_verification(verify(make_chain()))
    assert "valid" in text
    assert "origin" in text  # attribution evidence line


# --- content tamper + attribution -------------------------------------------

def test_tamper_content_chain_hash_mismatch():
    chain = make_chain()
    tampered = cb.tamper_body(chain["body"], b'"Hello!"', b'"Hola!"')
    result = verify_response(
        chain["request_body"], tampered, chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_CHAIN_HASH_MISMATCH
    # No envelope covers the altered bytes → unattributable (content untrusted).
    assert result.attribution.verdict == "unattributable"
    assert result.attribution.matches == [False, False, False]


def test_tamper_at_relay_localizes_to_that_hop():
    """Relay1 signs tampered content but keeps child_hash of what it received;
    §10bis narrows evidence to relay1 (boundary j=1)."""
    client_digest = sha256_hex(REQUEST_BODY)
    request_hash = sha256_hex(REQUEST_BODY)
    content_origin = RESPONSE_BODY
    content_tampered = cb.tamper_body(content_origin, b'"Hello!"', b'"Hola!"')
    h_origin = response_hash(content_origin)
    h_tampered = response_hash(content_tampered)

    origin_env = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=client_digest, request_hash=request_hash,
        nonce=NONCE, response_body=content_origin, issued_at=cb.DEFAULT_ISSUED_AT,
    )
    # Relay1 forwards tampered content: response_hash = tampered, child_hash = origin.
    relay1_env = cb.build_relay_envelope(
        private_key=RELAY1_KEY, key_id=RELAY1_KEY_ID, deployment_id=RELAY1_DEP,
        model=MODEL, requested_model=None, client_digest=client_digest,
        request_hash=request_hash, nonce=NONCE, upstream_envelope=origin_env,
        received_hash=h_origin, issued_at=cb.DEFAULT_ISSUED_AT + 1,
        received_body=content_origin,  # ADR-031
    )
    relay1_env["response_hash"] = h_tampered
    relay1_env.pop("sig")
    relay1_env["sig"] = sign_envelope(relay1_env, RELAY1_KEY)

    # Relay0 honestly forwards the tampered content.
    relay0_env = cb.build_relay_envelope(
        private_key=RELAY0_KEY, key_id=RELAY0_KEY_ID, deployment_id=RELAY0_DEP,
        model=MODEL, requested_model=None, client_digest=client_digest,
        request_hash=request_hash, nonce=NONCE, upstream_envelope=relay1_env,
        received_hash=h_tampered, issued_at=cb.DEFAULT_ISSUED_AT + 2,
        received_body=content_tampered,  # ADR-031
    )
    body = set_top_level_member(
        content_tampered, "llm_signature", canonical_envelope_bytes(relay0_env)
    )
    registry = Registry()
    for dep, role, kid, key in (
        (ORIGIN_DEP, ROLE_ORIGIN, ORIGIN_KEY_ID, ORIGIN_KEY),
        (RELAY1_DEP, ROLE_RELAY, RELAY1_KEY_ID, RELAY1_KEY),
        (RELAY0_DEP, ROLE_RELAY, RELAY0_KEY_ID, RELAY0_KEY),
    ):
        registry.add_deployment(DeploymentRecord(
            deployment_id=dep, role=role, model=MODEL,
            signing_keys=[cb.key_record(kid, key)], signs_every_response=True,
        ))

    result = verify_response(
        REQUEST_BODY, body, relay0_env, registry,
        client_nonce=NONCE, now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_CHAIN_HASH_MISMATCH
    assert result.attribution.verdict == "relay"
    assert result.attribution.boundary == 1  # relay1, outermost-first index
    assert result.attribution.matches == [True, True, False]


# --- replay -------------------------------------------------------------------

def test_replay_detected():
    chain = make_chain()
    cache = set()
    first = verify(chain, replay_cache=cache)
    assert first.status == "valid"
    assert cache  # (key_id, nonce) pairs recorded
    second = verify(chain, replay_cache=cache)
    assert second.status == "invalid"
    assert second.code == ERR_REPLAY


# --- signature forgery --------------------------------------------------------

def test_bad_signature_outermost():
    chain = make_chain()
    forged_key = cb.fixed_key(99)
    outermost = dict(chain["outermost"])
    outermost.pop("sig")
    outermost["sig"] = sign_envelope(outermost, forged_key)  # valid format, wrong key
    result = verify_response(
        chain["request_body"], chain["body"], outermost, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_BAD_SIGNATURE


# --- request binding ----------------------------------------------------------

def test_request_mismatch_wrong_body():
    chain = make_chain()
    result = verify_response(
        b'{"different":"request"}', chain["body"], chain["outermost"],
        chain["registry"], client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_REQUEST_MISMATCH


def test_request_mismatch_wrong_nonce():
    chain = make_chain()
    result = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], chain["registry"],
        client_nonce="f" * 32, now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_REQUEST_MISMATCH


# --- strict request binding (ADR-029, wave-2/A2) ------------------------------

def test_strict_request_binding_honest_chain_still_valid():
    """The honest fixture computes request_hash over the very bytes the client
    sent, so strict mode changes nothing."""
    result = verify(make_chain(), strict_request_binding=True)
    assert result.status == "valid"
    assert result.severity == "green"


def test_strict_request_binding_detects_substitution():
    """C2/G1 shape: a gateway forwards request A upstream but shows the client
    request B and echoes sha256(B) as client_digest (so §6 step 5 passes);
    the origin honestly signs request_hash = sha256(A). Default mode keeps the
    disclosed gap (still valid); strict mode rejects with request_mismatch."""
    forwarded_a = b'{"model":"qwen3-0.6b","messages":[{"role":"user","content":"A"}]}'
    chain = make_chain(request_hash=sha256_hex(forwarded_a))
    # Default (strict off): client_digest == sha256(B) passes, request_hash is
    # only cross-layer consistent — the substitution goes undetected (G1 gap,
    # disclosed in protocol §5.1 / ADR-029).
    assert verify(chain).status == "valid"
    # Strict mode: the client recomputes sha256(request_body) and blocks.
    result = verify(chain, strict_request_binding=True)
    assert result.status == "invalid"
    assert result.code == ERR_REQUEST_MISMATCH
    assert "strict request binding" in result.message
    # ADR-023 #2: invalid → client policy blocks (rc=1 path in the CLI).
    assert client_block_policy(result).block is True


# --- §14 client-anchored fallback whitelist (ADR-030, wave-2/A6) -------------

def _s14_chain(requested_model):
    """3-hop chain, every layer serves MODEL; the two relay registry records
    declare upstreams_allowed so the §14 whitelist is armed. The inner-most
    whitelist is empty, so any detected fallback violates at layer 1."""
    chain = make_chain(requested_model=requested_model)
    reg = chain["registry"]
    reg.get_deployment(RELAY0_DEP).upstreams_allowed = [RELAY1_DEP]
    reg.get_deployment(RELAY1_DEP).upstreams_allowed = []
    return chain


def test_s14_anchor_catches_omitted_requested_model():
    """U-d5 evasion (a): a declaring relay omits requested_model. Without the
    client anchor the check is skipped (disclosed residual, ADR-030); with
    the anchor — the client asked for 'model-A', the chain serves MODEL — the
    fallback is visible from the client's own request and the empty whitelist
    fires policy_violation."""
    chain = _s14_chain(requested_model=None)
    assert verify(chain).status == "valid"  # no anchor: residual path
    result = verify(chain, client_requested_model="model-A")
    assert result.status == "invalid"
    assert result.code == ERR_POLICY_VIOLATION
    assert "client-anchored" in result.message


def test_s14_anchor_catches_spoofed_requested_model():
    """U-d5 evasion (b): the relay lies requested_model = model, so the
    self-reported comparison sees no fallback. The client anchor still
    catches it — a served model different from what the client asked is a
    fallback no matter what the envelope claims."""
    chain = _s14_chain(requested_model=MODEL)  # spoof: requested == served
    assert verify(chain).status == "valid"  # no anchor: residual path
    result = verify(chain, client_requested_model="model-A")
    assert result.status == "invalid"
    assert result.code == ERR_POLICY_VIOLATION
    assert "client-anchored" in result.message


def test_s14_anchor_whitelisted_fallback_passes():
    """Positive control: honest fallback, client asked 'model-A', every layer
    it fell through to is whitelisted by the declaring relays → valid."""
    chain = make_chain(requested_model="model-A")
    reg = chain["registry"]
    reg.get_deployment(RELAY0_DEP).upstreams_allowed = [RELAY1_DEP]
    reg.get_deployment(RELAY1_DEP).upstreams_allowed = [ORIGIN_DEP]
    result = verify(chain, client_requested_model="model-A")
    assert result.status == "valid"


# --- staleness -----------------------------------------------------------------

def test_stale_outside_window():
    chain = make_chain()
    future = datetime.fromtimestamp(cb.DEFAULT_ISSUED_AT + 1000, timezone.utc)
    result = verify(chain, now=future)
    assert result.status == "invalid"
    assert result.code == ERR_STALE


# --- registry / trust store ---------------------------------------------------

def test_deployment_unknown_is_degraded_not_reject():
    chain = make_chain()
    registry = Registry()  # relays only; origin absent → 🟡
    for dep, kid, key in ((RELAY1_DEP, RELAY1_KEY_ID, RELAY1_KEY),
                          (RELAY0_DEP, RELAY0_KEY_ID, RELAY0_KEY)):
        registry.add_deployment(DeploymentRecord(
            deployment_id=dep, role=ROLE_RELAY, model=MODEL,
            signing_keys=[cb.key_record(kid, key)], signs_every_response=True,
        ))
    result = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], registry,
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "degraded"
    assert result.severity == "yellow"
    assert result.code == ERR_DEPLOYMENT_UNKNOWN


# --- §16 policy + strip detection --------------------------------------------

def test_policy_violation_when_unsigned_and_declared():
    result = verify_response(
        REQUEST_BODY, RESPONSE_BODY, None, Registry(), signs_every_response=True,
    )
    assert result.status == "invalid"
    assert result.code == ERR_POLICY_VIOLATION
    # No policy declaration → "unsigned" is not a violation.
    result2 = verify_response(
        REQUEST_BODY, RESPONSE_BODY, None, Registry(), signs_every_response=False,
    )
    assert result2.status == "degraded"
    assert result2.code is None


def test_chain_truncated_on_strip():
    chain = make_chain()
    stripped = cb.drop_outermost_envelope(chain)  # one hop shorter than declared
    result = verify_response(
        stripped["request_body"], stripped["body"], stripped["outermost"],
        stripped["registry"], client_nonce=stripped["nonce"], now=NOW,
        replay_cache=set(), expected_min_depth=3,
    )
    assert result.status == "invalid"
    assert result.code == ERR_CHAIN_TRUNCATED


def test_depth_exceeded():
    relay_specs = [
        (cb.fixed_key(10 + i), f"relay{i}-key", f"relay-{i}") for i in range(10)
    ]
    chain = cb.build_chain(
        REQUEST_BODY, RESPONSE_BODY, origin_key=ORIGIN_KEY,
        origin_key_id=ORIGIN_KEY_ID, origin_deployment=ORIGIN_DEP, model=MODEL,
        relay_specs=relay_specs,
    )
    result = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_DEPTH_EXCEEDED


# --- structural envelope checks ----------------------------------------------

def test_unknown_field_rejected():
    chain = make_chain()
    outermost = dict(chain["outermost"])
    outermost["extra_field"] = "x"
    result = verify_response(
        chain["request_body"], chain["body"], outermost, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_UNKNOWN_FIELD


def test_unsupported_version_rejected():
    chain = make_chain()
    outermost = dict(chain["outermost"])
    outermost["v"] = 2
    result = verify_response(
        chain["request_body"], chain["body"], outermost, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_UNSUPPORTED


def test_chain_mismatch_nonce_diverges():
    chain = make_chain()
    outermost = dict(chain["outermost"])
    outermost.pop("sig")
    outermost["nonce"] = "f" * 32  # diverges from inner layers
    outermost["sig"] = sign_envelope(outermost, RELAY0_KEY)  # own sig stays valid
    result = verify_response(
        chain["request_body"], chain["body"], outermost, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_CHAIN_MISMATCH


def test_origin_must_not_carry_parent():
    envelope = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=sha256_hex(REQUEST_BODY),
        request_hash=sha256_hex(REQUEST_BODY), nonce=NONCE,
        response_body=RESPONSE_BODY, issued_at=cb.DEFAULT_ISSUED_AT,
    )
    envelope["parent"] = canonical_envelope_bytes(envelope).decode("utf-8")
    with pytest.raises(SignatureError) as excinfo:
        validate_envelope(envelope, require_sig=True)
    # §9:406: "origin carries parent" is a structural malformation -> invalid_envelope
    # (consistent with "origin carries child_hash"); origin_missing is reserved for
    # "no origin layer in the chain" (§9:410). A7 / wave-2 2026-12-06.
    assert excinfo.value.code == ERR_INVALID_ENVELOPE


# --- ADR-023 client blocking policy -------------------------------------------

def test_honest_resign_tamper_stays_valid_but_client_blocks():
    """ADR-023 core scenario (same-mode per ADR-027): a jcs origin and a jcs
    relay — the relay mutates content and re-signs honestly (child_hash =
    what it received, response_hash = jcs of what it emits). 7f passes and
    7g is skipped for jcs, so the chain is cryptographically valid and the
    verify status stays "valid" (ADR-023 #1) — but §10bis attribution flags
    signed_different_content (comparable: both layers declare jcs) and the
    client policy MUST block (ADR-023 #2)."""
    client_digest = sha256_hex(REQUEST_BODY)
    request_hash = sha256_hex(REQUEST_BODY)
    content_tampered = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    h_origin = response_hash(RESPONSE_BODY, hash_mode="jcs")
    h_emitted = response_hash(content_tampered, hash_mode="jcs")

    origin_env = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=client_digest, request_hash=request_hash,
        nonce=NONCE, response_body=RESPONSE_BODY, issued_at=cb.DEFAULT_ISSUED_AT,
        hash_mode="jcs",
    )
    # Relay receives the origin content (child_hash = h_origin), then mutates
    # it and honestly seals the tampered output under jcs.
    relay_env = cb.build_relay_envelope(
        private_key=RELAY1_KEY, key_id=RELAY1_KEY_ID, deployment_id=RELAY1_DEP,
        model=MODEL, requested_model=None, client_digest=client_digest,
        request_hash=request_hash, nonce=NONCE, upstream_envelope=origin_env,
        received_hash=h_origin, issued_at=cb.DEFAULT_ISSUED_AT + 1,
        received_body=RESPONSE_BODY,  # ADR-031: what the relay received
        hash_mode="jcs", emitted_response_hash=h_emitted,
    )
    body = set_top_level_member(
        content_tampered, "llm_signature", canonical_envelope_bytes(relay_env)
    )
    registry = Registry()
    for dep, role, kid, key in (
        (ORIGIN_DEP, ROLE_ORIGIN, ORIGIN_KEY_ID, ORIGIN_KEY),
        (RELAY1_DEP, ROLE_RELAY, RELAY1_KEY_ID, RELAY1_KEY),
    ):
        registry.add_deployment(DeploymentRecord(
            deployment_id=dep, role=role, model=MODEL,
            signing_keys=[cb.key_record(kid, key)], signs_every_response=True,
        ))

    result = verify_response(
        REQUEST_BODY, body, relay_env, registry,
        client_nonce=NONCE, now=NOW, replay_cache=set(),
    )
    # ADR-023 #1: the verify layer keeps chain-validity semantics.
    assert result.status == "valid"
    assert result.severity == "green"
    # §10bis: attribution localizes the mutation with the exact flag.
    assert result.attribution.verdict == "relay"
    assert result.attribution.boundary == 0
    assert result.attribution.signed_different_content is True
    # ADR-023 #2: the client policy blocks despite the green status.
    decision = client_block_policy(result)
    assert decision.block is True
    assert decision.hop == 0
    assert "第 0 跳" in decision.reason


def test_mixed_mode_boundary_tamper_attributable_blocks():
    """ADR-031 (wave-2/A1): at a mixed-mode boundary (bytes origin + jcs
    relay) the child_content_hash anchor closes the old ADR-027 hole — the
    jcs relay records digest(jcs, received content), and the client
    recomputes digest(jcs, final body); a divergence is SAME-MODE evidence
    that the hop signed different content than it received → verdict relay,
    signed_different_content, mandatory client block (ADR-023 #2). The chain
    stays cryptographically valid (ADR-023 #1). Pre-A1 this shape degraded to
    unattributable with no block (P1-1/C1)."""
    client_digest = sha256_hex(REQUEST_BODY)
    request_hash = sha256_hex(REQUEST_BODY)
    content_tampered = cb.tamper_body(RESPONSE_BODY, b'"Hello!"', b'"Hola!"')
    h_origin = response_hash(RESPONSE_BODY)  # origin default: bytes mode

    origin_env = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=client_digest, request_hash=request_hash,
        nonce=NONCE, response_body=RESPONSE_BODY, issued_at=cb.DEFAULT_ISSUED_AT,
    )
    relay_env = cb.build_relay_envelope(
        private_key=RELAY1_KEY, key_id=RELAY1_KEY_ID, deployment_id=RELAY1_DEP,
        model=MODEL, requested_model=None, client_digest=client_digest,
        request_hash=request_hash, nonce=NONCE, upstream_envelope=origin_env,
        received_hash=h_origin, issued_at=cb.DEFAULT_ISSUED_AT + 1,
        received_body=RESPONSE_BODY,  # ADR-031: what the relay received
        hash_mode="jcs",
        emitted_response_hash=response_hash(content_tampered, hash_mode="jcs"),
    )
    body = set_top_level_member(
        content_tampered, "llm_signature", canonical_envelope_bytes(relay_env)
    )
    registry = Registry()
    for dep, role, kid, key in (
        (ORIGIN_DEP, ROLE_ORIGIN, ORIGIN_KEY_ID, ORIGIN_KEY),
        (RELAY1_DEP, ROLE_RELAY, RELAY1_KEY_ID, RELAY1_KEY),
    ):
        registry.add_deployment(DeploymentRecord(
            deployment_id=dep, role=role, model=MODEL,
            signing_keys=[cb.key_record(kid, key)], signs_every_response=True,
        ))

    result = verify_response(
        REQUEST_BODY, body, relay_env, registry,
        client_nonce=NONCE, now=NOW, replay_cache=set(),
    )
    assert result.status == "valid"
    assert result.severity == "green"
    att = result.attribution
    assert att.verdict == "relay"
    assert att.boundary == 0
    assert att.signed_different_content is True
    assert "child_content_hash" in att.evidence
    # ADR-031: boundary content divergence is attributable evidence → block.
    decision = client_block_policy(result)
    assert decision.block is True
    assert decision.hop == 0
    # D10: the chain verified green → the attribution is authenticated.
    assert att.signature_verified is True


def test_expired_key_rejected_without_explicit_now():
    """F2/ADR-028: omitting ``now`` must NOT skip key expiry — the old code
    passed now=None straight through to registry.lookup_key, which silently
    skipped the valid_until check (fail-open). With F2, verification falls
    back to the real clock: an expired key is deployment_mismatch even when
    the caller passes no --now.

    Built directly with a real-clock-anchored issued_at so the §6 time window
    passes under now=None and the key expiry is the only variable (a frozen
    fixture issued_at would trip ``stale_i`` first and mask the check)."""
    issued_ts = int(datetime.now(timezone.utc).timestamp())
    client_digest = sha256_hex(REQUEST_BODY)
    origin_env = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=client_digest, request_hash=client_digest,
        nonce=NONCE, response_body=RESPONSE_BODY, issued_at=issued_ts,
    )

    def _registry_with(valid_until):
        reg = Registry()
        reg.add_deployment(DeploymentRecord(
            deployment_id=ORIGIN_DEP, role=ROLE_ORIGIN, model=MODEL,
            signing_keys=[cb.key_record(ORIGIN_KEY_ID, ORIGIN_KEY,
                                        valid_until=valid_until)],
            signs_every_response=True,
        ))
        return reg

    # Control: identical chain + non-expired key → green under the real clock.
    ok = verify_response(
        REQUEST_BODY, RESPONSE_BODY, origin_env, _registry_with("2030-01-01T00:00:00Z"),
        client_nonce=NONCE, now=None, replay_cache=set(),
    )
    assert ok.status == "valid"
    # F2 regression proper: now=None used to skip the expiry check entirely
    # (fail-open). It must fall back to the real clock and reject.
    result = verify_response(
        REQUEST_BODY, RESPONSE_BODY, origin_env, _registry_with("2019-01-01T00:00:00Z"),
        client_nonce=NONCE, now=None, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.severity == "red"
    assert result.code == ERR_DEPLOYMENT_MISMATCH
    assert "expired" in result.message


def test_inner_envelope_bad_deployment_id_clean_error():
    """F4/ADR-028: a non-string deployment_id in an INNER envelope must
    produce the clean §9 invalid_envelope verdict. The old order ran the
    strip-detection registry lookup before validating inner envelopes, so an
    int deployment_id crashed with a TypeError traceback instead of a
    protocol code."""
    chain = make_chain()
    mid = parse_parent(chain["outermost"]["parent"])   # relay1 layer
    inner = parse_parent(mid["parent"])                 # origin layer
    inner["deployment_id"] = 123  # non-str: must fail validation, not crash
    mid["parent"] = canonical_envelope_bytes(inner).decode("utf-8")
    chain["outermost"]["parent"] = canonical_envelope_bytes(mid).decode("utf-8")
    result = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_INVALID_ENVELOPE
    assert result.depth == 3


def test_client_policy_passes_clean_chain():
    chain = make_chain()
    result = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "valid"
    decision = client_block_policy(result)
    assert decision.block is False
    assert decision.reason == ""


def test_client_policy_blocks_invalid_chain():
    chain = make_chain()
    tampered = cb.tamper_body(chain["body"], b'"Hello!"', b'"Hola!"')
    result = verify_response(
        chain["request_body"], tampered, chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    decision = client_block_policy(result)
    assert decision.block is True
    assert decision.hop is None


# --- §16 strip detection (registry-driven, P2b) --------------------------------

def test_strip_detection_registry_driven():
    """C5 regression: registry ``expected_hop_count`` — not a caller
    parameter — catches removal of the outermost envelope."""
    chain = make_chain()
    for dep_id in chain["registry"].deployment_ids():
        chain["registry"].get_deployment(dep_id).expected_hop_count = 3
    # Full chain still verifies (depth 3 >= declared 3) with no caller param.
    assert verify(chain).status == "valid"
    # Strip the outermost relay envelope → depth 2 < 3 → chain_truncated.
    stripped = parse_parent(chain["outermost"]["parent"])
    result = verify_response(
        chain["request_body"], chain["body"], stripped, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.status == "invalid"
    assert result.code == ERR_CHAIN_TRUNCATED
    assert result.depth == 2


def test_strip_detection_strictest_and_caller_max():
    """Registry declarations combine by max; a caller parameter can raise
    but never lower the declared minimum."""
    chain = make_chain()
    deps = chain["registry"].deployment_ids()  # [origin, relay1, relay0]
    chain["registry"].get_deployment(deps[0]).expected_hop_count = 2
    chain["registry"].get_deployment(deps[1]).expected_hop_count = 3
    chain["registry"].get_deployment(deps[2]).expected_hop_count = 2
    # Strip the outermost (relay0, the only… no: deps[1]=relay1 declares 3
    # and survives) → surviving max declaration 3 > depth 2 → truncated.
    stripped = parse_parent(chain["outermost"]["parent"])
    result = verify_response(
        chain["request_body"], chain["body"], stripped, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert result.code == ERR_CHAIN_TRUNCATED
    # Caller parameter can only raise: 4 beats the registry's 3 on the full
    # chain (depth 3 < 4).
    result2 = verify_response(
        chain["request_body"], chain["body"], chain["outermost"], chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
        expected_min_depth=4,
    )
    assert result2.code == ERR_CHAIN_TRUNCATED


def test_hop_count_chain_tip_whitelisted_and_signed():
    """§16 fields are accepted by the closed whitelist (the protocol-audit
    trap: implementing §16 used to hit unknown_field) and are covered by the
    §4 sign input; bad formats fail closed."""
    envelope = cb.build_origin_envelope(
        private_key=ORIGIN_KEY, key_id=ORIGIN_KEY_ID, deployment_id=ORIGIN_DEP,
        model=MODEL, client_digest=sha256_hex(REQUEST_BODY),
        request_hash=sha256_hex(REQUEST_BODY), nonce=NONCE,
        response_body=RESPONSE_BODY, issued_at=cb.DEFAULT_ISSUED_AT,
    )
    envelope["hop_count"] = 1
    envelope["chain_tip"] = sha256_hex(b"chain-tip")
    validate_envelope(envelope)  # no unknown_field reject
    # Both fields flow into the sign input → signature-covered.
    sign_input = build_sign_input(envelope)
    assert sign_input["hop_count"] == 1
    assert sign_input["chain_tip"] == envelope["chain_tip"]
    # Formats fail closed.
    bad = dict(envelope, hop_count=0)
    with pytest.raises(SignatureError) as excinfo:
        validate_envelope(bad)
    assert excinfo.value.code == ERR_INVALID_ENVELOPE
    bad2 = dict(envelope, chain_tip="not-a-hash")
    with pytest.raises(SignatureError) as excinfo:
        validate_envelope(bad2)
    assert excinfo.value.code == ERR_INVALID_ENVELOPE


def test_attribution_j_equals_k_points_to_origin_not_relay():
    """F11 (protocol audit 2026-12-06): when the only matching layer is the
    origin (j == k), evidence must not be labelled 'points to relay'."""
    h_match = "sha256:" + "1" * 64
    chain = [
        {"role": "relay", "response_hash": "sha256:" + "0" * 64,
         "child_hash": "sha256:" + "1" * 64},
        {"role": "origin", "response_hash": h_match},
    ]
    att = _attribute(chain, h_match, [False, True])  # j = 1 = k = origin index
    assert att.verdict == "origin"
    assert att.boundary is None
    assert att.signed_different_content is False
    # The j < k shape keeps the relay verdict (P2a regression guard).
    h0 = "sha256:" + "0" * 64
    chain2 = [
        {"role": "relay", "response_hash": h0, "child_hash": h0},
        {"role": "origin", "response_hash": "sha256:" + "2" * 64},
    ]
    att2 = _attribute(chain2, h0, [True, False])  # j = 0 < k = 1
    assert att2.verdict == "relay"
    assert att2.boundary == 0
    assert att2.signed_different_content is False


def test_depth_boundary_eight_ok_nine_exceeded():
    """P2-8 boundary vectors: depth == max_depth (8) verifies; 9 rejects."""
    def build(n_relays):
        specs = [
            (cb.fixed_key(20 + i), f"bound-key-{i}", f"bound-dep-{i}")
            for i in range(n_relays)
        ]
        return cb.build_chain(
            REQUEST_BODY, RESPONSE_BODY, origin_key=ORIGIN_KEY,
            origin_key_id=ORIGIN_KEY_ID, origin_deployment=ORIGIN_DEP,
            model=MODEL, relay_specs=specs,
        )

    ok = build(7)  # origin + 7 relays = depth 8 == MAX_DEPTH
    assert verify(ok).status == "valid"
    assert verify(ok).depth == 8
    over = build(8)  # depth 9 > MAX_DEPTH
    result = verify(over)
    assert result.status == "invalid"
    assert result.code == ERR_DEPTH_EXCEEDED


def test_hop_count_semantic_verification():
    """Declared hop_count must equal remaining chain depth at that layer."""
    from signing import sign_envelope

    chain = make_chain()
    # Rebuild outermost relay with matching hop_count = 3 (depth 3).
    outer_ok = dict(chain["outermost"])
    outer_ok["hop_count"] = 3
    outer_ok["sig"] = sign_envelope(outer_ok, RELAY0_KEY)
    res_ok = verify_response(
        chain["request_body"], chain["body"], outer_ok, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert res_ok.status == "valid"

    # Declared hop_count > remaining chain depth -> chain_truncated.
    outer_trunc = dict(chain["outermost"])
    outer_trunc["hop_count"] = 4
    outer_trunc["sig"] = sign_envelope(outer_trunc, RELAY0_KEY)
    res_trunc = verify_response(
        chain["request_body"], chain["body"], outer_trunc, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert res_trunc.status == "invalid"
    assert res_trunc.code == ERR_CHAIN_TRUNCATED

    # Declared hop_count < remaining chain depth -> invalid_envelope.
    outer_mismatch = dict(chain["outermost"])
    outer_mismatch["hop_count"] = 2
    outer_mismatch["sig"] = sign_envelope(outer_mismatch, RELAY0_KEY)
    res_mismatch = verify_response(
        chain["request_body"], chain["body"], outer_mismatch, chain["registry"],
        client_nonce=chain["nonce"], now=NOW, replay_cache=set(),
    )
    assert res_mismatch.status == "invalid"
    assert res_mismatch.code == ERR_INVALID_ENVELOPE