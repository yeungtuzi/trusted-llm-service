"""Relay-side verification and re-signing (protocol v0.7, §4.5 / §5.2bis / §13).

A re-signing relay sits between an upstream signer (origin or inner relay) and
the client. Unlike the client verifier (:func:`verify.verify_response`), a relay
does NOT possess the client's original request bytes ``B`` (or original nonce
beyond what upstream signed), so :func:`verify_upstream_chain` checks everything
else in §6: structural validity, depth limit, origin presence, cross-layer
``nonce``/``client_digest``/``request_hash`` consistency, outermost upstream
``response_hash`` over the bytes the relay actually received (using the upstream
layer's declared ``hash_mode``), §6 step 7f/7g cross-hop hash binding, and per-
layer registry / time / replay / signature checks.

On success, :func:`build_relay_envelope` and :func:`sign_relay_response_envelope`
assemble and sign the new relay envelope with ``child_hash == upstream.response_hash``
and ``parent == canonical_envelope_bytes(upstream).decode()`` (§2.3 / §4).
"""

from __future__ import annotations

import time as _time
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

try:  # in-package import
    from .envelope import (
        DEFAULT_HASH_MODE,
        HASH_MODE_BYTES,
        HASH_MODES,
        MAX_DEPTH,
        PROTOCOL_VERSION,
        ROLE_ORIGIN,
        ROLE_RELAY,
        SUPPORTED_ALGS,
        canonical_envelope_bytes,
        resolve_hash_mode,
        validate_envelope,
    )
    from .errors import (
        ERR_CHAIN_HASH_MISMATCH,
        ERR_CHAIN_MISMATCH,
        ERR_CHAIN_TRUNCATED,
        ERR_DEPLOYMENT_UNKNOWN,
        ERR_DEPTH_EXCEEDED,
        ERR_INVALID_ENVELOPE,
        ERR_ORIGIN_MISSING,
        ERR_STALE,
        ERR_UNSUPPORTED,
        SignatureError,
    )
    from .hashing import is_hash_string
    from .origin import derive_key_id
    from .registry import Registry
    from .sealing import LLM_SIGNATURE_MEMBER, response_hash, set_top_level_member
    from .signing import (
        Ed25519PrivateKey,
        load_private_key_from_pem,
        sign_envelope,
    )
    from .verify import (
        VerificationResult,
        _attribute,
        _invalid,
        _verify_layers,
        expand_chain,
    )
except ImportError:  # standalone (tests put the module dir on sys.path)
    from envelope import (
        DEFAULT_HASH_MODE,
        HASH_MODE_BYTES,
        HASH_MODES,
        MAX_DEPTH,
        PROTOCOL_VERSION,
        ROLE_ORIGIN,
        ROLE_RELAY,
        SUPPORTED_ALGS,
        canonical_envelope_bytes,
        resolve_hash_mode,
        validate_envelope,
    )
    from errors import (
        ERR_CHAIN_HASH_MISMATCH,
        ERR_CHAIN_MISMATCH,
        ERR_CHAIN_TRUNCATED,
        ERR_DEPLOYMENT_UNKNOWN,
        ERR_DEPTH_EXCEEDED,
        ERR_INVALID_ENVELOPE,
        ERR_ORIGIN_MISSING,
        ERR_STALE,
        ERR_UNSUPPORTED,
        SignatureError,
    )
    from hashing import is_hash_string
    from origin import derive_key_id
    from registry import Registry
    from sealing import LLM_SIGNATURE_MEMBER, response_hash, set_top_level_member
    from signing import (
        Ed25519PrivateKey,
        load_private_key_from_pem,
        sign_envelope,
    )
    from verify import (
        VerificationResult,
        _attribute,
        _invalid,
        _verify_layers,
        expand_chain,
    )

__all__ = [
    "RelaySigningConfig",
    "verify_upstream_chain",
    "build_relay_envelope",
    "sign_relay_response_envelope",
    "resign_response_body",
]


@dataclass(frozen=True)
class RelaySigningConfig:
    """Static configuration for a re-signing relay hop."""

    private_key: Ed25519PrivateKey
    key_id: str
    deployment_id: str
    model: Optional[str] = None
    alg: str = "ed25519"
    hash_mode: str = DEFAULT_HASH_MODE

    def __post_init__(self) -> None:
        if self.alg not in SUPPORTED_ALGS:
            raise SignatureError(
                ERR_UNSUPPORTED, f"unsupported alg: {self.alg!r}", alg=self.alg
            )
        if self.hash_mode not in HASH_MODES:
            raise SignatureError(
                ERR_UNSUPPORTED,
                f"unsupported hash_mode: {self.hash_mode!r}",
                hash_mode=self.hash_mode,
            )

    @classmethod
    def from_pem(
        cls,
        *,
        key_pem,
        key_id: Optional[str] = None,
        deployment_id: str,
        model: Optional[str] = None,
        alg: str = "ed25519",
        **policy,
    ) -> "RelaySigningConfig":
        """Build a relay config from a PKCS#8 PEM private key (bytes or str)."""
        if isinstance(key_pem, str):
            key_pem = key_pem.encode("ascii")
        private_key = load_private_key_from_pem(key_pem)
        resolved_key_id = key_id if key_id is not None else derive_key_id(key_pem)
        return cls(
            private_key=private_key,
            key_id=resolved_key_id,
            deployment_id=deployment_id,
            model=model,
            alg=alg,
            **policy,
        )


def verify_upstream_chain(
    received_body: bytes,
    upstream_envelope,
    registry: Registry,
    *,
    replay_cache: Optional[set] = None,
    now: Optional[datetime] = None,
    response_encoding: Optional[str] = None,
    max_depth: int = MAX_DEPTH,
    allow_unknown_deployment: bool = False,
) -> VerificationResult:
    """Verify the upstream chain before a relay re-signs (§5.2bis / §13 step 1).

    Mirrors :func:`verify.verify_response` except it omits the client-side
    ``request_body`` / ``client_nonce`` checks (a relay does not hold the
    client's original request bytes). Recomputes the outermost upstream
    envelope's ``response_hash`` over ``received_body`` using that upstream
    layer's declared ``hash_mode``.

    Fail-closed by default: an unknown deployment in ``registry`` returns an
    ``invalid`` result with code ``deployment_unknown`` unless
    ``allow_unknown_deployment=True``.
    """
    if not isinstance(upstream_envelope, dict):
        return _invalid(ERR_INVALID_ENVELOPE, "upstream envelope must be a JSON object")

    try:
        validate_envelope(upstream_envelope, require_sig=True)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message)

    try:
        chain = expand_chain(upstream_envelope, max_depth=max_depth)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message)

    for envelope in chain[1:]:
        try:
            validate_envelope(envelope, require_sig=True)
        except SignatureError as exc:
            return _invalid(exc.code, exc.message, depth=len(chain))

    for idx, env_i in enumerate(chain):
        if "hop_count" in env_i:
            actual_depth_at_layer = len(chain) - idx
            if actual_depth_at_layer < env_i["hop_count"]:
                return _invalid(
                    ERR_CHAIN_TRUNCATED,
                    f"layer {idx} declares hop_count={env_i['hop_count']} but "
                    f"remaining chain depth is {actual_depth_at_layer}",
                    depth=len(chain),
                )
            if actual_depth_at_layer > env_i["hop_count"]:
                return _invalid(
                    ERR_INVALID_ENVELOPE,
                    f"layer {idx} declares hop_count={env_i['hop_count']} "
                    f"inconsistent with remaining chain depth {actual_depth_at_layer}",
                    depth=len(chain),
                )

    if chain[-1].get("role") != ROLE_ORIGIN:
        return _invalid(
            ERR_ORIGIN_MISSING,
            "chain has no origin layer (innermost envelope is not role=origin)",
            depth=len(chain),
        )

    base = chain[0]
    for envelope in chain[1:]:
        if (
            envelope.get("nonce") != base.get("nonce")
            or envelope.get("client_digest") != base.get("client_digest")
            or envelope.get("request_hash") != base.get("request_hash")
        ):
            return _invalid(
                ERR_CHAIN_MISMATCH,
                "nonce/client_digest/request_hash differ across layers",
                depth=len(chain),
            )

    try:
        up_mode = resolve_hash_mode(chain[0])
        for env in chain[1:]:
            resolve_hash_mode(env)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message, depth=len(chain))

    try:
        h_up = response_hash(received_body, response_encoding, hash_mode=up_mode)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message, depth=len(chain))

    try:
        matches = [
            envelope.get("response_hash")
            == response_hash(
                received_body,
                response_encoding,
                hash_mode=resolve_hash_mode(envelope),
            )
            for envelope in chain
        ]
    except SignatureError as exc:
        return _invalid(exc.code, exc.message, depth=len(chain))
    attribution = _attribute(chain, h_up, matches)

    if chain[0].get("response_hash") != h_up:
        return _invalid(
            ERR_CHAIN_HASH_MISMATCH,
            "upstream response_hash differs from received body",
            depth=len(chain),
            response_hash=h_up,
            attribution=attribution,
        )

    # ADR-031 (wave-2/A1) server-side anchor: when the upstream layer is a
    # relay, its child_content_hash must equal the digest of the body WE
    # received, in the upstream's own declared mode — the upstream honestly
    # recorded (and, for bytes mode, preserved) what it received. The origin
    # carries no child_content_hash (it emitted this body itself).
    if (
        chain[0].get("role") != ROLE_ORIGIN
        and chain[0].get("child_content_hash") != h_up
    ):
        return _invalid(
            ERR_CHAIN_HASH_MISMATCH,
            "layer 0 child_content_hash does not anchor the body this relay "
            "received (upstream receipt record inconsistent, ADR-031)",
            depth=len(chain),
            response_hash=h_up,
            attribution=attribution,
        )

    # §6 step 7f/7g cross-hop content anchoring inside the upstream chain.
    for index in range(len(chain) - 1):
        outer_env = chain[index]
        inner_env = chain[index + 1]
        child = outer_env.get("child_hash")
        inner_hash = inner_env.get("response_hash")
        if child is None or child != inner_hash:
            return _invalid(
                ERR_CHAIN_HASH_MISMATCH,
                f"layer {index} child_hash does not anchor the inner layer's "
                "response_hash (hop did not record what it received)",
                depth=len(chain),
                response_hash=h_up,
                attribution=attribution,
            )
        if (
            resolve_hash_mode(outer_env) == HASH_MODE_BYTES
            and resolve_hash_mode(inner_env) == HASH_MODE_BYTES
            and outer_env.get("response_hash") != child
        ):
            return _invalid(
                ERR_CHAIN_HASH_MISMATCH,
                f"layer {index} signed different content than it received "
                "(bytes mode claimed, response_hash != child_hash)",
                depth=len(chain),
                response_hash=h_up,
                attribution=attribution,
            )
        # ADR-031 (wave-2/A1): bytes-relay byte-preservation invariant
        # (generalizes 7g to every bytes-declaring relay): response_hash must
        # equal child_content_hash (same mode, same bytes).
        if (
            resolve_hash_mode(outer_env) == HASH_MODE_BYTES
            and outer_env.get("response_hash")
            != outer_env.get("child_content_hash")
        ):
            return _invalid(
                ERR_CHAIN_HASH_MISMATCH,
                f"layer {index} bytes-mode relay: response_hash != "
                "child_content_hash (byte-preservation claim, ADR-031)",
                depth=len(chain),
                response_hash=h_up,
                attribution=attribution,
            )

    layer_results, fatal, degraded, seen_pairs = _verify_layers(
        chain, registry, replay_cache, now
    )

    if fatal is not None:
        return _invalid(
            fatal.code,
            fatal.message,
            depth=len(chain),
            response_hash=h_up,
            attribution=attribution,
            layers=layer_results,
        )

    if degraded:
        if not allow_unknown_deployment:
            return _invalid(
                ERR_DEPLOYMENT_UNKNOWN,
                "upstream deployment is absent from the relay trust store (fail-closed)",
                depth=len(chain),
                response_hash=h_up,
                attribution=attribution,
                layers=layer_results,
            )
        if replay_cache is not None:
            replay_cache.update(seen_pairs)
        return VerificationResult(
            status="degraded",
            severity="yellow",
            code=ERR_DEPLOYMENT_UNKNOWN,
            message=(
                "chain structurally valid, but a deployment is absent from the "
                "trust store (its signature could not be verified)"
            ),
            depth=len(chain),
            response_hash=h_up,
            layers=layer_results,
            attribution=attribution,
        )

    if replay_cache is not None:
        replay_cache.update(seen_pairs)

    return VerificationResult(
        status="valid",
        severity="green",
        code=None,
        message="upstream signature chain valid",
        depth=len(chain),
        response_hash=h_up,
        layers=layer_results,
        attribution=attribution,
    )


def build_relay_envelope(
    *,
    upstream_envelope: dict,
    child_hash: str,
    config: RelaySigningConfig,
    received_body: Optional[bytes] = None,
    child_content_hash: Optional[str] = None,
    response_body: Optional[bytes] = None,
    emitted_response_hash: Optional[str] = None,
    issued_at: Optional[int] = None,
    response_encoding: Optional[str] = None,
    requested_model: Optional[str] = None,
    model: Optional[str] = None,
    max_depth: Optional[int] = MAX_DEPTH,
) -> dict:
    """Assemble the unsigned relay envelope per §4 / §5.2bis / §13.

    Enforces:
    * ``upstream_envelope`` is structurally valid (including ``sig``) and terminates
      at ``role=origin``.
    * Adding this hop stays within ``max_depth`` when ``max_depth`` is not None.
    * ``child_hash == upstream_envelope["response_hash"]`` (§6 step 7f defense).
    * When both this hop and upstream declare ``bytes``, ``response_hash == child_hash`` (7g).
    * ``issued_at >= upstream_envelope["issued_at"]`` (monotonicity).
    * ADR-031 (wave-2/A1): ``child_content_hash`` — the mode-tagged
      received-content anchor — is computed from ``received_body`` in this
      hop's own declared ``hash_mode`` (or taken from the explicit argument
      when the received bytes are not available, e.g. hand-built fixtures).
    * ADR-031 byte-preservation tightening: a relay declaring ``bytes`` mode
      emits the exact bytes it received, so ``response_hash ==
      child_content_hash`` (generalizes 7g from bytes-bytes adjacency to
      every bytes relay).
    """
    validate_envelope(upstream_envelope, require_sig=True)

    expand_limit = max_depth if max_depth is not None else 1024
    upstream_chain = expand_chain(upstream_envelope, max_depth=expand_limit)
    for inner in upstream_chain[1:]:
        validate_envelope(inner, require_sig=True)
    if upstream_chain[-1].get("role") != ROLE_ORIGIN:
        raise SignatureError(
            ERR_ORIGIN_MISSING,
            "upstream chain has no origin layer (innermost envelope is not role=origin)",
        )
    if max_depth is not None and len(upstream_chain) + 1 > max_depth:
        raise SignatureError(
            ERR_DEPTH_EXCEEDED,
            f"adding relay layer exceeds max_depth={max_depth}",
        )

    if not is_hash_string(child_hash):
        raise SignatureError(
            ERR_INVALID_ENVELOPE,
            "child_hash must be 'sha256:<64 hex>'",
            field="child_hash",
        )
    if child_hash != upstream_envelope["response_hash"]:
        raise SignatureError(
            ERR_CHAIN_HASH_MISMATCH,
            "child_hash does not match upstream_envelope.response_hash",
        )

    # ADR-031 (wave-2/A1): child_content_hash — mode-tagged received-content
    # anchor. Computed over the body bytes THIS hop received, in this hop's
    # own declared hash_mode. The explicit argument path exists for callers
    # that hand-build envelopes without the received bytes (fixtures, matrix
    # scenarios); production paths always pass received_body.
    if received_body is not None:
        child_content_hash = response_hash(
            received_body, response_encoding, hash_mode=config.hash_mode
        )
    elif child_content_hash is None:
        raise ValueError(
            "either received_body or child_content_hash must be provided "
            "(child_content_hash is mandatory on relays, ADR-031)"
        )
    elif not is_hash_string(child_content_hash):
        raise SignatureError(
            ERR_INVALID_ENVELOPE,
            "child_content_hash must be 'sha256:<64 hex>'",
            field="child_content_hash",
        )

    if response_body is None and emitted_response_hash is None:
        raise ValueError("either response_body or emitted_response_hash must be provided")

    if response_body is not None:
        computed_out = response_hash(
            response_body, response_encoding, hash_mode=config.hash_mode
        )
        if emitted_response_hash is not None and emitted_response_hash != computed_out:
            raise SignatureError(
                ERR_CHAIN_HASH_MISMATCH,
                "emitted_response_hash does not match computed hash of response_body",
            )
        out_hash = computed_out
    else:
        if not is_hash_string(emitted_response_hash):
            raise SignatureError(
                ERR_INVALID_ENVELOPE,
                "emitted_response_hash must be 'sha256:<64 hex>'",
                field="response_hash",
            )
        out_hash = emitted_response_hash

    up_mode = resolve_hash_mode(upstream_envelope)
    if (
        config.hash_mode == HASH_MODE_BYTES
        and up_mode == HASH_MODE_BYTES
        and out_hash != child_hash
    ):
        raise SignatureError(
            ERR_CHAIN_HASH_MISMATCH,
            "bytes mode relay cannot change response_hash relative to child_hash",
        )

    # ADR-031 byte-preservation tightening: a bytes-declaring relay emits the
    # exact bytes it received, so its own-mode digest of the emitted body must
    # equal child_content_hash (digest of the received body, same mode).
    if (
        config.hash_mode == HASH_MODE_BYTES
        and received_body is not None
        and response_body is not None
        and out_hash != child_content_hash
    ):
        raise SignatureError(
            ERR_CHAIN_HASH_MISMATCH,
            "bytes-mode relay must emit the exact bytes it received "
            "(response_hash != child_content_hash, ADR-031 byte-preservation)",
        )

    up_issued_at = upstream_envelope["issued_at"]
    if issued_at is None:
        resolved_issued_at = max(int(_time.time()), up_issued_at)
    else:
        if (
            not isinstance(issued_at, int)
            or isinstance(issued_at, bool)
            or issued_at <= 0
        ):
            raise SignatureError(
                ERR_INVALID_ENVELOPE,
                "issued_at must be a positive integer",
                field="issued_at",
            )
        if issued_at < up_issued_at:
            raise SignatureError(
                ERR_STALE,
                f"relay issued_at {issued_at} < upstream issued_at {up_issued_at}",
            )
        resolved_issued_at = issued_at

    resolved_model = model or config.model or upstream_envelope["model"]
    envelope = {
        "v": PROTOCOL_VERSION,
        "alg": config.alg,
        "key_id": config.key_id,
        "role": ROLE_RELAY,
        "deployment_id": config.deployment_id,
        "model": resolved_model,
        "client_digest": upstream_envelope["client_digest"],
        "request_hash": upstream_envelope["request_hash"],
        "nonce": upstream_envelope["nonce"],
        "response_hash": out_hash,
        "issued_at": resolved_issued_at,
        "child_hash": child_hash,
        "child_content_hash": child_content_hash,
        "parent": canonical_envelope_bytes(upstream_envelope).decode("utf-8"),
    }
    if requested_model is not None:
        envelope["requested_model"] = requested_model
    if config.hash_mode != HASH_MODE_BYTES:
        envelope["hash_mode"] = config.hash_mode

    validate_envelope(envelope, require_sig=False)
    return envelope


def sign_relay_response_envelope(
    *,
    upstream_envelope: dict,
    child_hash: str,
    config: RelaySigningConfig,
    received_body: Optional[bytes] = None,
    child_content_hash: Optional[str] = None,
    response_body: Optional[bytes] = None,
    emitted_response_hash: Optional[str] = None,
    issued_at: Optional[int] = None,
    response_encoding: Optional[str] = None,
    requested_model: Optional[str] = None,
    model: Optional[str] = None,
    max_depth: Optional[int] = MAX_DEPTH,
) -> dict:
    """Build a relay envelope and attach ``sig`` using ``config.private_key``."""
    envelope = build_relay_envelope(
        upstream_envelope=upstream_envelope,
        child_hash=child_hash,
        config=config,
        received_body=received_body,
        child_content_hash=child_content_hash,
        response_body=response_body,
        emitted_response_hash=emitted_response_hash,
        issued_at=issued_at,
        response_encoding=response_encoding,
        requested_model=requested_model,
        model=model,
        max_depth=max_depth,
    )
    envelope["sig"] = sign_envelope(envelope, config.private_key)
    return envelope


def resign_response_body(
    *,
    received_body: bytes,
    upstream_envelope,
    registry: Registry,
    config: RelaySigningConfig,
    emitted_body: Optional[bytes] = None,
    replay_cache: Optional[set] = None,
    now: Optional[datetime] = None,
    issued_at: Optional[int] = None,
    response_encoding: Optional[str] = None,
    requested_model: Optional[str] = None,
    model: Optional[str] = None,
    max_depth: int = MAX_DEPTH,
) -> tuple[bytes, dict, VerificationResult]:
    """Verify upstream chain, re-sign the outgoing body, and replace ``llm_signature``.

    Returns ``(signed_body_bytes, relay_envelope, upstream_result)``. Raises
    ``SignatureError`` if upstream verification does not yield ``status == "valid"``.
    """
    upstream_result = verify_upstream_chain(
        received_body,
        upstream_envelope,
        registry,
        replay_cache=replay_cache,
        now=now,
        response_encoding=response_encoding,
        max_depth=max_depth,
        allow_unknown_deployment=False,
    )
    if upstream_result.status != "valid":
        raise SignatureError(
            upstream_result.code or ERR_INVALID_ENVELOPE,
            upstream_result.message,
        )

    outgoing_base = received_body if emitted_body is None else emitted_body
    relay_env = sign_relay_response_envelope(
        upstream_envelope=upstream_envelope,
        child_hash=upstream_result.response_hash,
        config=config,
        received_body=received_body,
        response_body=outgoing_base,
        issued_at=issued_at,
        response_encoding=response_encoding,
        requested_model=requested_model,
        model=model,
        max_depth=max_depth,
    )
    signed_body = set_top_level_member(
        outgoing_base, LLM_SIGNATURE_MEMBER, canonical_envelope_bytes(relay_env)
    )
    return signed_body, relay_env, upstream_result
