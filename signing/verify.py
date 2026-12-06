"""Client-side verification — the §6 nine-step algorithm, §10bis attribution,
and §16 signature-policy / strip-detection hooks.

Input (§6): request body bytes ``B``, response body ``R``, outermost envelope
``E0``, trust store (registry key bindings), replay cache ``C``. Any failed
step rejects ("任何一步失败都不得放行").

This is the Python reference verifier and the interoperability contract. The
DSH plugin bridges to this CLI (verifier-bridge.mjs); protocol vectors pin
wire/semantic behavior for any future independent implementation. (ADR-028 D5
struck the earlier "two independent verifiers" claim.)

Severity model (protocol §9, ADR-028 D4): ``deployment_unknown`` is 🟡 only at
an ORIGIN layer ("cannot vouch for this origin"); an unknown RELAY deployment
is 🔴 (fail closed toward unregistered hops). Every other failure code is 🔴.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

try:  # in-package import
    from .envelope import (
        HASH_MODE_BYTES,
        HASH_MODE_JCS,
        MAX_DEPTH,
        ROLE_ORIGIN,
        parse_parent,
        resolve_hash_mode,
        validate_envelope,
    )
    from .errors import (
        ERR_CHAIN_HASH_MISMATCH,
        ERR_CHAIN_MISMATCH,
        ERR_CHAIN_TRUNCATED,
        ERR_DEPLOYMENT_UNKNOWN,
        ERR_INVALID_ENVELOPE,
        ERR_ORIGIN_MISSING,
        ERR_POLICY_VIOLATION,
        ERR_REQUEST_MISMATCH,
        ERR_STALE,
        SignatureError,
    )
    from .hashing import sha256_hex
    from .registry import Registry
    from .sealing import response_hash
    from .signing import verify_envelope
except ImportError:  # standalone (tests put the module dir on sys.path)
    from envelope import (
        HASH_MODE_BYTES,
        HASH_MODE_JCS,
        MAX_DEPTH,
        ROLE_ORIGIN,
        parse_parent,
        resolve_hash_mode,
        validate_envelope,
    )
    from errors import (
        ERR_CHAIN_HASH_MISMATCH,
        ERR_CHAIN_MISMATCH,
        ERR_CHAIN_TRUNCATED,
        ERR_DEPLOYMENT_UNKNOWN,
        ERR_INVALID_ENVELOPE,
        ERR_ORIGIN_MISSING,
        ERR_POLICY_VIOLATION,
        ERR_REQUEST_MISMATCH,
        ERR_STALE,
        SignatureError,
    )
    from hashing import sha256_hex
    from registry import Registry
    from sealing import response_hash
    from signing import verify_envelope

TIME_WINDOW_SECONDS = 300  # §6 step 7b: issued_at ∈ [now-300, now+300]


# --- result types (§15 chain display) ---------------------------------------

@dataclass
class LayerCheck:
    """Per-layer check outcomes (§15): each is pass/fail/warn/skip."""

    registry: str = "skip"
    time: str = "skip"
    replay: str = "skip"
    signature: str = "skip"


@dataclass
class LayerResult:
    index: int  # 0 = outermost (closest to client), k = origin
    role: str
    deployment_id: str
    key_id: str
    model: str
    requested_model: Optional[str]
    issued_at: int
    checks: LayerCheck
    status: str  # pass / warn / fail
    error_code: Optional[str] = None
    error_message: str = ""


@dataclass
class Attribution:
    """§10bis evidence (NOT a verdict). Final responsibility needs audit anchor."""

    verdict: str  # origin / relay / unattributable
    evidence: str
    matches: list  # match_i = (E_i.response_hash == H), per layer
    boundary: Optional[int] = None  # j = max{i : match_i}
    signed_different_content: bool = False  # ADR-023 #2 / ADR-027: the
    # boundary hop signed content different from what it received
    # (child_hash != response_hash), compared ONLY within the same declared
    # hash_mode. This is the exact trigger for mandatory client-layer
    # blocking; the verification status itself keeps chain-validity semantics
    # (ADR-023 #1). At a mixed-mode boundary the two digests are computed
    # with different algorithms and are incomparable → attribution degrades
    # to unattributable, never a false block (ADR-027).
    signature_verified: bool = False  # ADR-028 D10: True only when every
    # layer signature in the chain checked out (the valid path). Attribution
    # computed from unverified envelopes (fatal/degraded paths) stays False;
    # consumers must present it as unverified diagnostic evidence, not as
    # authenticated §10bis proof.


@dataclass
class VerificationResult:
    status: str  # valid / degraded / invalid
    severity: str  # green / yellow / red
    code: Optional[str]  # §9 code, if not valid
    message: str
    depth: int  # number of envelopes in the chain
    response_hash: Optional[str]  # H = response_hash(R)
    layers: list = field(default_factory=list)  # list[LayerResult], outermost first
    attribution: Optional[Attribution] = None


# --- chain expansion ---------------------------------------------------------

def expand_chain(outermost: dict, *, max_depth: int = MAX_DEPTH) -> list:
    """Walk ``parent`` links → ``[E0, E1, ..., Ek]`` (outermost first).

    Raises ``depth_exceeded`` if the chain is longer than ``max_depth``
    envelopes, or ``invalid_envelope`` on a malformed / non-string parent.
    """
    chain = []
    current = outermost
    while True:
        if not isinstance(current, dict):
            raise SignatureError(
                "invalid_envelope", "envelope in chain is not a JSON object"
            )
        chain.append(current)
        if len(chain) > max_depth:
            raise SignatureError(
                "depth_exceeded", f"chain exceeds {max_depth} envelopes"
            )
        if "parent" not in current:
            break  # innermost reached
        parent = current["parent"]
        if not isinstance(parent, str):
            raise SignatureError(
                "invalid_envelope", "parent must be a canonicalized string"
            )
        current = parse_parent(parent)  # raises invalid_envelope on bad JSON
    return chain


# --- §10bis attribution ------------------------------------------------------

def _mode_of(envelope) -> Optional[str]:
    """Declared ``hash_mode`` of an envelope (``"bytes"`` when the field is
    absent — F8), or None when it cannot be resolved (defensive: callers then
    fall back to the conservative same-mode path)."""
    try:
        return resolve_hash_mode(envelope)
    except SignatureError:
        return None


def _attribute(
    chain: list,
    response_hash_value: str,
    matches: list,
    content_mismatch: Optional[list] = None,
) -> Attribution:
    """Compute §10bis attribution evidence from per-layer hash matches.

    ``matches[i] ⇔ chain[i].response_hash == H``. A compliant chain is all
    true. Per G27, without an audit anchor the boundary case degrades to
    "不可归因" rather than emitting a responsibility interval.

    ``content_mismatch`` (ADR-031, wave-2/A1): layer indices whose signed
    ``child_content_hash`` disagrees with ``digest(own mode, final body)`` —
    direct same-mode evidence that the hop signed different content than it
    received. Takes precedence over the matches-based inference, including
    the ADR-027 unattributable degradation at mode boundaries (the P1-1/C1
    boundary hole is closed for faithful-re-sign tampering).
    """
    if content_mismatch:
        layers = sorted(content_mismatch)
        j = layers[0]
        multi = f"；多层不符：{layers}" if len(layers) > 1 else ""
        evidence = (
            f"第 {j} 层 child_content_hash 与 digest(本层模式, 最终内容) 不符"
            f"（同模式重算，ADR-031）——该层签名覆盖了与其所收不同的内容"
            f" → 证据指向第 {j} 层（relay）［需审计锚定］{multi}"
        )
        return Attribution(
            verdict="relay",
            evidence=evidence,
            matches=matches,
            boundary=j,
            signed_different_content=True,
        )
    if all(matches):
        return Attribution(
            verdict="origin",
            evidence=(
                "内容就是 origin 签发的内容 → 证据指向 origin"
                "［责任认定需审计锚定］"
            ),
            matches=matches,
            boundary=None,
        )
    if any(matches):
        j = max(i for i, matched in enumerate(matches) if matched)
        if j == len(chain) - 1:
            # F11 (protocol audit 2026-12-06): j == k means the only matching
            # layer is the origin itself — §10bis' "evidence points to layer j
            # (relay)" reading applies only for j < k. The final content is
            # what the origin signed; relay layers whose signed hashes differ
            # are an anomaly clue (hash_mode drift, or a layer that signed
            # different content), listed for audit — never labelled "points to
            # relay". No client block: this shape alone is not tamper evidence
            # (the seal check below grades the chain invalid regardless).
            evidence = (
                f"最终内容与 origin 签发一致（第 {j} 层为 origin）；各 relay 层"
                f" response_hash 与最终内容不符（hash_mode 漂移或该层签了不同内容）"
                f" → 证据指向 origin，relay 哈希异常另列审计线索［需审计锚定］"
            )
            return Attribution(
                verdict="origin", evidence=evidence, matches=matches, boundary=None,
            )
        envelope = chain[j]
        child = envelope.get("child_hash")
        signed = envelope.get("response_hash")
        if child is not None and child != signed:
            # ADR-027 (D1): child_hash is computed in the UPSTREAM layer's
            # declared hash_mode (§5.2bis); response_hash is in this layer's
            # own mode. At a mode boundary the two digests use different
            # algorithms and differ by construction even on a fully honest
            # chain, so signed_different_content fires only for same-mode
            # comparisons; a mixed-mode boundary degrades to unattributable
            # (content is not client-comparable in this version — ADR-027 #2).
            child_mode = _mode_of(chain[j + 1]) if j + 1 < len(chain) else None
            own_mode = _mode_of(envelope)
            if child_mode is not None and own_mode is not None and child_mode != own_mode:
                return Attribution(
                    verdict="unattributable",
                    evidence=(
                        f"第 {j} 层处于混合模式边界（上游 {child_mode} / 本层 {own_mode}）："
                        f"child_hash 与 response_hash 跨算法不可比 → 内容层不可归因"
                        f"（本版本混合模式边界的内容篡改不可客户端阻断，ADR-027；"
                        f"结构检查——签名/parent 锚定/封合——仍有效）［需审计锚定］"
                    ),
                    matches=matches,
                    boundary=j,
                    signed_different_content=False,
                )
            mode_note = f"（同 {own_mode} 模式可比）" if own_mode else ""
            evidence = (
                f"第 {j} 层 child_hash 与其 response_hash 不符{mode_note}——该层签名覆盖了"
                f"与其所收不同的内容 → 证据指向第 {j} 层（relay）［需审计锚定］"
            )
            return Attribution(
                verdict="relay", evidence=evidence, matches=matches, boundary=j,
                signed_different_content=True,
            )
        evidence = (
            f"第 {j} 层哈希与最终内容一致、内层不符 → 证据指向第 {j} 层"
            f"（relay）［需审计锚定；若该层保留旧哈希则边界情形不可归因，需审计］"
        )
        return Attribution(verdict="relay", evidence=evidence, matches=matches, boundary=j)
    return Attribution(
        verdict="unattributable",
        evidence="内容未被任何信封覆盖 → 不可归因（内容不可信）",
        matches=matches,
        boundary=None,
    )


# --- §6 step 7: per-layer checks --------------------------------------------

def _verify_layers(
    chain: list,
    registry: "Registry",
    replay_cache: Optional[set],
    now: Optional[datetime],
    client_requested_model: Optional[str] = None,
):
    """Run §6 step 7 (key/time/replay/signature) over every layer.

    Returns ``(layer_results, fatal, degraded, seen_pairs)`` where ``fatal`` is
    the first 🔴 ``SignatureError`` (or None), ``degraded`` flags a 🟡
    ``deployment_unknown``, and ``seen_pairs`` are ``(key_id, nonce)`` pairs to
    record on success.
    """
    # F2 (audit 2026-12-06): resolve ONE effective instant, used for both the
    # time window and the registry expiry check. Previously lookup_key received
    # the raw `now` (None when callers omitted it) and silently skipped
    # valid_until enforcement while the window check used wall-clock time.
    effective_now = now if now is not None else datetime.now(timezone.utc)
    now_ts = int(effective_now.timestamp())
    last_index = len(chain) - 1
    results = []
    fatal: Optional[SignatureError] = None
    degraded = False
    seen_pairs = []

    for index, envelope in enumerate(chain):
        role = envelope.get("role")
        deployment_id = envelope.get("deployment_id")
        key_id = envelope.get("key_id")
        alg = envelope.get("alg")
        nonce = envelope.get("nonce")
        issued_at = envelope.get("issued_at")
        checks = LayerCheck()
        status = "pass"
        error_code: Optional[str] = None
        error_message = ""

        def _fail(code: str, message: str, check_field: str):
            nonlocal status, error_code, error_message, fatal
            setattr(checks, check_field, "fail")
            status = "fail"
            error_code = code
            error_message = message
            if fatal is None:
                fatal = SignatureError(code, message)

        # 7a — registry key binding (deployment_id → key_id → SPKI).
        public_key = None
        try:
            key_record = registry.lookup_key(
                deployment_id, key_id, role=role, alg=alg, now=effective_now
            )
            public_key = registry.get_public_key(key_record)
            checks.registry = "pass"
        except SignatureError as exc:
            if exc.code == ERR_DEPLOYMENT_UNKNOWN and role == ROLE_ORIGIN:
                # 🟡 degraded, §9-scoped (ADR-028 D4): an ORIGIN absent from
                # the trust store cannot be vouched for ("cannot vouch for
                # this origin"), but the rest of the chain stays verifiable.
                checks.registry = "warn"
                status = "warn"
                error_code = ERR_DEPLOYMENT_UNKNOWN
                error_message = exc.message
                degraded = True
            else:
                # ADR-028 D4: every other registry failure — including an
                # unknown RELAY deployment — is a hard reject: fail closed
                # toward unregistered hops (symmetric with the relay-side
                # allow_unknown_deployment=False).
                _fail(exc.code, exc.message, "registry")

        # §14 strict fallback whitelist (D3/ADR-028): when this layer served a
        # model different from the one requested (a fallback) and its registry
        # record declares upstreams_allowed, the inner layer it fell back to
        # must be whitelisted. Declared-only enforcement; violation → 🔴
        # policy_violation (§14/§16 pattern: registry declaration + breach).
        #
        # U-d5 hardening (ADR-030, wave-2/A6): the fallback signal must not
        # rest on the relay's self-reported requested_model alone — a gateway
        # evades the check by omitting requested_model or by lying
        # (requested_model = model). The client's own request is the
        # detection-grade anchor: a served model different from what the
        # client asked is a fallback no matter what the envelope claims.
        if status != "fail" and index < last_index:
            record = registry.get_deployment(deployment_id)
            allowed = record.upstreams_allowed if record is not None else None
            if allowed is not None:
                requested_model = envelope.get("requested_model")
                served_model = envelope.get("model")
                self_reported_fallback = (
                    requested_model is not None
                    and served_model is not None
                    and served_model != requested_model
                )
                anchored_fallback = (
                    client_requested_model is not None
                    and served_model is not None
                    and served_model != client_requested_model
                )
                if self_reported_fallback or anchored_fallback:
                    inner_dep = chain[index + 1].get("deployment_id")
                    if inner_dep not in allowed:
                        basis = (
                            "self-reported: requested_model != model"
                            if self_reported_fallback
                            else "client-anchored: served != client-requested "
                            "model (requested_model omitted or spoofed, ADR-030)"
                        )
                        _fail(
                            ERR_POLICY_VIOLATION,
                            f"layer {index} declares upstreams_allowed={allowed} "
                            f"(§14) but fell back [{basis}] to origin "
                            f"{inner_dep!r} — not whitelisted",
                            "registry",
                        )

        # 7b — time window + chain monotonicity (E_i ≥ E_{i+1}, outer ≥ inner).
        if status != "fail":
            if not (now_ts - TIME_WINDOW_SECONDS
                    <= issued_at <= now_ts + TIME_WINDOW_SECONDS):
                _fail(
                    ERR_STALE,
                    f"layer {index} issued_at {issued_at} outside "
                    f"[{now_ts - TIME_WINDOW_SECONDS}, {now_ts + TIME_WINDOW_SECONDS}]",
                    "time",
                )
            elif index < last_index and issued_at < chain[index + 1]["issued_at"]:
                _fail(
                    ERR_STALE,
                    f"layer {index} issued_at {issued_at} < inner layer "
                    f"{index + 1} ({chain[index + 1]['issued_at']}) — not monotonic",
                    "time",
                )
            else:
                checks.time = "pass"

        # 7c — replay cache, scope (key_id, nonce) (§5.1).
        if status != "fail":
            if replay_cache is not None:
                pair = (key_id, nonce)
                if pair in replay_cache:
                    _fail("replay", f"(key_id, nonce) {pair} already seen", "replay")
                else:
                    checks.replay = "pass"
                    seen_pairs.append(pair)
            else:
                checks.replay = "skip"

        # 7d — signature over the §4 sign input.
        if status != "fail":
            if public_key is not None:
                ok = verify_envelope(envelope, public_key)
                if ok:
                    checks.signature = "pass"
                else:
                    _fail(
                        "bad_signature_i",
                        f"layer {index} signature verification failed",
                        "signature",
                    )
            else:
                checks.signature = "skip"  # no key material (degraded layer)

        results.append(
            LayerResult(
                index=index,
                role=role,
                deployment_id=deployment_id,
                key_id=key_id,
                model=envelope.get("model"),
                requested_model=envelope.get("requested_model"),
                issued_at=issued_at,
                checks=checks,
                status=status,
                error_code=error_code,
                error_message=error_message,
            )
        )

    return results, fatal, degraded, seen_pairs


# --- §6 orchestrator ---------------------------------------------------------

def _invalid(code: str, message: str, **kwargs) -> VerificationResult:
    kwargs.setdefault("layers", [])
    kwargs.setdefault("attribution", None)
    kwargs.setdefault("response_hash", None)
    kwargs.setdefault("depth", 0)
    return VerificationResult(
        status="invalid", severity="red", code=code, message=message, **kwargs
    )


def verify_response(
    request_body: bytes,
    response_body: bytes,
    outermost_envelope,
    registry: "Registry",
    *,
    client_nonce: Optional[str] = None,
    replay_cache: Optional[set] = None,
    now: Optional[datetime] = None,
    response_encoding: Optional[str] = None,
    signs_every_response: bool = False,
    endpoint_deployment_id: Optional[str] = None,
    expected_min_depth: Optional[int] = None,
    max_depth: int = MAX_DEPTH,
    strict_request_binding: bool = False,
    client_requested_model: Optional[str] = None,
) -> VerificationResult:
    """Verify a response's signature chain per §6. Returns a VerificationResult.

    Parameters
    ----------
    request_body:
        The client's request body bytes ``B`` (for the ``client_digest`` check).
    response_body:
        The response body ``R`` (raw UTF-8 JSON bytes, as received).
    outermost_envelope:
        The outermost envelope ``E0`` (dict), or None when no signature was
        present (triggers the §16 policy check).
    registry:
        The trust store (deployment → signing-key bindings, §8).
    client_nonce:
        The nonce the client sent; if given, ``E0.nonce`` must equal it.
    replay_cache:
        A mutable set of ``(key_id, nonce)`` pairs; updated on success.
    now:
        Verification instant (default: current UTC time).
    response_encoding:
        ``Content-Encoding`` of ``response_body`` (gzip/deflate/None).
    signs_every_response:
        §16 caller-side strictness: treat a missing signature as a policy
        violation. Superseded by the registry declaration when
        ``endpoint_deployment_id`` resolves (D2/ADR-028: the registry
        declaration cannot be weakened by caller flags).
    endpoint_deployment_id:
        D2/ADR-028: the deployment_id of the endpoint this response came
        from. When given and known to the registry, its
        ``signs_every_response`` declaration is authoritative for the
        missing-signature policy (true → unsigned is ``policy_violation``
        even if the caller asked for leniency; false → unsigned is not a
        violation). Registry silent → ``signs_every_response`` decides.
    expected_min_depth:
        §16 strip detection: caller-declared minimum chain depth, combined
        (max) with registry-driven ``expected_hop_count`` declarations of the
        deployments on the chain.
    strict_request_binding:
        §5.1 strict mode (ADR-029, wave-2/A2): when True, the origin-signed
        ``request_hash`` must equal ``sha256(request_body)`` — a mismatch is
        ``request_mismatch`` (request substitution, G1/C2). Off by default:
        a gateway may legitimately rewrite the request, in which case the two
        digests differ by design (protocol §5.1 ⚠️).
    client_requested_model:
        §14 client-anchored fallback signal (ADR-030, wave-2/A6): the model
        the client actually asked for (best-effort parsed from the client's
        request by the CLI). When given, a layer that declares
        ``upstreams_allowed`` is whitelist-checked against the CLIENT's model
        too — omitting or lying about ``requested_model`` can no longer mask
        a fallback that is visible in the client's own request. ``None`` (no
        anchor: non-JSON request or no model field) keeps the self-reported
        path only (disclosed residual, ADR-030).
    """
    # §16 — missing-signature policy check (D2/ADR-028: when the caller names
    # the endpoint deployment and the registry knows it, the registry
    # declaration is authoritative and cannot be weakened by caller flags).
    if outermost_envelope is None:
        registry_decl: Optional[bool] = None
        if endpoint_deployment_id is not None:
            endpoint_record = registry.get_deployment(endpoint_deployment_id)
            if endpoint_record is not None:
                registry_decl = endpoint_record.signs_every_response
        if registry_decl is True:
            return _invalid(
                ERR_POLICY_VIOLATION,
                "registry declares signs_every_response=true for endpoint "
                f"{endpoint_deployment_id!r} but the response is unsigned — "
                "the registry declaration cannot be weakened by caller flags",
            )
        if registry_decl is False:
            return VerificationResult(
                status="degraded",
                severity="yellow",
                code=None,
                message=(
                    "response unsigned (endpoint declared "
                    "signs_every_response=false — not a violation)"
                ),
                depth=0,
                response_hash=None,
                layers=[],
                attribution=None,
            )
        if signs_every_response:
            return _invalid(
                ERR_POLICY_VIOLATION,
                "endpoint declares signs_every_response but the response is unsigned",
            )
        return VerificationResult(
            status="degraded",
            severity="yellow",
            code=None,
            message="response unsigned (endpoint did not declare signs_every_response)",
            depth=0,
            response_hash=None,
            layers=[],
            attribution=None,
        )

    # §6 step 1 — parse + structurally validate E0 (unsupported / unknown_field).
    try:
        validate_envelope(outermost_envelope, require_sig=True)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message)

    # §6 step 2 — expand the chain via parent (depth_exceeded).
    try:
        chain = expand_chain(outermost_envelope, max_depth=max_depth)
    except SignatureError as exc:
        return _invalid(exc.code, exc.message)

    # Validate every inner envelope structurally BEFORE anything indexes the
    # chain by deployment_id (F4, audit 2026-12-06): an unhashable or
    # non-str deployment_id in an inner envelope must produce the clean §9
    # invalid_envelope code, never a TypeError traceback from the registry
    # lookup in the strip-detection block below.
    for envelope in chain[1:]:
        try:
            validate_envelope(envelope, require_sig=True)
        except SignatureError as exc:
            return _invalid(exc.code, exc.message, depth=len(chain))

    # §16 — strip detection: chain shorter than declared minimum. The minimum
    # is registry-driven (any deployment on the chain declaring
    # expected_hop_count contributes; the strictest wins), combined with the
    # caller's explicit parameter via max — a caller can only raise, never
    # weaken, the registry-declared policy.
    declared_min = expected_min_depth
    for env_i in chain:
        record = registry.get_deployment(env_i.get("deployment_id", ""))
        if record is not None and record.expected_hop_count is not None:
            if declared_min is None or record.expected_hop_count > declared_min:
                declared_min = record.expected_hop_count
    if declared_min is not None and len(chain) < declared_min:
        return _invalid(
            ERR_CHAIN_TRUNCATED,
            f"chain depth {len(chain)} < declared minimum {declared_min}",
            depth=len(chain),
        )

    # Verify per-layer optional hop_count declarations against actual chain depth.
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

    # §6 step 3 — innermost must be the origin.
    if chain[-1].get("role") != ROLE_ORIGIN:
        return _invalid(
            ERR_ORIGIN_MISSING,
            "chain has no origin layer (innermost envelope is not role=origin)",
            depth=len(chain),
        )

    # §6 step 4 — cross-layer consistency (nonce / client_digest / request_hash).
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

    # §6 step 5 — request binding: client_digest == sha256(B), nonce == client.
    if base.get("client_digest") != sha256_hex(request_body):
        return _invalid(
            ERR_REQUEST_MISMATCH,
            "outermost client_digest != sha256(request_body)",
            depth=len(chain),
        )
    if client_nonce is not None and base.get("nonce") != client_nonce:
        return _invalid(
            ERR_REQUEST_MISMATCH,
            "outermost nonce != client-supplied nonce",
            depth=len(chain),
        )

    # §5.1 strict mode (ADR-029, wave-2/A2): opt-in client assertion that no
    # hop rewrote the request — the origin-signed request_hash must equal
    # sha256 of the request bytes the client actually sent. Detects request
    # substitution (G1/C2: gateway forwards A upstream, shows the client B).
    # OFF by default because client_digest/request_hash may legitimately
    # differ when a gateway rewrites (drop_params/alias/clamping); enabling
    # strict mode forbids those legitimate rewrites (disclosed, ADR-029).
    if strict_request_binding and base.get("request_hash") != sha256_hex(request_body):
        return _invalid(
            ERR_REQUEST_MISMATCH,
            "strict request binding: origin-signed request_hash != "
            "sha256(request_body) — the engine processed a different request "
            "than the client sent (request substitution, G1)",
            depth=len(chain),
        )

    # §6 step 6 (v0.7 / §5.2bis) — the client recomputes ONLY the outermost
    # layer's hash, using the mode that layer declares. Inner layers' bytes may
    # be gone (a hop re-serialized the body), so they are anchored by their
    # signed child_hash instead (checked below, step 7f/7g).
    try:
        outer_mode = resolve_hash_mode(chain[0])
    except SignatureError as exc:
        return _invalid(exc.code, exc.message, depth=len(chain))
    try:
        computed_hash = response_hash(
            response_body, response_encoding, hash_mode=outer_mode
        )
        # §10bis attribution evidence: per-layer, each layer's own declared mode.
        # A bytes layer matches only if the bytes survived downstream unchanged;
        # a jcs layer matches if the content survived. Mixed chains therefore have
        # mixed matches — that is expected, not an error (see §10bis note).
        matches = [
            envelope.get("response_hash")
            == response_hash(
                response_body,
                response_encoding,
                hash_mode=resolve_hash_mode(envelope),
            )
            for envelope in chain
        ]
        # ADR-031 (wave-2/A1): client-side child_content_hash anchor check for
        # jcs-mode relays. child_content_hash = digest(this layer's declared
        # mode, the body bytes this layer received). Under the no-modify rule
        # the received content equals the final body's content, and jcs
        # canonicalization is content-preserving and idempotent, so on an
        # honest chain digest(jcs, F) == child_content_hash at every jcs relay
        # — even across a bytes/jcs mode boundary. A mismatch is same-mode
        # evidence that the hop signed different content than it received:
        # attribution points at that hop and the client MUST block (ADR-023
        # #2). This closes the ADR-027 mode-boundary attribution hole
        # (P1-1/C1). Bytes-mode relays are covered instead by the hard
        # 7g-generalized invariant below (response_hash == child_content_hash),
        # so no F-comparison is performed for them here.
        content_mismatch: list = []
        for idx, env_i in enumerate(chain):
            if env_i.get("role") == ROLE_ORIGIN:
                continue
            if resolve_hash_mode(env_i) != HASH_MODE_JCS:
                continue
            if env_i.get("child_content_hash") != response_hash(
                response_body, response_encoding, hash_mode=HASH_MODE_JCS
            ):
                content_mismatch.append(idx)
    except SignatureError as exc:
        # P2c / audit F9: a body that cannot be hashed in a layer's declared
        # mode (invalid JSON, NaN/Infinity, over-deep nesting) is a protocol
        # error with a clean §9 code — not an escaping exception (mirrors
        # relay.py's guards at :235-251).
        return _invalid(exc.code, exc.message, depth=len(chain))
    # Step 6 seal: the outermost envelope must cover the final body.
    if chain[0].get("response_hash") != computed_hash:
        # ADR-031: seal failure means the final body diverges from what the
        # outermost hop signed — content was altered AFTER the last hop
        # emitted it (or the outermost layer mis-signed). The child_content_hash
        # evidence does not apply here: every inner relay's anchor legitimately
        # disagrees with the altered body, and attributing that to a relay
        # would be wrong. Fall back to the matches-based attribution.
        attribution = _attribute(chain, computed_hash, matches)
        return _invalid(
            ERR_CHAIN_HASH_MISMATCH,
            "outermost layer's response_hash differs from the final body "
            "(content altered after the last hop emitted it)",
            depth=len(chain),
            response_hash=computed_hash,
            attribution=attribution,
        )

    attribution = _attribute(chain, computed_hash, matches, content_mismatch)

    # §6 step 7f/7g (v0.7 / §5.2bis) — cross-hop content anchoring.
    # 7f: each relay's signed child_hash must equal the inner layer's
    #     response_hash (the hop honestly recorded what it received).
    # 7g: byte-preservation claim. When a relay AND its upstream both declare
    #     hash_mode="bytes", the relay is claiming it forwarded the exact bytes
    #     it received, so response_hash must equal child_hash. A mismatch means
    #     the hop signed different content than it received. For jcs hops the
    #     byte-equality claim does not apply and 7g is skipped — but a
    #     child/response_hash mismatch there is NOT auto-legal: it feeds §10bis
    #     attribution. Same-mode mismatch → signed_different_content →
    #     mandatory client block (ADR-023 #2); mode-boundary mismatch →
    #     unattributable, no block (ADR-027). Structural checks (signatures,
    #     parent anchoring, seal) apply to every hop either way.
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
                response_hash=computed_hash,
                attribution=attribution,
            )
        try:
            both_bytes = (
                resolve_hash_mode(outer_env) == "bytes"
                and resolve_hash_mode(inner_env) == "bytes"
            )
        except SignatureError:
            both_bytes = False
        if both_bytes and outer_env.get("response_hash") != child:
            return _invalid(
                ERR_CHAIN_HASH_MISMATCH,
                f"layer {index} signed different content than it received "
                "(bytes mode claimed, response_hash != child_hash)",
                depth=len(chain),
                response_hash=computed_hash,
                attribution=attribution,
            )
        # ADR-031 (wave-2/A1) — 7g generalized: a relay declaring bytes mode
        # claims byte preservation (it emits the exact bytes it received), so
        # its response_hash must equal its child_content_hash (same mode).
        # This holds regardless of the upstream mode — it tightens the old
        # bytes-bytes-only 7g to every bytes relay. Violation → 🔴
        # chain_hash_mismatch.
        try:
            outer_is_bytes = resolve_hash_mode(outer_env) == HASH_MODE_BYTES
        except SignatureError:
            outer_is_bytes = False
        if outer_is_bytes and outer_env.get("response_hash") != outer_env.get(
            "child_content_hash"
        ):
            return _invalid(
                ERR_CHAIN_HASH_MISMATCH,
                f"layer {index} bytes-mode relay: response_hash != "
                "child_content_hash (byte-preservation claim, ADR-031)",
                depth=len(chain),
                response_hash=computed_hash,
                attribution=attribution,
            )

    # §6 step 7 — per-layer key / time / replay / signature.
    layer_results, fatal, degraded, seen_pairs = _verify_layers(
        chain, registry, replay_cache, now,
        client_requested_model=client_requested_model,
    )

    if fatal is not None:
        return _invalid(
            fatal.code,
            fatal.message,
            depth=len(chain),
            response_hash=computed_hash,
            attribution=attribution,
            layers=layer_results,
        )

    if replay_cache is not None:
        replay_cache.update(seen_pairs)

    if degraded:
        return VerificationResult(
            status="degraded",
            severity="yellow",
            code=ERR_DEPLOYMENT_UNKNOWN,
            message=(
                "chain structurally valid, but a deployment is absent from the "
                "trust store (its signature could not be verified)"
            ),
            depth=len(chain),
            response_hash=computed_hash,
            layers=layer_results,
            attribution=attribution,
        )

    # D10/ADR-028: every layer signature checked out on this path → the
    # attribution evidence is authenticated. The fatal/degraded paths above
    # keep the default False (unverified diagnostic evidence).
    attribution.signature_verified = True
    return VerificationResult(
        status="valid",
        severity="green",
        code=None,
        message="signature chain valid",
        depth=len(chain),
        response_hash=computed_hash,
        layers=layer_results,
        attribution=attribution,
    )


# --- ADR-023 client blocking policy -------------------------------------------

@dataclass
class ClientPolicyDecision:
    """Client-layer verdict built ON TOP of the verification status.

    ADR-023 #1: the verify layer keeps "chain is cryptographically valid"
    semantics and never downgrades status because of attribution. ADR-023 #2:
    clients MUST block when attribution shows a hop signed content different
    from what it received.
    """

    block: bool
    reason: str
    hop: Optional[int] = None  # boundary j when blocked on relay attribution


def client_block_policy(result: VerificationResult) -> ClientPolicyDecision:
    """Turn §10bis evidence into the mandatory client blocking decision.

    - invalid chain (red) → block (already rejected at the verify layer);
    - attribution says the boundary hop signed different content than it
      received (same-mode ``child_hash != response_hash``) → block, even
      though the chain itself is cryptographically valid (ADR-023 #1 keeps
      status). At a mixed-mode boundary attribution is unattributable and
      never blocks (ADR-027 — content is not client-comparable there);
    - otherwise → no policy block (severity/warnings stay a UI concern).

    cli-verifier and dsh-plugin MUST call this before executing tool calls or
    presenting content as authentic (ADR-023 #2).
    """
    if result.status == "invalid" or result.severity == "red":
        return ClientPolicyDecision(
            block=True,
            reason=(
                f"链验证失败（{result.code or 'invalid'}）：{result.message}"
            ),
        )
    att = result.attribution
    if att is not None and att.signed_different_content and att.boundary is not None:
        return ClientPolicyDecision(
            block=True,
            reason=(
                f"内容在第 {att.boundary} 跳被改动（归因证据）；链其余部分密码学有效"
            ),
            hop=att.boundary,
        )
    return ClientPolicyDecision(block=False, reason="")


# --- §15 display helper ------------------------------------------------------

_SEVERITY_ICON = {"green": "🟢", "yellow": "🟡", "red": "🔴"}
_CHECK_ICON = {"pass": "✅", "warn": "⚠️", "fail": "❌", "skip": "➖"}


def format_verification(result: VerificationResult) -> str:
    """Render a §15-style chain display (one line per layer + attribution)."""
    lines = [
        f"总状态 {_SEVERITY_ICON.get(result.severity, '')} {result.status}"
        + (f"  [{result.code}]" if result.code else ""),
        f"  {result.message}",
        f"  链深 {result.depth}"
        + (f"  H={result.response_hash}" if result.response_hash else ""),
    ]
    for layer in result.layers:
        checks = layer.checks
        lines.append(
            f"  [{layer.index}] {layer.role}  {layer.deployment_id}  "
            f"key={layer.key_id}  model={layer.model}"
            + (f"  requested={layer.requested_model}" if layer.requested_model else "")
        )
        lines.append(
            f"      注册表{_CHECK_ICON.get(checks.registry,'')} "
            f"时间{_CHECK_ICON.get(checks.time,'')} "
            f"重放{_CHECK_ICON.get(checks.replay,'')} "
            f"签名{_CHECK_ICON.get(checks.signature,'')}"
            + (f"  — {layer.error_message}" if layer.error_message else "")
        )
    if result.attribution is not None:
        # D10/ADR-028: attribution computed from unverified envelopes must
        # not pose as authenticated evidence.
        verified_note = (
            ""
            if result.attribution.signature_verified
            else "［归因证据未经签名验证——诊断线索，非已鉴权证明（ADR-028 D10）］"
        )
        lines.append(f"  归因（证据）: {result.attribution.evidence}{verified_note}")
    return "\n".join(lines)