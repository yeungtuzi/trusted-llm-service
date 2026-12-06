#!/usr/bin/env python3
"""Attack matrix — 19 scenarios, offline construction, real client path.

Each scenario builds its artifacts deterministically (fixed demo keys
0xA1/0xB2/0xC3/0xD4 — public seeds, regenerate byte-identically; fresh
issued_at inside the ±300s window) and verifies through the REAL client
entry point: ``verifier/cli.py --json``.

Per ADR-023 the matrix records BOTH the verification output
(status/severity/code) AND the client final verdict (policy.block/reason)
for every scenario. Expectations are pinned per scenario (summary table: attack-matrix/README.md);
where the protocol pins an exact error code (signing/errors.py) the check
is exact, otherwise a code family (prefix set) is asserted and the observed
code is recorded verbatim in RESULTS.md.

Run (interpreter needs ``cryptography``):
    <venv-python> attack-matrix/run_matrix.py
Exit 0 iff every scenario and its controls match. Writes RESULTS.md and
RESULTS.json next to this file.

Temp discipline: per-scenario inputs live in mkdtemp under
/tmp — one-off, disposable intermediates, removed in a finally block.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
for _p in (REPO / "signing", REPO / "signing" / "tests", REPO / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import chain_builder as cb  # noqa: E402
from envelope import (  # noqa: E402
    ROLE_ORIGIN,
    ROLE_RELAY,
    canonical_envelope_bytes,
)
from hashing import sha256_hex  # noqa: E402
from registry import manifest_sha256  # noqa: E402
from sealing import response_hash, set_top_level_member  # noqa: E402
from signing import (  # noqa: E402
    public_key_of,
    public_key_to_pem,
    sign_envelope,
    spki_sha256_hex,
)
from wire import parse_json_strict  # noqa: E402
from weights_manifest import scan_safetensors  # noqa: E402

PYTHON = sys.executable
CLI = str(REPO / "verifier" / "cli.py")
NOW = int(time.time())
NONCE = "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9"  # 32 lowercase hex
MODEL = "Qwen3-0.6B"
ORIGIN_DEP = "origin-demo"

K_ORIG = cb.fixed_key(0xA1)
K_R1 = cb.fixed_key(0xB2)
K_R2 = cb.fixed_key(0xC3)
K_EVIL = cb.fixed_key(0xD4)


def kid(k) -> str:
    """key_id convention: first 16 hex of the SPKI SHA-256."""
    return spki_sha256_hex(public_key_of(k))[:16]


REQ = json.dumps(
    {"model": MODEL, "messages": [{"role": "user", "content": "ping"}], "stream": False},
    separators=(",", ":"),
).encode()
REQ_REPLAY = json.dumps(
    {"model": MODEL, "messages": [{"role": "user", "content": "PING"}], "stream": False},
    separators=(",", ":"),
).encode()
RESP = json.dumps(
    {
        "id": "chatcmpl-matrix-1",
        "object": "chat.completion",
        "model": MODEL,
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "pong"}, "finish_reason": "stop"}
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 1, "total_tokens": 6},
    },
    separators=(",", ":"),
).encode()
DIRTY = cb.tamper_body(RESP, b'"content":"pong"', b'"content":"pongX"')
RESP_MODEL_SWAPPED = cb.tamper_body(RESP, b'"model":"%s"' % MODEL.encode(), b'"model":"other-model"')


# --- registry document helpers (CLI reads registries from JSON files) --------

def dep(did: str, role: str, model: str, keys, **extra) -> dict:
    d = {"deployment_id": did, "role": role, "model": model, "signs_every_response": True}
    d.update(extra)
    entries, pems = [], {}
    for i, k in enumerate(keys):
        pub = public_key_of(k)
        digest = spki_sha256_hex(pub)
        pem = public_key_to_pem(pub)
        if isinstance(pem, bytes):
            pem = pem.decode("ascii")
        fname = f"{did}-{i}.pub.pem"
        entries.append({
            "key_id": digest[:16],
            "alg": "ed25519",
            "spki_sha256": digest,
            "valid_until": "2030-01-01T00:00:00Z",
            "spki_pem_path": fname,
        })
        pems[fname] = pem
    d["signing_keys"] = entries
    d["_pems"] = pems
    return d


def reg_bytes(*deployments):
    """-> (registry doc bytes, {pem filename: pem text}).

    verifier/cli.py provisions keys via ``spki_pem_path`` resolved relative to
    the registry file (no inline-spki_pem support in the CLI trust store), so
    the PEM files must sit next to the registry JSON.
    """
    pems = {}
    clean = []
    for d in deployments:
        d = dict(d)
        pems.update(d.pop("_pems", {}))
        clean.append(d)
    doc = json.dumps({"version": 1, "deployments": clean}, separators=(",", ":")).encode()
    return doc, pems


def origin_dep(model: str = MODEL, **extra) -> dict:
    return dep(ORIGIN_DEP, ROLE_ORIGIN, model, [K_ORIG], **extra)


def relay_dep(did: str, k, model: str = MODEL, **extra) -> dict:
    return dep(did, ROLE_RELAY, model, [k], **extra)


def chain(response_body: bytes = RESP, relay_specs=None, **kw) -> dict:
    """build_chain with a fresh issued_at (DEFAULT_ISSUED_AT is long stale)."""
    return cb.build_chain(
        REQ,
        response_body,
        origin_key=kw.pop("origin_key", K_ORIG),
        origin_key_id=kw.pop("origin_key_id", kid(K_ORIG)),
        origin_deployment=kw.pop("origin_deployment", ORIGIN_DEP),
        model=kw.pop("model", MODEL),
        relay_specs=relay_specs or [],
        nonce=NONCE,
        issued_at_base=NOW,
        **kw,
    )


def origin_env_bytes(response_body: bytes = RESP, issued_at: int = NOW, **kw) -> dict:
    return cb.build_origin_envelope(
        private_key=kw.pop("private_key", K_ORIG),
        key_id=kw.pop("key_id", kid(K_ORIG)),
        deployment_id=kw.pop("deployment_id", ORIGIN_DEP),
        model=kw.pop("model", MODEL),
        client_digest=sha256_hex(REQ),
        request_hash=sha256_hex(REQ),
        nonce=NONCE,
        response_body=response_body,
        issued_at=issued_at,
        **kw,
    )


def replace_parent(env: dict, new_parent_bytes: bytes) -> dict:
    """Swap an envelope's parent, preserving its bytes/str storage type."""
    out = dict(env)
    old = out.get("parent")
    if isinstance(old, (bytes, bytearray)):
        out["parent"] = bytes(new_parent_bytes)
    elif isinstance(old, str):
        out["parent"] = new_parent_bytes.decode("ascii")
    else:
        raise AssertionError(f"unexpected parent type {type(old)!r}")
    return out


def resign_with(env: dict, key) -> dict:
    """Re-sign a (possibly modified) envelope dict; drops the old sig."""
    out = {k: v for k, v in env.items() if k != "sig"}
    out["sig"] = sign_envelope(out, key)
    return out


def body_with_signature(body: bytes, env: dict) -> bytes:
    return set_top_level_member(body, "llm_signature", canonical_envelope_bytes(env))


def strip_signature(body: bytes) -> bytes:
    obj = parse_json_strict(body)
    obj.pop("llm_signature", None)
    return json.dumps(obj, separators=(",", ":")).encode()


def envelope_from_body(body: bytes) -> dict:
    return parse_json_strict(body)["llm_signature"]


def deviant_relay_env(oenv: dict, received: bytes, emitted: bytes, *, key, did: str = "relay-a",
                      issued_at: int = NOW + 1) -> dict:
    """A relay envelope a COMPLIANT relay never produces.

    Baseline is built by the library (response_hash == child_hash, bytes
    mode), then ``response_hash`` is overwritten to cover ``emitted`` while
    ``child_hash`` still covers ``received``, and the envelope is re-signed.
    relay.py refuses to BUILD such an envelope (§ bytes seal — defense in
    depth at the relay); the matrix hand-builds what a non-compliant gateway
    would emit, which §5.2bis/7g must catch client-side.
    """
    env = cb.build_relay_envelope(
        private_key=key, key_id=kid(key), deployment_id=did, model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=oenv,
        received_hash=response_hash(received, hash_mode="bytes"),
        received_body=received,  # ADR-031: honest receipt record over the real bytes
        emitted_response_hash=None, issued_at=issued_at, hash_mode="bytes",
    )
    env["response_hash"] = response_hash(emitted, hash_mode="bytes")
    return resign_with(env, key)


# --- CLI runner ---------------------------------------------------------------

def run_case(case: dict) -> tuple[int, object, str]:
    """Write one scenario's inputs and run verifier/cli.py --json."""
    tmp = tempfile.mkdtemp(prefix="tls-matrix-run-")
    try:
        paths = {
            "request": os.path.join(tmp, "request.bin"),
            "response": os.path.join(tmp, "response.bin"),
            "registry": os.path.join(tmp, "registry.json"),
            "nonce": os.path.join(tmp, "nonce.txt"),
            "envelope": os.path.join(tmp, "envelope.json"),
        }
        with open(paths["request"], "wb") as f:
            f.write(case["req"])
        with open(paths["response"], "wb") as f:
            f.write(case["resp"])
        reg_doc, pems = case["reg"]
        with open(paths["registry"], "wb") as f:
            f.write(reg_doc)
        for fname, pem in pems.items():
            with open(os.path.join(tmp, fname), "w", encoding="ascii") as f:
                f.write(pem)
        with open(paths["nonce"], "w", encoding="ascii") as f:
            f.write(case.get("nonce", NONCE))
        args = [
            PYTHON, CLI,
            "--request", paths["request"],
            "--response", paths["response"],
            "--registry", paths["registry"],
            "--nonce-file", paths["nonce"],
            "--now", str(NOW),
            "--json",
        ]
        if case.get("envelope") is not None:
            env = case["envelope"]
            data = env.encode("utf-8") if isinstance(env, str) else bytes(env)
            with open(paths["envelope"], "wb") as f:
                f.write(data)
            args += ["--envelope", paths["envelope"]]
        if case.get("allow_unsigned"):
            args.append("--allow-unsigned")
        if case.get("expected_min_depth") is not None:
            args += ["--expected-min-depth", str(case["expected_min_depth"])]
        if case.get("max_depth") is not None:
            args += ["--max-depth", str(case["max_depth"])]
        if case.get("weights_dir"):
            args += ["--weights-dir", case["weights_dir"]]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=90)
        verdict = None
        if proc.stdout.strip():
            try:
                verdict = json.loads(proc.stdout)
            except json.JSONDecodeError:
                verdict = None
        return proc.returncode, verdict, proc.stderr
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def check_expect(expect: dict, rc: int, verdict) -> list[str]:
    fails: list[str] = []
    if verdict is None:
        return [f"no JSON verdict (rc={rc})"]
    # CLI exit-code contract (F15): rc is block-driven — 1 when the client
    # policy blocks (invalid verdicts AND valid-but-policy-blocked shapes like
    # the S05 weights mismatch, whose verification status stays untouched per
    # ADR-023 #1), 0 when a verdict is emitted unblocked, 2 = usage error.
    # An explicit "rc" in expect wins; otherwise derived from block, falling
    # back to status. A regression that always exits 0 with block=true can no
    # longer pass silently.
    if "rc" in expect:
        exp_rc = expect["rc"]
    elif "block" in expect:
        exp_rc = 1 if expect["block"] else 0
    elif "status" in expect:
        exp_rc = 1 if expect["status"] == "invalid" else 0
    else:
        exp_rc = None
    if exp_rc is not None and rc != exp_rc:
        fails.append(f"exit code {rc} != {exp_rc} (block contract)")
    if "status" in expect and verdict.get("status") != expect["status"]:
        fails.append(f"status {verdict.get('status')!r} != {expect['status']!r}")
    if "severity" in expect and verdict.get("severity") != expect["severity"]:
        fails.append(f"severity {verdict.get('severity')!r} != {expect['severity']!r}")
    if "code" in expect:
        exp = expect["code"]
        code = verdict.get("code")
        ok = code == exp if isinstance(exp, str) else any(str(code or "").startswith(p) for p in exp)
        if not ok:
            fails.append(f"code {code!r} not expected ({exp!r})")
    if "block" in expect:
        got = (verdict.get("policy") or {}).get("block")
        if got != expect["block"]:
            fails.append(f"policy.block {got!r} != {expect['block']!r}")
    if "depth" in expect and verdict.get("depth") != expect["depth"]:
        fails.append(f"depth {verdict.get('depth')!r} != {expect['depth']!r}")
    att = verdict.get("attribution") or {}
    for k, v in (expect.get("attribution") or {}).items():
        if att.get(k) != v:
            fails.append(f"attribution.{k} {att.get(k)!r} != {v!r}")
    extra = expect.get("extra")
    if extra is not None:
        try:
            extra(verdict)
        except AssertionError as exc:
            fails.append(f"extra: {exc}")
    return fails


def obs_summary(verdict) -> str:
    if verdict is None:
        return "no-verdict"
    pol = verdict.get("policy") or {}
    att = verdict.get("attribution") or {}
    return (
        f"{verdict.get('status')}/{verdict.get('severity')}/"
        f"{verdict.get('code')} depth={verdict.get('depth')} "
        f"block={pol.get('block')} att={att.get('verdict')}"
        + (f"+sdc={att.get('signed_different_content')}" if att.get("signed_different_content") else "")
    )


# --- scenarios ----------------------------------------------------------------
# Each builder receives a fresh per-scenario tmp dir and returns
# {"runs": [{"label", "case", "expect"}], "note": str}.

def _expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


def _poison_fingered(v):
    """S17 (F15): attribution must finger the DEVIANT MIDDLE hop precisely —
    verdict relay, signed_different_content true, boundary == 1 (the index of
    the deviant relay-a in the outermost-first chain), not the honest outer
    hop at index 0. (The fatal-path JSON carries attribution but not the
    per-layer list — layers=[] by design — so boundary is the pin.)"""
    att = v.get("attribution") or {}
    if att.get("verdict") != "relay" or att.get("signed_different_content") is not True:
        raise AssertionError(
            f"attribution does not finger a relay hop with signed_different_content: "
            f"{json.dumps(att)[:250]}"
        )
    if att.get("boundary") != 1:
        raise AssertionError(
            f"attribution boundary {att.get('boundary')!r} != 1 (deviant middle hop): "
            f"{json.dumps(att)[:250]}"
        )


def _all_matches(v, n: int) -> bool:
    """Non-vacuous match-list assertion (F15): exactly n entries, all true.

    The old ``all((...).get("matches") or [])`` was vacuously true when the
    attribution carried no matches at all."""
    m = (v.get("attribution") or {}).get("matches") or []
    return len(m) == n and all(m)


def s01(tmp: Path) -> dict:
    """篡改响应 — middle layer alters content after signing."""
    c = chain()
    return {
        "runs": [{
            "label": "origin-sealed, body content tampered post-sign",
            "case": {"req": REQ, "resp": DIRTY, "reg": reg_bytes(origin_dep()),
                     "envelope": canonical_envelope_bytes(c["outermost"])},
            "expect": {"status": "invalid", "severity": "red", "code": "chain_hash_mismatch", "block": True},
        }],
        "note": "Expects 🔴 response_mismatch; the pinned code for a seal mismatch is chain_hash_mismatch (errors.py).",
    }


def s02(tmp: Path) -> dict:
    """绑定检查 — envelope bound to a different request body / nonce (§6 step 5).

    Re-scoped (rev-code finding 5 / F15): the CLI keeps no cross-invocation
    state (replay_cache is per-run by design), so true replay detection is a
    library-level concern (verify_response's replay_cache); this scenario
    honestly covers the binding checks only."""
    c = chain()
    base = {"req": REQ, "resp": RESP, "reg": reg_bytes(origin_dep()),
            "envelope": canonical_envelope_bytes(c["outermost"])}
    return {
        "runs": [
            {
                "label": "request body mismatch — envelope bound to a different body",
                "case": {**base, "req": REQ_REPLAY},
                "expect": {"status": "invalid", "code": "request_mismatch", "block": True},
            },
            {
                "label": "nonce mismatch — fresh client nonce vs envelope-bound nonce",
                "case": {**base, "nonce": "f" * 32},
                "expect": {"status": "invalid", "code": "request_mismatch", "block": True},
            },
        ],
        "note": ("verify.py §6 step 5: client_digest and nonce mismatches both surface as "
                 "request_mismatch. Binding-only scope: cross-invocation replay lives in "
                 "verify_response's replay_cache (library level), not in the per-invocation "
                 "CLI path this matrix drives."),
    }


def s03(tmp: Path) -> dict:
    """剥离签名 — llm_signature removed, no header (§16 fail-closed)."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a")])
    stripped = strip_signature(c["body"])
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [
            {
                "label": "unsigned body, registry declares signs_every_response",
                "case": {"req": REQ, "resp": stripped, "reg": reg},
                "expect": {"status": "invalid", "code": "policy_violation", "block": True},
            },
            {
                "label": "control: --allow-unsigned degrades instead of violating",
                "case": {"req": REQ, "resp": stripped, "reg": reg, "allow_unsigned": True},
                "expect": {"status": "degraded", "block": False},
            },
        ],
        "note": "§16: fail-closed by default; --allow-unsigned downgrades to degraded (never green-silent).",
    }


def s04(tmp: Path) -> dict:
    """冒名 — valid-looking envelope signed by an UNREGISTERED key (0xD4)."""
    evil = cb.build_origin_envelope(
        private_key=K_EVIL, key_id=kid(K_EVIL), deployment_id=ORIGIN_DEP, model=MODEL,
        client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ), nonce=NONCE,
        response_body=RESP, issued_at=NOW,
    )
    return {
        "runs": [{
            "label": "registered deployment_id, unbound signing key",
            "case": {"req": REQ, "resp": RESP, "reg": reg_bytes(origin_dep()),
                     "envelope": canonical_envelope_bytes(evil)},
            "expect": {"status": "invalid", "code": ["unknown_key", "deployment_mismatch"], "block": True},
        }],
        "note": "🔴 pin 不匹配 — key_id not bound to the deployment in the registry (G24).",
    }


def _weights_mismatch(v):
    w = v.get("weights") or {}
    if not (w.get("checked") and w.get("match") is False):
        raise AssertionError(f"weights report not mismatch-blocked: {json.dumps(w)[:200]}")


def _weights_match(v):
    w = v.get("weights") or {}
    if not (w.get("checked") and w.get("match") is True):
        raise AssertionError(f"weights report not match-clean: {json.dumps(w)[:200]}")


def s05(tmp: Path) -> dict:
    """降级模型 — weights anchor: declared manifest vs actual weights dir."""
    wdir_declared = tmp / "weights-declared"
    wdir_actual = tmp / "weights-actual"
    wdir_declared.mkdir()
    wdir_actual.mkdir()
    (wdir_declared / "model-00001-of-00001.safetensors").write_bytes(b"\x11" * 2048)
    (wdir_actual / "model-00001-of-00001.safetensors").write_bytes(b"\x22" * 4096)
    declared = manifest_sha256(scan_safetensors(str(wdir_declared)))
    c = chain()
    reg = reg_bytes(origin_dep(weights={"manifest_sha256": declared}))
    base = {"req": REQ, "resp": RESP, "reg": reg,
            "envelope": canonical_envelope_bytes(c["outermost"])}
    return {
        "runs": [
            {
                "label": "served weights ≠ declared manifest (model downgrade)",
                "case": {**base, "weights_dir": str(wdir_actual)},
                "expect": {"status": "valid", "block": True, "extra": _weights_mismatch},
            },
            {
                "label": "control: matching weights dir → no block (status untouched, ADR-023 #1)",
                "case": {**base, "weights_dir": str(wdir_declared)},
                "expect": {"status": "valid", "block": False, "extra": _weights_match},
            },
        ],
        "note": "Weights anchor: mismatch becomes a client-policy block; verify status is never downgraded (ADR-023 #1).",
    }


def s06(tmp: Path) -> dict:
    """静默 fallback — backend serves a different model than requested."""
    c = chain(
        origin_deployment="backup-dep",
        model="backup-model-7b",
        relay_specs=[(K_R1, kid(K_R1), "relay-a")],
        requested_model=MODEL,
    )
    reg = reg_bytes(
        dep("backup-dep", ROLE_ORIGIN, "backup-model-7b", [K_ORIG]),
        relay_dep("relay-a", K_R1, model="backup-model-7b"),
    )
    return {
        "runs": [{
            "label": "requested Qwen3-0.6B, served backup-model-7b (chain honest)",
            "case": {"req": REQ, "resp": c["body"], "reg": reg},
            "expect": {
                "status": "valid", "severity": "green", "block": False,
                "extra": lambda v: _expect(
                    any(
                        l.get("model") == "backup-model-7b" and l.get("requested_model") == MODEL
                        for l in v.get("layers") or []
                    ),
                    f"no layer shows the model mismatch: {json.dumps(v.get('layers'))[:300]}",
                ),
            },
        }],
        "note": "protocol.md §: model mismatch is informational (🟢 verdict); the 🟡 UI label is client-plugin work.",
    }


def s07(tmp: Path) -> dict:
    """合法中转 — honest re-sign stays green in both mixed-mode and reordered shapes.

    Run 1 (genuine bytes origin): origin seals in bytes mode; the
    relay honestly re-signs in jcs mode over the SAME bytes. Per-layer matches
    use each layer's own mode → all true → attribution origin, no block. A
    mode boundary degrades attribution only when the layer's signed content
    diverges from what it received — and the
    child_content_hash anchor makes such divergence SAME-MODE attributable
    (see S19); an honest re-sign over identical content never diverges, so it
    stays green here. Run 2 (jcs origin): canonicalization absorbs gateway key
    reordering."""
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    oenv_bytes_mode = origin_env_bytes()  # hash_mode field omitted (F8/ADR-020)
    assert "hash_mode" not in oenv_bytes_mode, "bytes mode must omit the hash_mode field (F8)"
    renv_mixed = cb.build_relay_envelope(
        private_key=K_R1, key_id=kid(K_R1), deployment_id="relay-a", model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=oenv_bytes_mode,
        received_hash=oenv_bytes_mode["response_hash"],
        received_body=RESP,
        emitted_response_hash=response_hash(RESP, hash_mode="jcs"),
        issued_at=NOW + 1, hash_mode="jcs",
    )
    oenv_jcs = origin_env_bytes(hash_mode="jcs")
    reordered = cb.reserialize(RESP, key_order=["model", "object", "id", "choices", "usage"])
    renv_reorder = cb.build_relay_envelope(
        private_key=K_R1, key_id=kid(K_R1), deployment_id="relay-a", model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=oenv_jcs, received_hash=oenv_jcs["response_hash"],
        received_body=RESP,
        emitted_response_hash=response_hash(reordered, hash_mode="jcs"),
        issued_at=NOW + 2, hash_mode="jcs",
    )
    return {
        "runs": [
            {
                "label": "genuine bytes origin + jcs relay, identical content (mixed-mode boundary)",
                "case": {"req": REQ, "resp": body_with_signature(RESP, renv_mixed), "reg": reg},
                "expect": {
                    "status": "valid", "severity": "green", "depth": 2, "block": False,
                    "attribution": {"verdict": "origin"},
                    "extra": lambda v: _expect(
                        _all_matches(v, 2),
                        f"expected all-matches origin attribution: {json.dumps(v.get('attribution'))[:250]}",
                    ),
                },
            },
            {
                "label": "jcs origin + jcs relay, gateway reordered top-level keys",
                "case": {"req": REQ, "resp": body_with_signature(reordered, renv_reorder), "reg": reg},
                "expect": {
                    "status": "valid", "severity": "green", "depth": 2, "block": False,
                    "attribution": {"verdict": "origin"},
                },
            },
        ],
        "note": ("jcs canonicalization absorbs key order (run 2); an honest bytes→jcs re-sign "
                 "over identical content stays green with origin attribution (run 1) because "
                 "per-layer matches use each layer's own mode and jcs is content-preserving, "
                 "so the child_content_hash anchor agrees with digest(jcs, final "
                 "body). Mixed-mode CONTENT tampering at a boundary is now attributable and "
                 "blocked via child_content_hash (S19)."),
    }


def _relay_over(origin_e: dict, emitted: bytes, received: bytes, *, hash_mode: str = "bytes", issued_at: int = NOW + 1) -> dict:
    return cb.build_relay_envelope(
        private_key=K_R1, key_id=kid(K_R1), deployment_id="relay-a", model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=origin_e, received_hash=response_hash(received, hash_mode=hash_mode),
        received_body=received,
        emitted_response_hash=response_hash(emitted, hash_mode=hash_mode),
        issued_at=issued_at, hash_mode=hash_mode,
    )


def s08(tmp: Path) -> dict:
    """网关改标签 — gateway swaps the model field then re-signs (bytes mode)."""
    oenv = origin_env_bytes()
    renv = deviant_relay_env(oenv, RESP, RESP_MODEL_SWAPPED, key=K_R1)
    body = body_with_signature(RESP_MODEL_SWAPPED, renv)
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [{
            "label": "model relabeled + re-signed, bytes seal",
            "case": {"req": REQ, "resp": body, "reg": reg},
            "expect": {"status": "invalid", "code": "chain_hash_mismatch", "block": True},
        }],
        "note": "§5.2bis/7g: bytes mode requires response_hash == child_hash; relabeling breaks the seal.",
    }


def s09(tmp: Path) -> dict:
    """网关改内容（重签）— gateway alters content/usage then honestly re-signs."""
    oenv = origin_env_bytes()
    renv = deviant_relay_env(oenv, RESP, DIRTY, key=K_R1)
    body = body_with_signature(DIRTY, renv)
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [{
            "label": "content altered + re-signed, bytes seal",
            "case": {"req": REQ, "resp": body, "reg": reg},
            "expect": {"status": "invalid", "code": "chain_hash_mismatch", "block": True},
        }],
        "note": "Same family as S08 with a content tamper target (cf. S08/S09).",
    }


def s10(tmp: Path) -> dict:
    """网关只追加签名 — body untouched, relay appends its envelope."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a")], requested_model="qwen3-0.6b-alias")
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [{
            "label": "append-only relay signature, requested_model in envelope only",
            "case": {"req": REQ, "resp": c["body"], "reg": reg},
            "expect": {
                "status": "valid", "severity": "green", "depth": 2, "block": False,
                "extra": lambda v: _expect(
                    (v.get("layers") or [{}])[0].get("requested_model") == "qwen3-0.6b-alias",
                    f"requested_model missing from envelope layer: {json.dumps(v.get('layers'))[:300]}",
                ),
            },
        }],
        "note": "Body bytes unchanged; the alias lives only in the signed envelope (requested_model).",
    }


def s11(tmp: Path) -> dict:
    """重签模式 — verify-then-resign with parent; tampering the parent fails."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a")])
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    inner = c["envelopes"][1]  # origin envelope (outermost-first list)
    forged = {**inner, "nonce": "f" * 32}
    env = envelope_from_body(c["body"])
    env_t = resign_with(replace_parent(env, canonical_envelope_bytes(forged)), K_R1)
    return {
        "runs": [
            {
                "label": "clean 2-hop re-sign chain",
                "case": {"req": REQ, "resp": c["body"], "reg": reg},
                "expect": {
                    "status": "valid", "severity": "green", "depth": 2, "block": False,
                    "extra": lambda v: _expect(
                        [l.get("role") for l in v.get("layers") or []] == [ROLE_RELAY, ROLE_ORIGIN],
                        f"layer roles {[l.get('role') for l in v.get('layers') or []]}",
                    ),
                },
            },
            {
                "label": "outermost parent swapped (envelope re-signed over the swap)",
                "case": {"req": REQ, "resp": body_with_signature(c["body"], env_t), "reg": reg},
                "expect": {"status": "invalid", "code": ["bad_signature", "invalid_envelope", "chain_mismatch"], "block": True},
            },
        ],
        "note": "parent is signed content: swapping it without the upstream key breaks layer verification.",
    }


def s12(tmp: Path) -> dict:
    """链截断 — (A) registry-declared expected_hop_count vs a stripped chain;
    (B) parentless relay envelope re-signed as if terminal.

    F15/rev-code finding 3: the old single-run S12 was short-circuited by
    invalid_envelope validation before strip detection ever ran (SYNTHESIS
    2026-12-06), so it never exercised expected_min_depth/chain_truncated.
    Run A now does, via chain_builder.drop_outermost_envelope; run B keeps
    the parentless shape as its own (invalid_envelope) case."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a")])
    stripped = cb.drop_outermost_envelope(c)
    reg_a = reg_bytes(
        origin_dep(expected_hop_count=2),
        relay_dep("relay-a", K_R1, expected_hop_count=2),
    )
    oenv = origin_env_bytes()
    renv = _relay_over(oenv, RESP, RESP)
    no_parent = {k: v for k, v in renv.items() if k not in ("parent", "sig")}
    no_parent = resign_with(no_parent, K_R1)
    reg_b = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [
            {
                "label": "outermost envelope stripped; registry declares expected_hop_count=2",
                "case": {"req": REQ, "resp": body_with_signature(RESP, stripped["outermost"]), "reg": reg_a},
                "expect": {"status": "invalid", "severity": "red", "code": "chain_truncated", "block": True},
            },
            {
                "label": "parentless relay envelope claiming to be the backend",
                "case": {"req": REQ, "resp": body_with_signature(RESP, no_parent), "reg": reg_b},
                "expect": {"status": "invalid", "severity": "red", "code": "invalid_envelope", "block": True},
            },
        ],
        "note": ("Run A: §16 strip detection — verify.py takes the strictest of the caller's "
                 "expected_min_depth and the registry's expected_hop_count (verify.py:564-572); "
                 "depth 1 < 2 → chain_truncated (content itself is untouched, so no hash "
                 "mismatch fires first). Run B: a relay-role envelope without parent fails "
                 "validate_envelope first (F4 ordering) → invalid_envelope, never reaching "
                 "strip detection."),
    }


def s13(tmp: Path) -> dict:
    """多层重签 — two gateways each add a layer, body untouched."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a"), (K_R2, kid(K_R2), "relay-b")])
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1), relay_dep("relay-b", K_R2))
    return {
        "runs": [{
            "label": "3-layer chain gateway2→gateway1→origin",
            "case": {"req": REQ, "resp": c["body"], "reg": reg},
            "expect": {
                "status": "valid", "severity": "green", "depth": 3, "block": False,
                "attribution": {"verdict": "origin"},
                "extra": lambda v: _expect(
                    [l.get("role") for l in v.get("layers") or []] == [ROLE_RELAY, ROLE_RELAY, ROLE_ORIGIN]
                    and _all_matches(v, 3),
                    f"layers/attribution mismatch: {json.dumps(v.get('layers'))[:200]} {json.dumps(v.get('attribution'))[:200]}",
                ),
            },
        }],
        "note": "All layers seal the same body hash → attribution origin (chain display data for the UI).",
    }


def s14(tmp: Path) -> dict:
    """链断裂 — outer layer references a tampered (un-resigned) middle envelope."""
    c = chain(relay_specs=[(K_R1, kid(K_R1), "relay-a"), (K_R2, kid(K_R2), "relay-b")])
    e_r2, e_r1 = c["envelopes"][0], c["envelopes"][1]
    e_r1_t = dict(e_r1)
    e_r1_t["model"] = "evil-model"  # content change WITHOUT re-signing
    e_r2_t = resign_with(replace_parent(e_r2, canonical_envelope_bytes(e_r1_t)), K_R2)
    body = body_with_signature(RESP, e_r2_t)
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1), relay_dep("relay-b", K_R2))
    return {
        "runs": [{
            "label": "middle layer tampered, outer re-signed over the tamper",
            "case": {"req": REQ, "resp": body, "reg": reg},
            "expect": {"status": "invalid", "code": ["bad_signature", "chain_mismatch", "origin_missing"], "block": True},
        }],
        "note": "🔴 parent 验签失败 — the middle envelope's signature no longer covers its content.",
    }


def s15(tmp: Path) -> dict:
    """超深嵌套 — 9 envelopes against the default --max-depth 8."""
    specs = [(cb.fixed_key(10 + i), kid(cb.fixed_key(10 + i)), f"relay-{i}") for i in range(8)]
    c = chain(relay_specs=specs)
    reg_list = [origin_dep()] + [dep(f"relay-{i}", ROLE_RELAY, MODEL, [cb.fixed_key(10 + i)]) for i in range(8)]
    return {
        "runs": [{
            "label": "9-layer chain, default max_depth=8",
            "case": {"req": REQ, "resp": c["body"], "reg": reg_bytes(*reg_list)},
            "expect": {"status": "invalid", "code": "depth_exceeded", "block": True},
        }],
        "note": "§6 step 2: depth_exceeded when the chain is longer than max_depth.",
    }


def s16(tmp: Path) -> dict:
    """fallback（允许）— §14 upstreams_allowed whitelist: positive + negative control.

    D3/ADR-028 resolved F7: the strict whitelist IS now enforced per-layer in
    verify.py — a fallback layer (model ≠ requested_model) whose relay declares
    upstreams_allowed must have the upstream deployment_id inside that list.
    Run 1 is the positive control; run 2 is the negative control the old
    vacuous S16 lacked."""
    c = chain(
        origin_deployment="backup-dep",
        model="backup-model-7b",
        relay_specs=[(K_R1, kid(K_R1), "relay-a")],
        requested_model=MODEL,
    )
    reg = reg_bytes(
        dep("backup-dep", ROLE_ORIGIN, "backup-model-7b", [K_ORIG]),
        relay_dep("relay-a", K_R1, model="backup-model-7b", upstreams_allowed=["backup-dep"]),
    )
    # Negative control: same shape, fallback target NOT whitelisted.
    c_bad = chain(
        origin_deployment="rogue-dep",
        model="rogue-model-7b",
        relay_specs=[(K_R1, kid(K_R1), "relay-a")],
        requested_model=MODEL,
    )
    reg_bad = reg_bytes(
        dep("rogue-dep", ROLE_ORIGIN, "rogue-model-7b", [K_ORIG]),
        relay_dep("relay-a", K_R1, model="rogue-model-7b", upstreams_allowed=["backup-dep"]),
    )
    return {
        "runs": [
            {
                "label": "fallback to a whitelisted upstream (upstreams_allowed declared)",
                "case": {"req": REQ, "resp": c["body"], "reg": reg},
                "expect": {"status": "valid", "block": False},
            },
            {
                "label": "fallback to a NON-whitelisted upstream (§14 violation)",
                "case": {"req": REQ, "resp": c_bad["body"], "reg": reg_bad},
                "expect": {"status": "invalid", "severity": "red", "code": "policy_violation", "block": True},
            },
        ],
        "note": ("§14 strict whitelist enforcement (verify.py per-layer check, ADR-028 D3): "
                 "declared-only — a relay that declares upstreams_allowed must have every "
                 "fallback target inside the list; violation → policy_violation (red, block). "
                 "The old single-run S16 tested only the in-whitelist shape with no "
                 "enforcement point existing (F7); both shapes are now covered."),
    }


def s17(tmp: Path) -> dict:
    """中转投毒（中间跳）— deviant INNER relay poisons content; honest outer
    relay passes it through; attribution must finger the middle hop.

    F15/rev-code finding 4: the old S17 was a near-duplicate of S09 (deviant
    hop = outermost layer, unused relay-b registry entry). The deviant relay
    now sits in the MIDDLE of a 3-layer chain so §10bis' violating-forwarder
    marker is exercised on the claimed topology: matches=[T,T,F], last match
    j=1 (relay-a), child≠signed in the SAME mode → verdict relay, sdc=true,
    boundary=1 → layers[1].deployment_id == "relay-a"."""
    oenv = origin_env_bytes()  # bytes mode (F8: field omitted)
    renv_a = deviant_relay_env(oenv, RESP, DIRTY, key=K_R1)  # did="relay-a", bytes seal broken
    renv_b = cb.build_relay_envelope(
        private_key=K_R2, key_id=kid(K_R2), deployment_id="relay-b", model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=renv_a,
        received_hash=response_hash(DIRTY, hash_mode="bytes"),
        received_body=DIRTY,  # ADR-031: receipt record over the poisoned content actually received
        emitted_response_hash=None, issued_at=NOW + 2, hash_mode="bytes",
    )
    body = body_with_signature(DIRTY, renv_b)
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1), relay_dep("relay-b", K_R2))
    return {
        "runs": [{
            "label": "poisoned MIDDLE hop (relay-a) under honest outer hop (relay-b): block + finger relay-a",
            "case": {"req": REQ, "resp": body, "reg": reg},
            "expect": {"status": "invalid", "code": "chain_hash_mismatch", "block": True,
                       "extra": _poison_fingered},
        }],
        "note": ("relay.py refuses to BUILD a bytes-mode envelope whose response_hash ≠ "
                 "child_hash (defense in depth at the relay); the matrix hand-builds the "
                 "deviant envelope a non-compliant gateway would emit (§5.2bis/7g must catch "
                 "it client-side). The honest outer relay-b re-signs over the poisoned "
                 "content and is NOT fingered; relay-b's registry entry is exercised. "
                 "🔴 + 归因责任方 = 中间跳 relay-a."),
    }


def s18(tmp: Path) -> dict:
    """源头投毒 — origin itself produced the wrong content and signed it."""
    c = chain(response_body=DIRTY, relay_specs=[(K_R1, kid(K_R1), "relay-a")])
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [{
            "label": "honest chain over origin-produced wrong content",
            "case": {"req": REQ, "resp": c["body"], "reg": reg},
            "expect": {
                "status": "valid", "severity": "green", "block": False,
                "attribution": {"verdict": "origin"},
                "extra": lambda v: _expect(
                    (v.get("layers") or [None, {}])[-1].get("deployment_id") == ORIGIN_DEP
                    and _all_matches(v, 2),
                    f"expected origin attribution: {json.dumps(v.get('attribution'))[:200]}",
                ),
            },
        }],
        "note": "Full chain matches → attribution origin (weight anchoring localizes the deployment).",
    }


def s19(tmp: Path) -> dict:
    """Registered malicious relay declares jcs over a bytes origin, tampers
    with the content, and re-signs faithfully.

    The relay's child_content_hash (digest of what it actually received, in
    its own declared mode) disagrees with digest(jcs, final body) — same-mode
    evidence that the hop signed different content than it received → verdict
    relay, boundary 0, signed_different_content → client block. Status stays
    valid (the re-signature is cryptographically self-consistent); blocking is
    the client-layer policy (rc=1).
    """
    oenv = origin_env_bytes()  # bytes origin (F8: field omitted)
    renv = cb.build_relay_envelope(
        private_key=K_R1, key_id=kid(K_R1), deployment_id="relay-a", model=MODEL,
        requested_model=None, client_digest=sha256_hex(REQ), request_hash=sha256_hex(REQ),
        nonce=NONCE, upstream_envelope=oenv,
        received_hash=oenv["response_hash"],
        received_body=RESP,  # what the malicious relay actually received
        emitted_response_hash=response_hash(DIRTY, hash_mode="jcs"),
        issued_at=NOW + 1, hash_mode="jcs",
    )
    body = body_with_signature(DIRTY, renv)
    reg = reg_bytes(origin_dep(), relay_dep("relay-a", K_R1))
    return {
        "runs": [{
            "label": "malicious jcs relay over bytes origin: tamper + faithful re-sign → block + finger relay-a",
            "case": {"req": REQ, "resp": body, "reg": reg},
            "expect": {
                "status": "valid", "severity": "green", "depth": 2, "block": True,
                "attribution": {"verdict": "relay", "boundary": 0,
                                "signed_different_content": True},
            },
        }],
        "note": ("ADR-031 child_content_hash anchor: the hop honestly recorded jcs(RESP) "
                 "(what it received) but signed jcs(DIRTY) — the client recomputes "
                 "digest(jcs, final body) per jcs relay and attributes the divergence to "
                 "that hop. Closes the P1-1/C1 boundary hole; honest mixed chains are "
                 "unaffected because jcs is content-preserving, so digest(jcs, F) == "
                 "child_content_hash holds on every honest jcs relay."),
    }


SCENARIOS = [
    ("S01", "篡改响应", s01),
    ("S02", "重放", s02),
    ("S03", "剥离签名", s03),
    ("S04", "冒名", s04),
    ("S05", "降级模型（weights 锚定）", s05),
    ("S06", "静默 fallback", s06),
    ("S07", "合法中转（重序列化, jcs）", s07),
    ("S08", "网关改标签", s08),
    ("S09", "网关改内容（重签）", s09),
    ("S10", "网关只追加签名", s10),
    ("S11", "重签模式（parent 篡改）", s11),
    ("S12", "网关冒充后端", s12),
    ("S13", "多层重签", s13),
    ("S14", "链断裂", s14),
    ("S15", "超深嵌套", s15),
    ("S16", "fallback（允许）", s16),
    ("S17", "中转投毒", s17),
    ("S18", "源头投毒", s18),
    ("S19", "恶意中转边界篡改（C1）", s19),
]


def _sanitize_tmp_paths(value, tmp_str: str):
    if isinstance(value, str):
        return value.replace(tmp_str, "<tmp-dir>")
    if isinstance(value, list):
        return [_sanitize_tmp_paths(v, tmp_str) for v in value]
    if isinstance(value, dict):
        return {k: _sanitize_tmp_paths(v, tmp_str) for k, v in value.items()}
    return value


def main() -> int:
    only = None
    if "--only" in sys.argv:
        only = {s.strip() for s in sys.argv[sys.argv.index("--only") + 1].split(",")}
    results = []
    all_pass = True
    print(f"run_matrix: python={Path(PYTHON).name} now={NOW} scenarios={len(SCENARIOS)}")
    for sid, name, builder in SCENARIOS:
        if only and sid not in only:
            continue
        tmp = Path(tempfile.mkdtemp(prefix=f"tls-matrix-{sid}-"))
        try:
            try:
                spec = builder(tmp)
            except Exception as exc:  # builder itself failed
                results.append({"id": sid, "name": name, "build_error": f"{type(exc).__name__}: {exc}", "pass": False})
                all_pass = False
                print(f"{sid} {name}: BUILD-ERROR {type(exc).__name__}: {exc}")
                continue
            row = {"id": sid, "name": name, "note": spec.get("note", ""), "runs": []}
            row_pass = True
            for run in spec["runs"]:
                rc, verdict, stderr = run_case(run["case"])
                fails = check_expect(run["expect"], rc, verdict)
                ok = not fails
                row_pass = row_pass and ok
                sanitized_verdict = _sanitize_tmp_paths(verdict, str(tmp))
                row["runs"].append({
                    "label": run["label"], "rc": rc, "verdict": sanitized_verdict, "fails": fails, "pass": ok,
                })
                mark = "PASS" if ok else "FAIL"
                print(f"{sid} {name} [{mark}] {run['label']}: {obs_summary(sanitized_verdict)}")
                for f in fails:
                    print(f"    - {f}")
                    if stderr.strip():
                        print(f"    stderr: {stderr.strip()[:200]}")
            row["pass"] = row_pass
            all_pass = all_pass and row_pass
            results.append(row)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    out_md = REPO / "attack-matrix" / "RESULTS.md"
    out_json = REPO / "attack-matrix" / "RESULTS.json"
    write_results(results, all_pass, out_md, out_json)
    print(f"\n{'ALL PASS' if all_pass else 'FAILURES PRESENT'} — results: {out_md.name} / {out_json.name}")
    return 0 if all_pass else 1


def write_results(results, all_pass, out_md: Path, out_json: Path) -> None:
    import datetime
    lines = [
        "# Attack Matrix — Results",
        "",
        f"- Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}",
        f"- Verdict: **{'ALL PASS' if all_pass else 'FAILURES PRESENT'}**",
        "- Path: every scenario is built offline and verified through the real client entry",
        "  point `verifier/cli.py --json` (ADR-023: verification output AND client final",
        "  verdict are recorded per scenario). Expectations: the per-scenario notes below;",
        "  exact codes where `signing/errors.py` pins them, code families otherwise.",
        "",
    ]
    for row in results:
        lines.append(f"## {row['id']} — {row['name']}")
        if row.get("build_error"):
            lines += ["", f"- BUILD ERROR: {row['build_error']}", ""]
            continue
        if row.get("note"):
            lines += ["", f"> {row['note']}", ""]
        lines += ["", "| Run | Verdict (status/severity/code/depth/block/attribution) | Result |", "|---|---|---|"]
        for run in row["runs"]:
            v = run["verdict"] or {}
            att = v.get("attribution") or {}
            obs = (f"{v.get('status')}/{v.get('severity')}/{v.get('code')}"
                   f"/{v.get('depth')}/{(v.get('policy') or {}).get('block')}"
                   f"/{att.get('verdict')}")
            detail = "" if run["pass"] else " — " + "; ".join(run["fails"])
            lines.append(f"| {run['label']} | `{obs}` | {'✅ PASS' if run['pass'] else '❌ FAIL'}{detail} |")
        lines.append("")
    out_md.write_text("\n".join(lines), encoding="utf-8")
    out_json.write_text(
        json.dumps({"all_pass": all_pass, "results": results}, indent=1, ensure_ascii=False, default=str),
        encoding="utf-8",
    )


if __name__ == "__main__":
    sys.exit(main())