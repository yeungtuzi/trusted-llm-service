#!/usr/bin/env python3
"""cli-verifier — offline signature-chain verification CLI for third parties.

Verifies a captured request/response exchange against a trust registry,
entirely offline (no engine, no gateway, no network). Implements the ADR-023
client policy from day one: every verdict is passed through
``verify.client_block_policy`` before it is reported, so a chain that is
cryptographically valid but carries signed-different-content evidence is still
BLOCKED at the client layer (ADR-023 #1/#2).

Reproduce the shipped example (deterministic demo keys — see
``tools/make_example_capture.py``)::

    NOW=$(python3 -c 'import json;print(json.load(open(
        "examples/capture/meta.json"))["outermost_issued_at"])')
    python verifier/cli.py \
        --request  examples/capture/request.bin \
        --response examples/capture/response.bin \
        --registry examples/registry/registry.v07.json \
        --nonce-file examples/capture/nonce.txt \
        --now "$NOW"

Exit codes::

    0  allowed — chain valid (or degraded without a policy block)
    1  blocked — invalid chain, or ADR-023 client policy block
    2  error   — usage/IO/trust-store problem (bad paths, SPKI pin mismatch, …)
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import sys
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SIGNING_DIR = (
    os.environ.get("TRUSTED_LLM_SIGNING_DIR", "").strip()
    or os.path.join(REPO, "signing")
)
if _SIGNING_DIR not in sys.path:
    sys.path.insert(0, _SIGNING_DIR)

import registry as reg_mod  # noqa: E402
import verify as verify_mod  # noqa: E402
from errors import SignatureError  # noqa: E402
from hashing import sha256_hex  # noqa: E402
from wire import parse_json_strict  # noqa: E402


def load_registry_with_keys(path: str):
    """Load a registry JSON and provision each key's SPKI PEM (``spki_pem_path``
    resolved relative to the registry file), pin-checking every key (§8/G24).
    """
    resolved = os.path.abspath(path)
    base_dir = os.path.dirname(resolved)
    with open(resolved, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    reg = reg_mod.registry_from_dict(doc)
    for dep in doc.get("deployments", []):
        rec = reg.get_deployment(dep["deployment_id"])
        k_docs = dep.get("signing_keys", [])
        if len(k_docs) != len(rec.signing_keys):
            # ADR-028 nit batch: zip() would silently truncate on a length
            # mismatch — fail clean (exit 2) instead.
            raise ValueError(
                f"registry entry {dep['deployment_id']!r}: {len(k_docs)} "
                f"signing_keys in JSON but {len(rec.signing_keys)} parsed"
            )
        for k_doc, k_obj in zip(k_docs, rec.signing_keys):
            pem_path = os.path.join(base_dir, k_doc["spki_pem_path"])
            with open(pem_path, "rb") as pfh:
                k_obj.spki_pem = pfh.read()
            reg.check_key_pin(k_obj)
    return reg


def parse_now(text: str) -> datetime:
    """Parse ``--now``: epoch seconds or ISO8601 (trailing ``Z`` accepted;
    naive ISO values are read as UTC)."""
    t = text.strip()
    if not t:
        raise ValueError("empty --now")
    try:
        return datetime.fromtimestamp(int(t), tz=timezone.utc)
    except ValueError:
        pass
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    dt = datetime.fromisoformat(t)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def result_to_dict(res) -> dict:
    att = res.attribution
    return {
        "status": res.status,
        "severity": res.severity,
        "code": res.code,
        "message": res.message,
        "depth": getattr(res, "depth", None),
        "response_hash": getattr(res, "response_hash", None),
        "layers": [
            {
                "index": layer.index,
                "role": layer.role,
                "deployment_id": layer.deployment_id,
                "key_id": layer.key_id,
                "model": layer.model,
                "requested_model": layer.requested_model,
                "issued_at": layer.issued_at,
                "status": layer.status,
            }
            for layer in (res.layers or [])
        ],
        "attribution": None
        if att is None
        else {
            "verdict": att.verdict,
            "evidence": att.evidence,
            "matches": att.matches,
            "boundary": att.boundary,
            "signed_different_content": att.signed_different_content,
            "signature_verified": att.signature_verified,
        },
    }


def _weights_anchor_report(res, reg, weights_dir: str) -> dict:
    """Client-side weights anchor check.

    Locates the origin layer of the verified chain, reads the registry's
    declared ``weights.manifest_sha256`` for that deployment, recomputes the
    manifest from ``weights_dir`` (safetensors scan from
    ``scripts/weights_manifest.py``) and compares. ``checked`` is False with a
    ``reason`` when there is nothing declared to check against. The verify
    status is never touched here (ADR-023 #1 pattern): a mismatch becomes a
    client-policy block in ``main``.
    """
    origin = next(
        (layer for layer in (res.layers or []) if layer.role == "origin"), None
    )
    if origin is None:
        return {"checked": False, "reason": "no origin layer in the verified chain"}
    rec = reg.get_deployment(origin.deployment_id)
    if rec is None:
        return {
            "checked": False,
            "origin_deployment": origin.deployment_id,
            "reason": "origin deployment is unknown to the registry",
        }
    declared = (rec.weights or {}).get("manifest_sha256")
    report = {
        "checked": False,
        "origin_deployment": origin.deployment_id,
        "declared": declared,
        "computed": None,
        "match": None,
    }
    if not declared:
        report["reason"] = (
            "registry declares no weights.manifest_sha256 for the origin deployment"
        )
        return report
    scripts_dir = os.path.join(REPO, "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    try:
        from weights_manifest import scan_safetensors  # lazy: only with --weights-dir
    except ImportError as exc:
        report["reason"] = f"cannot import scripts/weights_manifest.py: {exc}"
        return report
    try:
        files = scan_safetensors(weights_dir)
    except OSError as exc:
        report["reason"] = f"cannot scan weights dir: {exc}"
        return report
    computed = reg_mod.manifest_sha256(files)
    report.update(
        {
            "checked": True,
            "computed": computed,
            "match": computed == declared,
            "file_count": len(files),
            "total_bytes": sum(size for _, _, size in files),
        }
    )
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="verifier",
        description=(
            "Offline LLM response signature-chain verifier (cli-verifier). "
            "Applies the ADR-023 client block policy to every verdict."
        ),
    )
    ap.add_argument("--request", help="client request body bytes (file)")
    ap.add_argument("--response", help="response body bytes (file)")
    ap.add_argument(
        "--stdin-json",
        action="store_true",
        dest="stdin_json",
        help="read a JSON object from stdin with base64 request_b64/response_b64 "
        "and optional envelope_json/nonce (avoids temp files on disk)",
    )
    ap.add_argument(
        "--registry",
        required=True,
        help="trust registry JSON (spki_pem_path resolved relative to it)",
    )
    ap.add_argument(
        "--envelope",
        help="envelope JSON file; overrides the body's llm_signature "
        "(for header-mode captures)",
    )
    ap.add_argument("--nonce", help="client nonce sent with the request (binds E0.nonce)")
    ap.add_argument("--nonce-file", help="read the client nonce from this file")
    ap.add_argument(
        "--now",
        help="verification instant: epoch seconds or ISO8601 "
        "(default: current UTC; frozen captures must pass their capture instant)",
    )
    ap.add_argument(
        "--expected-min-depth",
        type=int,
        default=None,
        help="§16 caller-declared minimum chain depth (can only raise, never "
        "weaken, registry policy)",
    )
    ap.add_argument("--max-depth", type=int, default=8, help="maximum chain depth (default 8)")
    ap.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="§16: treat a missing signature as degraded instead of a policy violation",
    )
    ap.add_argument(
        "--endpoint-deployment",
        default=None,
        help="deployment_id of the endpoint this response came from; when the "
        "registry knows it, its signs_every_response declaration is "
        "authoritative and cannot be weakened by --allow-unsigned "
        "(D2/ADR-028)",
    )
    ap.add_argument(
        "--encoding",
        default=None,
        help="Content-Encoding of the response body (gzip/deflate; default none)",
    )
    ap.add_argument(
        "--weights-dir",
        help="recompute the safetensors manifest here and compare against the "
        "origin deployment's registry weights.manifest_sha256 (weights anchor; "
        "mismatch → client-policy BLOCK, verify status untouched per ADR-023 #1)",
    )
    ap.add_argument(
        "--strict-request-binding",
        action="store_true",
        dest="strict_request_binding",
        help="strict mode (ADR-029, §5.1): reject with request_mismatch when "
        "the origin-signed request_hash != sha256(request_body) — detects "
        "request substitution (G1), but forbids legitimate gateway request "
        "rewrites (drop_params/alias/clamping); off by default",
    )
    ap.add_argument(
        "--json", action="store_true", dest="as_json", help="machine-readable output on stdout"
    )
    args = ap.parse_args(argv)

    def fail(msg: str) -> int:
        print(f"verifier: error: {msg}", file=sys.stderr)
        return 2

    def _decode_b64(val: object, label: str) -> bytes:
        if not isinstance(val, str):
            raise ValueError(f"stdin {label} must be a base64 string")
        s = val.strip()
        if "-" in s or "_" in s:
            padded = s + "=" * (-len(s) % 4)
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        return base64.b64decode(s.encode("ascii"), validate=True)

    stdin_envelope = None
    stdin_nonce = None
    try:
        if args.stdin_json:
            if args.request or args.response:
                return fail("--stdin-json cannot be combined with --request/--response")
            stdin_raw = sys.stdin.buffer.read()
            stdin_obj = parse_json_strict(stdin_raw)
            if not isinstance(stdin_obj, dict):
                return fail("stdin JSON input must be an object")
            req_bytes = _decode_b64(stdin_obj.get("request_b64"), "request_b64")
            resp_bytes = _decode_b64(stdin_obj.get("response_b64"), "response_b64")
            raw_env = stdin_obj.get("envelope_json")
            if raw_env is not None:
                if isinstance(raw_env, str):
                    stdin_envelope = parse_json_strict(raw_env.encode("utf-8"))
                elif isinstance(raw_env, dict):
                    stdin_envelope = raw_env
                else:
                    return fail("stdin envelope_json must be a JSON string or object")
            raw_nonce = stdin_obj.get("nonce")
            if raw_nonce is not None:
                if not isinstance(raw_nonce, str):
                    return fail("stdin nonce must be a string")
                stdin_nonce = raw_nonce.strip() or None
        else:
            if not args.request or not args.response:
                return fail(
                    "--request and --response are required (unless --stdin-json is set)"
                )
            with open(args.request, "rb") as fh:
                req_bytes = fh.read()
            with open(args.response, "rb") as fh:
                resp_bytes = fh.read()
        reg = load_registry_with_keys(args.registry)
    except OSError as exc:
        return fail(str(exc))
    except (SignatureError, ValueError, KeyError, TypeError, binascii.Error) as exc:
        # ADR-028 nit batch: a malformed inline spki_pem must not escape as a
        # TypeError traceback — clean exit-2 message instead.
        return fail(f"trust store or input problem: {exc}")

    nonce = args.nonce
    if nonce is None and args.nonce_file:
        try:
            with open(args.nonce_file, "r", encoding="utf-8") as fh:
                nonce = fh.read().strip()
        except OSError as exc:
            return fail(str(exc))
    if nonce is None and stdin_nonce is not None:
        nonce = stdin_nonce
    if nonce is None:
        # Always warn — the message goes to stderr and never pollutes
        # --json stdout (ADR-028 nit batch).
        print(
            "warning: no --nonce/--nonce-file given; E0.nonce is NOT bound to the "
            "client's request (request_hash binding still applies).",
            file=sys.stderr,
        )

    try:
        now = parse_now(args.now) if args.now else None
    except ValueError as exc:
        return fail(f"bad --now: {exc}")

    if stdin_envelope is not None:
        outermost = stdin_envelope
    elif args.envelope:
        try:
            with open(args.envelope, "rb") as fh:
                # F19 (audit 2026-12-06): strict JSON — duplicate keys are a
                # protocol error, not a silent last-wins overwrite.
                outermost = parse_json_strict(fh.read())
        except (OSError, ValueError) as exc:
            return fail(f"bad --envelope: {exc}")
    else:
        outermost = None
        try:
            obj = parse_json_strict(resp_bytes)
            if isinstance(obj, dict):
                outermost = obj.get("llm_signature")
        except (UnicodeDecodeError, ValueError):
            outermost = None  # non-JSON body / unparseable: no envelope here

    # §5.1 "display both" (wave-2/A2): show the digest of the request the
    # client sent next to both envelope digests — client_digest (intent echo)
    # and request_hash (what the origin actually processed). The client_digest
    # mismatch is already red at the verify layer (§6 step 5); request_hash is
    # only compared in strict mode (ADR-029), off by default.
    def _request_binding() -> dict:
        env = outermost if isinstance(outermost, dict) else {}
        sent = sha256_hex(req_bytes)
        return {
            "client_sent_digest": sent,
            "envelope_client_digest": env.get("client_digest"),
            "envelope_request_hash": env.get("request_hash"),
            "echo_matches_sent": env.get("client_digest") == sent,
            "strict_mode": bool(args.strict_request_binding),
        }

    # §14 client-anchored fallback signal (ADR-030, wave-2/A6): the model the
    # client actually asked for, parsed best-effort from the request JSON.
    # Absent/unparseable (non-JSON request, no model field) → no anchor; the
    # whitelist then rests on the self-reported requested_model only
    # (disclosed residual, ADR-030).
    client_requested_model = None
    try:
        _req_obj = parse_json_strict(req_bytes)
        if isinstance(_req_obj, dict):
            _req_model = _req_obj.get("model")
            if isinstance(_req_model, str) and _req_model:
                client_requested_model = _req_model
    except (UnicodeDecodeError, ValueError):
        pass

    try:
        res = verify_mod.verify_response(
            req_bytes,
            resp_bytes,
            outermost,
            reg,
            client_nonce=nonce,
            replay_cache=None,  # stateless invocation: replay shows n/a (ADR-028 nit)
            now=now,
            response_encoding=args.encoding,
            signs_every_response=not args.allow_unsigned,
            endpoint_deployment_id=args.endpoint_deployment,
            expected_min_depth=args.expected_min_depth,
            max_depth=args.max_depth,
            strict_request_binding=args.strict_request_binding,
            client_requested_model=client_requested_model,
        )
    except SignatureError as exc:
        # verify_response maps protocol errors to results; a leaking
        # SignatureError is still a protocol-level rejection — fail closed
        # with the clean §9 code instead of a traceback.
        if args.as_json:
            print(
                json.dumps(
                    {
                        "status": "invalid",
                        "severity": "red",
                        "code": exc.code,
                        "message": exc.message,
                        # ADR-028 nit batch: keep the full payload shape so
                        # --json consumers never see drifting key sets.
                        "depth": 0,
                        "response_hash": None,
                        "layers": [],
                        "attribution": None,
                        "request_binding": _request_binding(),
                        "policy": {
                            "block": True,
                            "reason": f"{exc.code}: {exc.message}",
                            "hop": None,
                        },
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"verification failed [{exc.code}]: {exc.message}")
            print(f"[DECISION] BLOCK — {exc.code}: {exc.message}")
        return 1
    decision = verify_mod.client_block_policy(res)  # ADR-023 #2 — from day one

    weights_report = None
    if args.weights_dir:
        weights_report = _weights_anchor_report(res, reg, args.weights_dir)
        if weights_report.get("checked") and not weights_report["match"]:
            # weights anchor breach → client-policy BLOCK; status untouched
            # (ADR-023 #1 pattern: the verify layer keeps chain semantics).
            weights_reason = (
                f"weights manifest mismatch for {weights_report['origin_deployment']}: "
                f"registry declares {weights_report['declared']}, "
                f"{args.weights_dir} computes {weights_report['computed']}"
            )
            reason = (
                weights_reason
                if not decision.block
                else f"{decision.reason}; {weights_reason}"
            )
            decision = verify_mod.ClientPolicyDecision(
                block=True, reason=reason, hop=decision.hop
            )

    payload = result_to_dict(res)
    payload["request_binding"] = _request_binding()
    payload["policy"] = {
        "block": bool(decision.block),
        "reason": decision.reason,
        "hop": getattr(decision, "hop", None),
    }
    if weights_report is not None:
        payload["weights"] = weights_report
    if args.as_json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(verify_mod.format_verification(res))
        rb = payload["request_binding"]
        if rb["strict_mode"]:
            strict_mark = (
                "✅" if rb["envelope_request_hash"] == rb["client_sent_digest"]
                else "❌"
            )
            strict_note = f"strict {strict_mark}"
        else:
            strict_note = "strict off (§5.1: a legitimate rewrite may differ; ADR-029)"
        print(
            f"  请求绑定: sent={rb['client_sent_digest']}  "
            f"echo(client_digest)={'✅' if rb['echo_matches_sent'] else '❌'}  "
            f"origin request_hash={rb['envelope_request_hash'] or '—'}  {strict_note}"
        )
        att = res.attribution
        if att is not None and att.evidence:
            # D10/ADR-028: same unverified-evidence caveat as format_verification.
            note = (
                ""
                if att.signature_verified
                else " [unverified — diagnostic evidence, not authenticated (ADR-028 D10)]"
            )
            print(f"attribution: {att.evidence}{note}")
        if weights_report is not None:
            if weights_report.get("checked"):
                mark = "✅" if weights_report["match"] else "❌"
                print(
                    f"weights anchor {mark}: {weights_report['origin_deployment']} — "
                    f"declared={weights_report['declared']} "
                    f"computed={weights_report['computed']} "
                    f"({weights_report['file_count']} file(s), "
                    f"{weights_report['total_bytes']} bytes)"
                )
            elif weights_report.get("reason"):
                print(f"weights anchor: skipped — {weights_report['reason']}")
        if decision.block:
            print(f"[DECISION] BLOCK — {decision.reason}")
        else:
            print("[DECISION] ALLOW")
    return 1 if decision.block else 0


if __name__ == "__main__":
    raise SystemExit(main())