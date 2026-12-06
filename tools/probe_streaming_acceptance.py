#!/usr/bin/env python3
"""Streaming acceptance probe (ADR-026 acceptance path) — end-to-end, throwaway ports.

Topology: signed streaming origin (``tools/signed_streaming_origin.py``,
stdlib) → standalone relay1 (``relay/standalone/relay1_server.py``,
FastAPI/uvicorn via ``--relay-python``) → client-side parse + verify with the
production signing package (``signing/streaming.py`` + ``verify.client_block_policy``;
ADR-023: both the verify verdict and the client final decision are recorded).

Scenarios (ADR-026 acceptance):
  S1 normal stream → 🟢 valid/green, depth 2, relay re-signed (key_id ==
     relay key), client_block_policy.block == False
  S2 tampered chunks (post-relay man-in-the-middle, byte-level) → 🔴
     invalid/chain_hash_mismatch, block == True; the client verifies the
     RELAY's frame against the tampered content and fails at the seal
     step (pre-relay tampering is covered by the relay unittest: the
     relay refuses to re-sign and forwards the origin seal as-is)
  S3 interruption (origin aborts mid-stream via TRIGGER_INTERRUPT) → 🟡
     no terminal frame → StreamIncompleteError

Demo keys: fixed public seeds (0xA1/0xB2) — demo material only, same policy
as ``examples/``; private key PEMs live in a throwaway tmpdir (removed on
exit unless --keep). Throwaway ports only; never touches production relays.

Usage:
  python tools/probe_streaming_acceptance.py \
      --relay-python /path/to/python-with-fastapi-uvicorn [--timeout 60] [--keep]

Exit: 0 = all scenarios pass; 1 = scenario failure; 2 = infrastructure error.
"""
from __future__ import annotations

import argparse
import copy
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_ROOT, "signing"))

import hashing as hashing_mod      # noqa: E402
import registry as registry_mod    # noqa: E402
import signing as signing_mod      # noqa: E402
import streaming as streaming_mod  # noqa: E402
import verify as verify_mod        # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

MODEL = "demo-stream-acceptance"
ORIGIN_DEP = "origin-acceptance-demo"
RELAY_DEP = "relay-acceptance-demo"
VALID_UNTIL = "2030-01-01T00:00:00Z"
MARKER = b"event: llm-signature"
INTERRUPT_TRIGGER = "TRIGGER_INTERRUPT"

# Fresh nonce per scenario: the relay's bounded replay cache consumes a
# nonce on first use, so reusing one would trip replay protection instead
# of exercising the intended scenario.
NONCES = {
    "S1": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
    "S2": "b1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
    "S3": "c1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(port: int, path: str = "/health", timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            if resp.status < 500:
                return True
        except OSError:
            time.sleep(0.2)
    return False


def demo_key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def key_record(priv: Ed25519PrivateKey) -> dict:
    pub = priv.public_key()
    return {
        "key_id": signing_mod.spki_sha256_hex(pub)[:16],
        "alg": "ed25519",
        "spki_sha256": signing_mod.spki_sha256_hex(pub),
        "valid_until": VALID_UNTIL,
        "spki_pem": signing_mod.public_key_to_pem(pub).decode("ascii"),
    }


def stream_request(port: int, body_bytes: bytes, *, nonce: str) -> tuple[int, bytes]:
    headers = {
        "content-type": "application/json",
        "accept": "text/event-stream",
        "X-LLM-Nonce": nonce,
        "X-LLM-Request-Digest": hashing_mod.sha256_hex(body_bytes),
    }
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.request("POST", "/v1/chat/completions", body=body_bytes, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    status = resp.status
    conn.close()
    return status, raw


def main() -> int:
    ap = argparse.ArgumentParser(description="Streaming acceptance probe")
    ap.add_argument("--relay-python",
                    default=os.environ.get("RELAY_PYTHON", sys.executable),
                    help="python with fastapi/uvicorn/httpx for the relay subprocess")
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("--relay-hash-mode", default="bytes", choices=["bytes", "jcs"],
                    help="hash_mode for the throwaway relay's re-signature (default bytes: "
                         "strictest, exercises 7g consecutive-bytes detection; jcs exercises "
                         "the content-anchor path — the fake origin stays bytes, so a jcs run "
                         "is a mixed-mode honest chain, ADR-020/027). All three S-expectations "
                         "hold in both modes.")
    ap.add_argument("--keep", action="store_true", help="keep the tmpdir for debugging")
    args = ap.parse_args()

    tmpdir = tempfile.mkdtemp(prefix="probe-accept-")
    procs: list[subprocess.Popen] = []
    log_fhs = []
    try:
        # --- keys + registry (demo fixed seeds) ------------------------------
        origin_priv = demo_key(0xA1)
        relay_priv = demo_key(0xB2)
        origin_key_path = os.path.join(tmpdir, "origin.pem")
        relay_key_path = os.path.join(tmpdir, "relay.pem")
        with open(origin_key_path, "wb") as fh:
            fh.write(signing_mod.private_key_to_pem(origin_priv))
        with open(relay_key_path, "wb") as fh:
            fh.write(signing_mod.private_key_to_pem(relay_priv))

        origin_kid = key_record(origin_priv)["key_id"]
        relay_kid = key_record(relay_priv)["key_id"]
        registry_doc = {
            "version": 1,
            "deployments": [
                {"deployment_id": ORIGIN_DEP, "role": "origin", "model": MODEL,
                 "signs_every_response": True, "expected_hop_count": 2,
                 "signing_keys": [key_record(origin_priv)]},
                {"deployment_id": RELAY_DEP, "role": "relay", "model": MODEL,
                 "signs_every_response": True, "expected_hop_count": 2,
                 "signing_keys": [key_record(relay_priv)]},
            ],
        }
        registry_path = os.path.join(tmpdir, "registry.json")
        with open(registry_path, "w", encoding="utf-8") as fh:
            json.dump(registry_doc, fh, indent=1)
        # In-process client registry: registry_from_dict passes spki_pem
        # through raw; the §8 file flow (load_registry_from_file) encodes the
        # JSON string to bytes before check_key_pin — mirror that here on a
        # copy (the file doc stays JSON-serializable).
        doc_bytes = copy.deepcopy(registry_doc)
        for dep in doc_bytes["deployments"]:
            for k in dep["signing_keys"]:
                k["spki_pem"] = k["spki_pem"].encode("ascii")
        reg = registry_mod.registry_from_dict(doc_bytes)

        # --- origin subprocess (stdlib, any python) ---------------------------
        origin_port = free_port()
        origin_log = open(os.path.join(tmpdir, "origin.log"), "wb")
        log_fhs.append(origin_log)
        procs.append(subprocess.Popen(
            [sys.executable, os.path.join(_HERE, "signed_streaming_origin.py"),
             "--port", str(origin_port), "--key-pem", origin_key_path,
             "--deployment-id", ORIGIN_DEP, "--model", MODEL, "--hash-mode", "bytes"],
            stdout=origin_log, stderr=subprocess.STDOUT, cwd=tmpdir))
        if not wait_http(origin_port, timeout=args.timeout):
            print("infra: origin failed to start; see origin.log", flush=True)
            return 2

        # --- relay subprocess (needs fastapi/uvicorn/httpx) --------------------
        relay_port = free_port()
        relay_log = open(os.path.join(tmpdir, "relay.log"), "wb")
        log_fhs.append(relay_log)
        relay_env = dict(os.environ)
        relay_env.update({
            "RELAY_KEY_PATH": relay_key_path,
            "RELAY_REGISTRY_PATH": registry_path,
            "RELAY_UPSTREAM_BASE": f"http://127.0.0.1:{origin_port}",
            "RELAY_DEPLOYMENT_ID": RELAY_DEP,
            "RELAY_MODEL": MODEL,
            "RELAY_HASH_MODE": args.relay_hash_mode,
            "RELAY_REQUIRE_SIGNED": "1",
            "RELAY_HOST": "127.0.0.1",
            "RELAY_PORT": str(relay_port),
        })
        procs.append(subprocess.Popen(
            [args.relay_python, os.path.join(_ROOT, "relay", "standalone", "relay1_server.py")],
            stdout=relay_log, stderr=subprocess.STDOUT, cwd=tmpdir, env=relay_env))
        if not wait_http(relay_port, timeout=args.timeout):
            print("infra: relay failed to start; see relay.log", flush=True)
            return 2

        print(f"probe: origin=:{origin_port} relay=:{relay_port} (throwaway)")
        body_bytes = json.dumps(
            {"model": MODEL, "messages": [{"role": "user", "content": "ping"}], "stream": True}
        ).encode("utf-8")
        results: dict[str, bool] = {}

        # --- S1: normal stream → 🟢 -------------------------------------------
        status, raw = stream_request(relay_port, body_bytes, nonce=NONCES["S1"])
        parsed = streaming_mod.parse_sse_frames(raw)
        env = parsed["signature_envelope"]
        ok_parse = (status == 200 and parsed["done"] and not parsed["frame_errors"]
                    and len(parsed["chunks"]) == 3)
        vres = decision = None
        if ok_parse and env is not None:
            vres = streaming_mod.verify_stream_response(
                body_bytes, parsed["chunks"], env, reg, client_nonce=NONCES["S1"])
            decision = verify_mod.client_block_policy(vres)
        ok_s1 = bool(
            ok_parse and vres is not None and vres.status == "valid"
            and vres.severity == "green" and vres.depth == 2
            and env is not None and env.get("role") == "relay"
            and env.get("key_id") == relay_kid
            and decision is not None and not decision.block
        )
        results["S1"] = ok_s1
        print(f"S1 normal stream: {'PASS' if ok_s1 else 'FAIL'} — "
              f"status={status} chunks={len(parsed['chunks'])} "
              f"verify={vres.status if vres else '-'}/{vres.severity if vres else '-'} "
              f"depth={vres.depth if vres else '-'} "
              f"envelope_role={env.get('role') if env else '-'} "
              f"relay_signed={bool(env and env.get('key_id') == relay_kid)} "
              f"block={decision.block if decision else '-'}")

        # --- S2: tampered chunks (post-relay MITM) → 🔴 ------------------------
        status2, raw2 = stream_request(relay_port, body_bytes, nonce=NONCES["S2"])
        idx = raw2.find(MARKER)
        head, tail = (raw2[:idx], raw2[idx:]) if idx != -1 else (raw2, b"")
        tampered = head.replace(b'"content":"pong"', b'"content":"pong!"', 1) + tail
        parsed2 = streaming_mod.parse_sse_frames(tampered)
        env2 = parsed2["signature_envelope"]
        vres2 = decision2 = None
        if env2 is not None:
            vres2 = streaming_mod.verify_stream_response(
                body_bytes, parsed2["chunks"], env2, reg, client_nonce=NONCES["S2"])
            decision2 = verify_mod.client_block_policy(vres2)
        ok_s2 = bool(
            status2 == 200 and vres2 is not None
            and vres2.status == "invalid" and vres2.code == "chain_hash_mismatch"
            and decision2 is not None and decision2.block
            # post-relay tamper: the client verifies the RELAY's frame against
            # the tampered content (mismatch at the seal step)
            and env2 is not None and env2.get("key_id") == relay_kid
        )
        results["S2"] = ok_s2
        print(f"S2 tampered chunks: {'PASS' if ok_s2 else 'FAIL'} — "
              f"status={status2} verify={vres2.status if vres2 else '-'}/"
              f"{vres2.code if vres2 else '-'} block={decision2.block if decision2 else '-'} "
              f"relay_frame_over_tampered={bool(env2 and env2.get('key_id') == relay_kid)}")

        # --- S3: interruption (origin aborts mid-stream) → 🟡 -------------------
        interrupt_body = json.dumps(
            {"model": MODEL,
             "messages": [{"role": "user", "content": INTERRUPT_TRIGGER}],
             "stream": True}
        ).encode("utf-8")
        status3, raw3 = stream_request(relay_port, interrupt_body, nonce=NONCES["S3"])
        parsed3 = streaming_mod.parse_sse_frames(raw3)
        raised = False
        if parsed3["signature_envelope"] is None:
            try:
                streaming_mod.verify_stream_response(
                    interrupt_body, parsed3["chunks"], None, reg, client_nonce=NONCES["S3"])
            except streaming_mod.StreamIncompleteError:
                raised = True
        ok_s3 = bool(
            status3 == 200 and len(parsed3["chunks"]) == 1
            and not parsed3["done"] and parsed3["signature_envelope"] is None and raised
        )
        results["S3"] = ok_s3
        print(f"S3 interruption: {'PASS' if ok_s3 else 'FAIL'} — "
              f"status={status3} chunks={len(parsed3['chunks'])} done={parsed3['done']} "
              f"no_frame={parsed3['signature_envelope'] is None} "
              f"incomplete_error={raised} → 🟡 (never a false 🟢)")

        print()
        for name in ("S1", "S2", "S3"):
            print(f"{name}: {'PASS' if results[name] else 'FAIL'}")
        all_ok = all(results.values())
        print(f"RESULT: {'PASS' if all_ok else 'FAIL'} — acceptance "
              f"(🟢/🔴/🟡) on the ADR-026 standalone-relay path")
        print(f"tmpdir: {tmpdir}{' (kept)' if args.keep else ' (removed on exit)'}")
        return 0 if all_ok else 1
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        for fh in log_fhs:
            try:
                fh.close()
            except OSError:
                pass
        if not args.keep:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
