#!/usr/bin/env python3
"""Regenerate the public example artifacts under examples/ (deterministic).

The example is the third-party-verifiability anchor required by ADR-022: a
frozen 3-hop signed chain (origin-demo → relay-1-demo → relay-2-demo) plus the
trust registry that verifies it, entirely offline.

Keys are DEMO keys derived from published fixed seeds (``chain_builder.fixed_key``:
a 32-byte seed of one repeated byte). They are NOT secrets and MUST NOT be used
in production. Because the derivation is deterministic, running this script
reproduces the committed artifacts byte-for-byte.

Usage::

    python tools/make_example_capture.py

Writes::

    examples/registry/origin_ed25519.pub.pem
    examples/registry/relay1_ed25519.pub.pem
    examples/registry/relay2_ed25519.pub.pem
    examples/registry/registry.v07.json
    examples/capture/request.bin
    examples/capture/response.bin
    examples/capture/nonce.txt
    examples/capture/meta.json
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(REPO, "signing"), os.path.join(REPO, "signing", "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from chain_builder import build_chain, fixed_key  # noqa: E402
from signing import public_key_of, public_key_to_pem, spki_sha256_hex  # noqa: E402

MODEL = "Qwen3-0.6B"
NONCE = "f0e9d8c7b6a594837261504f3e2d1c0b"
# Frozen capture instant; every layer's issued_at derives from this base.
ISSUED_AT_BASE = int(datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc).timestamp())
VALID_UNTIL = "2030-01-01T00:00:00Z"
SEEDS = {"origin-demo": 0xA1, "relay-1-demo": 0xB2, "relay-2-demo": 0xC3}
PEM_NAMES = {
    "origin-demo": "origin_ed25519.pub.pem",
    "relay-1-demo": "relay1_ed25519.pub.pem",
    "relay-2-demo": "relay2_ed25519.pub.pem",
}

REQUEST = {
    "model": MODEL,
    "messages": [{"role": "user", "content": "Reply with one word: pong."}],
    "max_tokens": 16,
    "temperature": 0,
}
RESPONSE = {
    "id": "chatcmpl-example0001",
    "object": "chat.completion",
    "created": ISSUED_AT_BASE,
    "model": MODEL,
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "pong"},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 12, "completion_tokens": 1, "total_tokens": 13},
}


def _demo_keys():
    ids = {}
    for dep, seed in SEEDS.items():
        pub = public_key_of(fixed_key(seed))
        spki = spki_sha256_hex(pub)
        ids[dep] = {
            "key_id": spki[:16],
            "spki_sha256": spki,
            "pem": public_key_to_pem(pub),
        }
    return ids


def main() -> int:
    ids = _demo_keys()
    reg_dir = os.path.join(REPO, "examples", "registry")
    cap_dir = os.path.join(REPO, "examples", "capture")
    os.makedirs(reg_dir, exist_ok=True)
    os.makedirs(cap_dir, exist_ok=True)

    # 1. Public SPKI PEMs (the private halves stay inside this deterministic
    #    derivation — never written to disk, never committed).
    for dep, name in PEM_NAMES.items():
        with open(os.path.join(reg_dir, name), "wb") as fh:
            fh.write(ids[dep]["pem"])

    # 2. Registry JSON (same shape as the template skeleton).
    doc = {"version": 1, "deployments": []}
    for dep in ("origin-demo", "relay-1-demo", "relay-2-demo"):
        rec = {
            "deployment_id": dep,
            "role": "origin" if dep == "origin-demo" else "relay",
            "model": MODEL,
            "signs_every_response": True,
            "expected_hop_count": 3,
            "signing_keys": [
                {
                    "key_id": ids[dep]["key_id"],
                    "alg": "ed25519",
                    "spki_sha256": ids[dep]["spki_sha256"],
                    "valid_until": VALID_UNTIL,
                    "spki_pem_path": PEM_NAMES[dep],
                }
            ],
        }
        if dep == "relay-1-demo":
            rec["upstreams_allowed"] = ["origin-demo"]
        elif dep == "relay-2-demo":
            rec["upstreams_allowed"] = ["relay-1-demo", "origin-demo"]
        doc["deployments"].append(rec)
    with open(os.path.join(reg_dir, "registry.v07.json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    # 3. Frozen 3-hop chain (every hop bytes mode — the strongest sealing).
    req_bytes = json.dumps(REQUEST).encode("utf-8")
    resp_bytes = json.dumps(
        RESPONSE, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    relay_specs = [
        (
            fixed_key(SEEDS["relay-1-demo"]),
            ids["relay-1-demo"]["key_id"],
            "relay-1-demo",
        ),
        (
            fixed_key(SEEDS["relay-2-demo"]),
            ids["relay-2-demo"]["key_id"],
            "relay-2-demo",
        ),
    ]
    chain = build_chain(
        req_bytes,
        resp_bytes,
        origin_key=fixed_key(SEEDS["origin-demo"]),
        origin_key_id=ids["origin-demo"]["key_id"],
        origin_deployment="origin-demo",
        model=MODEL,
        relay_specs=relay_specs,
        nonce=NONCE,
        issued_at_base=ISSUED_AT_BASE,
    )
    with open(os.path.join(cap_dir, "request.bin"), "wb") as fh:
        fh.write(chain["request_body"])
    with open(os.path.join(cap_dir, "response.bin"), "wb") as fh:
        fh.write(chain["body"])
    with open(os.path.join(cap_dir, "nonce.txt"), "w", encoding="utf-8") as fh:
        fh.write(NONCE + "\n")

    outermost_issued = chain["outermost"]["issued_at"]
    meta = {
        "note": (
            "Frozen example capture. Verify with --now at (or within 300s of) "
            "the outermost issued_at — the §6 step 7b time window applies."
        ),
        "model": MODEL,
        "nonce": NONCE,
        "issued_at_base": ISSUED_AT_BASE,
        "outermost_issued_at": outermost_issued,
        "outermost_issued_at_iso": datetime.fromtimestamp(
            outermost_issued, tz=timezone.utc
        ).isoformat().replace("+00:00", "Z"),
        "request_sha256": "sha256:" + hashlib.sha256(chain["request_body"]).hexdigest(),
        "response_sha256": "sha256:" + hashlib.sha256(chain["body"]).hexdigest(),
        "hops_outermost_first": [e["deployment_id"] for e in chain["envelopes"]],
    }
    with open(os.path.join(cap_dir, "meta.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print(
        "wrote examples/registry (3 pub.pem + registry.v07.json) and "
        "examples/capture (request.bin, response.bin, nonce.txt, meta.json)"
    )
    print("demo key ids:", {d: ids[d]["key_id"] for d in SEEDS})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())