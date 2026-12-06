"""cli-verifier end-to-end tests: shipped example + attack variants.

The shipped example (examples/capture) is dogfooded: if these tests pass, a
third party cloning the repo can reproduce 🟢 + attribution offline, and the
ADR-023 client block policy is proven through the CLI surface (exit codes),
not just the library API.
"""
import hashlib
import json
import os
import time

from verifier.cli import main

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXAMPLES = os.path.join(REPO, "examples")
CAP = os.path.join(EXAMPLES, "capture")
REG = os.path.join(EXAMPLES, "registry", "registry.v07.json")

with open(os.path.join(CAP, "meta.json"), encoding="utf-8") as _fh:
    META = json.load(_fh)
NOW = str(META["outermost_issued_at"])

BASE = [
    "--request", os.path.join(CAP, "request.bin"),
    "--response", os.path.join(CAP, "response.bin"),
    "--registry", REG,
    "--nonce-file", os.path.join(CAP, "nonce.txt"),
    "--now", NOW,
]


def test_example_capture_valid_and_allowed(capsys):
    rc = main(BASE + ["--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "valid"
    assert out["severity"] == "green"
    assert out["depth"] == 3
    assert out["policy"]["block"] is False
    assert [layer["deployment_id"] for layer in out["layers"]] == [
        "relay-2-demo",
        "relay-1-demo",
        "origin-demo",
    ]


def test_example_meta_hashes_match_artifacts():
    with open(os.path.join(CAP, "request.bin"), "rb") as fh:
        assert "sha256:" + hashlib.sha256(fh.read()).hexdigest() == META["request_sha256"]
    with open(os.path.join(CAP, "response.bin"), "rb") as fh:
        assert "sha256:" + hashlib.sha256(fh.read()).hexdigest() == META["response_sha256"]


def test_strict_request_binding_honest_capture(capsys):
    """ADR-029 (wave-2/A2): the shipped capture is an honest chain — the
    origin signed request_hash over the exact bytes in request.bin — so
    strict mode changes nothing, and the CLI displays both §5.1 digests
    (client_sent / client_digest echo / request_hash). Substitution detection
    itself is pinned at unit level in signing/tests/test_verify.py."""
    rc = main(BASE + ["--strict-request-binding", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "valid"
    rb = out["request_binding"]
    assert rb["strict_mode"] is True
    assert rb["echo_matches_sent"] is True
    assert rb["envelope_request_hash"] == rb["client_sent_digest"]
    assert rb["envelope_client_digest"] == rb["client_sent_digest"]


def test_tampered_response_blocked(tmp_path, capsys):
    with open(os.path.join(CAP, "response.bin"), "rb") as fh:
        obj = json.loads(fh.read().decode("utf-8"))
    obj["choices"][0]["message"]["content"] = "tampered"
    resp = tmp_path / "resp.json"
    resp.write_bytes(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    argv = [
        "--request", os.path.join(CAP, "request.bin"),
        "--response", str(resp),
        "--registry", REG,
        "--nonce-file", os.path.join(CAP, "nonce.txt"),
        "--now", NOW,
        "--json",
    ]
    rc = main(argv)
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["status"] == "invalid"
    assert out["policy"]["block"] is True


def test_stripped_signature_policy_default_and_allow_unsigned(tmp_path, capsys):
    with open(os.path.join(CAP, "response.bin"), "rb") as fh:
        obj = json.loads(fh.read().decode("utf-8"))
    obj.pop("llm_signature", None)
    resp = tmp_path / "unsigned.json"
    resp.write_bytes(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    base = [
        "--request", os.path.join(CAP, "request.bin"),
        "--response", str(resp),
        "--registry", REG,
        "--nonce-file", os.path.join(CAP, "nonce.txt"),
        "--now", NOW,
    ]
    rc = main(base + ["--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["status"] == "invalid"
    assert out["code"] == "policy_violation"
    assert out["policy"]["block"] is True

    capsys.readouterr()  # drain
    rc2 = main(base + ["--allow-unsigned", "--json"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["status"] == "degraded"
    assert out2["policy"]["block"] is False


def test_wrong_nonce_blocked(capsys):
    rc = main(BASE + ["--nonce", "deadbeef", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["status"] == "invalid"
    assert out["policy"]["block"] is True


def test_missing_request_file_is_usage_error(capsys):
    rc = main(["--request", "/nonexistent/req.bin", "--response", os.path.join(CAP, "response.bin"),
               "--registry", REG, "--json"])
    assert rc == 2
    assert "error" in capsys.readouterr().err


def test_adr023_signed_different_content_blocks(tmp_path, capsys):
    """ADR-023 #2 through the CLI (same-mode per ADR-027): a jcs origin and a
    jcs relay — the relay alters content and re-signs honestly (child_hash of
    the original) — yields a cryptographically VALID chain, but the client
    policy must BLOCK (exit 1), with the status left undowngraded
    (ADR-023 #1). A mixed bytes/jcs boundary is unattributable instead —
    see test_mixed_mode_boundary_no_block_cli."""
    from chain_builder import build_origin_envelope, build_relay_envelope, fixed_key
    from envelope import canonical_envelope_bytes
    from hashing import sha256_hex
    from sealing import response_hash, set_top_level_member
    from signing import public_key_of, public_key_to_pem, spki_sha256_hex

    k0, k1 = fixed_key(0xA1), fixed_key(0xB2)
    pub0, pub1 = public_key_of(k0), public_key_of(k1)
    spki0, spki1 = spki_sha256_hex(pub0), spki_sha256_hex(pub1)
    (tmp_path / "origin.pub.pem").write_bytes(public_key_to_pem(pub0))
    (tmp_path / "relay.pub.pem").write_bytes(public_key_to_pem(pub1))
    reg_doc = {
        "version": 1,
        "deployments": [
            {
                "deployment_id": "origin-demo",
                "role": "origin",
                "model": "Qwen3-0.6B",
                "signs_every_response": True,
                "signing_keys": [
                    {
                        "key_id": spki0[:16],
                        "alg": "ed25519",
                        "spki_sha256": spki0,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "spki_pem_path": "origin.pub.pem",
                    }
                ],
            },
            {
                "deployment_id": "relay-1-demo",
                "role": "relay",
                "model": "Qwen3-0.6B",
                "signs_every_response": True,
                "signing_keys": [
                    {
                        "key_id": spki1[:16],
                        "alg": "ed25519",
                        "spki_sha256": spki1,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "spki_pem_path": "relay.pub.pem",
                    }
                ],
            },
        ],
    }
    reg_path = tmp_path / "registry.json"
    reg_path.write_text(json.dumps(reg_doc), encoding="utf-8")

    def body(content: str) -> bytes:
        return json.dumps(
            {
                "id": "chatcmpl-x",
                "object": "chat.completion",
                "model": "Qwen3-0.6B",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
            },
            separators=(",", ":"),
        ).encode("utf-8")

    req = b'{"model":"Qwen3-0.6B","messages":[{"role":"user","content":"hi"}]}'
    orig = body("pong")
    tampered = body("evil content injected by the relay")
    cd = sha256_hex(req)  # sha256_hex already returns "sha256:<64 hex>" (§5 wire format)
    nonce = "c0ffee000000000000000000000000ff"
    t0 = int(time.time())

    origin_env = build_origin_envelope(
        private_key=k0, key_id=spki0[:16], deployment_id="origin-demo",
        model="Qwen3-0.6B", client_digest=cd, request_hash=cd, nonce=nonce,
        response_body=orig, issued_at=t0, hash_mode="jcs",
    )
    relay_env = build_relay_envelope(
        private_key=k1, key_id=spki1[:16], deployment_id="relay-1-demo",
        model="Qwen3-0.6B", requested_model="Qwen3-0.6B",
        client_digest=cd, request_hash=cd, nonce=nonce,
        upstream_envelope=origin_env,
        received_hash=response_hash(orig, hash_mode="jcs"),
        received_body=orig,
        issued_at=t0 + 1, hash_mode="jcs",
        emitted_response_hash=response_hash(tampered, hash_mode="jcs"),
    )
    final = set_top_level_member(tampered, "llm_signature", canonical_envelope_bytes(relay_env))

    req_path = tmp_path / "req.bin"
    req_path.write_bytes(req)
    resp_path = tmp_path / "resp.json"
    resp_path.write_bytes(final)
    nonce_path = tmp_path / "nonce.txt"
    nonce_path.write_text(nonce, encoding="utf-8")

    rc = main([
        "--request", str(req_path),
        "--response", str(resp_path),
        "--registry", str(reg_path),
        "--nonce-file", str(nonce_path),
        "--json",
    ])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["status"] == "valid"  # ADR-023 #1: status is not downgraded
    assert out["policy"]["block"] is True  # ADR-023 #2: the client blocks
    assert out["policy"]["hop"] == 0
    assert out["attribution"]["signed_different_content"] is True
    assert out["attribution"]["signature_verified"] is True  # D10: green chain


def test_mixed_mode_boundary_tamper_blocks_cli(tmp_path, capsys):
    """ADR-027 through the CLI: bytes origin + jcs relay → the mode boundary
    is unattributable, NO block (exit 0); attribution marked
    signature_verified (D10). The honest declared limitation: content
    tampering at a mixed-mode boundary is not client-blockable in this
    version — structural checks still apply."""
    from chain_builder import build_origin_envelope, build_relay_envelope, fixed_key
    from envelope import canonical_envelope_bytes
    from hashing import sha256_hex
    from sealing import response_hash, set_top_level_member
    from signing import public_key_of, public_key_to_pem, spki_sha256_hex

    k0, k1 = fixed_key(0xA1), fixed_key(0xB2)
    pub0, pub1 = public_key_of(k0), public_key_of(k1)
    spki0, spki1 = spki_sha256_hex(pub0), spki_sha256_hex(pub1)
    (tmp_path / "origin.pub.pem").write_bytes(public_key_to_pem(pub0))
    (tmp_path / "relay.pub.pem").write_bytes(public_key_to_pem(pub1))
    reg_doc = {
        "version": 1,
        "deployments": [
            {
                "deployment_id": "origin-demo",
                "role": "origin",
                "model": "Qwen3-0.6B",
                "signs_every_response": True,
                "signing_keys": [
                    {
                        "key_id": spki0[:16],
                        "alg": "ed25519",
                        "spki_sha256": spki0,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "spki_pem_path": "origin.pub.pem",
                    }
                ],
            },
            {
                "deployment_id": "relay-1-demo",
                "role": "relay",
                "model": "Qwen3-0.6B",
                "signs_every_response": True,
                "signing_keys": [
                    {
                        "key_id": spki1[:16],
                        "alg": "ed25519",
                        "spki_sha256": spki1,
                        "valid_until": "2030-01-01T00:00:00Z",
                        "spki_pem_path": "relay.pub.pem",
                    }
                ],
            },
        ],
    }
    reg_path = tmp_path / "registry.json"
    reg_path.write_text(json.dumps(reg_doc), encoding="utf-8")

    def body(content: str) -> bytes:
        return json.dumps(
            {
                "id": "chatcmpl-x",
                "object": "chat.completion",
                "model": "Qwen3-0.6B",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop",
                    }
                ],
            },
            separators=(",", ":"),
        ).encode("utf-8")

    req = b'{"model":"Qwen3-0.6B","messages":[{"role":"user","content":"hi"}]}'
    orig = body("pong")
    tampered = body("evil content injected by the relay")
    cd = sha256_hex(req)
    nonce = "c0ffee000000000000000000000000ff"
    t0 = int(time.time())

    origin_env = build_origin_envelope(
        private_key=k0, key_id=spki0[:16], deployment_id="origin-demo",
        model="Qwen3-0.6B", client_digest=cd, request_hash=cd, nonce=nonce,
        response_body=orig, issued_at=t0, hash_mode="bytes",
    )
    relay_env = build_relay_envelope(
        private_key=k1, key_id=spki1[:16], deployment_id="relay-1-demo",
        model="Qwen3-0.6B", requested_model="Qwen3-0.6B",
        client_digest=cd, request_hash=cd, nonce=nonce,
        upstream_envelope=origin_env,
        received_hash=response_hash(orig, hash_mode="bytes"),
        received_body=orig,
        issued_at=t0 + 1, hash_mode="jcs",
        emitted_response_hash=response_hash(tampered, hash_mode="jcs"),
    )
    final = set_top_level_member(tampered, "llm_signature", canonical_envelope_bytes(relay_env))

    req_path = tmp_path / "req.bin"
    req_path.write_bytes(req)
    resp_path = tmp_path / "resp.json"
    resp_path.write_bytes(final)
    nonce_path = tmp_path / "nonce.txt"
    nonce_path.write_text(nonce, encoding="utf-8")

    rc = main([
        "--request", str(req_path),
        "--response", str(resp_path),
        "--registry", str(reg_path),
        "--nonce-file", str(nonce_path),
        "--json",
    ])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1  # ADR-031: boundary content divergence is now blocked
    assert out["status"] == "valid"  # ADR-023 #1: status is not downgraded
    assert out["policy"]["block"] is True
    att = out["attribution"]
    assert att["verdict"] == "relay"
    assert att["boundary"] == 0
    assert att["signed_different_content"] is True
    assert att["signature_verified"] is True  # D10: green chain → authenticated


# --- Weights anchor (--weights-dir) --------------------------------------

ANCHOR_SHARD = b"anchor-shard"


def _weights_dir_with_one_shard(tmp_path):
    wdir = tmp_path / "weights"
    wdir.mkdir()
    (wdir / "model.safetensors").write_bytes(ANCHOR_SHARD)
    entry = ("model.safetensors", hashlib.sha256(ANCHOR_SHARD).hexdigest(), len(ANCHOR_SHARD))
    return str(wdir), entry


def _example_registry_with_weights(tmp_path, declared):
    """Copy the example registry (PEMs alongside) and pin a weights block on
    origin-demo (``declared=None`` leaves it absent). Returns the registry path."""
    import shutil

    src_dir = os.path.join(EXAMPLES, "registry")
    dst_dir = tmp_path / "registry"
    dst_dir.mkdir()
    for name in os.listdir(src_dir):
        shutil.copy(os.path.join(src_dir, name), dst_dir / name)
    reg_path = dst_dir / "registry.v07.json"
    doc = json.loads(reg_path.read_text(encoding="utf-8"))
    for dep in doc["deployments"]:
        if dep["deployment_id"] == "origin-demo":
            if declared is not None:
                dep["weights"] = {
                    "source": "local",
                    "repo": None,
                    "revision": None,
                    "manifest_sha256": declared,
                    "file_count": 1,
                    "total_bytes": len(ANCHOR_SHARD),
                }
    reg_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(reg_path)


def _argv_with(registry_path: str, extra=()):
    return [
        "--request", os.path.join(CAP, "request.bin"),
        "--response", os.path.join(CAP, "response.bin"),
        "--registry", registry_path,
        "--nonce-file", os.path.join(CAP, "nonce.txt"),
        "--now", NOW,
        "--json",
        *extra,
    ]


def test_weights_anchor_mismatch_blocks_but_status_valid(tmp_path, capsys):
    from registry import manifest_sha256

    wdir, _entry = _weights_dir_with_one_shard(tmp_path)
    reg = _example_registry_with_weights(tmp_path, declared="0" * 64)
    rc = main(_argv_with(reg, ["--weights-dir", wdir]))
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["status"] == "valid"  # ADR-023 #1 pattern: status untouched
    assert out["policy"]["block"] is True
    assert "weights manifest mismatch" in out["policy"]["reason"]
    assert out["weights"]["checked"] is True
    assert out["weights"]["match"] is False
    assert out["weights"]["origin_deployment"] == "origin-demo"
    assert out["weights"]["computed"] == manifest_sha256(
        [("model.safetensors", hashlib.sha256(ANCHOR_SHARD).hexdigest(), len(ANCHOR_SHARD))]
    )


def test_weights_anchor_match_allows(tmp_path, capsys):
    from registry import manifest_sha256

    wdir, entry = _weights_dir_with_one_shard(tmp_path)
    reg = _example_registry_with_weights(tmp_path, declared=manifest_sha256([entry]))
    rc = main(_argv_with(reg, ["--weights-dir", wdir]))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "valid"
    assert out["weights"]["checked"] is True
    assert out["weights"]["match"] is True
    assert out["policy"]["block"] is False


def test_weights_flag_skipped_without_registry_declaration(capsys, tmp_path):
    wdir, _entry = _weights_dir_with_one_shard(tmp_path)
    rc = main(BASE + ["--weights-dir", wdir, "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["weights"]["checked"] is False
    assert "no weights.manifest_sha256" in out["weights"]["reason"]


def test_stdin_json_mode_valid_and_tampered(monkeypatch, capsys):
    """--stdin-json verifies in-memory base64 payloads without writing temp files."""
    import base64
    import io

    with open(os.path.join(CAP, "request.bin"), "rb") as fh:
        req_bytes = fh.read()
    with open(os.path.join(CAP, "response.bin"), "rb") as fh:
        resp_bytes = fh.read()
    with open(os.path.join(CAP, "nonce.txt"), "r", encoding="utf-8") as fh:
        nonce = fh.read().strip()

    payload = json.dumps({
        "request_b64": base64.b64encode(req_bytes).decode("ascii"),
        "response_b64": base64.b64encode(resp_bytes).decode("ascii"),
        "nonce": nonce,
    }).encode("utf-8")

    class _FakeStdin:
        def __init__(self, data: bytes):
            self.buffer = io.BytesIO(data)

    monkeypatch.setattr("sys.stdin", _FakeStdin(payload))
    rc = main(["--registry", REG, "--now", NOW, "--stdin-json", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["status"] == "valid"
    assert out["severity"] == "green"
    assert out["policy"]["block"] is False

    # Tamper response body -> blocked (rc=1)
    tampered_obj = json.loads(resp_bytes.decode("utf-8"))
    tampered_obj["choices"][0]["message"]["content"] = "tampered"
    tampered_bytes = json.dumps(
        tampered_obj, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    payload_bad = json.dumps({
        "request_b64": base64.b64encode(req_bytes).decode("ascii"),
        "response_b64": base64.b64encode(tampered_bytes).decode("ascii"),
        "nonce": nonce,
    }).encode("utf-8")
    monkeypatch.setattr("sys.stdin", _FakeStdin(payload_bad))
    rc_bad = main(["--registry", REG, "--now", NOW, "--stdin-json", "--json"])
    out_bad = json.loads(capsys.readouterr().out)
    assert rc_bad == 1
    assert out_bad["status"] == "invalid"
    assert out_bad["policy"]["block"] is True