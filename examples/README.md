# examples/ — public verifiable example & templates

This directory is the third-party-verifiability anchor for the repository:
everything here reproduces offline, with no engine, gateway, or network.

## 0. Working example (start here)

`examples/capture/` holds a **frozen 3-hop signed chain**
(`origin-demo → relay-1-demo → relay-2-demo`, every hop `bytes` mode — the
strongest sealing) and `examples/registry/` the trust registry that verifies
it. The demo keys derive from **published fixed seeds**
(`tools/make_example_capture.py` → `chain_builder.fixed_key`: a 32-byte seed
of one repeated byte). They are demo material, never production secrets, and
the artifacts are byte-reproducible:

```sh
python tools/make_example_capture.py   # regenerates everything deterministically
```

Verify it with the cli-verifier. The frozen capture must be verified at its
capture instant (the §6 step 7b time window is ±300 s), so pass `--now` from
`examples/capture/meta.json`:

```sh
NOW=$(python3 -c 'import json;print(json.load(open(
    "examples/capture/meta.json"))["outermost_issued_at"])')
python verifier/cli.py \
    --request  examples/capture/request.bin \
    --response examples/capture/response.bin \
    --registry examples/registry/registry.v07.json \
    --nonce-file examples/capture/nonce.txt \
    --now "$NOW"
```

Expected: chain **valid (🟢)**, depth 3, `[DECISION] ALLOW`, exit code 0.
Tamper with any content field of `response.bin` (re-save compactly) and re-run
→ `invalid`, exit code 1. Full flag/exit-code reference: `verifier/README.md`.

## 1. Generate ED25519 keys (one identity per origin/relay)

```sh
python - <<'EOF'
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

k = ed25519.Ed25519PrivateKey.generate()
with open("origin_ed25519.pem", "wb") as f:
    f.write(k.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()))
with open("origin_ed25519.pub.pem", "wb") as f:
    f.write(k.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo))
EOF
chmod 600 origin_ed25519.pem
```

## 2. Fill `registry/registry.v07.json`

For each signing key:

- `spki_sha256` = `sha256(SPKI-DER-bytes).hexdigest()`
  (the DER inside the `SubjectPublicKeyInfo` PEM);
- `key_id` = first 16 hex chars of `spki_sha256`;
- `spki_pem_path` = path of the public PEM relative to the registry file;
- relays list their permitted `upstreams_allowed` deployment ids.

## 3. Relay identity file

`configs/relay2-resign.json.example`: set `key_path`, `key_id`,
`deployment_id`, `registry_path`, `require_upstream_signature_models`.
Omit `signing_dir` to use the repo-local `signing/` (or set
`TRUSTED_LLM_SIGNING_DIR` / `RELAY_SIGNING_DIR`).

## 4. Note on production registries

Production registries and private signing keys remain deployment-side state
outside this repository. The registry in this directory is a public,
self-contained example using deterministic demo keys only — do not reuse
them outside testing and verification.