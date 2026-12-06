# verifier/ — cli-verifier (offline chain verification CLI)

The reference **client** implementation of the protocol: a standalone CLI that
verifies a captured request/response exchange against a trust registry,
entirely offline — no engine, no gateway, no network. Third parties and IETF
reviewers can run it against the frozen example in `examples/capture/` and
reproduce the verdicts bit-for-bit (`tools/make_example_capture.py` regenerates
the artifacts deterministically).

## ADR-023 client policy — built in, day one

Every verdict is passed through `verify.client_block_policy` before it is
reported (ADR-023 #2):

- invalid chain (red) → **BLOCK** (exit 1);
- chain cryptographically valid, but attribution evidence shows a boundary hop
  signed different content than it received (`child_hash != response_hash`) →
  **BLOCK** (exit 1). The verify-layer status stays *valid* per ADR-023 #1 —
  the block is a client-layer decision, never a verify-layer downgrade;
- otherwise → **ALLOW** (exit 0; severity/warnings remain a UI concern).

## Usage

Run from the repository root (any cwd works for `python verifier/cli.py`;
`python -m verifier` requires the repo root on `PYTHONPATH`):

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

The frozen capture must be verified at its capture instant: the §6 step 7b
time window is `issued_at ∈ [now−300s, now+300s]`, so pass `--now` with the
value recorded in `examples/capture/meta.json`.

### Flags

| Flag | Meaning |
|---|---|
| `--request FILE` | the client's request body bytes (binds `client_digest`/`request_hash`) |
| `--response FILE` | the response body bytes as received |
| `--registry FILE` | trust registry JSON; `spki_pem_path` entries resolve relative to it; every key is SPKI-pin-checked (§8/G24) |
| `--envelope FILE` | optional envelope JSON; overrides the body's `llm_signature` (for header-mode captures, e.g. a direct origin response where the signature rides in `X-LLM-Signature`) |
| `--nonce STR` / `--nonce-file FILE` | the client nonce; when given, `E0.nonce` must equal it. Omitting it skips only the nonce binding (with a warning); `request_hash` binding still applies |
| `--now TS` | verification instant: epoch seconds or ISO8601 (`Z` accepted); default current UTC |
| `--expected-min-depth N` | §16 caller-declared minimum chain depth; combined (max) with registry `expected_hop_count` — can only raise, never weaken, registry policy |
| `--max-depth N` | maximum chain depth (default 8; deeper → `depth_exceeded`) |
| `--allow-unsigned` | §16: a missing signature degrades (🟡) instead of being a policy violation |
| `--encoding ENC` | `Content-Encoding` of the response body (`gzip`/`deflate`; default none) |
| `--strict-request-binding` | Reject with `request_mismatch` if origin `request_hash != sha256(request_body)` (forbids legitimate request rewrites) |
| `--stdin-json` | Read JSON `{request_b64, response_b64, envelope_json?, nonce?}` from stdin instead of `--request`/`--response` files |
| `--weights-dir DIR` | Weights anchor: recompute the safetensors manifest under DIR and compare against the origin deployment's registry `weights.manifest_sha256`; mismatch → `[DECISION] BLOCK` (verify status untouched — ADR-023 #1 pattern); no declaration → skipped with a note |
| `--json` | machine-readable verdict on stdout (status/severity/code/depth/layers/attribution/policy) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | allowed — chain valid, or degraded without a policy block |
| 1 | blocked — invalid chain, or ADR-023 client policy block |
| 2 | error — usage/IO/trust-store problem (bad paths, SPKI pin mismatch, …) |

## Input format

- **request.bin** — the exact request body bytes the client sent (any JSON;
  the hash is taken over the raw bytes).
- **response.bin** — the exact response body bytes as received (top-level
  `llm_signature` carries the outermost envelope; header-mode captures use
  `--envelope`).
- **registry** — `registry.v07.json` shape: `deployments[]` with
  `deployment_id`/`role`/`model`/`signs_every_response`/`expected_hop_count`/
  `upstreams_allowed`/`signing_keys[]` (`key_id` = first 16 hex of
  `spki_sha256`, `spki_pem_path` relative to the registry file). See
  `examples/registry/`.

## Verifying an attack walkthrough

```sh
# 1. tamper with the content, re-save, re-run → invalid, exit 1
# 2. strip llm_signature from the body → policy_violation (default) / degraded (--allow-unsigned)
# 3. wrong --nonce → invalid, exit 1
# 4. a relay that re-signed tampered content honestly (child_hash of the
#    original) → status valid, but [DECISION] BLOCK per ADR-023 #2
# 5. --weights-dir pointing at a directory whose recomputed manifest differs
#    from the registry anchor → [DECISION] BLOCK (status untouched)
```

Steps 1–4 are covered by `verifier/tests/test_cli.py` (which dogfoods the
shipped example).