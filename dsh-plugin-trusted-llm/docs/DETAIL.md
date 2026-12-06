# Trusted LLM signature verification

`@local/trusted-llm-verify` registers a custom DSH LLM provider adapter
(`trusted-openai` by default) that talks OpenAI `/v1/chat/completions`
**non-streaming** (`stream: false`) directly against a configured baseURL — a
signed relay or origin from the trusted-llm-service ED25519 multi-hop signature
protocol — and verifies **every response offline** before any of it reaches the
model.

## What it does

1. **Adapter** — serializes the harness request into an OpenAI chat.completions
   body (text-only in v1), POSTs it with `x-llm-nonce` and
   `x-llm-request-digest: sha256:<hex>` headers, and buffers the full response
   (no streaming).
2. **Python verification bridge** — the exact request bytes and response bytes
   that travelled the wire are streamed in memory via base64-encoded JSON on
   stdin (`<verifierRepoDir>/verifier/cli.py --stdin-json --json`) — avoiding
   plaintext prompt or response temp files on disk. The verifier checks the
   ED25519 signature chain against the trust registry and applies the client
   block policy. Exit code 1 (invalid/blocked chain) is a valid *red verdict*,
   not a bridge error; exit 2 without a JSON verdict is a bridge error.
3. **Policy enforcement** —
   - **red / `policy.block === true`** → the plugin throws an `LlmError`
     (`SIGNATURE_POLICY_BLOCK`). The response never reaches the model, so no
     tool call can ever fire on a forged or tampered response.
   - **yellow** → `policy.onYellow` picks the behavior: `warn` (default) logs a
     one-line verdict summary and delivers the response; `block` throws like
     red.
   - **green** → deliver.

The signature source is the `x-llm-signature` response header when present (an
envelope JSON passed to the verifier via `--envelope`); otherwise the verifier
reads the `llm_signature` member embedded in the response body by default.

## Configuration

Fill the `trusted-llm-verify` row config in `cordis.patch.yml` (or your profile
overlay). The plugin stays **idle** — warning once, registering nothing — until
the required fields are present.

| Field | Required | Default | Meaning |
|---|---|---|---|
| `baseURL` | yes | — | Base URL of the signed relay/origin. Trailing slashes are stripped; `/v1/chat/completions` is appended. |
| `registryPath` | yes | — | Trust registry JSON (`examples/registry/registry.v07.json` shape); `spki_pem_path` entries resolve relative to it. |
| `verifierRepoDir` | yes | — | Path to a trusted-llm-service checkout containing `verifier/` and `signing/`. |
| `verifierPython` | no | `python3` | Interpreter executable. Must have the `cryptography` package. |
| `providerName` | no | `trusted-openai` | Provider route name registered with the LLM runtime. |
| `models` | no | `[]` | Model ids advertised by the adapter. |
| `apiKeyEnv` | no | — | **Name** of an env var holding the bearer key (never the key itself). Read at call time. |
| `policy.onYellow` | no | `warn` | `warn` or `block` — what a yellow verdict does. |
| `policy.allowUnsigned` | no | `false` | §16: treat a missing signature as degraded instead of a policy violation. |
| `endpointDeployment` | no | — | Deployment id of the contacted endpoint; enforces registry-authoritative `signs_every_response`. |
| `expectedMinDepth` | no | — | Caller-declared minimum chain depth (can only raise, never weaken, registry policy). |
| `maxDepth` | no | `8` | Maximum chain depth the verifier walks. |

## Requirements

- A Python interpreter **with the `cryptography` package** installed
  (`verifierPython` config; any Python ≥ 3.10 interpreter with `cryptography`
  installed works — see the repo's requirements.txt).
- A trusted-llm-service checkout path (`verifierRepoDir`) containing
  `verifier/cli.py` and the `signing/` protocol package.
- A registry file whose keys cover the chain your relay/origin signs with.
- **Zero package dependencies.** The adapter is duck-typed against the DSH
  host's LLM adapter contract, and verification failures are raised as errors
  carrying the host's cross-package error contract (own-data `code` +
  `failure` snapshot), so the bundle never imports any DSH package and can be
  installed from any workspace directory.

## v1 limitations

- **Non-streaming only.** `stream: false` always; responses are buffered,
  verified, then translated. Streaming would defeat byte-exact verification
  (the signature covers the complete response body).
- **`baseURL` must point DIRECTLY at the signed relay/origin.** litellm drops
  upstream response headers, so an `x-llm-signature` header would not survive a
  litellm hop (see repo ADR-026). Body-embedded `llm_signature` survives, but
  header-mode envelopes do not.
- **Text-only content blocks.** Images, files, and reasoning blocks in
  requests fail with `UNSUPPORTED_CONTENT` (fail-visible, never silently
  degrade).
- **Idle until configured.** Missing required fields warn once and register no
  adapter; the plugin never throws at activation.
- **Code changes need a restart.** Config and code are read at fiber
  activation; editing the bundle requires restarting DSH.

## Green / yellow / red mapping

| Verdict | `policy.block` | `onYellow` | Behavior |
|---|---|---|---|
| green | false | — | Response delivered. |
| yellow | false | `warn` | One-line warning logged; response delivered. |
| yellow | false | `block` | `LlmError` thrown; response rejected. |
| red | true | — | `LlmError` (`SIGNATURE_POLICY_BLOCK`) thrown; response rejected, no tool call can fire. |