# Architecture Decision Records (ADR)

> This log records protocol and engineering design decisions for `trusted-llm-service` (wire protocol v0.7) and the accompanying IETF individual draft (`draft-liu-trusted-llm-signatures-00`).
> See [`docs/decisions.zh.md`](decisions.zh.md) for the synchronized Chinese mirror.

---

## ADR-001 Separation of Signing and Transport Encryption

**Context**: LLM traffic commonly passes through reverse proxies and aggregation gateways that terminate TLS and re-emit HTTP responses.

**Decision**: Response signing is independent of transport encryption. Signatures cover only the response content and attribution metadata (plus request digests and nonce), not HTTP transport headers or connection state. A transparent proxy adding headers does not break verification, while transport confidentiality relies on TLS.

**Consequences**:
- Transparent proxies and API gateways remain supported without disabling TLS termination.
- Reading prompts by an authorized relay is explicitly outside the signature's protection boundary; transport confidentiality MUST be enforced by TLS.

---

## ADR-002 Whole-Body `response_hash` Covering Content Fields

> **Superseded in part by ADR-010 and ADR-020**: Early drafts excluded `model`/`id`/`created`/`system_fingerprint` from `response_hash`. Since v0.4/v0.7, `response_hash` covers the **entire response body** (with only top-level `llm_signature` stripped) under dual `hash_mode` (`bytes` | `jcs`).

**Context**: Rewriting `body.model` at an alias-mapping proxy would break whole-body signatures if the proxy mutated body fields in place.

**Decision**: Prohibit body mutations by proxies (ADR-010) and keep `requested_model` inside the signed relay envelope rather than altering `body.model`.

---

## ADR-003 Request Binding: `client_digest` Echo + Origin-Computed `request_hash` (Revised by ADR-017 & ADR-029)

**Context**: Echoing only a client-provided `X-LLM-Request-Digest` fails to prevent request substitution if a malicious gateway forwards request A upstream while echoing `sha256(B)` to the client. Conversely, requiring byte equality between the client's request and what the engine received breaks legitimate gateway rewrites (`drop_params`, parameter clamping, alias mapping).

**Decision**:
1. The client sends `X-LLM-Nonce` (≥128-bit CSPRNG hex) and `X-LLM-Request-Digest` (`sha256` of sent request bytes).
2. The origin echoes `client_digest` (client-side intent check) **and** computes `request_hash = sha256(received_request_bytes)` over the bytes it actually processed.
3. Relays forward `X-LLM-Nonce` and `X-LLM-Request-Digest` and pass `client_digest`/`request_hash`/`nonce` unchanged across layers.
4. Opt-in strict mode (`strict_request_binding=True` / `--strict-request-binding`, ADR-029) requires `request_hash == sha256(client_request_bytes)` and rejects mismatches as `request_mismatch`; default mode leaves strict equality off so legitimate gateway request rewrites remain valid.

---

## ADR-004 Re-Sign Mode and Multi-Layer Envelope Chaining

**Context**: Multi-hop LLM deployments involve gateways that re-serialize payloads and add routing metadata.

**Decision**: Adopt **re-sign mode** with nested envelopes up to depth 8:
- Each relay verifies the entire upstream chain first, wraps the upstream outermost envelope verbatim as a canonical JSON string in `parent`, and replaces top-level `llm_signature` with its own `role=relay` envelope.
- Pure passthrough proxies that do not modify the body may forward untouched.

**Consequences**:
- A relay cannot forge or alter upstream signatures because `parent` freezes the inner canonical envelope.
- The client sees the complete chain from outermost relay (`E0`) down to origin (`Ek`).

---

## ADR-005 Verifiable Fallback Semantics and `upstreams_allowed` Whitelist

**Context**: Routing gateways may fall back to secondary model deployments on load or failure, which should be transparent and policy-checked rather than silent.

**Decision**:
1. Fallback is permitted when the actual origin deployment and its signed chain are verifiable.
2. When a relay record in the trust registry declares `upstreams_allowed`, any fallback (detected either via `envelope.requested_model != envelope.model` or via client-anchored `client_requested_model != envelope.model`, ADR-030) MUST target an upstream `deployment_id` in `upstreams_allowed`; violations reject with `policy_violation`.

---

## ADR-006 Out-of-Band SPKI Pinning and Key-Deployment Binding

**Context**: Relying solely on generic CA validation without deployment binding allows any holder of a valid certificate from an accepted CA to impersonate another origin deployment.

**Decision**:
1. Every registry deployment record binds `deployment_id` -> `signing_keys[]` (`key_id`, `alg`, `spki_sha256`, `valid_until`) and `role`.
2. Verifiers look up `key_id` strictly within the declared `deployment_id` record (never globally), check `role` and `alg` consistency, check `valid_until` against the effective verification instant, and pin keys via `spki_sha256` out-of-band (no TOFU / no online key fetching).
3. For internal deployments without public DNS, out-of-band SPKI pinning or a private CA applies independently of the wire protocol.

---

## ADR-007 Minimal Engine Integration and Client Plugin Architecture

**Context**: Integrating response signing into inference engines and agent clients should avoid invasive core forks.

**Decision**:
- Engine integration follows a minimal patch/hook pattern (`--enable-response-signing`, `--signing-key`, `--signing-body-envelope`) keeping pure cryptography and envelope assembly in the standalone `signing/` library.
- Client verification runs via a standalone CLI (`verifier/cli.py`) and an application adapter plugin (`dsh-plugin-trusted-llm/`) using in-memory `--stdin-json` transport.

---

## ADR-008 Envelope Location Rules by Role

> **Updated by ADR-020**: Header-only delivery (`X-LLM-Signature`) applies to direct origin-to-client connections. Because re-serializing proxies commonly drop upstream response headers, relayed origins write the envelope into the top-level JSON body member `llm_signature`.

**Decision**:
1. Direct-connection origin: `X-LLM-Signature` response header (base64url without padding of canonical UTF-8 envelope JSON), body untouched.
2. Relayed origin: top-level body member `llm_signature` (`role=origin`, `parent`/`child_hash`/`child_content_hash` forbidden).
3. Re-signer relay: replaces the single top-level body `llm_signature` with its own envelope (moving the upstream envelope into `parent`).

---

## ADR-009 Layer-by-Layer Chain Display Contract

**Decision**: Clients MUST expose per-layer verification details (index, role, `key_id`, `deployment_id`, `model`, `requested_model`, per-check status, raw envelope, origin credibility, and attribution conclusion) rather than hiding hops behind a single aggregate pass/fail badge. Plugins may hide relay rows in compact UI views, but MUST still compute and retain full attribution evidence.

---

## ADR-010 No Content Editing by Relays; Only Appending Metadata via Envelopes

> **Refined by ADR-020 & ADR-023**: Serialization differences are handled via `hash_mode: jcs`; content modifications remain prohibited.

**Decision**: Gateways may endorse responses by wrapping signatures and adding relay-level metadata (`requested_model`) inside their own envelope, and MUST NOT alter upstream response content fields (`id`, `object`, `created`, `model`, `choices`, `usage`).

---

## ADR-011 Attribution as Evidence, Not Verdict

> **Refined by ADR-015, ADR-023, ADR-027, and ADR-031**.

**Decision**: Multi-hop signatures exist to provide tamper-attribution evidence (origin vs specific relay). Cryptographic verification alone proves who signed which digest; binding legal or operational verdicts requires external audit logs / transparency anchoring.

---

## ADR-012 Component Integration Discipline

**Decision**: Protocol integrations escalate from least intrusive to most intrusive: configuration -> plugin -> minimal patch -> fork. Every integration path is gated by offline unit tests, shared protocol vectors, and the attack matrix.

---

## ADR-013 Registry Key-Deployment Binding

**Decision**: Every layer's `(deployment_id, key_id, role, alg)` is verified against the out-of-band registry record, with `unknown_key_i` treated unconditionally as a hard rejection (red), closing impersonation by unrelated keys.

---

## ADR-014 Byte-Level Stripping for `bytes` Mode `response_hash`

**Decision**: In `bytes` mode, `response_hash` is computed as SHA-256 over raw UTF-8 bytes after deterministic content-coding removal (`gzip`/`deflate`, subject to bounded decompression caps) and byte-level stripping of the single top-level `llm_signature` member plus at most one adjacent comma. Deserialize-then-re-serialize is forbidden in `bytes` mode, and top-level duplicate keys are rejected fail-closed (`invalid_envelope`).

---

## ADR-015 Mandatory `child_hash` and Unattributable Degradation

**Decision**:
1. Every relay envelope MUST sign `child_hash` equal to the upstream envelope's `response_hash` (`chain_hash_mismatch` if mismatched, `child_hash_missing` if absent).
2. When envelope evidence alone cannot distinguish between adjacent hops (e.g., seal-failed body tampering or coordinated misrepresentation), attribution reports `"unattributable"` rather than fabricating a responsibility interval.

---

## ADR-016 Signing Policy Declaration and Strip Detection

**Decision**:
1. Registry records may declare `signs_every_response: true` and `expected_hop_count: N`.
2. Missing signatures on endpoints declaring `signs_every_response: true` fail closed as `policy_violation` (and cannot be downgraded by caller leniency flags when the registry declaration is known).
3. Chains shorter than the maximum declared `expected_hop_count` across chain layers (combined by `max` with caller `expected_min_depth`) fail with `chain_truncated`.
4. Envelopes carrying optional `hop_count` are verified so `hop_count == len(chain) - layer_index`.

---

## ADR-017 Origin-Computed `request_hash`

**Decision**: The origin MUST compute `request_hash = sha256(received_request_bytes)` and include it in the signed origin envelope; relays propagate it unchanged, and clients verify cross-layer consistency (plus exact equality with sent request bytes when strict mode is enabled).

---

## ADR-018 Core Protocol Security Invariants

**Decision**:
1. Algorithm selection is determined strictly by `v` and `alg` (no signature-byte sniffing; unknown `v` or `alg` rejects with `unsupported`).
2. Envelope schema is a closed whitelist (`unknown_field` rejects).
3. `nonce` is session/request-bound (32 lowercase hex, ≥128 bits CSPRNG entropy), identical across all layers, with replay cache scoped to `(key_id, nonce)` retained across the freshness window.
4. Unknown `v` fails closed with no version downgrade fallback.

---

## ADR-019 Reference Topology and Single-Implementation Verifier Entry Points

**Decision**:
- The repository ships a self-contained 3-hop offline demonstration (`origin-demo -> relay-1-demo -> relay-2-demo` using deterministic demo seeds) and two independent relay implementations (`relay/litellm/` proxy plugin and `relay/standalone/` FastAPI server).
- The Python CLI (`verifier/cli.py`) is the single authoritative verifier implementation; the client adapter plugin (`dsh-plugin-trusted-llm/`) invokes this CLI as a subprocess via `--stdin-json` rather than maintaining a separate independent verifier implementation.

---

## ADR-020 Empirical Gateway Behavior and Dual `hash_mode` (`bytes` | `jcs`)

**Context**: Testing against LiteLLM 1.112.2 demonstrated two gateway behaviors: (1) upstream HTTP response headers (`X-LLM-Signature`) are dropped; (2) JSON bodies are deserialized and deterministically re-serialized (reordering keys, injecting `choices[].provider_specific_fields = {}`, and relocating engine-specific fields). Byte-exact seals therefore cannot traverse re-serializing gateways.

**Decision**:
1. Support dual `hash_mode` per layer (`bytes` default/omitted on wire; `jcs` via RFC 8785 canonical JSON).
2. Relayed origins embed `llm_signature` in the top-level JSON body.
3. Clients recompute only the outermost layer's `response_hash` (inner bytes may no longer exist after re-serialization), relying on per-hop upstream verification plus signed `child_hash` and `child_content_hash` anchors.
4. Honest degradation: `jcs` anchors content equivalence rather than byte equivalence.

---

## ADR-021 LiteLLM Re-Signing Architecture and Fail-Closed Handling

**Decision**:
1. `LLMResponseResigner` sets `reads_original_response = True` to recover pre-mutation upstream JSON (`original_response`), falling back to `normalize_litellm_artifacts` only if needed, and sets `metadata["return_raw_model_name"] = True` to prevent post-hook `model` overwriting.
2. `async_pre_call_hook` forwards only `X-LLM-Nonce` and `X-LLM-Request-Digest` via `extra_headers` and captures `requested_model`.
3. Upstream verification, key-pin, replay, canonicalization, or re-signing failures raise HTTP 502 (fail-closed, never HTTP 200 or silent unsigned fallback).
4. `relay/standalone/relay1_server.py` provides a second independent FastAPI relay implementation; unauthenticated `/health` omits upstream host/port disclosure.

---

## ADR-023 Chain Validity Semantics vs Mandatory Client Block Policy

**Decision**:
1. Verification `status` reflects cryptographic chain validity (a relay that alters content on a `jcs` hop and signs honestly produces a cryptographically consistent chain).
2. Clients (`verifier/cli.py`, client plugin) MUST enforce `client_block_policy`: any evidence with `signed_different_content=True` (either same-mode `child_hash != response_hash` or `jcs` `child_content_hash != digest(jcs, final_body)`) MUST trigger a mandatory client block (refuse tool calls and refuse presenting content as authentic).

---

## ADR-024 Sealing-Layer Error Mapping and Strict Canonical `parent`

**Decision**:
1. Sealing/parsing failures map cleanly to protocol `SignatureError` codes (`invalid_envelope`, `depth_exceeded`, `jcs_error`, `encoding_error`) so HTTP relays return clean 502 codes rather than uncaught 500s.
2. `parse_parent` requires the `parent` string to be byte-identical to `canonical_envelope_bytes(parsed)`, rejecting non-canonical representations (`invalid_envelope`).
3. When `j == k` in attribution (only origin matches final content), evidence points to origin and relay mismatches are listed separately as audit clues without false relay attribution.
4. `hash_mode: "bytes"` SHOULD be omitted on the wire to avoid `sign_input` divergence.

---

## ADR-025 Streaming Signing: Gateway Re-Sign Mode and Shared Aggregation Builder

**Decision**:
1. Streaming signing uses **gateway re-sign mode**: at stream end, emit exactly one terminal SSE frame `event: llm-signature` carrying the canonical envelope over the deterministic aggregated response.
2. Signer and verifier MUST share the closed-whitelist aggregation builder (`id`, `created`, `model`, `choices[index, delta.role, delta.content, finish_reason]`, `usage`).
3. Interrupted streams (missing terminal frame) or frame parse errors MUST mark degraded/incomplete (`StreamIncompleteError` / yellow or red), never green.
4. Streaming seals remain nonce-bound per client request.

---

## ADR-026 Streaming Over Re-Serializing Gateways vs Full-Stream Relays

**Decision**: Because LiteLLM 1.112.2 drops upstream custom SSE events during stream reassembly, a LiteLLM relay cannot observe upstream streaming seals and therefore does not forge unanchored streaming signatures (`stream=true` passes through unsigned so clients flag incomplete). Chained multi-hop streaming re-signing is implemented on `relay/standalone/relay1_server.py`, which controls raw SSE framing end to end.

---

## ADR-027 Mode-Aware Attribution at Mixed-Mode Boundaries (Amended by ADR-031)

**Decision**: Comparing `child_hash` (computed in the upstream layer's mode) against `response_hash` (computed in the current layer's mode) across a `bytes` -> `jcs` boundary is cross-algorithm invalid. `child_hash != response_hash` triggers `signed_different_content` only within the same `hash_mode`. Any field addition (including empty containers such as `provider_specific_fields: {}`) changes the whole-tree JCS digest. Boundary content divergence detection was subsequently closed in ADR-031 via `child_content_hash`.

---

## ADR-028 Verification Policy Hardening batch

**Decision**:
1. `signs_every_response` in the trust registry is authoritative when `endpoint_deployment_id` resolves and cannot be weakened by caller flags (`--allow-unsigned`).
2. `upstreams_allowed` is enforced per relay layer on fallback.
3. `deployment_unknown` degrades to yellow **only** at the origin layer; unknown relay deployments fail closed (red).
4. `Attribution.signature_verified` is `True` only when all layer signatures succeeded, preventing unverified diagnostic attribution from masquerading as authenticated proof.
5. `signing/canonical.py` and `signing/wire.py` enforce the protocol's RFC 8785 profile constraints (no exponential notation, integers within `±(2^53 - 1)`, duplicate-key and lone-surrogate rejection).

---

## ADR-029 Opt-In Strict Request-Binding Mode

**Decision**: Add `strict_request_binding` (`--strict-request-binding`) to compare origin-signed `request_hash` directly against `sha256(request_body)` (detecting request substitution when gateways are expected not to rewrite requests), and display sent digest, `client_digest`, and `request_hash` side by side.

---

## ADR-030 Client-Anchored Fallback Whitelist Signal

**Decision**: When checking `upstreams_allowed`, the verifier checks fallback against both `envelope.requested_model != envelope.model` and best-effort client-extracted `client_requested_model != envelope.model`, preventing relays from evading whitelist governance by omitting or spoofing `requested_model`.

---

## ADR-031 Mode-Tagged `child_content_hash` Receipt Anchor

**Decision**:
1. Every relay envelope MUST carry `child_content_hash` = SHA-256 of the received body (with `llm_signature` stripped) computed in that relay's **own** declared `hash_mode` (`child_content_hash_missing` if absent; forbidden on origin).
2. Relays declaring `bytes` mode MUST emit the exact received bytes (`response_hash == child_content_hash`).
3. Downstream relays reject chains where an upstream relay's `child_content_hash` fails to anchor the forwarded body.
4. At every `jcs` relay on a seal-valid chain, clients recompute `digest(jcs, final_body)` and compare with `child_content_hash`; mismatches point attribution to that relay and trigger mandatory client blocking, closing unintentional/inconsistent divergence at mixed-mode boundaries.
5. **Honest threat-model residual**: Across a `bytes` origin -> `jcs` relay boundary, an actively adversarial relay holding a registered signing key can still fabricate `child_content_hash = response_hash = sha256(jcs(modified_body))` while keeping `child_hash = origin.response_hash` (since the client cannot inspect the origin's raw bytes). Defending against an actively malicious boundary relay requires homogeneous chains, origin dual-commitment (future version), or out-of-band audit anchoring.

---

## ADR-033 RFC 8785 `-0` Normalization Factual Correction

**Decision**: Clarified that normalizing `-0` to `0` is RFC 8785's own specified serialization (RFC 8785 Appendix B Table 1; ECMAScript `Number::toString(-0) === "0"`), not a protocol deviation. The protocol's sole number serialization narrowing relative to RFC 8785 is rejecting exponential notation and numbers outside `±(2^53 - 1)`, alongside strict parsing-layer rules (duplicate keys, invalid UTF-8, lone surrogates).

---

## ADR-035 Pre-Submission Security, Privacy, and Compliance Hardening

**Decision**:
1. Reject escaped lone surrogates (`\uD800`–`\uDFFF`) in `signing/wire.py` (`parse_json_strict`) and `signing/canonical.py`, enforce top-level duplicate-key checks and bounded decompression (`MAX_DECOMPRESSED_BYTES = 32 MiB`) in `signing/sealing.py`, align `decode_header` decode failures to `encoding_error`, and validate per-layer `hop_count` consistency against chain depth in `signing/verify.py` and `signing/relay.py`.
2. Remove internal upstream URL disclosure from `/health` in `relay/standalone/relay1_server.py`.
3. Add `--stdin-json` in `verifier/cli.py` and convert `dsh-plugin-trusted-llm/verifier-bridge.mjs` to stream request/response bytes in memory rather than writing plaintext prompts to `/tmp`; restore missing `endpointDeployment` normalization and neutralize plugin `User-Agent` identity in `dsh-plugin-trusted-llm/index.js`.
4. Add RFC 6973 Privacy Considerations, RFC 8032/4648 `sig` wire encoding, valid RFCXML v3 references (`kramdown`/`xml2rfc`-compliant), and RFC 6648 header migration notes to `ietf/draft-liu-trusted-llm-signatures-00`.
