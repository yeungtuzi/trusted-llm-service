# Wire Protocol v0.7 (Draft): LLM Response Signing and Verification

> Status: Draft (v0.7) | Reference implementation: `signing/` (complete; §7 streaming finalized per ADR-025)
>
> Key additions in v0.6–v0.7:
> 1. **Request binding**: the origin **actually computes** `request_hash` (over the request bytes it actually received), binding the response to the real request; `client_digest` echo is retained for client-side intent verification (revises ADR-003);
> 2. **Byte-level sealing and dual `hash_mode`**: `response_hash` supports `bytes` (default, raw-byte strip of top-level `llm_signature`, top-level duplicate keys rejected, bounded decompression first) and `jcs` (RFC 8785 profile content anchor for re-serializing gateways);
> 3. **Registry key binding**: the registry binds `deployment_id -> (key_id, SPKI, role)`, signature verification enforces `key_id ∈ registry` and role consistency, `unknown_key_i` is a hard reject (🔴);
> 4. **Attribution hardening**: relays MUST carry `child_hash` and `child_content_hash`; §10bis attribution = Evidence, outputting "**unattributable**" rather than a responsibility interval when envelope evidence alone is insufficient;
> 5. **Signing policy declaration**: providers declare `signs_every_response: true` and `expected_hop_count` so stripping is detectable (§16);
> 6. **Security invariants**: algorithm fixed by `v`/`alg` (no inference); closed field whitelist; CSPRNG `nonce` bound to session (`inner == outer`); non-BMP and numeric boundary JCS vectors; per-client streaming seals; unknown `v` rejected.
>
> Prior changelog summary (v0.1–v0.5): v0.5 standardized unique top-level `llm_signature` replacement, RFC 8785 (UTF-16 code-unit key order), timestamp monotonicity, lowercase hex `nonce`, `(key_id, nonce)` replay scope, and deterministic `manifest_sha256`. v0.4 removed `transform`/`semantic` exceptions and forbade gateways from editing body content (**in any conflict with earlier notes, the main normative text below prevails**).

---

## 1. Terminology

| Term | Meaning |
|---|---|
| **Generator (origin)** | the engine that actually runs the model and produces content; the **innermost** signer of the chain |
| **Re-signer** | relay/gateway: after verifying upstream, signs another layer with its own certificate, but **does not modify upstream content** |
| **deployment_id** | opaque identifier of the deployment (e.g., `origin-demo-01`) |
| **model** | externally visible model name (e.g., `qwen3-0.6b`) |
| **Trust anchor** | SPKI hash pre-provisioned on the client (PoC) or CA root (production) |
| **Chain** | the sequence of `parent` links from the outermost layer (closest to the client) to the innermost layer (generator) |

---

## 2. Envelope Location and Nesting Rules

### 2.1 Location (by role)

| Role | Allowed location | Notes |
|---|---|---|
| **Generator** (engine) · direct connection | **response header only** `X-LLM-Signature` | does not modify the response body (ADR-008) |
| **Generator** (engine) · will be relayed | **top-level `llm_signature` in body** | the body channel is the only channel that can cross gateways (v0.7/ADR-020) |
| **Passthrough relay** | may only **add its own header**; must not modify the body or touch the generator envelope | nginx-class transparent proxy |
| **Re-signer** | **writes/replaces** the top-level body `llm_signature` **(its own envelope, including `parent`; if an old envelope exists, the old envelope is moved into `parent`, not appended side by side — §2.4, §13 step 4)** | apart from that field, the response body **content** must match upstream (serialization-layer differences are tolerated by declaring `hash_mode: jcs` for that layer, §5.2) |

> **Multi-hop must use the body field** (headers overwrite each other); single-hop may use the header or the body, but the body is preferred.
>
> ⚠️ **The header channel cannot cross gateways (measured in v0.7, ADR-020)**: LiteLLM 1.112.2 **drops upstream response headers**.
> Therefore, if the origin may be relayed, it **must** write the envelope into the top-level body `llm_signature`; the header channel is only applicable to
> the "client directly connects to the origin" scenario. Only when the original generator is relayed is the body channel needed, so this location also allows `role=origin`
> (the origin is **forbidden** from carrying `parent`/`child_hash` in the body, the same rule as the header channel).

### 2.2 Generator Envelope (header)

```
X-LLM-Signature: <base64url(UTF-8 JSON, no padding)>
```

```json
{
  "v": 1,
  "alg": "ed25519",
  "key_id": "9f2c1d7a4b8e0f31",
  "role": "origin",
  "deployment_id": "origin-demo-01",
  "model": "qwen3-0.6b",
  "client_digest": "sha256:5f1c…",
  "request_hash": "sha256:5f1c…",
  "nonce": "b3f1…",
  "response_hash": "sha256:8a3d…",
  "issued_at": 1764891234,
  "sig": "sXoVtBnQmCjVj2FNDw0RwgsEpsUhmQ4JNsPkRpeJNIqY1gbNaSHrse_tdemO7deXx-EuUNAuVoyfgap5Ev2LCA"
}
```

For `alg: "ed25519"`, `sig` is the **unpadded base64url** (RFC 4648 §5) encoding of the raw 64-byte Ed25519 signature (RFC 8032 §5.1.6) computed over the UTF-8 canonical signing input bytes (§4).

### 2.3 Re-signer Envelope (top-level body `llm_signature`)

```json
{
  "id": "chatcmpl-…",
  "object": "chat.completion",
  "model": "qwen3-0.6b",
  "choices": [ … ],
  "usage": { … },
  "llm_signature": {
    "v": 1,
    "alg": "ed25519",
    "key_id": "…",
    "role": "relay",
    "deployment_id": "relay-demo-01",
    "model": "qwen3-0.6b",
    "requested_model": "qwen3-0.6b",
    "client_digest": "sha256:…",
    "request_hash": "sha256:…",
    "nonce": "…",
    "response_hash": "sha256:…",
    "issued_at": 1764891234,
    "hash_mode": "jcs",
    "child_hash": "sha256:…",
    "child_content_hash": "sha256:…",
    "parent": "<canonical_json(upstream_envelope)>",
    "sig": "…"
  }
}
```

> **Wire format note**: `parent` is a **canonical UTF-8 JSON string** on the wire and in test vectors (`canonical_envelope_bytes(upstream).decode("utf-8")`), not a nested JSON object; a nested object is rejected by structural validation (`validate_envelope` / `expand_chain`). **The string itself must also be in JCS canonical form**: `parse_parent` performs re-canonicalization comparison (`canonical_envelope_bytes(decoded result) == original string`); alternative representations that parse but differ in whitespace/key order/number formatting are likewise rejected (`invalid_envelope`).

### 2.4 Constraints

| Field | Constraint |
|---|---|
| `role` | `origin` or `relay` |
| `parent` | required only when `role=relay` (canonical JSON string); forbidden for `origin` |
| Nesting depth | ≤ **8** (configurable); exceeding is rejected |
| `requested_model` | optional (relay); records the alias requested by the client, **must not be written into the body** |
| Response body | **no content field may be added, removed, or modified except `llm_signature`** (including `model`/`id`/`created`); re-serialization differences are constrained by `hash_mode: jcs` (§5.2) |
| Number of `llm_signature` | **exactly one** at the top level; the re-signer **replaces** it with its own envelope (the old envelope goes into `parent`) |
| Hash | each layer's `response_hash` seals the content that hop emitted per its `hash_mode`; across hops, anchored via `child_hash == inner.response_hash` (§6 step 7f), consecutive `bytes` hops additionally require `response_hash == child_hash` (§6 step 7g). Each relay additionally carries `child_content_hash` (v0.7/ADR-031): a mode-tagged anchor of the content it **received**, computed in its own `hash_mode`; a `bytes` relay must emit the received bytes verbatim (`response_hash == child_content_hash`, 7g generalized) |

---

## 3. Canonicalization (canonical JSON)

**Strictly adopts RFC 8785 (JSON Canonicalization Scheme, JCS)**, no self-invented rules. Key points:

1. UTF-8; no BOM; the top level must be an object;
2. object keys in ascending order by **UTF-16 code units** (JCS specification; not Unicode code points — emoji/supplementary planes differ);
3. separators `,` `:`, no whitespace;
4. strings escaped per JCS (`\u2028`/`\u2029` etc. handled per the specification); non-ASCII not escaped to `\uXXXX`;
5. numbers per ECMAScript `Number::toString` (JCS appendix); integers without leading zeros; `NaN`/`Infinity` forbidden;
   **Number serialization pinned (v0.6)**: `-0` normalized to `0` (RFC 8785's own serialization — see disclosure below); numbers beyond the safe integer range (±2^53−1) or requiring exponential representation are **forbidden** (a protocol narrowing; guarantees byte-exact agreement between the two implementations); time fields such as `issued_at` are **int seconds** (≤2^53);
6. duplicate keys → **rejected** (not last-one-wins); invalid UTF-8 / lone surrogates (including `\uD800`–`\uDFFF` JSON escapes) → **rejected** (**must use a strict parser/validator**, must not rely on a permissive language-default deserializer);
7. `null` is preserved; undefined fields are not written.

> **Disclosure of protocol restrictions relative to RFC 8785 (ADR-028, ADR-033)**: this protocol is a **profile** of RFC 8785; two protocol-specific restrictions are disclosed here:
> (1) **Number-domain narrowing (true tightening)** — RFC 8785 serializes per ECMAScript `Number::toString`, which allows exponential representations (e.g. `1e+21`; RFC 8785 Appendix B Table 1) and integers beyond ±(2^53−1) (serialized as doubles); this protocol **forbids** both, violators rejected with `jcs_error` — the reference canonicalizer enforces this at canonicalization time (out-of-domain floats/ints raise instead of ever emitting Python-style `1e-07`). Note: `-0` -> `0` is **RFC 8785's own serialization** (Appendix B Table 1: "Minus zero" -> `0`); item 5 restates it — **not a deviation** (ADR-033). Motivation: independent implementations must be byte-exact; the RFC's number rules leave implementation freedom.
> (2) **Parsing-layer constraints (additional, not a deviation)** — RFC 8785 specifies only the canonical serialization of "already parsed JSON" and is silent on parsing; this protocol additionally pins duplicate-key rejection and invalid UTF-8/lone surrogate rejection (item 6), and requires strict parsing.
> Consequence: a strict RFC 8785 verifier would produce different bytes for the forbidden inputs above — therefore **the forbidden list is part of this protocol**; the in-domain discriminator is pinned in the protocol vectors (`tiny_decimal_ecma`: `1e-5` -> `0.00001`), and rejection of forbidden inputs is covered by unit tests. The remaining rules (UTF-16 code-unit key order, escaping, separators) strictly follow RFC 8785 with no deviation.

> Re-serialization (changing whitespace/key order) does not affect verification; adding/removing/modifying fields changes the hash.
> **Key-order rationale**: RFC 8785 §3.2.3 specifies object keys in ascending order by **UTF-16 code units**, **forbids** code-point or locale comparison — the [CHUEAYEN] draft recorded a real incident: two reference verifiers in TypeScript (UTF-16) and Python (code points) diverged on a non-BMP policy id, both "faithful to the old text that only said lexicographic".
> Implementations must pass the shared JCS test vectors, and must not use language default serializers; **vectors must include non-BMP** (emoji/surrogate pairs) **and numeric boundary** (`-0`/`>2^53`/large integers) regression cases.

---

## 4. Signing Input (each layer)

```
sign_input = canonical_json({
  v, alg, key_id, role, deployment_id, model,
  [requested_model],            // only when relay and present
  client_digest, request_hash, nonce, response_hash, issued_at,
  [hash_mode],                  // v0.7/ADR-020: bytes (default) | jcs
  [child_hash],                 // required for relay (v0.6); omitted for origin
  [child_content_hash],         // required for relay (v0.7/ADR-031); forbidden for origin
  [parent],                     // relay only; parent's sig is treated as an opaque value
  [hop_count],                  // optional (§16): chain depth at signing time, integer ≥ 1
  [chain_tip]                   // optional (§16): commitment to the chain head, 'sha256:<64 hex>'
})
```

- **Field whitelist closed**: only the fields listed above are allowed; an unknown top-level field appearing → REJECT(`unknown_field`); `parent` must be a canonical string (not a nested object); **the origin is forbidden from carrying `parent`**;
- **Algorithm defined by `v`/`alg`**: the signing algorithm is determined solely by the envelope's `v`/`alg`, **inference from sig byte characteristics is forbidden**; `alg` not in the whitelist → REJECT(`unsupported`);
- `sig`: **unpadded base64url** encoding of the 64-byte raw Ed25519 signature over the canonical UTF-8 `sign_input` bytes;
- `request_hash`: **actually computed by the origin** (over the request bytes it actually received, §5.1), the relay passes it through as-is;
- `hash_mode`: declares the computation method used for that layer's `response_hash`, values `bytes` | `jcs`;
  **defaults to `bytes` when the field is missing** (maintains v0.6 backward compatibility); a value not in the set → REJECT(`unsupported`);
  this field **enters the signing input**, i.e., "which method is used to compute the hash" is itself cryptographically protected, and tampering with `hash_mode` necessarily breaks the signature;
  **Interoperability convention**: when the value is `bytes`, the field **should be omitted** — explicitly writing `"hash_mode":"bytes"` produces a different `sign_input` canonicalization from omitting the field, and the two signatures are mutually incompatible; all implementations must follow the "omit when bytes" convention;
- `child_hash`: **required for relay** (§10bis), the hash of the response that hop actually received — computed in the **upstream (inner) hop's `hash_mode`**, i.e. it equals the upstream envelope's `response_hash` (`H_up`, §5.2bis / §6 step 7f); omitted for origin.
- `child_content_hash`: **required for relay**, the mode-tagged received-content anchor — the digest of the response body that hop **received** from upstream, computed in that hop's **own declared** `hash_mode` (the `llm_signature` member is stripped before digesting, as for every `response_hash`). While `child_hash` pins "what I received" in the **upstream** mode (cross-hop anchoring, 7f), `child_content_hash` pins it in **this hop's own** mode, so the client can recompute `digest(own mode, final body)` at that hop and compare — this is what makes content divergence at mixed-mode boundaries attributable and client-blockable (§5.2bis/§10bis). **Origin must not carry it**; missing on a relay → REJECT(`child_content_hash_missing`) — an optional field would be omitted by exactly the adversarial relay the check exists to catch. This field **enters the signing input** (tampering breaks the layer's signature).
- `hop_count` / `chain_tip` (**§16**): optional stripping-detection fields. `hop_count` is an integer ≥ 1 (the chain depth at that layer at signing time); `chain_tip` is `sha256:<64 hex>` (a hash commitment to the chain head). Both **enter the signing input** (tampering necessarily breaks the signature); a format mismatch → REJECT(`invalid_envelope`). When `hop_count` is present on layer `i`, verifiers verify `hop_count == len(chain) - i` (`chain_truncated` if shorter, `invalid_envelope` if larger).

---

## 5. Hash Definitions

### 5.1 `client_digest` + `request_hash` + `nonce`

Client request headers:

```
X-LLM-Nonce:          <32 hex, unique per request, bound to the session>
X-LLM-Request-Digest: sha256:<request body bytes sent by the client>
```

- **`client_digest` (echo, client-side intent)**: the generator only echoes, does not recompute (a relay may legitimately rewrite the **request**, e.g., litellm `drop_params`); the client compares the echoed value with what it sent → verifies "the response corresponds to the request I sent";
- **`request_hash` (actually computed by the origin, request binding)**: **the origin computes** `sha256(...)` over the request body bytes it actually received, puts it into the envelope, and signs it together with the response; the relay **passes it through as-is, does not recompute**. This cryptographically binds the response to **the request the engine actually processed**, closing the request-substitution hole;
  - ⚠️ `client_digest` and `request_hash` **may legitimately differ** (a relay rewrote the request); the client **must not** require them to be equal — `client_digest` governs client-side intent verification, `request_hash` governs engine-side request binding (audit/attribution);
  - **Strict mode (opt-in)**: an additional client check `request_hash == sha256(request_body)` — verifier parameter `strict_request_binding`, CLI `--strict-request-binding`. When enabled, a mismatch is `request_mismatch` 🔴: the engine processed a request different from the one the client sent (request substitution). Off by default; enabling it **forbids legitimate gateway request rewrites** (the ⚠️ above still governs default mode). The client should display both digests (sent / `client_digest` / `request_hash`) — the reference CLI (`verifier/cli.py`) displays all three;
- **`nonce`**: bound to session/request, **innermost nonce == outermost nonce** (each layer passes it through as-is, must not regenerate); ≥128-bit CSPRNG entropy (32 lowercase hex); replay cache scope = `(key_id, nonce)`;
- Each layer's re-signer passes `client_digest`/`request_hash`/`nonce` through as-is.

### 5.2 response_hash (`hash_mode` dual mode, v0.7/ADR-020)

`response_hash` has two computation methods, **explicitly declared** by that layer envelope's `hash_mode` (missing = `bytes`):

#### Mode 1: `bytes` (default, v0.6 original semantics — strongest)

```
response_hash = sha256( response body raw UTF-8 bytes, stripping only the single top-level llm_signature member at the byte level )
```

- **Stripping rule (pinned)**: operates on the **raw UTF-8 bytes**, scanning the full top-level JSON object (rejecting top-level duplicate keys with `invalid_envelope`) and stripping only the **scalar span** of the top-level `llm_signature` member (from the key string to the end of the value) and **at most one adjacent comma**: if a comma exists before the member (after skipping whitespace) ⇒ remove "that comma + the member" together; otherwise remove "the member + the following whitespace and at most one comma"; whitespace not involved in the above spans and all remaining bytes enter SHA-256 **as-is**, and implementations must not reformat any other byte;
- **Deserialization→re-serialization forbidden**: must not parse and then re-serialize (even with JCS) — that would introduce whitespace/key-order/member-order drift, creating a "tampering escape" surface (independent implementations compute different hashes);
- **Content-coding removed deterministically first**: if the response carries `Content-Encoding: gzip/deflate/...`, **deterministically decompress first** subject to a bounded decompression size cap (`encoding_error` on failure or limit breach) to obtain the original JSON bytes, then strip `llm_signature` and hash; the signing side and the verifying side must compute over the same bytes;
- covers `id`, `object`, `created`, `model`, `choices`, `usage` and **all fields**; the only exception is `llm_signature` itself;
- the re-signer must "replace" this field (the old envelope goes into `parent`), not add another one side by side;
- streaming: computed after aggregating into a complete response object (§7);
- **Applicable**: origin direct connection; or links that are byte-exact between upstream and downstream.

#### Mode 2: `jcs` (content anchor, new in v0.7/ADR-020 — gateway-friendly)

```
response_hash = sha256( jcs( response body parsed JSON object, with the top-level llm_signature member removed ) )
```

- first strip the top-level `llm_signature`, canonicalize the **remaining JSON object** per RFC 8785 (JCS) (§3), then take the SHA-256 of the UTF-8 bytes;
- **Semantics**: what is anchored is **content equivalence**, not byte equivalence — **serialization-layer differences** such as field order and whitespace **do not affect** the hash; **content-layer differences (field add/remove/value change, including empty containers injected by gateways such as `provider_specific_fields: {}`) change the hash**, re-signing hops must re-sign faithfully (§5.2bis), modifications are exposed via §10bis attribution (attribution degrades to "unattributable" at mode boundaries, ADR-027);
- **Tampering detection path is mode-specific (ADR-023, corrected 2026-12-06)**: when a field add/remove/value change occurs on a `jcs` hop — if the modifying party **re-signs faithfully** (new content hash + honest `child_hash`), the chain is cryptographically self-consistent and the verification-layer status may still be valid; the modification is exposed via the §10bis **attribution evidence** (that hop's `child_hash != response_hash`), and the **client MUST block** (§10bis client mandatory block policy); if the modifying party **keeps the old hash/misreports**, the 7f mismatch → 🔴. On `bytes` consecutive hops, any content modification is directly rejected at chain level by §6 step 7g → 🔴 `chain_hash_mismatch`;
- **"Switching algorithms on one's own without declaring" remains forbidden**: the verifier **must** compute per the `hash_mode` declared by the envelope and must not choose on its own;
- **Applicable**: any gateway that re-serializes the response body (measured: LiteLLM 1.112.2 does exactly this).

#### Mode enforcement rules

1. **Per-layer independent**: each layer of the chain may use a different `hash_mode` (origin `bytes` + relay `jcs` is a legal and recommended combination);
2. **Verifier computes per layer**: when verifying layer i, use E_i's `hash_mode`, must not apply the outermost mode to all layers;
3. **`parent` freezes the inner layer**: E_i's `parent` is the canonical string of E_{i-1}; once an inner envelope is signed it cannot be changed, so the inner layer's `hash_mode` and `response_hash` are likewise unforgeable;
4. **Risk disclosure (honest degradation)**: `jcs` mode **gives up the guarantee of "byte-level fidelity"**. The protocol no longer claims "the bytes that passed through this hop are exactly identical to origin's", only claims "content is identical". This is the price paid for cross-gateway deployability, and **must be explicitly stated in the §10 security properties** (see §10).
5. **Why not enforce a single mode**: enforcing `bytes` ⇒ any chain passing through LiteLLM/Nginx/cloud API gateways would never verify (they universally deserialize and re-serialize); enforcing `jcs` ⇒ gives up the strongest guarantee achievable in origin direct connection. Dual mode lets each chain **choose and publicly declare per its own capability**, which is exactly the honesty a verifiable protocol should have.

**Empirical basis (ADR-020, 2026-12-06)**: LiteLLM 1.112.2 deserializes→re-serializes the response body: the top-level key order changes from `id,object,created,model,…` to `id,created,model,object,…`, and it **unconditionally injects** `choices[].provider_specific_fields = {}`, and also **moves** sglang's `matched_stop` **into** `provider_specific_fields`. Even if the body contains only standard OpenAI fields, `sha256(wire bytes)` is necessarily ≠ `bytes` mode's `response_hash`. This rewrite was measured to be **deterministic** (sending the same body 3 times in a row produces structurally identical results, JCS content hash matches), so `jcs` mode can serve as a stable criterion.

### 5.2bis Chain Hash Consistency (mandatory)

**Core rule: each `response_hash` is recomputed and verified by "the observation immediately downstream of it", not all recomputed by the client.**

Definition: for layer i envelope E_i, its `response_hash` describes "the response body **actually emitted** by that hop when E_i signed".
The downstream layer i-1 (closer to the client) **must** recompute and verify it before re-signing; the client only needs to recompute the **outermost** E0's hash.
This is not a vulnerability but a necessity: once a hop re-serializes the body, the more-upstream bytes are **permanently gone**, and nobody (including the client)
can recompute them anymore — only the hop that received them at the time can.

```
client:  H_0 = digest(E0.hash_mode, final_body);  assert H_0 == E0.response_hash
         assert E0.hash_mode ∈ {bytes, jcs}
each hop (re-signer) before writing E_i:
         H_up = digest(E_up.hash_mode, the body bytes it received)
         assert H_up == E_up.response_hash   // otherwise refuse to re-sign → ERR_CHAIN_HASH
         E_i.child_hash = H_up               // pin "what I received" into my own signature
         E_i.child_content_hash = digest(E_i.hash_mode, the body bytes it received)
                                             // ADR-031: mode-tagged receipt anchor (llm_signature stripped)
```

- any assertion failure → 🔴 `chain_hash_mismatch`;
- **`child_hash` is the cross-hop content anchor**: E_i signs `child_hash = H_up`, and `parent` in turn freezes the full text of E_up;
  so "what I received = what the upstream signed" is cryptographically fixed and cannot be denied after the fact. Even if the client cannot recompute the inner
  `bytes` hash, it can confirm that **every hop declared receiving the content that the upstream signed**;
- **`child_content_hash` is the mode-tagged receipt anchor (v0.7/ADR-031)**: E_i additionally signs the digest of the body it **received**, computed in **its own** `hash_mode`. Unlike `child_hash` (upstream mode), it is comparable with the client's own recomputation at that hop: at every **jcs** relay the client checks `digest(jcs, final body) == child_content_hash` (§10bis evidence); at every **bytes** relay the byte-preservation invariant `response_hash == child_content_hash` is hard-checked (§6 step 7g, generalized). A relay **refuses to extend** a chain whose innermost hop's receipt record does not anchor the forwarded body (server-side check in `verify_upstream_chain`, ADR-031).
- **Legality of mixed-mode chains**: origin `bytes` + relay `jcs` is completely legal. The origin signs the bytes it emits;
  the relay receives content that has not been modified (the relay verified the `bytes` hash itself before daring to re-sign), but the gateway re-serializes, so the relay signs the content it actually emits with `jcs`.
  The client recomputes `jcs` matching E0;
- ⚠️ **the client must not** use the outermost `hash_mode` to recompute inner hashes — the inner bytes are long gone, doing so will necessarily produce false alarms;
- **Mode-aware comparison (ADR-027 / ADR-031)**: `child_hash` and `response_hash` are comparable only within the **same `hash_mode`**. When some hop has `child_hash != response_hash` and the two use different algorithms (that hop declares `jcs` while the inner layer is `bytes`, or vice versa), cross-algorithm comparison is meaningless — the `child_hash`-based evidence degrades to "**unattributable**" (boundary = that hop) and does not itself trigger a block. **But content divergence at a mode boundary is still caught** — not via the cross-algorithm comparison, via the mode-tagged `child_content_hash` anchor (ADR-031): at every jcs hop the client recomputes `digest(jcs, final body)` and compares with that hop's `child_content_hash`; a mismatch is same-mode evidence that the hop signed content different from what it received ⇒ attribution points to that hop + the client MUST block (§10bis); at bytes hops the generalized 7g hard invariant (§6 step 7g) rejects the chain. Same-mode `child != response` → attribution points to that hop + the client MUST block (ADR-023), unchanged. Earlier unattributable boundary behavior is **superseded**; "unattributable at boundary" survives only as a fallback (seal-failed chains; the coordinated-lie residual disclosed in §12).

### 5.3 Model Label

- `body.model` is covered by `response_hash` (content layer); `envelope.model` is that hop's **self-claim** (enters the signing input, **does not enter** `response_hash`) — the two do not mutually corroborate: hash equality only proves "each layer signed the same body", it does **not** prove `body.model == origin.model`;
- a relay changes `body.model` and **re-signs faithfully**: `bytes` consecutive hop → §6 step 7g chain-level rejection 🔴 `chain_hash_mismatch`; `jcs` hop → the chain may remain valid, presented via §10bis attribution (that hop's `child_hash != response_hash`, when same mode) + client block policy (ADR-023 #2); at mode boundaries the content divergence is caught via the jcs hop's `child_content_hash` anchor — same-mode recomputation ⇒ attribution + client block (ADR-031);
- model-downgrade detection depends on **registry anchoring**: `origin.model` checked against registry records (§8) and weights/manifest (§9 `deployment_mismatch` 🔴; weights mismatch is a client-policy-layer annotation, verification status does not change, the client blocks — ADR-023 #1, see the §9 note); the client layer **should** explicitly compare `body.model == origin.model` and display it (kept as an open recommendation);
- source of the relay layer's `model` value (pinned): the relay's `model` = **the value in the content it actually emitted** (i.e., the `model` of the upstream body it received), `requested_model` = the client request alias; the two only enter the envelope and signing input, and do not modify the body;
- client display: `actual generation = origin.model`; `request alias = relay.requested_model` (if any); fallback (§14): inside the whitelist → 🟢 + annotation; outside the whitelist → 🔴 `policy_violation` (ADR-028).

---

## 6. Signature Verification Algorithm (client)

Input: request body bytes `B`, response body `R`, outermost envelope `E0`, trust store `T` (including registry key bindings), replay cache `C`.

```
1. parse E0; v/alg unsupported → REJECT(unsupported); unknown `v` must be rejected, no fallback
2. expand the chain E0…Ek along parent (at most 8 layers, i.e., k ≤ 7; depth > max_depth (default 8) → REJECT(depth_exceeded)); the origin must not carry `parent`; if any layer i declares `hop_count`, verify `hop_count == len(chain) - i` (shorter → `chain_truncated`; larger → `invalid_envelope`)
3. the innermost layer of the chain must be role=origin; otherwise REJECT(origin_missing)
4. all layers' nonce/client_digest/request_hash consistent → otherwise REJECT(chain_mismatch)
5. the outermost client_digest == sha256(B) and nonce == what the client sent
   → otherwise REJECT(request_mismatch)
   (request_hash is engine-side request binding, §5.1; the client does not recompute it by default, only verifies cross-layer consistency and that it is covered by the signature — in **strict mode** (ADR-029) it additionally recomputes `sha256(B)` and compares, mismatch → `request_mismatch`)
6. compute H = digest(E0.hash_mode, R) (`bytes` or `jcs`, §5.2)
   E0.response_hash == H → otherwise REJECT(chain_hash_mismatch)
   ⚠️ **recompute only the outermost layer**: the inner bytes are no longer in the client's hands (they may have been re-serialized by a gateway),
   the inner layers are guaranteed by "that hop self-verifies before re-signing + child_hash anchoring" (§5.2bis); the client does not recompute inner hashes.
   each layer's hash_mode must ∈ {bytes, jcs} → otherwise REJECT(unsupported)
7. for each layer i:
   a. find the public key by key_id (**it must exist in the registry and be bound to that layer's deployment_id**; not found → REJECT(unknown_key_i), **no online-resolution fallback**)
   b. issued_at ∈ [now-300, now+300], and monotonic on the chain: E0.issued_at ≥ E1.issued_at ≥ … ≥ Ek
      → otherwise REJECT(stale_i) (monotonicity violations are folded into `stale_i`, **there is no separate `time_order` code**)
   c. nonce ∉ C → otherwise REJECT(replay)
   d. verify the sig against the §4 input → otherwise REJECT(bad_signature_i)
   e. a relay layer must carry `child_hash` → otherwise REJECT(child_hash_missing);
      and must carry `child_content_hash` → otherwise REJECT(child_content_hash_missing)
   f. **`child_hash` must equal the inner envelope's `response_hash`** (§5.2bis) → otherwise REJECT(chain_hash_mismatch)
      (both are protected by the inner signature, so the client can check offline; this pins "I received what the upstream signed" hop by hop)
   g. **every `bytes` relay additionally requires `response_hash == child_content_hash`** (generalized to all bytes relays — the same invariant is enforced at construction and by the receiving relay's server-side receipt check) → otherwise REJECT(chain_hash_mismatch)
      (a `bytes` hop must emit the bytes it received verbatim — a hard, mode-tagged invariant. `jcs` hops allow legitimate re-serialization
      (key reorder etc.); content modifications on jcs hops are presented via §10bis attribution evidence — `digest(jcs, final body)` vs that hop's
      `child_content_hash` (ADR-031 same-mode recomputation) — + the client mandatory block policy (ADR-023), rather than chain-level rejection)
8. registry: each layer's deployment_id exists and matches; **and key_id∈registry and role consistent**; origin missing → 🟡; origin mismatch → 🔴
9. pass → display the chain: relay* → origin (the actual generator)
```

Any step's failure **must not be let through**.

---

## 7. Streaming (finalized 2026-12-06, ADR-025)

**Mode = gateway re-sign** (passthrough rejected: probe measurements showed litellm 1.112.2 drops upstream response headers and re-serializes SSE, and custom events appended by the origin cannot survive a gateway hop; re-signing does not depend on upstream cooperation — the gateway signs what it actually emits):

- append **exactly one** terminal frame at the end of the stream:

      event: llm-signature
      data: <canonical envelope JSON (§5 signing envelope, no new fields)>
      (empty line)

- **Shared aggregation builder**: the signing side and the verifying side use the same closed-whitelist builder (`signing/streaming.py::build_aggregated_response`: id/created/model/choices[index, delta.role, delta.content, finish_reason]/usage), both sides reconstruct byte-exact identical content — "must not modify aggregated content" is enforced by construction; gateway-injected fields (`provider_specific_fields`, `system_fingerprint`, etc.) **never** enter the sealed bytes. chunk sequence id/created/model drift or non-string content → `StreamAggregationError`, penalized at the client policy layer, **no new §9 wire-protocol code**.
- verification = aggregate → canonical JCS bytes → reuse §5/§6 full-chain verification (nonce binding, time window, §8 key pin, §6 depth policy all unchanged); the seal binds the requesting client via nonce (§5.1, cf. Flores draft §3.8.1): another client presenting that seal → `request_mismatch` 🔴.
- **Interrupt/cancel**: no terminal frame produced → client 🟡 ("response incomplete"), never 🟢; terminal frame JSON unparseable or duplicate terminal frame → fail-closed (frame error reported, client must not 🟢).
- **Multi-hop**: each hop re-signs the aggregation it emits; honest `child_hash` (7f) and `child_content_hash` (ADR-031) recording and the ADR-023 #2 client block policy apply to streaming as well — boundary content divergence in a stream is attributable and blocked like in a buffered response.
- per-chunk `prev_hash` hash chain: an optional enhancement for passthrough mode, **not enabled** in re-sign mode (reserved).
- Reference implementation: `signing/streaming.py` + offline tests (acceptance: tamper any chunk → 🔴; normal → 🟢; interrupt → 🟡).

---

## 8. Registry Record

```json
{
  "version": 1,
  "deployments": [
    {
      "deployment_id": "origin-demo-01",
      "role": "origin",
      "model": "qwen3-0.6b",
      "weights": {
        "source": "huggingface",
        "repo": "Qwen/Qwen3-0.6B",
        "revision": "<commit sha>",
        "manifest_sha256": "<file manifest hash>",
        "file_count": 1,
        "total_bytes": 1234567890
      },
      "engine": {"project": "<engine-project>", "commit": "<sha>"},
      "signing_keys": [
        {"key_id": "origin-demo-01-k1", "alg": "ed25519", "spki_sha256": "<SHA-256 of the SPKI>", "valid_until": "2027-03-05T00:00:00Z"}
      ]
    },
    {
      "deployment_id": "relay-demo-01",
      "role": "relay",
      "model": "qwen3-0.6b",
      "signs_every_response": true,
      "expected_hop_count": 2,
      "upstreams_allowed": ["origin-demo-01"],
      "signing_keys": [
        {"key_id": "relay-demo-01-k1", "alg": "ed25519", "spki_sha256": "<SHA-256 of the SPKI>", "valid_until": "2027-03-05T00:00:00Z"}
      ]
    }
  ]
}
```

> **Field parsing convention** (`signing/registry.py::registry_from_dict`): at the deployment level,
> only `deployment_id / role / model / signing_keys / signs_every_response / expected_hop_count /
> weights / engine / upstreams_allowed` are parsed; among them, `weights`/`engine` are **informational** fields (weights anchoring
> belongs to the client policy layer, see the §9 note). **Unparsed fields must not be written**. Key expiry is per `signing_keys[].valid_until`
> (key level), expired → 🔴 `deployment_mismatch`. In local provisioning files (e.g. `examples/registry/`), `spki_pem_path` is a local out-of-band file reference, not a wire field.

`manifest_sha256`: for each file take `"path\0sha256\0size\n"`, concatenate, then SHA-256, where:

- `path`: relative path, UTF-8 encoded, Unicode **NFC** canonicalization, `/` separated, no leading `./`;
- `sha256`: 64-digit lowercase hex of the file content;
- `size`: decimal ASCII byte count (no leading zeros);
- sort: ascending by the **UTF-8 byte order** of `path` (not locale-aware sorting).

**Key binding (v0.6, ADR-013)**: each deployment record **must** contain `signing_keys`, binding `key_id → (alg, SPKI, valid_until)` to that `deployment_id`. Signature verification enforces:

- the envelope `key_id` **must exist in the registry record for that layer's `deployment_id`** (looked up by `deployment_id`, not found globally);
- the envelope `role` must match the `role` of the registry record;
- the public key used for verification is taken from the registry `spki_sha256` (**out-of-band pin**, cf. chueayen draft §8.1), **no online resolution / trust-on-first-use**;
- `key_id` not in the registry → 🔴 `unknown_key_i` (**no longer configurable to 🟡**).

> This closes the attack surface where any holder of a legitimate CA certificate can impersonate an origin. In production deployments, registry integrity, authenticity, and freshness MUST be protected out-of-band (e.g., signed registry document anchored to a root key).

---

## 9. Error Codes

| Code | Meaning | Display |
|---|---|---|
| `unsupported` | version/algorithm unsupported (**unknown `v` must be rejected**); also includes illegal `hash_mode` values | 🔴 |
| `unknown_field` | an unknown top-level field appeared (closed whitelist) | 🔴 |
| `invalid_envelope` | envelope structure malformed: missing field/wrong type/origin carries `parent`/relay missing `parent`/top-level duplicate keys etc. | 🔴 |
| `encoding_error` | base64url / UTF-8 decoding failed or compressed payload decode/limit failed (§2.2 header channel, §2.3 body channel, §5.2) | 🔴 |
| `jcs_error` | canonicalization failed: duplicate key/invalid UTF-8/lone surrogate/forbidden number item (§3) | 🔴 |
| `depth_exceeded` | chain depth exceeds the maximum depth (default 8 layers, i.e., E0…E7; §6 step 2) | 🔴 |
| `origin_missing` | no origin layer in the chain (innermost envelope role ≠ origin) | 🔴 |
| `chain_mismatch` | the layers' nonce/client_digest/request_hash inconsistent | 🔴 |
| `chain_hash_mismatch` | content modified: the outermost hash does not match the final body, **or** some layer's `child_hash` does not match its inner `response_hash` (§5.2bis 7f), **or** a `bytes` relay has `response_hash != child_content_hash` (§6 7g generalized), **or** the innermost relay hop's `child_content_hash` does not anchor the body it forwarded (server-side receipt check) | 🔴 |
| `chain_truncated` | chain depth less than the registry-declared `expected_hop_count` or layer-declared `hop_count` (§16) | 🔴 |
| `unknown_key_i` | layer i's `key_id` not in the registry / not bound to that deployment | 🔴 (**not configurable to 🟡**) |
| `stale_i` | layer i's timestamp outside the window [now±300s] **or** chain monotonicity violation (E_i ≥ E_{i+1}; no separate `time_order` code) | 🔴 |
| `replay` | nonce already seen (cache scope `(key_id, nonce)`) | 🔴 |
| `request_mismatch` | client_digest/nonce do not match this request; or strict mode: request_hash != sha256(request_body) | 🔴 |
| `bad_signature_i` | layer i signature failed | 🔴 |
| `child_hash_missing` | relay layer missing `child_hash` | 🔴 |
| `child_content_hash_missing` | relay layer missing `child_content_hash` (mandatory mode-tagged receipt anchor) | 🔴 |
| `deployment_unknown` | no registry record for `deployment_id`; **🟡 only for the origin layer**, non-origin layer → 🔴 | 🟡 (origin) / 🔴 (other layers) |
| `deployment_mismatch` | registry binding mismatch: `key_id`/deployment/role binding broken, or `signing_keys[].valid_until` expired | 🔴 |
| `policy_violation` | endpoint policy violation: declared `signs_every_response` but the response is missing a signature (§16), or the §14 fallback target is not in the `upstreams_allowed` whitelist | 🔴 |

> **Note**: a weights/engine manifest anchoring mismatch **produces no error code** — the verification
> status does not change (valid/green), and the mismatch is presented as a client-policy-layer block (`policy.block=true`);
> the origin-layer `deployment_unknown` is the only 🟡 degradation shape (non-origin layer unknown → 🔴). Severity is determined by "code + role".

---

## 10. Security Properties and Boundaries

**Covered**: impersonation; content tampering (detection path is mode-specific, see §5.2 and ADR-023: `bytes` consecutive hop → 7g chain-level rejection;
`jcs` hop → §10bis attribution evidence + **client mandatory block**); replay; model downgrade substitution
(origin.model + registry); envelope stripping (**v0.6: detectable via signing policy declaration + hop count, §16**); multi-hop relay;
a gateway secretly modifying the body (hash mismatch); **a gateway re-serializing the body** (v0.7: `jcs` mode makes it no longer cause false alarms,
while real content modifications are still detected — via attribution evidence and the client block policy, ADR-023); request substitution (the origin actually computes `request_hash`, §5.1).

**Capability degradation brought by v0.7 `hash_mode` (honest disclosure, ADR-020)**: when a layer declares `hash_mode: jcs`,
that layer only guarantees "**content** has not been modified", and no longer guarantees "**bytes** have not been modified". Specifically:
- **serialization-layer differences** such as field order and whitespace are not treated as tampering at that layer; **content-layer differences change that hop's content hash** —
  including gateway-injected empty containers (measured: LiteLLM injects `choices[].provider_specific_fields: {}`):
  faithful re-signing keeps the chain valid, modifications are exposed via §10bis attribution; at mode boundaries (bytes↔jcs) attribution degrades to
  "unattributable", the client does not block (ADR-027 honest disclosure). A deployed LiteLLM relay
  normalizes these injection artifacts before re-signing (ADR-021 #1 `normalize_litellm_artifacts`), so the emitted chain is clean;
- **add/remove/value change** of any field still changes that hop's content hash: `bytes` consecutive hop → 7g direct 🔴; on a `jcs` hop, if the modifying party re-signs faithfully, the chain may remain valid, but §10bis attribution points to that hop and **the client MUST block (🔴, ADR-023 #2)** — the verification layer does not degrade status (ADR-023 #1), blocking is a client-layer policy;
- the client can see each layer's `hash_mode` and annotate in the UI "this hop only provides content-level guarantees" (§15).
- ⇒ if the strongest guarantee is needed, one should deploy a **direct connection** or **byte-faithful** link (all `bytes`).

**Not covered (honest boundaries, v0.6)**: what the signature proves is "**who signed what + not modified**"; it does **not** prove:
- the content is **true** (the model may produce wrong/harmful content, and the signature still holds);
- "the model **actually** generated it" (the generator may sign a "fake model name" while the weights are indeed what it claims — registry weights are self-reported);
- the key **represents some organization** (at the key level only integrity is proven, cf. chueayen draft §8: an embedded public key proves integrity, not the signer's identity);
- a relay legitimately reading the prompt; complete compromise of the endpoint/private key; the client itself being compromised.

> **Attribution = Evidence, not verdict** (v0.6, cf. Tsyrulnikov draft): the §10bis output is **responsibility-attribution evidence**, not a ruling — final responsibility attribution requires audit anchoring such as gateway logs/CT; without anchoring it outputs "unattributable" (see §10bis).

### 10bis Attribution: which hop the erroneous content came from (v0.6: Evidence, not verdict)

> **Positioning (v0.6, cf. Tsyrulnikov draft "Evidence not verdict")**: this section's output is **responsibility-attribution evidence**, not a ruling.
> A signature can only prove "who signed what + not modified"; **final responsibility attribution requires audit anchoring such as gateway logs/CT/audit records**.
> Without anchoring, the protocol honestly outputs "**unattributable**", not a guess at a "responsibility interval" (conservative degradation).

Let the chain be `E0…Ek` (E0 outermost, Ek=origin), and the final body's hash `H = digest(E0.hash_mode, final body)`.
For each layer compute `match_i ⇔ E_i.response_hash == digest(E_i.hash_mode, final body)` — **recomputed per that layer's own
`hash_mode`** (ADR-027: must not apply the outermost mode to all layers). All `match_i` true is the clean case (e.g. an all-`jcs` chain with no content change), **not** a property every honest chain has: a re-serializing relay or the recommended mixed topology (origin `bytes` + relay `jcs`) makes some inner `match_i` false without tampering — interpret it via the mode-aware comparison below, not as tampering by itself.
Every relay layer must carry `child_hash` (§6e): the hash of **the response that layer actually received** (from the next hop toward the origin), pinning each layer's "received perspective". Every relay layer additionally carries `child_content_hash` (§4/§6e, v0.7/ADR-031): the digest of that received response computed in **that layer's own `hash_mode`** — a mode-tagged receipt anchor, comparable with the client's own recomputation at that hop (unlike `child_hash`, which lives in the upstream mode).

| Observation | Conclusion (evidence) |
|---|---|
| all true | the content is exactly what the origin signed → **evidence points to the origin** (poisoning happened on the generation side/model behavior); responsibility attribution still requires audit anchoring |
| some true, some false | let `j = max{i : match_i}`: `E_j` is **the first layer (counting from the origin side) that endorses this content**. `j < k` ⇒ **evidence points to layer j (relay)**: it tampered then re-signed; its inner layers (j+1…k) signed the original content, hence mismatch |
| some true, some false (`j = k`, the only matching layer is the origin) | the final content is what the origin signed ⇒ **evidence points to the origin**; each relay layer's `response_hash` mismatching the final content is listed separately as an anomaly clue (`hash_mode` drift or that layer signed different content), **must not be phrased as "points to the relay"** |
| all false | the final body is not covered by any envelope (may have been wholesale replaced) → **unattributable**, but it can be determined that "the content is untrustworthy" |
| an outer layer also signed a mismatching parent | outer layers (0…j-1) forwarded/re-signed knowing the parent hash did not match → mark as **violating forwarder** (negligence or collusion) |

> **Mode-aware comparison (ADR-027 / ADR-031)**: the "E_j tampered then re-signed" determination in the table above depends on comparing
> `E_j.child_hash` with `E_j.response_hash` — that comparison is **only valid when both are products of the same `hash_mode`**.
> At mode boundaries (e.g., origin `bytes` + relay `jcs`), `child_hash` (the bytes digest of the received content)
> and `response_hash` (the jcs digest of the emitted content) are **cross-algorithm incomparable**: no "points to the relay"
> conclusion is drawn **from that comparison alone**. **Content divergence at a boundary is nevertheless caught** via the
> mode-tagged `child_content_hash` anchor (ADR-031): at every **jcs** relay the client recomputes `digest(jcs, final body)`
> and compares with that hop's `child_content_hash` — a mismatch is same-mode evidence that the hop signed content different from
> what it received ⇒ **evidence points to that hop (relay)** + `signed_different_content=true` + the client MUST block (§10bis
> client mandatory block policy below); at **bytes** relays the generalized 7g hard invariant (§6 step 7g) rejects the chain
> (`chain_hash_mismatch`). Same-mode `child != response` ⇒ attribution points to that hop + the client MUST block (ADR-023), unchanged.
> Earlier unattributable boundary behavior is **superseded**; "unattributable" survives at boundaries only as a fallback
> (seal-failed chains — content altered after the last hop emitted it; the coordinated-lie residual disclosed in §12). The shapes are pinned by
> `signing/tests/test_hash_mode.py` / `test_verify.py` mixed-mode unit tests, the mixed-mode vector
> (`v07_mixed_bytes_origin_jcs_relay_valid`, expected attribution now "relay" for injected content), and attack-matrix S07 (honest boundary ⇒ no block) / S19 (malicious boundary tamper ⇒ block + finger).

**child_hash narrowing boundary (v0.6)**: compare `child_hash_{i-1}` with `response_hash_i` for adjacent layers —
if layer `i` claims to have emitted `X` (`response_hash_i`) while layer `i-1` actually received `Y` (`child_hash_{i-1}`, `Y≠X`),
then the modification happened at layer `i`; if `response_hash_i ≠ child_hash_i`, then layer `i` signed content that does not match what it received.
**ADR-031 addition**: for jcs layers the same narrowing is available mode-locally — `digest(jcs, final body) ≠ child_content_hash_i` proves layer i signed
content different from what it received, **even across a mode boundary** (the anchor lives in layer i's own mode); for bytes layers the generalized 7g
invariant (`response_hash == child_content_hash`) makes any divergence a chain-level rejection.
On this basis, most cases can distinguish "`j` tampered and misreported the hash" from "`j-1` tampered and reused `j`'s old envelope".

**Boundary case (boundary ambiguity: output "unattributable")**: if layer `j` tampered with the content but **kept the old hash** in the envelope,
and `child_hash` is also missing/inconsistent, then from the envelope alone it is still impossible to distinguish
"`j` tampered and misreported the hash" from "`j-1` tampered and reused `j`'s old envelope".
- **with audit anchoring**: combined with gateway logs/CT/audit, one can determine down to the specific layer;
- **without audit anchoring**: the protocol output is written as "**unattributable**" (content untrustworthy, cannot be located to a layer),
  **never outputting a "responsibility interval [j-1,j]"** — an interval is not a valid basis for responsibility attribution;
  outputting an interval would create the illusion of "located" and could be used by collusion for whitewashing.
- if the tamperer **re-signs faithfully** (necessarily so in the normal case, because it must cover the new content), `child_hash` + hash comparison can directly locate the tamperer — and since v0.7/ADR-031, the mode-tagged `child_content_hash` anchor locates it **even at mode boundaries** (jcs hops: same-mode recomputation; bytes hops: hard 7g invariant).

Key points:
- this determination does not depend on either party's self-report, only on the fact that "each layer's signature covers its declared hash + child_hash pins the received perspective";
- the inner layers need not provide the original body (hash equality is sufficient);
- collusion scenario: the inner layer tampers, the outer layer cooperates in re-signing — `child_hash` + audit anchoring can pin responsibility to a specific deployment/certificate;
  without anchoring, **do not output a definite interval**, to avoid whitewashing.

**Client mandatory block policy (v0.7/ADR-023, 2026-12-06)**: "attribution = Evidence, not verdict" constrains the **verification-layer status semantics** — the verification layer does not degrade status because of attribution. The **client layer** (cli-verifier, dsh-plugin) MUST convert the attribution evidence "some relay hop has `child_hash != response_hash`" (that hop signed content different from what it received) into a **block decision**: refuse to execute tool calls, refuse to present the content as true; the prompt takes the form "content was modified at hop *j* (attribution evidence); the rest of the chain is valid". Implementation primitive: `signing/verify.py::client_block_policy()` (with regression vectors). The attack matrix records both the verification output (🟢+attribution) and the client's final decision (🔴). **Trigger condition (ADR-027 / ADR-031)**: blocking targets evidence with `signed_different_content=true` — (a) **same-mode-comparable** `child_hash != response_hash`, and (b) since ADR-031, **`child_content_hash` mismatch** at a jcs hop (`digest(jcs, final body) != child_content_hash`, same-mode recomputation, including at mode boundaries). "Unattributable" fallback evidence (seal-failed chains; coordinated-lie residual under an actively malicious boundary relay, §12) does not trigger blocking — its honest disclosure is in the "mode-aware comparison" note above and §12.

The client should display one line of **attribution conclusion** in the UI (v0.6: evidence location + unattributable degradation):

```
Responsible party (evidence): origin (deployment origin-demo-01) — content signed by the generation side, no relay modification seen [responsibility attribution requires audit anchoring]
Responsible party (evidence): relay (deployment relay-demo-01) — that layer's hash matches the final content, inner layers mismatch [responsibility attribution requires audit anchoring]
Unattributable: content not covered by any envelope
Unattributable: the boundary layer cannot be distinguished from the envelope alone (kept the old hash + child_hash inconsistent), audit anchoring is needed for further determination
Layer 0 (relay) — child_content_hash does not match digest(jcs, final content) (same-mode recomputation, ADR-031) — that layer signed content different from what it received [responsibility attribution requires audit anchoring]
Unattributable: fallback shapes only — seal-failed chain (content altered after the last hop emitted it) or the coordinated-lie residual (§12); audit anchoring is needed for further determination
```

---

## 11. Versioning and Compatibility

- the envelope carries `v`; **unknown `v` must be rejected (REJECT(unsupported)), no fallback to old versions** (v0.6) — prevents downgrade attacks;
- the envelope schema is a **closed whitelist** (§9 `unknown_field` → 🔴): any new field added to the envelope would be rejected by old clients as an unknown field ⇒ **adding an envelope field must bump `v`** (note: the body layer tolerates additive members like `llm_signature`, whereas the envelope itself is closed);
- body-level new members are another class: `llm_signature` (and future body-channel fields) are **invisible** to pre-v0.7 clients (they only parse OpenAI standard fields, and `llm_signature` is passed through/ignored as an unknown body member), so no need to bump `v`;
- semantic changes / adding required fields bump `v`, and old clients reject; see §17 for changes.

---

## 12. Relay Contract

**Allowed**:

| Action | Notes |
|---|---|
| Generator: add the `X-LLM-Signature` header | does not modify the body (**direct-connection scenario only**; when it will be relayed, must switch to the body channel, §2.1) |
| Generator: write the top-level body `llm_signature` | allowed from v0.7; usable for cross-gateway chains |
| Passthrough relay: add its own header | must not touch the body/generator envelope |
| Re-signer: replace the top-level body `llm_signature` | only this one field; the rest of the body's **content** unchanged |
| Re-signer: declare `hash_mode` as `jcs` | if this hop re-serializes the body (e.g., LiteLLM), it **must** declare faithfully |
| Re-signer: record the received content as `child_content_hash` | **mandatory** (v0.7/ADR-031): the digest of the body received, in this hop's own `hash_mode`; enters the signing input; `bytes` relays must emit the received bytes verbatim (7g generalized) |
| Re-signer: write meta-info such as `requested_model` in the envelope | appended information only enters the envelope |
| content-based routing/fallback | each origin signs separately, and the chain tells the client who it actually is |

**Forbidden**:

| Action | Consequence |
|---|---|
| modify the **value** of any field of `model`/`id`/`created`/`choices`/`usage` | `bytes` consecutive hop: 🔴 7g `chain_hash_mismatch`; `jcs` hop: §10bis attribution evidence + client mandatory block (ADR-023) |
| re-sign but `child_hash` unequal to the upstream `response_hash` | 🔴 `chain_hash_mismatch` (7f; the re-signer should refuse to re-sign in the pre-check before re-signing, §5.2bis) |
| re-sign but `child_content_hash` does not anchor the received body (lying receipt record) | 🔴 downstream server-side receipt check refuses to extend the chain; on the client: jcs hop → §10bis evidence + mandatory block; bytes hop → generalized 7g `chain_hash_mismatch`. **Disclosed threat-model residual (coordinated lie)**: across a `bytes` origin → `jcs` relay boundary, an actively adversarial relay holding a registered signing key can fabricate `child_content_hash = response_hash = sha256(jcs(modified_body))` while keeping `child_hash = origin.response_hash` (since the client cannot inspect the origin's raw bytes); defending against an actively malicious boundary relay requires homogeneous chains, origin-side dual commitment (future version), or out-of-band audit anchoring. |
| use a `jcs` declaration to cover **content** modifications (e.g., modifying `choices[].message.content`) | `jcs` only tolerates serialization differences: faithfully re-signed content modifications → §10bis attribution + the client MUST block (ADR-023); keeping the old hash/misreporting → 7f mismatch 🔴 |
| misreport `hash_mode` (e.g., actually re-serializing but declaring `bytes`) | 🔴 the downstream recomputation necessarily mismatches (forced to declare faithfully) |
| strip any layer's envelope | 🔴 |
| replace nonce/client_digest | 🔴 `chain_mismatch` |
| replay an old response | 🔴 `replay` |

> In one sentence: **a gateway can only "endorse by signing", not "edit content"**; to record a request alias, write it into its own envelope.

---

## 13. Re-sign Mode

1. the gateway receives the upstream response and first fully verifies the upstream chain (recursing to the origin);
2. the gateway **preserves the response body as-is** (except its own `llm_signature`) and computes `response_hash`;
3. it signs with its own certificate, `role=relay`, and `parent` holds the upstream outermost envelope verbatim;
4. it **replaces** the top-level body `llm_signature` with this layer's envelope, the old envelope goes into `parent` (there is always exactly one at the top level);
5. the client verifies from the outermost layer to the origin and displays the chain.

---

## 14. Fallback Semantics (allowed)

- falling back to another deployment is allowed, provided that **the origin information is verifiable** (the registry exists and the manifest matches);
- the client default is 🟢 + annotation: "requested A → actually generated B";
- the origin is not in the registry → 🟡; the manifest does not match → 🔴;
- **strict whitelist (enforced, ADR-028 / 2026-12-06)**: when a relay record declares `upstreams_allowed`, the target origin `deployment_id` of its fallback (that layer's `model` ≠ the envelope's `requested_model`) **must be listed**; violation → 🔴 `policy_violation` (client block). **declared-only**: relays that do not declare this field are not subject to this constraint (forward compatibility); the enforcement point is the per-layer check in the reference verifier, verified by attack-matrix fallback tests.
- **client-anchored fallback signal (enforced, ADR-030 / 2026-12-06)**: the whitelist trigger must not rest on the relay's self-reported `requested_model` alone — a gateway evades it by **omitting** `requested_model` or by **lying** (`requested_model` = `model`). The client's own request is the detection-grade anchor: the reference CLI parses the `model` field of the request body (best-effort) and passes it as `client_requested_model`; a layer declaring `upstreams_allowed` is then whitelist-checked when **either** signal shows a fallback (self-reported mismatch **or** served model ≠ client-requested model). Violation → 🔴 `policy_violation` as above. **Residual (disclosed)**: with no anchor (non-JSON request / no `model` field) only the self-reported path applies — the omission/lying evasion survives in that mode; registry governance + weights anchoring remain the backstop. Alias-rewriting gateways: a declaring relay whose served model legitimately differs from the client's request must still whitelist every deployment it can fall through to (that is the governance the field exists for).

---

## 15. Chain Display Contract (client UI requirements)

The client **must** expand layer by layer; giving only an overall status is not allowed; each layer displays at least:

| Item | Notes |
|---|---|
| layer index and role | `0 relay` … `k origin` |
| signer | `key_id` + trust-store display name (v0.7 has no X.509 certificates: keys are out-of-band SPKI pins, §8; if certificates are introduced in the future, Subject may be appended as display metadata without changing verification semantics) |
| trust state | `pinned` / `trusted` / `unknown` / `untrusted` (registry pin semantics; X.509-style certificate states are reserved display items, not implemented in v0.7) |
| key_id, deployment_id, model, requested_model | that layer's declared values |
| per-item checks | signature, hash, time, replay, registry, each ✅/⚠️/❌ |
| raw envelope | expandable to view the JSON |

Aggregation: **overall status = worst layer**; additionally list separately "content trustworthiness (origin)" and the **attribution conclusion** (§10bis).

Plugins may configure "whether to display relay layers" (showing only origin is also fine), but **attribution computation and storage must not be omitted**;
hiding the display does not mean hiding the evidence.

---

## 16. Signing Policy Declaration (v0.6)

> Source: inspired by DNS/DMARC policy declarations — make "suppressed signatures" **detectable**, rather than merely "missing".
> Problem: under v0.5 a client seeing "no signature/no envelope" can only judge "unsigned", unable to distinguish "this endpoint never signs" from "signed but stripped".

**Mechanism**:

1. **Signing policy declaration**: the provider (origin and/or each relay) declares its signing policy in the registry/trust store:
   - `signs_every_response: true` — declares "I sign every response";
   - then a client seeing that endpoint's response **missing a signature/empty envelope** can judge "**violation**" (🔴 `policy_violation`), rather than merely "unsigned" (⚪/🟡);
   - endpoints that do not declare this policy are still judged "unsigned" per v0.5 (not treated as a violation).
2. **Hop count and stripping detection**:
   - **Per-layer `hop_count` (verified when present)**: an envelope may carry optional `hop_count` (integer ≥ 1 indicating chain depth at signing time: `len(chain) - i`). When present in layer `i`, both the client verifier and `verify_upstream_chain` verify `hop_count == len(chain) - i`: a smaller depth than expected triggers 🔴 `chain_truncated`, while a structurally inconsistent count triggers 🔴 `invalid_envelope`. (`chain_tip` remains optional/reserved.)
   - **Registry-driven `expected_hop_count` (2026-12-06)**: among the deployment records appearing on the chain, those that declare `expected_hop_count` — the client takes their **strictest** (maximum) value as the minimum chain depth (also taking the max with the caller's explicit parameter — a registry declaration cannot be lowered by the caller); less than that value → 🔴 `chain_truncated`. **All endpoints that may appear on the chain should declare** — otherwise, after that endpoint's envelope is stripped, no declarer remains on the chain and registry-only detection fails;
   - **Stripping an outer envelope** reduces the chain length relative to inner `hop_count` or registry `expected_hop_count`, making outer-layer stripping detectable (🔴 `chain_truncated`).

**Signature verification hookup**: §6 checks both mechanisms — an endpoint declaring `signs_every_response` while the response is missing a signature → REJECT(policy_violation); hop count mismatch or depth less than declared/expected → REJECT(chain_truncated) / REJECT(invalid_envelope).

> Note: registry-based policy enforcement (ADR-016) depends on the signing policies of endpoints registered in the registry/trust store; endpoints with unregistered policies are unaffected unless inner layers assert `hop_count`.

---

## 17. Changelog

| Version | Date | Changes |
|---|---|---|
| 0.1 | 2026-12-05 | initial draft |
| 0.2 | 2026-12-05 | `client_digest` + `nonce`; hash excludes model; relay contract and re-signing |
| 0.3 | 2026-12-05 | multi-layer signing chain (≤8); fallback allowed; location constraints; chain hash |
| 0.4 | 2026-12-05 | gateways must not modify the upstream response, only append information; hash covers the entire body; `requested_model` only enters the envelope |
| 0.5 | 2026-12-05 | unique `llm_signature`; JCS/RFC 8785 (UTF-16 key order); time monotonicity; nonce lowercase and cache scope; manifest encoding |
| 0.6 | 2026-12-05 | origin actually computes `request_hash` (ADR-003/ADR-009); byte-level sealing; registry key binding; `child_hash` + attribution=Evidence with `unattributable` degradation; signing policy declaration |
| **0.7** | **2026-12-06** | **Dual `hash_mode` & receipt anchoring (ADR-020 / ADR-025 / ADR-027 / ADR-028 / ADR-030 / ADR-031)**: `hash_mode` (`bytes` default / `jcs`); origin writes body `llm_signature` for cross-gateway compatibility; mandatory relay `child_content_hash` mode-tagged receipt anchor + server-side `verify_upstream_chain` receipt check; generalized 7g invariant for `bytes` relays + mode-aware §10bis attribution and mandatory client blocking; closed whitelist envelope schema with strict validation (`invalid_envelope`, `encoding_error`, `jcs_error`, `chain_truncated`, `policy_violation`, `child_content_hash_missing`); `hop_count` semantic verification when present; client-anchored fallback whitelist check (`upstreams_allowed`); finalized SSE streaming signature aggregation |
