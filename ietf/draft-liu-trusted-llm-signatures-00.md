# Trusted LLM Response Signatures

draft-liu-trusted-llm-signatures-00

Intended status: Informational

Author: Feng Liu
Organization: China OSS (Open Source Software) Promotion Union
Email: dahema@me.com
Country: China

Date: 7 December 2026

## Abstract

LLM inference responses frequently traverse multiple network hops -- API
gateways, reverse proxies, and inference relays -- before reaching the
client. Any hop can silently alter the content: substituting a different
model, tampering with the answer, or answering a substituted request.
This document specifies a wire protocol for multi-hop LLM response
signing. Each hop that handles an LLM response emits an Ed25519
signature envelope bound to the response content, the request it answers,
and that hop's identity in an out-of-band registry. Envelopes nest
through `parent` links, forming a chain from the outermost relay to the
innermost generator (origin). Two hash modes -- byte-exact sealing
(`bytes`) and canonical-JSON content anchoring (`jcs`) -- allow chains to
traverse gateways that legitimately re-serialize responses, while
mandatory per-hop receipt anchors (`child_hash`, `child_content_hash`)
keep content divergence attributable and client-blockable. This document
specifies the envelope format, canonicalization profile, signing inputs,
client verification algorithm, error codes, streaming aggregation,
registry records, relay contract, fallback semantics, privacy and security
considerations, client display and mandatory block policy, and
signing-policy declarations. A reference implementation, protocol test
vectors, and an attack matrix accompany this document.

## Status of This Memo

This Internet-Draft is submitted in full conformance with the provisions
of BCP 78 and BCP 79.

Internet-Drafts are working documents of the Internet Engineering Task
Force (IETF). Note that other groups may also distribute working
documents as Internet-Drafts. The list of current Internet-Drafts is
available at https://datatracker.ietf.org/drafts/current/.

Internet-Drafts are draft documents valid for a maximum of six months and
may be updated, replaced, or obsoleted by other documents at any time. It
is inappropriate to use Internet-Drafts as reference material or to cite
them other than as "work in progress."

This Internet-Draft will expire on 10 June 2027.

Copyright (c) 2026 IETF Trust and the persons identified as the document
authors. All rights reserved.

This document is subject to BCP 78 and the IETF Trust's Legal Provisions
Relating to IETF Documents (https://trustee.ietf.org/license-info) in
effect on the date of publication of this document.

## Table of Contents

1.  Introduction
    1.1. Problem Statement
    1.2. Solution Overview
    1.3. Relationship to Related Work
    1.4. Conformance Language
    1.5. Notation and Conventions
2.  Terminology and Architecture
3.  Envelope Location and Nesting Rules
    3.1. Location (by Role)
    3.2. Generator Envelope (Header Channel)
    3.3. Re-Signer Envelope (Body Channel)
    3.4. Constraints
4.  Canonicalization
5.  Signing Input
6.  Hash Definitions
    6.1. client_digest, request_hash, and nonce
    6.2. response_hash (hash_mode Dual Mode)
    6.3. Chain Hash Consistency (Mandatory)
    6.4. Model Label
7.  Signature Verification Algorithm (Client)
8.  Streaming
9.  Registry Record
10. Error Codes
11. Security Considerations
    11.1. Covered Properties and Honest Boundaries
    11.2. Attribution: Evidence, Not Verdict
    11.3. Key Lifecycle, Clock Dependency, and Resource Limits
12. Privacy Considerations
    12.1. Transport Confidentiality
    12.2. Non-Repudiation, Deniability, and Erasure
    12.3. Infrastructure Topology and Routing Metadata
    12.4. Request Correlation, Replay Caches, and Log Minimization
13. Versioning and Compatibility
14. Relay Contract
15. Re-Sign Mode
16. Fallback Semantics
17. Chain Display Contract
18. Signing Policy Declaration
19. IANA Considerations
20. Reference Implementation
21. References
    21.1. Normative References
    21.2. Informative References
Appendix A. Protocol Test Vectors
Appendix B. Third-Party Verification Walkthrough
Author's Address

---

## 1. Introduction

### 1.1. Problem Statement

An LLM inference deployment is rarely a single machine reachable directly
by its clients. A typical production topology places the inference engine
(which actually runs the model weights -- the **origin**) behind one or
more intermediate hops: load-balancing API gateways, LiteLLM-class
protocol proxies, reverse proxies, and customer-facing relays. Each hop
terminates and re-emits the HTTP response; some deserialize and
re-serialize the JSON body, some inject provider-specific fields, and
some route requests to different upstream deployments.

Without cryptographic evidence, the client cannot answer basic questions
about the response it just received:

- Which deployment (which weights, which engine build) actually produced
  this content?
- Was the content modified by any intermediate hop -- silently downgraded
  to a smaller model, filtered, or tampered with?
- Does the response actually answer the request that was sent, or did an
  intermediate hop substitute a different request?
- If the content is wrong, which hop is responsible?

Existing IETF work addresses related ground -- provenance seals for model
artifacts, attestation receipts for inference decisions, and general HTTP
message signatures -- but a response crossing multiple signing-relevant
hops through JSON-re-serializing gateways needs a portable nested
*chain*: each hop MUST be able to endorse what it emitted without
altering what upstream hops signed, and the client MUST be able to
verify the whole chain offline. That is the scope of this document.

### 1.2. Solution Overview

The protocol defines a **signature chain** carried in the LLM response
body (or, for direct connections, in a response header):

- Each hop emits one **envelope**: an Ed25519 signature ([RFC8032]) over
  a canonical JSON structure binding `deployment_id`, `role`, `model`,
  request digests, a session-bound `nonce`, a response content hash, and
  an issuance timestamp.
- Envelopes **nest** through a `parent` field: a re-signer moves the
  upstream envelope verbatim into `parent` and replaces the top-level
  signature slot with its own. The chain is a linked list from the
  outermost relay (E0, closest to the client) to the innermost origin
  (Ek), with a default maximum depth of 8.
- A **registry** (Section 9) binds each `deployment_id` to its signing keys
  (`key_id` -> SPKI pin), role, and declared policy. Verification requires
  every `key_id` to exist in the registry record of the layer that names
  it; online resolution and trust-on-first-use (TOFU) are forbidden.
- **Two hash modes** reconcile byte-exactness with gateway reality:
  `bytes` seals the exact response bytes (strongest guarantee; used for
  origin-direct and byte-faithful links), while `jcs` anchors the
  *content* via an RFC 8785 canonicalization profile (used by hops that
  legitimately re-serialize). Each layer declares its mode in a signed
  field; mixed-mode chains are legal and the recommended gateway topology
  is origin `bytes` + relay `jcs`.
- **Mandatory receipt anchors** make tampering attributable: every relay
  signs `child_hash` (the digest of the response it *received*, in the
  upstream hop's mode) and `child_content_hash` (the same received
  content, digested in *its own* mode). The client recomputes what it can
  and converts same-mode divergence evidence into a **mandatory block**
  (Section 11.2).
- A **signing-policy declaration** (`signs_every_response`), optional
  per-layer `hop_count`, and registry-driven `expected_hop_count` upgrade
  envelope stripping from "undetectable" to "detectable" (Section 18).

Three design principles shape every section:

1. **Honest degradation.** When a layer declares `hash_mode: jcs`, the
   protocol stops claiming byte-level fidelity for that layer and claims
   content equivalence only (Section 6.2, Section 11.1).
2. **Evidence, not verdict.** Attribution output is evidence about which
   hop signed different content; final responsibility attribution
   requires out-of-band audit anchoring (gateway logs, transparency
   logs). Without anchoring the protocol outputs "unattributable" rather
   than inventing a responsibility interval (Section 11.2).
3. **Fail-closed.** Unknown versions, unknown fields, unknown keys, lone
   surrogates, duplicate keys, and missing mandatory anchors are hard
   rejections, never silent degradations (Section 7, Section 10).

This document specifies wire protocol version **0.7** (envelope field
`v: 1`).

### 1.3. Relationship to Related Work

Four IETF specifications address adjacent ground; this document is
designed to be read alongside them:

- **HTTP Message Signatures** [RFC9421]: provides general-purpose
  cryptographic signatures over HTTP header fields and content digests.
  However, LLM API proxies routinely terminate HTTP connections, drop
  upstream response headers, and deserialize/re-serialize JSON response
  bodies. An [RFC9421] header signature does not survive header-dropping
  gateways and breaks whenever a gateway reorders JSON keys or
  re-formats whitespace. This protocol therefore places a self-contained
  nested JSON envelope inside the response body when crossing gateways,
  supports content-level `jcs` hashing alongside byte-exact `bytes`
  sealing, and binds hop-by-hop receipt anchors (`child_hash`,
  `child_content_hash`) needed for multi-hop provenance attribution.
- **AIRP Provenance Seal and Serving Register** [AIRP]: defines a
  separated provenance seal binding model identity to artifacts and a
  serving register. This document borrows the register concept (Section 9 binds
  deployments to signing keys and policy) and the DNS/DMARC-inspired
  signing-policy analogy (Section 18), but operates per hop on live inference
  responses rather than artifacts at rest.
- **Enforcement Attestation Receipts for AI Inference Decisions**
  [CHUEAYEN]: attests enforcement decisions around inference. Both
  protocols require identical JSON canonicalization: [CHUEAYEN]
  documented a divergence between TypeScript (UTF-16 key order) and
  Python (code-point order) verifiers on a non-BMP identifier. Section 4
  therefore pins [RFC8785] key ordering by UTF-16 code units and mandates
  shared test vectors.
- **Attested Inference Receipt (AIR): A COSE/CWT Profile**
  [TSYRULNIKOV]: a RATS-style attested-inference receipt whose "evidence,
  not verdict" philosophy is adopted in Section 11.2. A COSE/CWT encoding of
  these envelopes is left for future work.

### 1.4. Conformance Language

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
([RFC2119], [RFC8174]) when, and only when, they appear in all
capitals, as shown here.

### 1.5. Notation and Conventions

- SHA-256 digests ([RFC6234]) are formatted as
  `sha256:<64 lowercase hex characters>`.
- The header channel encodes envelopes as unpadded base64url ([RFC4648],
  Section 5) of UTF-8 JSON ([RFC3629], Section 3.2); the body channel carries
  the envelope as a JSON object ([RFC8259], Section 3.3).
- The `sig` field for `alg: "ed25519"` is the raw 64-byte Ed25519
  signature ([RFC8032]) encoded as an 86-character unpadded base64url
  string ([RFC4648], Section 5; no trailing `=` padding).
- "Canonical JSON" means a **profile of** RFC 8785 ([RFC8785], JCS) with
  the number-domain narrowing and parsing constraints disclosed in Section 4.
  Implementations MUST NOT substitute language-default serializers.
- ASCII verdict tokens used throughout this specification: `ALLOW`
  (valid), `WARN` (allow with annotation / declared degradation), and
  `REJECT` (block / fail-closed rejection). Per-check display indicators
  are denoted `PASS`, `WARN`, and `FAIL`.
- `issued_at` is integer seconds since the Unix epoch; the freshness
  window is +/- 300 seconds (Section 7).
- Example values (`qwen3-0.6b`, `origin-demo-01`, `relay-demo-01`, key
  identifiers, signatures) are demonstration identifiers and MUST NOT be
  treated as production values or keys.

---

## 2. Terminology and Architecture

| Term | Meaning |
|---|---|
| **Generator (origin)** | Inference engine running the model weights; the innermost signer (Ek) of the chain. |
| **Re-signer** | Relay/gateway that verifies upstream and adds its own layer without altering upstream response content. |
| **Passthrough relay** | Transparent proxy that may add its own header without touching the body or generator envelope. |
| **Client** | Endpoint issuing the request and verifying the chain (e.g., CLI verifier or agent plugin). |
| **`deployment_id`** | Pseudonymous or opaque deployment identifier (e.g., `origin-demo-01`). |
| **`model`** | Externally visible model label (e.g., `qwen3-0.6b`). |
| **Trust anchor** | Out-of-band SPKI SHA-256 pin pre-provisioned in the registry on the verifier. |
| **Chain** | Linked sequence of `parent` envelopes from outermost E0 to innermost origin Ek (depth <= 8). |
| **Registry** | Authenticated document binding `deployment_id` to (`key_id`, SPKI, `role`, policy); see Section 9. |

Request and response flow across the chain:

```
            request ->               ->              ->
client  <-  E0 (relay)  <-  E1 (relay)  <-  ...  <-  Ek (origin)
            outermost                    ...         innermost
```

- The client forwards the request; the origin computes the request
  binding (`request_hash`, Section 6.1) over the request bytes it actually
  received.
- Each re-signer, before adding its own layer, fully verifies the
  upstream chain (recursing to the origin) and refuses to extend a chain
  whose innermost receipt record does not anchor the body it forwards
  (Section 6.3, Section 15).
- The client verifies from E0 inward: outermost hash recomputation,
  chain expansion along `parent`, per-layer registry/signature/time/
  replay checks (Section 7), then renders the chain and applies the mandatory
  block policy (Section 11.2, Section 17).

---

## 3. Envelope Location and Nesting Rules

### 3.1. Location (by Role)

| Role | Allowed Location | Notes |
|---|---|---|
| Generator (direct) | Response header `X-LLM-Signature` | Does not modify the response body; direct client to origin only. |
| Generator (relayed) | Top-level JSON member `llm_signature` | Only channel guaranteed to survive header-dropping gateways. |
| Passthrough relay | Own response header only | Must not modify body or generator envelope. |
| Re-signer | Replaces top-level body `llm_signature` | Moves upstream envelope into `parent`; content preserved (re-serialization tolerated only with `hash_mode: jcs`). |

Multi-hop deployments MUST use the body channel (`llm_signature`), because
gateways drop or overwrite upstream response headers. An origin that may
sit behind a gateway MUST emit its envelope in the top-level
`llm_signature` member with `role: "origin"` and MUST NOT include
`parent`, `child_hash`, or `child_content_hash`.

Note on HTTP header names ([RFC6648]): the names `X-LLM-Signature`,
`X-LLM-Nonce`, and `X-LLM-Request-Digest` are provisional experimental
header names inherited from early prototyping and used by the reference
implementation for informational interoperability only. Any future
Standards-Track specification SHOULD migrate to unprefixed names (such
as `LLM-Signature`, `LLM-Nonce`, and `LLM-Request-Digest`) per
[RFC6648].

### 3.2. Generator Envelope (Header Channel)

In direct connections, the origin encodes the envelope JSON in UTF-8 and
transmits it as unpadded base64url in `X-LLM-Signature`:

```
X-LLM-Signature: <base64url(UTF-8 JSON, no padding)>
```

Example origin envelope JSON (with a symbolic placeholder for the
86-character unpadded base64url Ed25519 signature):

```json
{
  "v": 1,
  "alg": "ed25519",
  "key_id": "9f2c1d7a4b8e0f31",
  "role": "origin",
  "deployment_id": "origin-demo-01",
  "model": "qwen3-0.6b",
  "client_digest": "sha256:5f1c...",
  "request_hash": "sha256:9b2e...",
  "nonce": "b3f1a4c09e2d8716a5f0123456789abc",
  "response_hash": "sha256:8a3d...",
  "issued_at": 1764891234,
  "sig": "<86-char unpadded base64url Ed25519 signature>"
}
```

For example, a valid Ed25519 `sig` over a canonical envelope is encoded
as the 86-character unpadded base64url string
`sXoVtBnQmCjVj2FNDw0RwgsEpsUhmQ4JNsPkRpeJNIqY1gbNaSHrse_tdemO7deXx-EuUNAuVoyfgap5Ev2LCA`.

### 3.3. Re-Signer Envelope (Body Channel)

```json
{
  "id": "chatcmpl-demo",
  "object": "chat.completion",
  "model": "qwen3-0.6b",
  "choices": [ ],
  "usage": { },
  "llm_signature": {
    "v": 1,
    "alg": "ed25519",
    "key_id": "relay-demo-01-k1",
    "role": "relay",
    "deployment_id": "relay-demo-01",
    "model": "qwen3-0.6b",
    "requested_model": "qwen3-0.6b",
    "client_digest": "sha256:...",
    "request_hash": "sha256:...",
    "nonce": "...",
    "response_hash": "sha256:...",
    "issued_at": 1764891235,
    "hash_mode": "jcs",
    "child_hash": "sha256:...",
    "child_content_hash": "sha256:...",
    "parent": "<canonical_json(upstream_envelope)>",
    "sig": "<86-char unpadded base64url Ed25519 signature>"
  }
}
```

**Wire format note:** `parent` MUST be a canonical UTF-8 JSON string
(not a nested JSON object). Furthermore, the string itself MUST already
be in JCS canonical form: decoding it and re-canonicalizing it MUST yield
the exact same UTF-8 string byte for byte. Any non-canonical encoding
differing in whitespace, key order, or number formatting MUST be
rejected with `invalid_envelope`.

### 3.4. Constraints

- `role` MUST be `origin` or `relay`.
- `parent` is REQUIRED when `role=relay` (canonical JSON string) and
  MUST NOT appear when `role=origin`.
- Nesting depth MUST NOT exceed 8 layers by default (configurable);
  exceeding the maximum is rejected with `depth_exceeded`.
- `requested_model` is OPTIONAL on relays and records the
  client-requested alias inside the envelope; it MUST NOT alter response
  body content.
- The response body MUST NOT have content fields added, removed, or
  modified other than replacing top-level `llm_signature`.
  Serialization-only changes are permitted only on hops declaring
  `hash_mode: jcs`.
- Top-level `llm_signature` MUST appear at most once; re-signers replace
  it with their own envelope while nesting the previous envelope inside
  `parent`.

---

## 4. Canonicalization

This protocol uses a strict profile of JSON Canonicalization Scheme
([RFC8785], JCS). All implementations MUST adhere to these rules:

1. Input and output are UTF-8 ([RFC3629]) without BOM; the envelope top
   level MUST be a JSON object ([RFC8259]).
2. Object member keys are sorted in ascending order by **UTF-16 code
   units** per [RFC8785] Section 3.2.3 (never Unicode code points or
   locale collation).
3. Separators are `,` and `:` with no extra whitespace.
4. Strings follow [RFC8785] escaping rules; non-ASCII scalar characters
   are serialized directly in UTF-8 without `\uXXXX` escaping.
5. Numbers serialize per ECMAScript `Number::toString` ([RFC8785]), with
   no leading zeros on integers; `NaN` and `Infinity` MUST be rejected.
   `-0` normalizes to `0` per [RFC8785] Appendix B. Values outside the
   IEEE 754 safe integer range (+/- (2^53 - 1)) or requiring exponential
   notation MUST be rejected with `jcs_error`. Timestamp fields such as
   `issued_at` are integers (`<= 2^53`).
6. Duplicate object keys MUST be rejected (never last-one-wins). Invalid
   UTF-8 byte sequences and lone UTF-16 surrogates (`U+D800` through
   `U+DFFF`, whether in raw UTF-8 or escaped `\uD800`..`\uDFFF` form) MUST
   be rejected with `jcs_error` by both the strict wire JSON parser and
   the canonicalizer. Implementations MUST NOT rely on permissive
   language-default JSON deserializers.
7. `null` values are preserved; omitted optional fields are not
   serialized.

**Profile restrictions relative to RFC 8785:** This document narrows
[RFC8785] in two explicit ways to guarantee byte-exact interoperability
across languages: (1) it rejects exponential notation and integers
outside `+/- (2^53 - 1)` with `jcs_error`, and (2) it specifies strict
parsing rules (duplicate keys, invalid UTF-8, and lone surrogates
rejected), whereas [RFC8785] leaves parsing to the caller. Both the
in-domain numeric boundary case (`tiny_decimal_ecma`: `1e-5` ->
`0.00001`) and all rejection cases are verified by shared vectors
(Appendix A) and unit tests. As documented in [CHUEAYEN], sorting keys by
code point rather than UTF-16 code units fails on non-BMP keys, so
shared non-BMP vectors are REQUIRED.

---

## 5. Signing Input

```
sign_input = canonical_json({
  v, alg, key_id, role, deployment_id, model,
  [requested_model],    // only when relay and present
  client_digest, request_hash, nonce, response_hash, issued_at,
  [hash_mode],          // bytes (default, omitted) | jcs
  [child_hash],         // required for relay; forbidden on origin
  [child_content_hash], // required for relay; forbidden on origin
  [parent],             // relay only; canonical string
  [hop_count],          // optional: chain depth >= 1 at signing
  [chain_tip]           // optional: 'sha256:<64 hex>'
})
```

- **Closed field whitelist:** Only the fields listed above plus `sig`
  (excluded from `sign_input`) are permitted at the top level of an
  envelope. Any unknown top-level field MUST trigger
  `REJECT(unknown_field)`. Origin envelopes MUST NOT carry `parent`,
  `child_hash`, or `child_content_hash`.
- **Explicit algorithm selection:** The signing algorithm is determined
  solely by `v` and `alg`. Implementations MUST NOT infer algorithms from
  key or signature length. Unsupported versions or algorithms MUST
  trigger `REJECT(unsupported)`. For `alg: "ed25519"`, `sig` MUST decode
  via unpadded base64url ([RFC4648], Section 5) to exactly 64 raw bytes
  ([RFC8032]); malformed base64url or wrong length fails verification.
- `request_hash` is computed by the origin over the request body bytes
  it received (Section 6.1) and forwarded unchanged by relays.
- `hash_mode` takes values `bytes` or `jcs`; missing means `bytes`.
  Invalid values trigger `REJECT(unsupported)`. Because `hash_mode` is
  inside the signed input, implementations MUST omit the field when
  using `bytes` rather than writing `"hash_mode":"bytes"` so canonical
  signatures match.
- `child_hash` is REQUIRED on every relay and equals the upstream
  envelope's `response_hash` computed in the upstream hop's `hash_mode`.
- `child_content_hash` is REQUIRED on every relay and equals the SHA-256
  digest of the received body (with `llm_signature` stripped) computed in
  *this relay's own* declared `hash_mode`. Origins MUST NOT include it;
  a relay omitting it MUST be rejected with `child_content_hash_missing`.
- `hop_count` and `chain_tip` are optional stripping-detection fields
  inside `sign_input`. Format violations (non-integer or `hop_count < 1`,
  or malformed `chain_tip`) MUST be rejected with `invalid_envelope`.
  Whenever `hop_count` is present on layer `i`, verifiers MUST verify
  `hop_count == len(chain) - i` (shortfall -> `REJECT(chain_truncated)`;
  other mismatch -> `REJECT(invalid_envelope)`). `chain_tip` remains
  optional/reserved for chain-head commitments, while default reference
  generators rely on registry-driven `expected_hop_count` (Section 18).

---

## 6. Hash Definitions

### 6.1. client_digest, request_hash, and nonce

Client requests carry the following provisional headers ([RFC6648]):

```
X-LLM-Nonce:          <32 lowercase hex, unique per request>
X-LLM-Request-Digest: sha256:<client-sent request body bytes>
```

- `client_digest` (echo, client intent): echoed by the origin from
  `X-LLM-Request-Digest` so the client verifies the response corresponds
  to its sent request even if a relay legitimately rewrote request
  parameters.
- `request_hash` (origin-computed request binding): computed by the
  origin via SHA-256 ([RFC6234]) over the actual request body bytes the
  origin received, passed through unchanged by relays. `client_digest`
  and `request_hash` MAY legitimately differ when a gateway rewrites
  requests; verifiers MUST NOT equate them by default. An opt-in strict
  mode (`strict_request_binding`) checks `request_hash ==
  sha256(request_body)` and rejects mismatches with `request_mismatch`.
  Verifiers SHOULD display all three digests (local request digest,
  `client_digest`, and `request_hash`).
- `nonce`: session/request binding; all layers in a chain MUST carry the
  identical 32-character lowercase hex value generated by the client with
  at least 128 bits of cryptographic entropy. Replay caches are scoped by
  `(key_id, nonce)` and MUST retain entries for at least the freshness
  window (+/- 300 s) after `issued_at`.

### 6.2. response_hash (hash_mode Dual Mode)

Each layer declares how its `response_hash` was computed via `hash_mode`
(default `bytes`).

#### 6.2.1. Mode `bytes` (Default -- Strongest)

```
response_hash = sha256(
  raw UTF-8 response body bytes with only the single
  top-level llm_signature member stripped at the byte level
)
```

- **Deterministic byte-level stripping and strict object scan:**
  Implementations MUST scan the entire top-level JSON object rather than
  stopping immediately after locating `llm_signature`. Duplicate
  top-level keys (including duplicate `llm_signature`) MUST be rejected
  with `invalid_envelope`, and trailing non-whitespace bytes after the
  closing `}` MUST be rejected with `encoding_error`. Only the exact
  top-level `llm_signature` key/value span and at most one adjacent comma
  are excised; all other whitespace and bytes enter SHA-256 verbatim.
  Implementations MUST NOT re-serialize before hashing in `bytes` mode.
- **Bounded content-coding removal:** When HTTP `Content-Encoding` (such
  as `gzip`, `deflate`, or `br`, [RFC9110]) is present, both signer and
  verifier MUST decode content codings first to obtain the decompressed
  octets before stripping and hashing. Implementations MUST enforce a
  maximum decompressed output size cap (default 32 MiB in the reference
  implementation) using bounded streaming decompression to prevent
  compression-bomb resource exhaustion; malformed streams, unknown
  encodings, or exceeded size limits MUST be rejected with
  `encoding_error`.
- Covers every response body field except `llm_signature` itself.

#### 6.2.2. Mode `jcs` (Content Anchor -- Gateway-Friendly)

```
response_hash = sha256(
  jcs(parsed JSON object with top-level llm_signature removed)
)
```

- Strips top-level `llm_signature`, canonicalizes the remaining JSON
  object under Section 4, and computes SHA-256 over the UTF-8 canonical bytes.
- Anchors *content equivalence* rather than byte equivalence: key
  reordering and whitespace changes do not alter the hash, whereas any
  field addition, removal, or value modification (including
  gateway-injected empty containers such as
  `provider_specific_fields: {}`) changes the hash.
- When a `jcs` hop alters content and re-signs faithfully, verification
  exposes the mismatch via Section 11.2 (`child_hash != response_hash` or
  `child_content_hash` mismatch), and the client MUST block (`REJECT`).
  Keeping the old hash causes step 7f to fail (`chain_hash_mismatch`).
  Consecutive `bytes` hops reject any content change at chain level in
  step 7g (`chain_hash_mismatch`).

#### 6.2.3. Mode Enforcement Rules

1. Each layer may independently use `bytes` or `jcs`; origin `bytes` +
   relay `jcs` is legal and recommended when crossing re-serializing
   proxies.
2. Verifiers MUST recompute hashes using each layer's declared
   `hash_mode` and MUST NOT apply the outermost mode across inner
   layers.
3. Because `parent` freezes inner envelopes as signed canonical strings,
   no downstream hop can rewrite an upstream `hash_mode` or
   `response_hash`.
4. Honest degradation: `jcs` relinquishes byte-level fidelity in favor of
   gateway compatibility; this tradeoff is disclosed in Section 11.1.

### 6.3. Chain Hash Consistency (Mandatory)

Each `response_hash` is verified immediately downstream by the next hop
(because upstream raw bytes no longer exist after a re-serializing
gateway), while the client recomputes only the outermost envelope's
`response_hash`:

```
Client:
  H_0 = digest(E0.hash_mode, final_body)
  require H_0 == E0.response_hash
  require E0.hash_mode in {bytes, jcs}

Relay before writing E_i:
  H_up = digest(E_up.hash_mode, received_body_bytes)
  require H_up == E_up.response_hash   // else REJECT
  E_i.child_hash = H_up
  E_i.child_content_hash = digest(E_i.hash_mode, received_body_bytes)
```

- Any assertion failure MUST produce `REJECT(chain_hash_mismatch)`.
- At every `jcs` relay, the client recomputes `digest(jcs, final_body)`
  and compares it against `E_i.child_content_hash`; mismatch yields
  attribution evidence pointing to that hop and triggers mandatory client
  blocking (Section 11.2).
- At every `bytes` relay, the hard invariant `response_hash ==
  child_content_hash` is enforced (Section 7 step 7g).
- A relay MUST refuse to extend an upstream chain whose innermost
  relay's `child_content_hash` does not match the body being forwarded.
- Warning: verifiers MUST NOT recompute inner layers' `response_hash`
  using the outermost `hash_mode`; compare `child_hash` vs
  `response_hash` only when both share the same `hash_mode`, and rely on
  `child_content_hash` (or `bytes` 7g) across mode boundaries.

### 6.4. Model Label

- `body.model` is covered by `response_hash`, while `envelope.model` is
  that hop's signed self-claim and does not mutually corroborate
  `body.model`.
- If a relay alters `body.model` and re-signs faithfully, `bytes` hops
  trigger step 7g `chain_hash_mismatch` and `jcs` hops trigger Section 11.2
  attribution plus mandatory client blocking.
- Model downgrade detection depends on anchoring `origin.model` against
  the registry record (Section 9) and weights manifest policy checks (Section 10).
  Clients SHOULD also compare and display whether `body.model ==
  origin.model`.
- Relays set `envelope.model` to the served model and `requested_model`
  to the client's request alias without altering the body.

---

## 7. Signature Verification Algorithm (Client)

Inputs: request body bytes `B`, HTTP response bytes and metadata `R`,
outermost envelope `E0`, trust store `T` (registry key bindings and
policy), replay cache `C`, and verification timestamp `now`.

```
1. Parse E0; unsupported v or alg -> REJECT(unsupported).
   Unknown v MUST NOT fall back to older versions.
2. Expand E0..Ek along parent (k <= max_depth - 1, default max 8):
   - depth > max_depth -> REJECT(depth_exceeded);
   - origin carrying parent -> REJECT(invalid_envelope);
   - duplicate top-level keys or trailing non-WS -> REJECT.
3. Innermost layer Ek MUST have role=origin;
   else REJECT(origin_missing).
4. All layers E0..Ek agree on nonce, client_digest, request_hash;
   else REJECT(chain_mismatch).
5. E0.client_digest == sha256(B) and E0.nonce matches client nonce;
   else REJECT(request_mismatch). In strict mode, also enforce
   E0.request_hash == sha256(B).
6. Check every layer's hash_mode in {bytes, jcs};
   else REJECT(unsupported).
   Compute H = digest(E0.hash_mode, R);
   H == E0.response_hash -> else REJECT(chain_hash_mismatch).
   Do NOT recompute inner response_hash with E0.hash_mode.
7. For each layer i in 0..k:
   a. Resolve public key via (deployment_id, key_id) in T;
      missing -> REJECT(unknown_key_i) (no TOFU/online fetch).
   b. issued_at in [now - 300, now + 300] and monotonic
      E0.issued_at >= E1.issued_at >= ... >= Ek.issued_at;
      else REJECT(stale_i) (no separate time_order code).
   c. (key_id, nonce) not in C; else REJECT(replay).
   d. Verify Ed25519 sig over Section 5 input;
      else REJECT(bad_signature_i).
   e. If role == relay, require child_hash (else child_hash_missing)
      and child_content_hash (else child_content_hash_missing).
   f. If role == relay, require
      E_i.child_hash == E_{i+1}.response_hash;
      else REJECT(chain_hash_mismatch).
   g. If role == relay and hash_mode == bytes, require
      response_hash == child_content_hash;
      else REJECT(chain_hash_mismatch).
   h. If hop_count is present on layer i, require
      hop_count == (k + 1) - i; if less than expected depth ->
      REJECT(chain_truncated), else -> REJECT(invalid_envelope).
8. Check registry deployment/role binding and key valid_until;
   enforce fallback whitelist (upstreams_allowed) and signing
   policies (signs_every_response, expected_hop_count). Missing
   origin -> WARN(deployment_unknown); missing relay or binding
   mismatch -> REJECT.
9. Perform attribution analysis (Section 11.2) and mandatory client
   block check before presenting content as ALLOW.
```

Failure of any rejection check MUST fail closed.

---

## 8. Streaming

This section specifies streaming integrity for OpenAI-compatible
Server-Sent Events ([WHATWG-SSE]) chat-completion streams. The signing
construction itself is schema-agnostic over a deterministic aggregator:
signing and verifying endpoints MUST reconstruct byte-exact identical
aggregated JSON content from the chunk stream.

**Mode = gateway re-sign:** Passthrough headers or custom upstream events
are often dropped or rewritten by intermediate proxies, so each gateway
hop re-signs the aggregated stream it actually emits and appends
**exactly one** terminal SSE event:

```
event: llm-signature
data: <canonical envelope JSON (Section 5, no new fields)>

```

- **Closed-whitelist aggregator:** Both signer and verifier aggregate
  the same deterministic fields (`id`, `created`, `model`,
  `choices[index]` with `delta.role`, `delta.content`, `finish_reason`,
  and `usage`), canonicalized via Section 4. Gateway-injected metadata never
  enters the sealed bytes. Stream field drift
  (`id`/`created`/`model` mismatch or non-string delta content) raises a
  client aggregation error and MUST NOT produce `ALLOW`.
- **Verification:** Aggregate -> canonicalize -> verify via Section 7. Another
  client presenting a cached seal fails nonce binding with
  `REJECT(request_mismatch)`.
- **Interruption or malformed terminal frames:** Missing terminal frame
  yields `WARN` ("response incomplete"), never `ALLOW`. Duplicate or
  unparseable terminal frames fail closed (`REJECT`).
- **Multi-hop streaming:** Each relay sets `child_hash` and
  `child_content_hash` over the aggregated content it received and
  applies the same Section 11.2 mandatory block policy. Per-chunk `prev_hash`
  chaining remains reserved and is not enabled in re-sign mode.

---

## 9. Registry Record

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
      "engine": {"project": "<engine-repo>", "commit": "<sha>"},
      "signing_keys": [
        {
          "key_id": "origin-demo-01-k1",
          "alg": "ed25519",
          "spki_sha256": "<SHA-256 hex of DER SPKI>",
          "valid_until": "2027-03-05T00:00:00Z"
        }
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
        {
          "key_id": "relay-demo-01-k1",
          "alg": "ed25519",
          "spki_sha256": "<SHA-256 hex of DER SPKI>",
          "valid_until": "2027-03-05T00:00:00Z"
        }
      ]
    }
  ]
}
```

**Schema rules:** At the deployment level, parsed fields are
`deployment_id`, `role`, `model`, `signing_keys`, `signs_every_response`,
`expected_hop_count`, `weights`, `engine`, and `upstreams_allowed`.
`weights` and `engine` are informational (client-policy-layer manifest
checks do not mutate verification error codes). Unparsed fields MUST NOT
be assumed to have protocol semantics. Local provisioning files may also
store out-of-band key pointers (e.g., `spki_pem_path`), which are local
configuration hints rather than wire fields. Key expiration uses RFC 3339
timestamps ([RFC3339]) per `signing_keys[].valid_until`.

`manifest_sha256` digests concatenated records formatted as
`"path\0sha256\0size\n"` sorted ascending by UTF-8 byte order of `path`,
where `path` is Unicode NFC normalized ([UAX15]) with `/` separators and
no leading `./`, `sha256` is 64 lowercase hex characters, and `size` is
decimal ASCII byte count without leading zeros.

**Key binding and SubjectPublicKeyInfo pinning:** Each deployment MUST
bind `key_id -> (alg, spki_sha256, valid_until)`, where `spki_sha256`
commits to the DER-encoded SubjectPublicKeyInfo ([RFC5280], [RFC8410]).
Verifiers MUST look up `key_id` strictly under the envelope's
`deployment_id`, enforce matching `role`, and use the pinned public key;
TOFU and dynamic key fetching MUST NOT be used. Missing `key_id` results
in `REJECT(unknown_key_i)`.

**Registry authenticity and distribution:** Because the registry acts as
the trust root for SPKI pins, allowed upstreams, and signing policies, a
verifier's security depends on obtaining an authentic registry. The
registry MUST be provisioned out-of-band or distributed via an
authenticated, integrity-protected channel (such as a signed manifest or
TLS-protected distribution tied to an organizational trust anchor; cf.
[AIRP] Serving Register).

---

## 10. Error Codes

| Code | Meaning | Verdict |
|---|---|---|
| `unsupported` | Unsupported version `v`, algorithm `alg`, or `hash_mode` (unknown `v` rejected) | REJECT |
| `unknown_field` | Unknown top-level field in envelope (closed whitelist) | REJECT |
| `invalid_envelope` | Malformed structure: missing/wrong-type field, duplicate top-level body keys, origin with `parent`, relay missing `parent`, or inconsistent `hop_count` | REJECT |
| `encoding_error` | Base64url / UTF-8 decode failure (header or body), content-coding decompression failure or cap breach, or trailing non-whitespace bytes in body | REJECT |
| `jcs_error` | Canonicalization failure: duplicate key, invalid UTF-8, lone surrogate, or forbidden number representation | REJECT |
| `depth_exceeded` | Chain depth exceeds max depth (default 8) | REJECT |
| `origin_missing` | Innermost envelope does not have `role=origin` | REJECT |
| `chain_mismatch` | Layers disagree on `nonce`, `client_digest`, or `request_hash` | REJECT |
| `chain_hash_mismatch` | Outermost hash mismatch, relay `child_hash != inner.response_hash`, `bytes` relay `response_hash != child_content_hash`, or innermost receipt mismatch | REJECT |
| `chain_truncated` | Chain depth smaller than registry `expected_hop_count` or an inner layer's `hop_count` | REJECT |
| `unknown_key_i` | Layer `i` `key_id` not bound to its `deployment_id` in registry | REJECT |
| `stale_i` | Layer `i` timestamp outside [now +/- 300s] or chain monotonicity violated (no separate `time_order` code) | REJECT |
| `replay` | `(key_id, nonce)` already seen in replay cache | REJECT |
| `request_mismatch` | `client_digest`/`nonce` mismatch, or strict mode `request_hash != sha256(request_body)` | REJECT |
| `bad_signature_i` | Layer `i` signature verification failed | REJECT |
| `child_hash_missing` | Relay envelope missing mandatory `child_hash` | REJECT |
| `child_content_hash_missing` | Relay envelope missing mandatory mode-tagged receipt anchor `child_content_hash` | REJECT |
| `deployment_unknown` | No registry entry for `deployment_id`: `WARN` only for origin; `REJECT` for relays | WARN / REJECT |
| `deployment_mismatch` | Registry binding mismatch (role/model) or expired `signing_keys[].valid_until` | REJECT |
| `policy_violation` | Missing signature when `signs_every_response` is declared, or fallback target not in `upstreams_allowed` | REJECT |

**Note:** Weights/engine manifest mismatches produce no wire error code;
verification status remains unaffected while the client policy layer
triggers a block decision (`policy.block=true`). Origin
`deployment_unknown` is the sole `WARN` degradation state; severity is
determined by error code and layer role.

---

## 11. Security Considerations

### 11.1. Covered Properties and Honest Boundaries

**Covered:** endpoint impersonation; content tampering (byte-exact
rejection on consecutive `bytes` hops; attribution evidence plus
mandatory client blocking on `jcs` hops and mixed-mode boundaries);
replay; model downgrade substitution; envelope stripping (via signing
policy, `hop_count`, and `expected_hop_count`); multi-hop forwarding
tampering; gateway re-serialization false-alarm elimination (`jcs` mode);
and origin-side request substitution (`request_hash`).

**Capability degradation under `jcs`:** A layer declaring `hash_mode:
jcs` guarantees content equivalence only, not byte fidelity.
Serialization differences (key ordering, whitespace) are tolerated,
whereas any content field change (including gateway-injected empty
containers such as `choices[].provider_specific_fields: {}`) changes
that hop's hash, triggering attribution plus mandatory client blocking
unless normalized before re-signing. Deployments requiring strict byte
integrity SHOULD use direct connections or all-`bytes` chains.

**Non-goals (not proven by signatures):**

- Semantic truth or factual accuracy of model output.
- Hardware/weights attestation beyond registry claims (an origin can sign
  an untruthful `model` label if its registry weights entry is
  self-reported).
- Organizational identity beyond key binding in the authenticated
  registry (cf. [CHUEAYEN] Section 8).
- Protection against prompt reading by an authorized relay, full
  private-key compromise of an endpoint, or client compromise.

### 11.2. Attribution: Evidence, Not Verdict

Following [TSYRULNIKOV], attribution output is
**responsibility-attribution evidence**, not a binding verdict. Final
legal or operational attribution requires out-of-band audit anchoring
(gateway logs or transparency logs).

For chain `E0..Ek` (`E0` outermost, `Ek` origin), compute per-layer
`match_i <=> E_i.response_hash == digest(E_i.hash_mode, final_body)`
using each layer's own `hash_mode`:

| Observation | Conclusion (Evidence) |
|---|---|
| All true | Final content matches origin -> evidence points to origin (audit anchoring still needed). |
| Some true, some false (`j = max{i : match_i} < k`) | First endorsing layer from origin side is relay `E_j`; inner layers signed different content -> evidence points to relay `j`. |
| Only `j = k` (origin) matches | Final content matches origin -> evidence points to origin; mismatched relay hashes are recorded as mode drift or anomalies without blaming relays. |
| All false | Final body not endorsed by any layer -> `unattributable` (content untrustworthy). |
| Outer layer signed mismatching parent | Outer layers `0..j-1` forwarded despite mismatch -> marked as violating forwarders. |

**Mode-aware comparison and boundary attribution:** Comparing
`E_j.child_hash` with `E_j.response_hash` is valid only when both share
the same `hash_mode`. Across mode boundaries (such as `bytes` origin +
`jcs` relay), content divergence is instead detected by comparing the
client's recomputation `digest(jcs, final_body)` against that `jcs`
relay's mode-tagged `child_content_hash` anchor; a mismatch proves that
the relay signed content different from what it received
(`signed_different_content=true`) and requires client blocking. If a
relay tampered with content while keeping the stale hash and
inconsistent anchors, the verifier outputs `unattributable` and MUST NOT
guess a "responsibility interval [j-1, j]" (which collusion could
exploit).

**Client mandatory block policy:** Although attribution does not
downgrade verification-layer validity when a re-signing relay faithfully
hashes altered content in `jcs` mode, clients MUST convert evidence with
`signed_different_content=true` (either same-mode `child_hash !=
response_hash` or `jcs` `child_content_hash` mismatch against
`digest(jcs, final_body)`) into a client block (`REJECT`), refusing tool
execution and refusal to present the content as trusted.

**Disclosed threat-model residual (coordinated lie):** Across a `bytes`
origin to `jcs` relay boundary, an actively adversarial relay holding a
valid registered private key can modify the response body and fabricate
mutually consistent anchors (`child_content_hash = response_hash =
sha256(jcs(modified_body))`) while keeping an honest `child_hash =
origin.response_hash`. Because downstream verifiers cannot observe the
discarded upstream raw bytes at the boundary, this coordinated-lie
attack by an actively malicious boundary relay cannot be detected by the
client from envelopes alone; mitigating it requires homogeneous chains
(all-`bytes` or all-`jcs`), origin-side dual commitments in a future
wire version, or out-of-band audit anchoring.

### 11.3. Key Lifecycle, Clock Dependency, and Resource Limits

- **Key rotation and revocation:** Rotation is additive in
  `signing_keys[]`. Pre-expiry revocation requires updating and refreshing
  the authenticated registry; short `valid_until` horizons bound
  exposure because this protocol does not specify per-signature
  CRLs/OCSP.
- **Clock dependency:** The +/- 300 s window requires synchronized clocks
  (`issued_at` vs verifier clock); skew either rejects valid traffic or
  widens effective replay windows. Participants SHOULD synchronize via
  NTP, and a client whose clock is known unreliable SHOULD treat window
  errors as inconclusive rather than proof of tampering.
- **Replay-cache and size resource limits:** Replay caches keyed by
  `(key_id, nonce)` MUST retain entries at least through the 300 s
  window (using TTL eviction without premature eviction) and SHOULD cap
  maximum received payload/envelope sizes and enforce bounded
  decompression (default 32 MiB) to mitigate DoS.

---

## 12. Privacy Considerations

Signed provenance chains introduce privacy considerations beyond
message integrity, consistent with [RFC6973]:

### 12.1. Transport Confidentiality

Signature envelopes provide integrity, authenticity, and hop-level
provenance only; they do not encrypt prompts, responses, or metadata.
HTTP exchanges carrying requests, responses, and signature envelopes
MUST use TLS 1.3 ([RFC8446]) or an equivalent authenticated, encrypted
transport.

### 12.2. Non-Repudiation, Deniability, and Erasure

Because `response_hash`, `request_hash`, and `client_digest` are signed
with asymmetric Ed25519 keys, archived prompt/response pairs accompanied
by valid envelopes become publicly verifiable, non-repudiable
transcripts tying an inference deployment to specific outputs. While
desirable for high-assurance auditability, long-term cryptographic
non-repudiation can conflict with user deniability or data-erasure
("right to be forgotten") policies. Clients and local verifiers SHOULD
avoid writing plaintext prompts or responses to temporary filesystem
paths (preferring in-memory or stdin/pipe verification) and SHOULD
support stripping or discarding signature envelopes once local policy
verification completes when long-term non-repudiable retention is
unwanted.

### 12.3. Infrastructure Topology and Routing Metadata

Nested `parent` chains expose every signing hop's `deployment_id`,
`key_id`, served `model`, optional `requested_model`, fallback target
relationships, software/weights registry claims, and per-hop
`issued_at` timestamps to the client and any party inspecting the chain.
To minimize unintended topology and business-relationship disclosure,
operators SHOULD assign opaque or pseudonymous `deployment_id` values
(avoiding hostnames, IP addresses, cloud regions, internal cluster
names, or tenant identifiers). Relay diagnostic or health endpoints MUST
NOT disclose internal upstream base URLs, credentials, or routing
topology.

### 12.4. Request Correlation, Replay Caches, and Log Minimization

The `nonce`, `client_digest`, and `request_hash` values are echoed
verbatim across all layers in a chain, enabling cross-hop request
correlation for a given transaction. Clients MUST generate fresh,
unguessable, uniform random 128-bit nonces per request and MUST NOT
embed user identifiers, session tokens, or predictable counters inside
`X-LLM-Nonce`. Replay caches SHOULD store only the `(key_id, nonce)`
tuple rather than full request/response bodies and purge entries once
expired beyond the freshness window. Gateway and verifier audit logs
SHOULD record hashes and deployment metadata rather than retaining raw
prompts or responses by default.

---

## 13. Versioning and Compatibility

- Unknown envelope version `v` MUST be rejected (`unsupported`) without
  version downgrade.
- The envelope schema is a **closed whitelist** (`unknown_field` ->
  `REJECT`); adding any new envelope field MUST increment `v`.
- By contrast, adding `llm_signature` at the top level of an HTTP JSON
  response body is tolerated/ignored by standard OpenAI-compatible clients
  that ignore unknown body members.

---

## 14. Relay Contract

**Allowed actions:** generator adding `X-LLM-Signature` on direct
connections or `llm_signature` in body when relayed; passthrough relays
adding only their own header; re-signers replacing body `llm_signature`
while nesting upstream into `parent`, faithfully declaring `hash_mode:
jcs` if re-serializing, recording mandatory `child_content_hash`, and
recording metadata such as `requested_model` inside their own envelope;
content-based routing/fallback when each origin signs separately.

**Forbidden actions and consequences:**

| Action | Consequence |
|---|---|
| Modify any field value in `model`/`id`/`created`/`choices`/`usage` | `bytes` consecutive hop: `REJECT` (`chain_hash_mismatch`); `jcs` hop: attribution + mandatory client block. |
| Re-sign with `child_hash != inner.response_hash` | `REJECT(chain_hash_mismatch)` (re-signer refuses in pre-check). |
| Re-sign with lying `child_content_hash` | Downstream receipt check rejects; client blocks on `jcs` mismatch and rejects `bytes` in 7g. (Coordinated-lie residual under an actively malicious boundary relay is disclosed in Section 11.2.) |
| Misreport `hash_mode` (e.g., re-serializing while declaring `bytes`) | `REJECT(chain_hash_mismatch)` on downstream verification. |
| Strip any layer's envelope | `REJECT` via policy / hop-count detection. |
| Replace `nonce`, `client_digest`, or `request_hash` | `REJECT(chain_mismatch)` or `REJECT(request_mismatch)`. |
| Replay an old signed response | `REJECT(replay)`. |

In short: a gateway can only endorse by signing, never edit content.

---

## 15. Re-Sign Mode

1. The gateway receives the upstream response and fully verifies the
   upstream chain (recursing to origin), confirming the innermost receipt
   anchor matches the forwarded body.
2. The gateway preserves the response content unchanged (except its own
   `llm_signature`) and computes `response_hash` and
   `child_content_hash` in its declared `hash_mode`.
3. It signs with its own key (`role=relay`), placing the upstream outermost
   envelope verbatim as canonical JSON into `parent`.
4. It replaces top-level `llm_signature` with its own envelope (exactly
   one top-level `llm_signature`).
5. The client verifies outermost-to-origin and displays the full chain.

---

## 16. Fallback Semantics

- Fallback to another origin deployment is allowed if its registry
  record and weights manifest check succeed (`ALLOW` + annotation
  "requested A -> actually generated B").
- Unregistered origin -> `WARN(deployment_unknown)`; binding/expiry
  mismatch -> `REJECT`.
- **Strict whitelist (`upstreams_allowed`):** When a relay deployment
  declares `upstreams_allowed` and falls back to another deployment, the
  target origin `deployment_id` MUST appear in `upstreams_allowed`;
  violation triggers `REJECT(policy_violation)`. Undeclared relays are
  unconstrained for forward compatibility.
- **Client-anchored fallback trigger:** To prevent a gateway from
  evading `upstreams_allowed` by omitting or falsifying
  `requested_model`, the verifier parses the client request's `model`
  field (when JSON is available) and checks `upstreams_allowed` whenever
  either self-reported fallback (`model != requested_model`) or
  client-anchored fallback (`served_model != client_requested_model`)
  occurs. Disclosed residual: for non-JSON requests without a client
  `model` anchor, only the self-reported signal applies.

---

## 17. Chain Display Contract

Clients MUST expose every verified layer rather than collapsing the
result to a single summary badge. Each layer displays:

| Item | Details |
|---|---|
| Index and role | `0 relay` ... `k origin` |
| Signer | `key_id` + trust-store label (out-of-band SPKI pin, no X.509 certificates in v0.7) |
| Trust state | `pinned` / `trusted` / `unknown` / `untrusted` |
| Claims | `key_id`, `deployment_id`, `model`, `requested_model`, `hash_mode` |
| Per-item checks | Signature, hash, time, replay, registry: each `PASS` / `WARN` / `FAIL` |
| Raw envelope | Expandable canonical JSON view |

Aggregation: overall verification status equals the worst layer,
reported alongside origin content trustworthiness and attribution
conclusion (Section 11.2). Client plugins may hide relay layers visually by
default, but attribution computation and mandatory block enforcement
MUST NOT be omitted.

---

## 18. Signing Policy Declaration

Inspired by DNS/DMARC policy declarations in [AIRP], this mechanism
makes suppressed or stripped signatures detectable rather than merely
appearing "unsigned":

1. **Signing policy declaration:** Deployments declare
   `signs_every_response: true` in the registry. When a client observes a
   missing/empty signature from such an endpoint, it reports
   `REJECT(policy_violation)` instead of "unsigned".
2. **Hop count and stripping detection:** Two complementary mechanisms
   detect stripped outer layers:
   - **Per-layer `hop_count`:** When an envelope includes optional
     `hop_count` (integer >= 1), verifiers check `hop_count ==
     len(chain) - i` (Section 7 step 7h), detecting outer stripping with
     `REJECT(chain_truncated)` even without registry hints. (`chain_tip`
     remains optional/reserved.)
   - **Registry-driven `expected_hop_count`:** Among deployment records
     present on the verified chain that declare `expected_hop_count`,
     the verifier enforces the maximum declared depth (combined via max
     with any caller minimum, so registry policy cannot be weakened);
     fewer hops triggers `REJECT(chain_truncated)`. Every expected chain
     participant should declare this value so stripping an outer hop
     still leaves an inner declarer.

---

## 19. IANA Considerations

This document makes no request of IANA and establishes no new IANA
registries.

In accordance with [RFC6648], the HTTP header field names
`X-LLM-Signature`, `X-LLM-Nonce`, and `X-LLM-Request-Digest` are
provisional names used solely by the reference implementation and are
not submitted for registration. A future Standards-Track specification
SHOULD replace the `X-` prefix with standard names (such as
`LLM-Signature`, `LLM-Nonce`, and `LLM-Request-Digest`) registered in
the IANA "Hypertext Transfer Protocol (HTTP) Field Name Registry" under
[RFC9110], along with candidate registries for envelope version numbers
(`v`), `hash_mode` tokens (`bytes`, `jcs`), signature algorithm
identifiers (`alg`), and verification error codes (Section 10).

---

## 20. Reference Implementation

A complete offline reference implementation accompanies this document
([REFIMPL], licensed separately under Apache-2.0 for code artifacts, while
this specification text is contributed under BCP 78):
<https://github.com/yeungtuzi/trusted-llm-service>.

| Path | Content |
|---|---|
| `signing/` | Signing/verification library (envelopes, JCS profile, dual hash modes, chain verifier, block policy, streaming) + offline unit tests + protocol vectors (`signing/vectors/`). |
| `relay/litellm/` | LiteLLM proxy plugin for upstream verification and response re-signing. |
| `relay/standalone/` | Dependency-light FastAPI reference relay. |
| `verifier/` | Client-side verification CLI supporting file and in-memory stdin JSON verification. |
| `dsh-plugin-trusted-llm/` | Application plugin integrating stdin-piped verification into an agent client. |
| `patches/sglang/` | Origin inference-engine response-signing patch. |
| `attack-matrix/` | 19-scenario attack matrix with reproducible verdicts (`run_matrix.py`, `RESULTS.md`). |
| `examples/` | Frozen three-hop demo capture (`examples/capture/`) and demo registry (`examples/registry/`). |
| `tools/` | Offline verification and streaming acceptance probes. |
| `docs/` | Architecture Decision Records (ADRs) and normative protocol specification (`docs/protocol.md`). |

**Dependencies:** Core offline paths require only Python >= 3.10 and the
`cryptography` package. Gateway-specific observations cited earlier
(header dropping, JSON key reordering, injected empty
`provider_specific_fields`, SSE re-serialization) were measured against
LiteLLM 1.112.2.

```sh
# Offline unit and protocol vector tests
python -m pytest signing/tests verifier/tests -q

# Attack matrix (19 scenarios)
python attack-matrix/run_matrix.py
```

Appendix B walks a third party through verifying the frozen three-hop
capture end to end.

---

## 21. References

### 21.1. Normative References

[RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement
Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997,
<https://www.rfc-editor.org/info/rfc2119>.

[RFC3339] Klyne, G. and C. Newman, "Date and Time on the Internet:
Timestamps", RFC 3339, DOI 10.17487/RFC3339, July 2002,
<https://www.rfc-editor.org/info/rfc3339>.

[RFC3629] Yergeau, F., "UTF-8, a transformation format of ISO 10646",
STD 63, RFC 3629, DOI 10.17487/RFC3629, November 2003,
<https://www.rfc-editor.org/info/rfc3629>.

[RFC4648] Josefsson, S., "The Base16, Base32, and Base64 Data Encodings",
RFC 4648, DOI 10.17487/RFC4648, October 2006,
<https://www.rfc-editor.org/info/rfc4648>.

[RFC5280] Cooper, D., Santesson, S., Farrell, S., Boeyen, S., Housley,
R., and W. Polk, "Internet X.509 Public Key Infrastructure Certificate
and Certificate Revocation List (CRL) Profile", RFC 5280,
DOI 10.17487/RFC5280, May 2008,
<https://www.rfc-editor.org/info/rfc5280>.

[RFC6234] Eastlake 3rd, D. and T. Hansen, "US Secure Hash Algorithms (SHA
and SHA-based HMAC and HKDF)", RFC 6234, DOI 10.17487/RFC6234, May 2011,
<https://www.rfc-editor.org/info/rfc6234>.

[RFC8032] Josefsson, S. and I. Liusvaara, "Edwards-Curve Digital
Signature Algorithm (EdDSA)", RFC 8032, DOI 10.17487/RFC8032, January
2017, <https://www.rfc-editor.org/info/rfc8032>.

[RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119
Key Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017,
<https://www.rfc-editor.org/info/rfc8174>.

[RFC8259] Bray, T., Ed., "The JavaScript Object Notation (JSON) Data
Interchange Format", STD 90, RFC 8259, DOI 10.17487/RFC8259, December
2017, <https://www.rfc-editor.org/info/rfc8259>.

[RFC8410] Josefsson, S. and J. Schaad, "Algorithm Identifiers for Ed25519,
Ed448, X25519, and X448 for Use in the Internet X.509 Public Key
Infrastructure", RFC 8410, DOI 10.17487/RFC8410, August 2018,
<https://www.rfc-editor.org/info/rfc8410>.

[RFC8446] Rescorla, E., "The Transport Layer Security (TLS) Protocol
Version 1.3", RFC 8446, DOI 10.17487/RFC8446, August 2018,
<https://www.rfc-editor.org/info/rfc8446>.

[RFC8785] Rundgren, A., Jordan, B., and S. Erdtman, "JSON Canonicalization
Scheme (JCS)", RFC 8785, DOI 10.17487/RFC8785, June 2020,
<https://www.rfc-editor.org/info/rfc8785>.

[RFC9110] Fielding, R., Ed., Nottingham, M., Ed., and J. Reschke, Ed.,
"HTTP Semantics", STD 97, RFC 9110, DOI 10.17487/RFC9110, June 2022,
<https://www.rfc-editor.org/info/rfc9110>.

[UAX15] Davis, M. and K. Whistler, "Unicode Normalization Forms", Unicode
Standard Annex 15, <https://www.unicode.org/reports/tr15/>.

[WHATWG-SSE] WHATWG, "HTML Living Standard - Server-sent events",
<https://html.spec.whatwg.org/multipage/server-sent-events.html>.

### 21.2. Informative References

[AIRP] Flores, J. P., "The AIRP Provenance Seal and Serving Register",
Internet-Draft, draft-flores-airp-provenance-00,
<https://datatracker.ietf.org/doc/draft-flores-airp-provenance/00/>.

[CHUEAYEN] Chueayen, A., "Enforcement Attestation Receipts for AI
Inference Decisions", Internet-Draft,
draft-chueayen-attestation-receipts-03,
<https://datatracker.ietf.org/doc/draft-chueayen-attestation-receipts/03/>.

[REFIMPL] Liu, F., "trusted-llm-service Reference Implementation",
December 2026, <https://github.com/yeungtuzi/trusted-llm-service>.

[RFC6648] Saint-Andre, P., Crocker, D., and M. Nottingham, "Deprecating
the "X-" Prefix and Similar Constructs in Application Protocols", BCP
178, RFC 6648, DOI 10.17487/RFC6648, June 2012,
<https://www.rfc-editor.org/info/rfc6648>.

[RFC6973] Cooper, A., Tschofenig, H., Aboba, B., Peterson, J., Morris,
J., Hansen, M., and R. Smith, "Privacy Considerations for Internet
Protocols", RFC 6973, DOI 10.17487/RFC6973, July 2013,
<https://www.rfc-editor.org/info/rfc6973>.

[RFC9421] Backman, A., Ed., Richer, J., Ed., and M. Sporny, "HTTP Message
Signatures", RFC 9421, DOI 10.17487/RFC9421, February 2024,
<https://www.rfc-editor.org/info/rfc9421>.

[TSYRULNIKOV] Tsyrulnikov, B., "Attested Inference Receipt (AIR): A
COSE/CWT Profile", Internet-Draft,
draft-tsyrulnikov-rats-attested-inference-receipt-02,
<https://datatracker.ietf.org/doc/html/draft-tsyrulnikov-rats-attested-inference-receipt-02>.

---

## Appendix A. Protocol Test Vectors

Machine-readable test vectors reside in
`signing/vectors/protocol_vectors.json` (protocol `trusted-llm-service`,
version `0.7`), deterministically generated by
`signing/vectors/gen_vectors.py`:

| Family | Cases | Coverage |
|---|---|---|
| `canonical` | 13 | JCS profile: UTF-16 key order including non-BMP, numeric boundaries (`-0`, `> 2^53`), `tiny_decimal_ecma` (`1e-5` -> `0.00001`), escaping, separators. |
| `hash` | 7 | `response_hash` semantics in `bytes` and `jcs` modes, `llm_signature` stripping, gzip content-coding, reorder stability/divergence. |
| `signature` | 4 | Ed25519 signing inputs over canonical envelopes. |
| `signature_negative` | 1 | Signature verification failure case. |
| `chain` | 4 | `v07_two_hop_jcs_valid`, `v07_mixed_bytes_origin_jcs_relay_valid`, `v07_two_hop_jcs_tamper_rejected`, `v07_relay_child_hash_mismatch_rejected`. |

Receipt-anchor invariants (`child_content_hash` same-mode recomputation,
generalized 7g) are additionally verified by the offline test suites.

---

## Appendix B. Third-Party Verification Walkthrough

An independent verifier can validate the reference implementation end to
end without network access or running services:

1. **Setup** (Python >= 3.10):

   ```sh
   git clone https://github.com/yeungtuzi/trusted-llm-service.git
   cd trusted-llm-service
   python -m venv .venv
   .venv/bin/pip install -r requirements.txt pytest
   ```

2. **Offline test suites** (unit tests + protocol vectors):

   ```sh
   .venv/bin/python -m pytest signing/tests verifier/tests -q
   ```

   Expected: all tests pass with no network access.

3. **Frozen capture verification** -- a frozen three-hop demo chain
   (`origin-demo -> relay-1-demo -> relay-2-demo`, demo keys pinned in
   `examples/registry/`):

   ```sh
   META=examples/capture/meta.json
   NOW=$(.venv/bin/python -c "import json,sys; \
   d=json.load(open(sys.argv[1])); \
   print(d['outermost_issued_at'])" "$META")
   .venv/bin/python verifier/cli.py \
     --request examples/capture/request.bin \
     --response examples/capture/response.bin \
     --registry examples/registry/registry.v07.json \
     --nonce-file examples/capture/nonce.txt \
     --now "$NOW"
   ```

   Expected: `ALLOW`, exit code 0 (`--now` pins the verification clock
   within the +/- 300 s window around the frozen `issued_at`).

4. **Tamper demonstration** -- modifying any sealed byte flips the
   verdict:

   ```sh
   cp examples/capture/response.bin /tmp/resp-tampered.bin
   # modify one byte in choices content (outside llm_signature)
   .venv/bin/python verifier/cli.py \
     --request examples/capture/request.bin \
     --response /tmp/resp-tampered.bin \
     --registry examples/registry/registry.v07.json \
     --nonce-file examples/capture/nonce.txt \
     --now "$NOW"
   ```

   Expected: `REJECT` (`chain_hash_mismatch`), non-zero exit code.

5. **Attack matrix** -- scenario-based red, yellow, and green contrasts:

   ```sh
   .venv/bin/python attack-matrix/run_matrix.py
   ```

   Expected: 19/19 scenarios pass and record verdicts in
   `attack-matrix/RESULTS.md`.

## Author's Address

Feng Liu
China OSS (Open Source Software) Promotion Union
China

Email: dahema@me.com
