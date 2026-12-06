# trusted-llm-service

Verifiable multi-hop LLM response signing chain.

An **origin** model server signs every response with an ED25519 envelope;
each **relay** in the path verifies the upstream chain and re-signs; the
**client** verifies the full chain offline against a public-key registry.
The protocol detects content tampering, replay, forgery, and envelope
stripping. When a registered relay alters content and re-signs, the chain
stays cryptographically valid, but verification **attributes** the alteration
to that hop — and clients MUST block on such attribution (ADR-023).

Wire protocol: **v0.7** — [`docs/protocol.md`](docs/protocol.md). Design
rationale: [`docs/decisions.md`](docs/decisions.md) (ADRs). This README is
English with a Chinese copy ([`README.zh.md`](README.zh.md)); the `docs/` tree
follows the same convention — English authoritative masters with Chinese
`*.zh.md` copies.

## Status

Implementation phase — not a paper protocol. The signing chain
(origin → LiteLLM-plugin relay / standalone FastAPI relay → client verifier)
is implemented and verified offline with protocol vectors, streaming
acceptance probes, and a 19-scenario attack matrix.

This repository is a single **self-contained, third-party-verifiable**
deliverable: everything needed to verify the protocol lives here — docs,
reference implementation, engine patch, gateway wiring, both relay
implementations, CLI verifier, client plugin, attack matrix, test vectors, and
the IETF individual draft source under [`ietf/`](ietf/).

## Repository layout

| Path | Content |
|---|---|
| `docs/` | Protocol spec + ADR log (English authoritative masters + `.zh.md` Chinese copies) |
| `signing/` | Reference implementation: RFC 8785 canonicalization, sealing, envelope, signing, verification, origin/relay/registry/wire modules; `tests/` + `vectors/` |
| `patches/sglang/` | Engine-side integration patch, pinned to a declared upstream base |
| `patches/litellm/` | LiteLLM 1.112.2 wiring: re-signing plugin, config template, minimal-patch notes |
| `relay/` | Two independent relay implementations: `litellm/` (proxy plugin) and `standalone/` (FastAPI) |
| `verifier/` | cli-verifier: standalone offline CLI signature verifier (ADR-023 client policy built in; `--weights-dir` anchor) — cross-checked against `signing/` vectors |
| `scripts/` | Weights-manifest tooling (§8): generate / check / offline HuggingFace-tree reconciliation |
| `dsh-plugin-trusted-llm/` | DSH client-plugin bundle (verification UI, 🟢/🟡/🔴, attribution blocking; bridges to the CLI verifier) |
| `attack-matrix/` | Scenario matrix: tamper / replay / forge / strip — each with repro steps and expected verdict |
| `tools/` | Verification tooling: frozen-example regeneration, streaming acceptance probe, signed streaming origin, publication scrub gate |
| `examples/` | Working example: frozen 3-hop capture + registry with demo keys (public SPKI PEMs only — private keys never committed) |

## Verify it yourself

```bash
# 0. Set up an isolated environment (Python ≥ 3.10; tested on 3.13):
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # cryptography (core dependency)
.venv/bin/pip install pytest                 # offline test suites
#    Optional, only for step 3's throwaway relays:
#    .venv/bin/pip install fastapi uvicorn httpx

# 1. Offline suite (reference implementation + cli-verifier + weights tooling + protocol vectors)
.venv/bin/python -m pytest signing/tests verifier/tests scripts/tests -q

# 2. Reproduce the shipped example offline — frozen 3-hop chain, demo keys,
#    byte-reproducible via tools/make_example_capture.py:
NOW=$(.venv/bin/python -c 'import json;print(json.load(open(
    "examples/capture/meta.json"))["outermost_issued_at"])')
.venv/bin/python verifier/cli.py \
    --request  examples/capture/request.bin \
    --response examples/capture/response.bin \
    --registry examples/registry/registry.v07.json \
    --nonce-file examples/capture/nonce.txt \
    --now "$NOW"   # → 🟢 valid, depth 3, [DECISION] ALLOW, exit 0

# 3. End-to-end on throwaway relays (no external state needed):
#    tools/probe_streaming_acceptance.py spins up a fake signed origin +
#    standalone relay and checks 🟢/🔴/🟡 (3 scenarios, bytes & jcs modes).

# 4. Attack matrix (19 scenarios, self-contained, offline):
.venv/bin/python attack-matrix/run_matrix.py
#    → exit 0 iff every scenario passes; rewrites RESULTS.md/json with a
#      fresh timestamp (the committed copies are the reference run).
```

A third party can clone this repo → run the tests → reproduce the shipped
example offline → start the relays → reproduce a fresh chain → compare
vectors, without access to any other repository of the maintainer.

## License

Apache-2.0 — see [LICENSE](LICENSE).

## IETF

Target: an individual IETF draft on trusted, verifiable LLM response
signing chains. Draft -00 source: [`ietf/draft-liu-trusted-llm-signatures-00.md`](ietf/draft-liu-trusted-llm-signatures-00.md)
(RFCXML: `ietf/draft-liu-trusted-llm-signatures-00.xml`).