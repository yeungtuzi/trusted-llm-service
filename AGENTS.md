# AGENTS.md — trusted-llm-service

Orientation for AI assistants and new contributors. This repository is a
self-contained, third-party-verifiable deliverable; this file says only what
you need to work on it.

## What this is

A wire protocol (v0.7) for multi-hop LLM response signing: an **origin**
model server signs every response with an ED25519 envelope; each **relay**
verifies the upstream chain and re-signs; a **client** verifies the full
chain offline against a public-key registry.

- Authoritative documents (English master + Chinese `*.zh.md` copies):
  - `docs/protocol.md` — wire protocol specification
  - `docs/decisions.md` — ADR log (with synchronized `docs/decisions.zh.md`)
- Reference implementation: `signing/` (protocol library + vectors),
  `verifier/` (offline CLI verifier), `relay/litellm/` and
  `relay/standalone/` (two independent relay implementations),
  `dsh-plugin-trusted-llm/` (client plugin).
- IETF individual draft -00 source:
  `ietf/draft-liu-trusted-llm-signatures-00.md` (RFCXML: `.xml`).
  The draft cites this repository.

## How to verify (all offline, no external services)

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest signing/tests verifier/tests scripts/tests -q
.venv/bin/python attack-matrix/run_matrix.py   # 19 scenarios; exit 0 = all pass
```

Then reproduce the frozen example (README.md, "Verify it yourself" step 2)
and run the streaming acceptance probe (step 3; needs fastapi/uvicorn/httpx).

Before any commit or push: `.venv/bin/python tools/scrub_preflight.py --tree`
must report CLEAN.

## Conventions when editing

- English is authoritative: edit `docs/*.md` masters first, then sync the
  `*.zh.md` copies.
- Protocol changes: update `docs/protocol.md` and `docs/protocol.zh.md`,
  add a dated ADR to `docs/decisions.md` (and sync `docs/decisions.zh.md`),
  and add/refresh vectors under `signing/vectors/`.
- Change escalation order for integrations: configuration → plugin →
  minimal patch → fork core.
- The verification tools bind throwaway ports automatically; no production
  service needs to be touched.
- Runtime artifacts (`probe_*.log`, throwaway-port captures) are gitignored
  — keep them out of commits.