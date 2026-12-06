# tools/ — verification tooling

Third-party verification needs only the offline test suite, the shipped
example, and the tools below. The Python tools that import the signing
library locate it via the `TRUSTED_LLM_SIGNING_DIR` env var (default
`<repo>/signing`).

| Script | Purpose |
|---|---|
| `make_example_capture.py` | Deterministic regeneration of the frozen example capture (byte-reproducible) |
| `probe_streaming_acceptance.py` | Throwaway-relay acceptance: fake signed origin + standalone relay; checks 🟢/🔴/🟡 over 3 streaming scenarios (`--relay-hash-mode bytes\|jcs`). Requires fastapi + uvicorn + httpx |
| `signed_streaming_origin.py` | Signed SSE origin (ADR-026): serves streaming responses and signs the aggregated response body at stream end; used by the acceptance probe and demos |
| `scrub_preflight.py` | Publication hygiene gate (`--staged` / `--tree` / `--history`): fails on private-key material, internal address ranges, machine-specific home paths, and `.env` path pointers. Run before commits and before any push |

Runtime artifacts (`probe_*.log`, throwaway-port captures) are gitignored —
they are outputs, not sources.