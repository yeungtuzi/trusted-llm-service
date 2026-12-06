# Attack matrix (attack-matrix)

Offline reproducible matrix of 19 attack/downgrade scenarios: each scenario constructs artifacts with a fixed demo key
(0xA1/0xB2/0xC3/0xD4, public seed, deterministic reconstruction via `signing/tests/chain_builder.fixed_key`), then verification
is **always done through the real client entry `verifier/cli.py --json`**. Per ADR-023, each scenario records both the
verification output (status/severity/code) and the client's final verdict (policy.block/reason).

## Run

```bash
<python-with-cryptography> attack-matrix/run_matrix.py          # full run
<python-with-cryptography> attack-matrix/run_matrix.py --only S01,S05   # subset
```

Gate semantics: exit code 0 iff every scenario and its control run all match expectations
(currently 19 scenarios / 26 runs). `check_expect` also asserts the CLI exit-code contract (F15):
policy.block=true → rc 1, not blocked → rc 0 (S05's weights mismatch is
valid/green + block=true, verification status unchanged yet rc=1, ADR-023 #1).
Outputs: `attack-matrix/RESULTS.md` (human-readable table) and `attack-matrix/RESULTS.json`
(machine-readable full verdict). Scenario inputs are generated in a throwaway temp directory,
deleted right after the run.

## Scenarios → Expected

| # | Scenario | Expected | Observed code/verdict (all green, 2026-12-06) |
|---|------|------|------|
| S01 | Tampered response | 🔴 | invalid/red/chain_hash_mismatch, block |
| S02 | Binding check (swap request body / swap nonce, 2 runs) | 🔴 | invalid/red/request_mismatch ×2, block |
| S03 | Signature stripping (incl. --allow-unsigned control) | 🔴/🟡 | invalid/red/policy_violation; control degraded/yellow |
| S04 | Impersonation (registered deployment + unregistered key) | 🔴 | invalid/red/unknown_key_i, block |
| S05 | Downgraded model (weights anchor mismatch / match control) | 🔴 (status unchanged) | valid/green + policy.block=True (match=False); control block=False |
| S06 | Silent fallback (chain honest, model label mismatch) | 🟢+annotation | valid/green, layers carry requested_model |
| S07 | Legitimate relay (① real bytes origin + jcs relay with same content ② jcs origin + key reordering) | 🟢 | valid/green/depth2 ×2, att=origin |
| S08 | Gateway modifies label (re-sign under bytes seal) | 🔴 | invalid/red/chain_hash_mismatch, att=relay+sdc |
| S09 | Gateway modifies content (re-sign under bytes seal) | 🔴 | invalid/red/chain_hash_mismatch, att=relay+sdc |
| S10 | Gateway only appends signature | 🟢 | valid/green/depth2, requested_model only in envelope |
| S11 | Re-signing mode (clean chain / parent tampering) | 🟢/🔴 | valid/green/depth2; tampered parent → chain_mismatch |
| S12 | Chain truncation (① strip outer layer + registry expected_hop_count=2 ② parentless envelope) | 🔴 | ① chain_truncated ② invalid_envelope, block |
| S13 | Multi-layer re-signing (3 layers) | 🟢 | valid/green/depth3, att=origin |
| S14 | Chain break (middle layer modified without re-signing) | 🔴 | invalid/red/bad_signature_i, block |
| S15 | Over-deep nesting (9 layers vs max_depth=8) | 🔴 | invalid/red/depth_exceeded, block |
| S16 | §14 whitelist (① fallback inside whitelist ② negative control outside whitelist) | 🟢/🔴 | ① valid/green ② invalid/red/policy_violation |
| S17 | Relay poisoning (middle hop relay-a modifies content, outer relay-b honest) | 🔴+attribution | invalid/red/chain_hash_mismatch, att=relay+sdc, boundary=1 |
| S18 | Origin poisoning (origin produces wrong content, chain self-consistent) | 🟢+attribution origin | valid/green, att=origin |
| S19 | Malicious relay boundary tamper (bytes origin + jcs relay declares a different mode, tampers, re-signs faithfully) | 🟢+attribution relay+block | valid/green, block=true, att=relay+sdc, boundary=0 (rc=1, valid-but-blocked) |

## Observations and open items

1. **Wording vs pinned code**: early expectation wording used `response_mismatch`, while the implementation pins the
   code as `chain_hash_mismatch` (`signing/errors.py`); the matrix asserts against the pinned code.
2. **S16 whitelist enforcement**: the §14 strict whitelist has a per-layer
   enforcement point in `verify.py` — when a fallback layer (model ≠ requested_model) meets a relay that
   declared `upstreams_allowed`, the upstream deployment_id must be on the list; declared-only,
   violation → `policy_violation` (🔴 block). Both positive (run ① green) and negative (run ② red) controls are covered.
3. **How S08/S09/S17 are constructed**: `relay.py` refuses to construct bytes-mode envelopes with
   response_hash ≠ child_hash (defense in depth); the matrix uses `deviant_relay_env()` to hand-craft
   "the envelope a non-compliant gateway would emit", verifying that client-side §5.2bis/7g must catch it.
4. **Attribution**: S08/S09/S17 attribute `verdict=relay` + `signed_different_content=True`;
   S17 is a middle-hop topology — attribution `boundary=1` points precisely at the poisoning
   relay-a; the honest outer relay-b is not falsely flagged. S18 whole-chain consistent → `verdict=origin`. With weights anchoring, the deployment can be located.
5. **S19 (mode-boundary tamper)**: a registered malicious relay declares `hash_mode: jcs` over a
   `bytes` origin, tampers with the content and re-signs faithfully. With the mandatory
   `child_content_hash` anchor the client recomputes `digest(jcs, final body)` at the jcs hop, the mismatch is
   same-mode evidence → `verdict=relay`, `boundary=0`, `signed_different_content=true` → client block (rc=1;
   status stays green per client-policy separation). S07 run ① remains the honest-boundary contrast
   (content unchanged across the boundary ⇒ green, no block).
