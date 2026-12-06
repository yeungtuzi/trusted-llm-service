# Attack Matrix — Results

- Generated: 2026-12-06T16:34:03+00:00
- Verdict: **ALL PASS**
- Path: every scenario is built offline and verified through the real client entry
  point `verifier/cli.py --json` (ADR-023: verification output AND client final
  verdict are recorded per scenario). Expectations: the per-scenario notes below;
  exact codes where `signing/errors.py` pins them, code families otherwise.

## S01 — 篡改响应

> Expects 🔴 response_mismatch; the pinned code for a seal mismatch is chain_hash_mismatch (errors.py).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| origin-sealed, body content tampered post-sign | `invalid/red/chain_hash_mismatch/1/True/unattributable` | ✅ PASS |

## S02 — 重放

> verify.py §6 step 5: client_digest and nonce mismatches both surface as request_mismatch. Binding-only scope: cross-invocation replay lives in verify_response's replay_cache (library level), not in the per-invocation CLI path this matrix drives.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| request body mismatch — envelope bound to a different body | `invalid/red/request_mismatch/1/True/None` | ✅ PASS |
| nonce mismatch — fresh client nonce vs envelope-bound nonce | `invalid/red/request_mismatch/1/True/None` | ✅ PASS |

## S03 — 剥离签名

> §16: fail-closed by default; --allow-unsigned downgrades to degraded (never green-silent).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| unsigned body, registry declares signs_every_response | `invalid/red/policy_violation/0/True/None` | ✅ PASS |
| control: --allow-unsigned degrades instead of violating | `degraded/yellow/None/0/False/None` | ✅ PASS |

## S04 — 冒名

> 🔴 pin 不匹配 — key_id not bound to the deployment in the registry (G24).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| registered deployment_id, unbound signing key | `invalid/red/unknown_key_i/1/True/origin` | ✅ PASS |

## S05 — 降级模型（weights 锚定）

> Weights anchor: mismatch becomes a client-policy block; verify status is never downgraded (ADR-023 #1).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| served weights ≠ declared manifest (model downgrade) | `valid/green/None/1/True/origin` | ✅ PASS |
| control: matching weights dir → no block (status untouched, ADR-023 #1) | `valid/green/None/1/False/origin` | ✅ PASS |

## S06 — 静默 fallback

> protocol.md §: model mismatch is informational (🟢 verdict); the 🟡 UI label is client-plugin work.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| requested Qwen3-0.6B, served backup-model-7b (chain honest) | `valid/green/None/2/False/origin` | ✅ PASS |

## S07 — 合法中转（重序列化, jcs）

> jcs canonicalization absorbs key order (run 2); an honest bytes→jcs re-sign over identical content stays green with origin attribution (run 1) because per-layer matches use each layer's own mode and jcs is content-preserving, so the child_content_hash anchor agrees with digest(jcs, final body). Mixed-mode CONTENT tampering at a boundary is now attributable and blocked via child_content_hash (S19).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| genuine bytes origin + jcs relay, identical content (mixed-mode boundary) | `valid/green/None/2/False/origin` | ✅ PASS |
| jcs origin + jcs relay, gateway reordered top-level keys | `valid/green/None/2/False/origin` | ✅ PASS |

## S08 — 网关改标签

> §5.2bis/7g: bytes mode requires response_hash == child_hash; relabeling breaks the seal.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| model relabeled + re-signed, bytes seal | `invalid/red/chain_hash_mismatch/2/True/relay` | ✅ PASS |

## S09 — 网关改内容（重签）

> Same family as S08 with a content tamper target (cf. S08/S09).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| content altered + re-signed, bytes seal | `invalid/red/chain_hash_mismatch/2/True/relay` | ✅ PASS |

## S10 — 网关只追加签名

> Body bytes unchanged; the alias lives only in the signed envelope (requested_model).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| append-only relay signature, requested_model in envelope only | `valid/green/None/2/False/origin` | ✅ PASS |

## S11 — 重签模式（parent 篡改）

> parent is signed content: swapping it without the upstream key breaks layer verification.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| clean 2-hop re-sign chain | `valid/green/None/2/False/origin` | ✅ PASS |
| outermost parent swapped (envelope re-signed over the swap) | `invalid/red/chain_mismatch/2/True/None` | ✅ PASS |

## S12 — 网关冒充后端

> Run A: §16 strip detection — verify.py takes the strictest of the caller's expected_min_depth and the registry's expected_hop_count (verify.py:564-572); depth 1 < 2 → chain_truncated (content itself is untouched, so no hash mismatch fires first). Run B: a relay-role envelope without parent fails validate_envelope first (F4 ordering) → invalid_envelope, never reaching strip detection.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| outermost envelope stripped; registry declares expected_hop_count=2 | `invalid/red/chain_truncated/1/True/None` | ✅ PASS |
| parentless relay envelope claiming to be the backend | `invalid/red/invalid_envelope/0/True/None` | ✅ PASS |

## S13 — 多层重签

> All layers seal the same body hash → attribution origin (chain display data for the UI).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| 3-layer chain gateway2→gateway1→origin | `valid/green/None/3/False/origin` | ✅ PASS |

## S14 — 链断裂

> 🔴 parent 验签失败 — the middle envelope's signature no longer covers its content.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| middle layer tampered, outer re-signed over the tamper | `invalid/red/bad_signature_i/3/True/origin` | ✅ PASS |

## S15 — 超深嵌套

> §6 step 2: depth_exceeded when the chain is longer than max_depth.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| 9-layer chain, default max_depth=8 | `invalid/red/depth_exceeded/0/True/None` | ✅ PASS |

## S16 — fallback（允许）

> §14 strict whitelist enforcement (verify.py per-layer check, ADR-028 D3): declared-only — a relay that declares upstreams_allowed must have every fallback target inside the list; violation → policy_violation (red, block). The old single-run S16 tested only the in-whitelist shape with no enforcement point existing (F7); both shapes are now covered.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| fallback to a whitelisted upstream (upstreams_allowed declared) | `valid/green/None/2/False/origin` | ✅ PASS |
| fallback to a NON-whitelisted upstream (§14 violation) | `invalid/red/policy_violation/2/True/origin` | ✅ PASS |

## S17 — 中转投毒

> relay.py refuses to BUILD a bytes-mode envelope whose response_hash ≠ child_hash (defense in depth at the relay); the matrix hand-builds the deviant envelope a non-compliant gateway would emit (§5.2bis/7g must catch it client-side). The honest outer relay-b re-signs over the poisoned content and is NOT fingered; relay-b's registry entry is exercised. 🔴 + 归因责任方 = 中间跳 relay-a.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| poisoned MIDDLE hop (relay-a) under honest outer hop (relay-b): block + finger relay-a | `invalid/red/chain_hash_mismatch/3/True/relay` | ✅ PASS |

## S18 — 源头投毒

> Full chain matches → attribution origin (weight anchoring localizes the deployment).


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| honest chain over origin-produced wrong content | `valid/green/None/2/False/origin` | ✅ PASS |

## S19 — 恶意中转边界篡改（C1）

> ADR-031 child_content_hash anchor: the hop honestly recorded jcs(RESP) (what it received) but signed jcs(DIRTY) — the client recomputes digest(jcs, final body) per jcs relay and attributes the divergence to that hop. Closes the P1-1/C1 boundary hole; honest mixed chains are unaffected because jcs is content-preserving, so digest(jcs, F) == child_content_hash holds on every honest jcs relay.


| Run | Verdict (status/severity/code/depth/block/attribution) | Result |
|---|---|---|
| malicious jcs relay over bytes origin: tamper + faithful re-sign → block + finger relay-a | `valid/green/None/2/True/relay` | ✅ PASS |
