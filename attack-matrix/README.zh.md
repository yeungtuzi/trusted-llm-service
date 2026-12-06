# 攻击矩阵（attack-matrix）

19 个攻击/降级场景的离线可复现矩阵：每个场景用固定演示密钥（0xA1/0xB2/0xC3/0xD4，
公开种子，`signing/tests/chain_builder.fixed_key` 确定性重建）构造构件，然后**一律经
真实客户端入口 `verifier/cli.py --json`** 验签。按 ADR-023，每个场景同时记录
验证输出（status/severity/code）与客户端最终裁决（policy.block/reason）。

## 运行

```bash
<python-with-cryptography> attack-matrix/run_matrix.py          # 全量
<python-with-cryptography> attack-matrix/run_matrix.py --only S01,S05   # 子集
```

门禁语义：退出码 0 当且仅当全部场景及其对照（control）run 全部符合预期
（当前 19 场景 / 26 runs）。`check_expect` 同时断言 CLI 退出码契约：
policy.block=true → rc 1，未阻断 → rc 0（S05 的 weights mismatch 属
valid/green + block=true，验证 status 不动而 rc=1）。
产出：`attack-matrix/RESULTS.md`（人读表格）与 `attack-matrix/RESULTS.json`
（机读全量 verdict）。场景输入在一次性临时目录中生成，运行后即删。

## 场景 → 期望

| # | 场景 | 期望 | 观测码/裁决（2026-12-06 全绿） |
|---|------|------|------|
| S01 | 篡改响应 | 🔴 | invalid/red/chain_hash_mismatch, block |
| S02 | 绑定检查（换请求体 / 换 nonce，2 runs） | 🔴 | invalid/red/request_mismatch ×2, block |
| S03 | 剥离签名（含 --allow-unsigned 对照） | 🔴/🟡 | invalid/red/policy_violation；对照 degraded/yellow |
| S04 | 冒名（注册 deployment + 未注册密钥） | 🔴 | invalid/red/unknown_key_i, block |
| S05 | 降级模型（weights 锚定 mismatch / match 对照） | 🔴（status 不动） | valid/green + policy.block=True（match=False）；对照 block=False |
| S06 | 静默 fallback（链诚实，模型标签不符） | 🟢+标注 | valid/green，layers 携带 requested_model |
| S07 | 合法中转（①真 bytes origin + jcs relay 同内容 ②jcs origin + 键重排） | 🟢 | valid/green/depth2 ×2，att=origin |
| S08 | 网关改标签（bytes 封印下重签） | 🔴 | invalid/red/chain_hash_mismatch, att=relay+sdc |
| S09 | 网关改内容（bytes 封印下重签） | 🔴 | invalid/red/chain_hash_mismatch, att=relay+sdc |
| S10 | 网关只追加签名 | 🟢 | valid/green/depth2，requested_model 仅在信封 |
| S11 | 重签模式（干净链 / parent 篡改） | 🟢/🔴 | valid/green/depth2；篡改 parent → chain_mismatch |
| S12 | 链截断（①剥外层 + registry expected_hop_count=2 ②parentless 信封） | 🔴 | ① chain_truncated ② invalid_envelope，block |
| S13 | 多层重签（3 层） | 🟢 | valid/green/depth3, att=origin |
| S14 | 链断裂（中间层被改未重签） | 🔴 | invalid/red/bad_signature_i, block |
| S15 | 超深嵌套（9 层 vs max_depth=8） | 🔴 | invalid/red/depth_exceeded, block |
| S16 | §14 白名单（①fallback 在白名单内 ②白名单外负对照） | 🟢/🔴 | ① valid/green ② invalid/red/policy_violation |
| S17 | 中转投毒（中间跳 relay-a 改内容，外层 relay-b 诚实） | 🔴+归因 | invalid/red/chain_hash_mismatch，att=relay+sdc，boundary=1 |
| S18 | 源头投毒（源头产出错误内容、链自洽） | 🟢+归因 origin | valid/green, att=origin |
| S19 | 恶意 relay 边界篡改（bytes origin + jcs relay 声明不同模式、篡改内容并忠实重签） | 🟢+归因 relay+阻断 | valid/green，block=true，att=relay+sdc，boundary=0（rc=1，有效但阻断） |

## 观察与开放项

1. **措辞 vs 钉死码**：早期期望措辞用 `response_mismatch`，实现钉死的码是
   `chain_hash_mismatch`（`signing/errors.py`）；矩阵按钉死码断言。
2. **S16 白名单执行**：§14 严格白名单在 `verify.py` 有
   per-layer 执行点——fallback 层（model ≠ requested_model）遇到声明了
   `upstreams_allowed` 的 relay 时，上游 deployment_id 必须在列；declared-only，
   违规 → `policy_violation`（🔴 block）。正向（run ① 绿）与负向（run ② 红）均已覆盖。
3. **S08/S09/S17 的构造方式**：`relay.py` 拒绝构造 response_hash ≠ child_hash 的
   bytes 模式信封（纵深防御）；矩阵用 `deviant_relay_env()` 手工构造"不合规网关
   会发出的信封"，验证客户端侧 §5.2bis/7g 必须捕获。
4. **归因**：S08/S09/S17 归因 `verdict=relay` + `signed_different_content=True`；
   S17 为中间跳拓扑——attribution `boundary=1` 精确指向投毒的
   relay-a，外层诚实 relay-b 不被误指。
   S18 全链一致 → `verdict=origin`。与权重锚定联动可定位部署。
5. **S19（边界模式篡改）**：已注册的恶意 relay 在 `bytes` origin 之上声明
   `hash_mode: jcs`，篡改内容并忠实重签。加入强制
   `child_content_hash` 锚后，客户端在 jcs 跳重算 `digest(jcs, final body)`，
   mismatch 为同模式证据 → `verdict=relay`、`boundary=0`、
   `signed_different_content=true` → 客户端阻断（rc=1，有效但阻断；
   status 依客户端策略分离保持绿色）。S07 run ① 仍是诚实边界对照
   （跨边界内容不变 ⇒ 绿色、不阻断）。