# xiaotu-sglang 侧响应签名代码（从 xiaotu-sglang 迁回）

本目录是从 **`yeungtuzi/xiaotu-sglang`** 撤销的 origin 侧签名实现，来源为分支
`fix/sm110-speculative-sampling`（提交 `65e7763`，2026-12）。该分支名与实际内容不符：
它加的其实是本项目的 v0.7 签名（wire/verify/vectors/tests）在 SGLang 引擎里的 origin 侧落地。

## 为什么在这里

`xiaotu-sglang` 是通用推理引擎，签名属于本项目（trusted-llm-service）的协议职责。
2026-12-11 已从 xiaotu-sglang `master` 撤销该合并（revert merge `0e963f3`），代码原样迁到本目录，
避免引擎仓库里混入与推理无关的协议实现。

## 内容

| 路径 | 说明 |
|---|---|
| `src/response_signing/` | 引擎侧包：`canonical/hashing/envelope/signing/verify/wire/origin/registry/sealing/errors` + `vectors/` + `tests/`（pytest） |
| `src/openai/llm_signing_hook.py` | OpenAI 入口的签名 hook（把签名挂到 `X-LLM-Signature` 头） |
| `a100/verify_origin_smoke.py` | A100 origin 冒烟校验脚本 |
| `a100/launch_a100_qwen3_cpu.sh` | A100 CPU origin 启动脚本 |
| `a100/patch_sglang_a100.patch-40.diff` | 当时对 `a100/patch_sglang_a100.py` 的 Patch 40（`serving_llm_signing_fields`）。合并时按"以 xiaotu-sglang master 为准"被丢弃，此处保留原件 |
| `xiaotu-sglang-response-signing.patch` | 整条 signing 线的 unified diff（`908ca35..0e963f3`），可原样 `git apply` 回 xiaotu-sglang |

## 如需重新落地到 xiaotu-sglang

```bash
git -C <xiaotu-sglang> checkout -b feat/response-signing <base>
git -C <xiaotu-sglang> apply integrations/xiaotu-sglang-response-signing/xiaotu-sglang-response-signing.patch
# Patch 40（可选，A100 patcher 的 CLI 字段）：
git -C <xiaotu-sglang> apply integrations/xiaotu-sglang-response-signing/a100/patch_sglang_a100.patch-40.diff
```

注意：撤销时未在 xiaotu-sglang 侧跑通该目录的 pytest（当时环境无 pytest），
重新落地前应先在带 `pytest` 的环境执行 `src/response_signing/tests/`。
