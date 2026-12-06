# trusted-llm-service

可验证的多跳 LLM 响应签名链。

**origin** 推理引擎对每条响应以 ED25519 签名封套签名；路径上每个 **relay**
跳先验证上游链再重签；**客户端**按公钥注册表离线验证整条链。协议可检测内容
篡改、重放、伪造与封套剥离；当注册 relay 篡改内容并重签时，链在密码学上仍
有效，但验证会把篡改**归因**到该跳——客户端 MUST 据此阻断（ADR-023）。

线协议：**v0.7**——[`docs/protocol.md`](docs/protocol.md)；设计决策：
[`docs/decisions.md`](docs/decisions.md)（ADR）。本 README 为英文正本并配
中文副本（[`README.zh.md`](README.zh.md)）；`docs/` 树遵循同一约定——
英文正本 + 中文 `*.zh.md` 副本。

## 状态

实施阶段——不是纸面协议。签名链（origin → LiteLLM 插件 relay /
独立 FastAPI relay → 客户端验签）已实现并通过协议向量、流式验收探针
及 19 场景攻击矩阵完成离线核验。

本仓库是单一**自包含、第三方可验证**的交付物：核验协议所需的一切都
在本仓——文档、参考实现、引擎补丁、网关接线、两套 relay 实现、
CLI 验签器、客户端插件、攻击矩阵、测试向量，以及 [`ietf/`](ietf/) 下的
IETF 个人草稿源文件。

## 目录布局

| 路径 | 内容 |
|---|---|
| `docs/` | 协议规范 + ADR 日志（英文正本 + `.zh.md` 中文副本） |
| `signing/` | 参考实现：RFC 8785 规范化、封签、信封、签名、验证、origin/relay/registry/wire 模块；`tests/` + `vectors/` |
| `patches/sglang/` | 引擎侧集成补丁（钉住声明的上游 base） |
| `patches/litellm/` | LiteLLM 1.112.2 接线：重签插件、配置模板、最小补丁说明 |
| `relay/` | 两套独立 relay 实现：`litellm/`（代理插件）与 `standalone/`（FastAPI） |
| `verifier/` | cli-verifier：独立离线 CLI 验签器（ADR-023 客户端策略内建；`--weights-dir` 锚定检查）——与 `signing/` 向量对拍 |
| `scripts/` | 权重清单工具（§8）：生成/对账/HF tree 清单离线核对 |
| `dsh-plugin-trusted-llm/` | DSH 客户端插件 bundle（验签 UI、🟢/🟡/🔴、归因阻断；桥接 CLI 验签器） |
| `attack-matrix/` | 场景矩阵：篡改/重放/伪造/剥离——每条附复现步骤与预期判定 |
| `tools/` | 验证工具：冻结示例再生、流式验收探针、签名流式源站、发布清洗门禁 |
| `examples/` | 可用示例：冻结 3 跳捕获 + 演示密钥注册表（仅公开 SPKI PEM——私钥永不提交） |

## 自行核验

```bash
# 0. 搭建隔离环境（Python ≥ 3.10；3.13 实测）：
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # cryptography（核心依赖）
.venv/bin/pip install pytest                 # 离线测试套件
#    可选，仅步骤 3 的一次性 relay 需要：
#    .venv/bin/pip install fastapi uvicorn httpx

# 1. 离线测试套件（参考实现 + cli-verifier + 权重工具 + 协议向量）
.venv/bin/python -m pytest signing/tests verifier/tests scripts/tests -q

# 2. 离线复现随附示例——冻结 3 跳链、演示密钥，
#    经 tools/make_example_capture.py 字节级可复现：
NOW=$(.venv/bin/python -c 'import json;print(json.load(open(
    "examples/capture/meta.json"))["outermost_issued_at"])')
.venv/bin/python verifier/cli.py \
    --request  examples/capture/request.bin \
    --response examples/capture/response.bin \
    --registry examples/registry/registry.v07.json \
    --nonce-file examples/capture/nonce.txt \
    --now "$NOW"   # → 🟢 valid、链深 3、[DECISION] ALLOW、exit 0

# 3. 端到端（一次性 relay，无需外部状态）：
#    tools/probe_streaming_acceptance.py 自起 fake signed origin + 独立 relay，
#    校验 🟢/🔴/🟡（3 场景，bytes 与 jcs 双模式）。

# 4. 攻击矩阵（自包含、离线）：
.venv/bin/python attack-matrix/run_matrix.py
#    → 全部场景通过时 exit 0；会以新时间戳重写 RESULTS.md/json
#      （已提交的副本为参考运行结果）。
```

第三方可以：克隆本仓 → 跑测试 → 离线复现随附示例 → 起 relay →
复现新鲜链 → 对拍向量，全程无需访问维护者的任何其他仓库。

## 许可

Apache-2.0——见 [LICENSE](LICENSE)。

## IETF

目标：就可信、可验证的 LLM 响应签名链提交 IETF 个人草稿。
草稿 -00 源文件：[`ietf/draft-liu-trusted-llm-signatures-00.md`](ietf/draft-liu-trusted-llm-signatures-00.md)
（RFCXML：`ietf/draft-liu-trusted-llm-signatures-00.xml`）。