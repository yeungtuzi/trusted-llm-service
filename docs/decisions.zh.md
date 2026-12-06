# 架构决策记录（ADR）

> 本日志记录 `trusted-llm-service`（线协议 v0.7）及配套 IETF 个人草稿（`draft-liu-trusted-llm-signatures-00`）的协议与工程设计决策。
> 英文权威正本见 [`docs/decisions.md`](decisions.md)。

---

## ADR-001 签名与传输加密分离

**背景**：LLM 流量通常会经过反向代理与聚合网关，这些中间跳会终止 TLS 并重新发出 HTTP 响应。

**决定**：响应签名独立于传输加密。签名仅覆盖响应内容与归属元数据（加上请求摘要与 nonce），不覆盖 HTTP 传输头或连接状态。透明代理追加响应头不破坏验签，传输机密性由 TLS 承担。

**后果**：
- 透明代理与 API 网关可在保留 TLS 终止的同时参与可验证链。
- 合法中转读取 prompt 明确不在签名防护范围之内；传输机密性必须（MUST）由 TLS 保障。

---

## ADR-002 覆盖内容字段的整体验签 `response_hash`

> **已被 ADR-010 与 ADR-020 部分取代**：早期草案曾在 `response_hash` 中排除 `model`/`id`/`created`/`system_fingerprint`。自 v0.4/v0.7 起，`response_hash` 在双 `hash_mode`（`bytes` | `jcs`）下覆盖**整个响应体**（仅剥离顶层 `llm_signature`）。

**背景**：若别名映射代理原地改写响应中的 `body.model`，整体验签会失效。

**决定**：禁止代理修改响应体内容字段（ADR-010），改将客户端请求的别名 `requested_model` 写入中转自身的签名信封。

---

## ADR-003 请求绑定：`client_digest` 回显 + origin 实算 `request_hash`（由 ADR-017 与 ADR-029 修订）

**背景**：仅回显客户端发送的 `X-LLM-Request-Digest` 无法阻止恶意网关实施请求替换（上游转发请求 A，却向客户端回显 `sha256(B)`）。反之，默认强求客户端所发字节与引擎所收字节完全相等又会破坏合法的网关请求改写（如 `drop_params`、参数钳制、别名映射）。

**决定**：
1. 客户端发送 `X-LLM-Nonce`（≥128 位密码学随机 hex）与 `X-LLM-Request-Digest`（发送请求字节的 `sha256`）。
2. origin 回显 `client_digest`（客户端侧意图核对）**并**对其实际收到的请求字节实算 `request_hash = sha256(received_request_bytes)`。
3. 各跳中转透传 `X-LLM-Nonce` 与 `X-LLM-Request-Digest`，并原样传递信封内的 `client_digest`/`request_hash`/`nonce`。
4. 可选严格模式（`strict_request_binding=True` / `--strict-request-binding`，ADR-029）要求 `request_hash == sha256(client_request_bytes)`，不符即以 `request_mismatch` 拒绝；默认模式关闭该强等校验以兼容合法网关请求改写。

---

## ADR-004 重签模式与多层签名链嵌套

**背景**：多跳 LLM 部署常经过会对载荷重序列化的网关。

**决定**：采用**重签模式**并支持至多 8 层嵌套信封：
- 每个中转在重签前先完整校验上游链，将上游最外层信封原封不动以规范 JSON 字符串放入 `parent`，再以自己的 `role=relay` 信封替换顶层 `llm_signature`。
- 不触碰响应体的纯透传代理可直接转发。

**后果**：
- 中转无法篡改上游签名，因为 `parent` 冻结了内层规范信封。
- 客户端可见从最外层中转（`E0`）到 origin（`Ek`）的完整链。

---

## ADR-005 可验证回退语义与 `upstreams_allowed` 白名单

**背景**：路由网关在负载或故障时可能回退到备用部署，这需要对客户端透明且受策略约束。

**决定**：
1. 当实际服务 origin 部署及其签名链可验证时允许回退。
2. 当信任注册表中的中转记录声明了 `upstreams_allowed` 时，任何回退（通过 `envelope.requested_model != envelope.model` 或客户端请求体锚定的 `client_requested_model != envelope.model` 触发，ADR-030）目标 `deployment_id` 必须（MUST）在白名单内，否则以 `policy_violation` 拒绝。

---

## ADR-006 带外 SPKI 固定与密钥-部署绑定

**背景**：仅依赖通用 CA 校验而不把密钥绑定到具体部署，会使任意持合法 CA 证书的实体得以冒充其他 origin。

**决定**：
1. 注册表每条部署记录将 `deployment_id` 绑定到 `signing_keys[]`（`key_id`、`alg`、`spki_sha256`、`valid_until`）与 `role`。
2. 验签严格按声明的 `deployment_id` 查找 `key_id`（绝不全局查找），核对 `role` 与 `alg` 一致性，对照有效核验时间校验 `valid_until`，并以 `spki_sha256` 做带外固定（禁止 TOFU / 在线拉取公钥）。
3. 处于私有网络且无公网 DNS 的内部部署，其证书/密钥路线（私有 CA 或带外 SPKI 固定）独立于线协议。

---

## ADR-007 最小化引擎集成与客户端插件架构

**背景**：推理引擎与客户端的集成应尽量减少对上游核心代码的侵入。

**决定**：
- 引擎侧通过最小开关/钩子（`--enable-response-signing`、`--signing-key`、`--signing-body-envelope`）接入，纯密码学与信封构造逻辑留在独立的 `signing/` 库中。
- 客户端侧通过独立 CLI（`verifier/cli.py`）与客户端适配插件（`dsh-plugin-trusted-llm/`）通过内存 `--stdin-json` 通道完成离线验签。

---

## ADR-008 按角色划分的信封携带位置

> **经 ADR-020 更新**：响应头通道（`X-LLM-Signature`）适用于直连场景；因重序列化网关通常会丢弃上游响应头，将被中转的 origin 需将信封写入 JSON 响应体顶层 `llm_signature`。

**决定**：
1. 直连 origin：`X-LLM-Signature` 响应头（规范 UTF-8 信封 JSON 的无填充 base64url），不改动响应体。
2. 将被中转 origin：顶层响应体字段 `llm_signature`（`role=origin`，禁止携带 `parent`/`child_hash`/`child_content_hash`）。
3. 重签中转：替换响应体顶层唯一的 `llm_signature`（旧信封移入 `parent`）。

---

## ADR-009 客户端逐层链展示契约

**决定**：客户端必须（MUST）逐层展示链信息（层序、角色、`key_id`、`deployment_id`、`model`、`requested_model`、逐项检查结果、原始信封、origin 可信度与归因结论），不得只给单一聚合徽标。插件可配置隐藏中转层显示，但必须照常计算并保留归因证据。

---

## ADR-010 禁止中转编辑内容，仅允许信封背书

> **经 ADR-020 与 ADR-023 细化**：序列化差异通过 `hash_mode: jcs` 处理；内容修改仍属禁止。

**决定**：网关只能通过包裹签名及在自身信封中写入路由元数据（`requested_model`）进行背书，不得（MUST NOT）改动上游响应内容字段（`id`、`object`、`created`、`model`、`choices`、`usage`）。

---

## ADR-011 归因定位：证据而非裁决

> **经 ADR-015、ADR-023、ADR-027 与 ADR-031 细化**。

**决定**：多跳签名为定位篡改环节提供证据（origin vs 特定 relay）。密码学验签本身只证明“谁在何时签了哪个摘要”，最终运营或法律责任认定需要外部审计日志 / 透明日志锚定。

---

## ADR-012 组件集成升级纪律

**决定**：组件集成按侵入度从低到高推进：配置 → 插件 → 最小补丁 → fork 核心，每条路径均受离线单测、共享协议向量与攻击矩阵门禁约束。

---

## ADR-013 注册表密钥-部署强制绑定

**决定**：每层的 `(deployment_id, key_id, role, alg)` 均对照带外注册表记录核验；`unknown_key_i` 一律作为硬拒绝（红标），封堵非绑定密钥冒充。

---

## ADR-014 `bytes` 模式下 `response_hash` 的字节级剥离

**决定**：`bytes` 模式下，`response_hash` 在确定性移除压缩编码（`gzip`/`deflate`，受解压大小上限约束）并于字节层剥离唯一顶层 `llm_signature` 成员及至多一个相邻逗号后，对原始 UTF-8 字节做 SHA-256。禁止先反序列化再重序列化，顶层重复键按 `invalid_envelope` 拒绝。

---

## ADR-015 强制 `child_hash` 与不可归因降级

**决定**：
1. 每个中转信封必须（MUST）签入等于上游信封 `response_hash` 的 `child_hash`（不符则 `chain_hash_mismatch`，缺失则 `child_hash_missing`）。
2. 当仅凭信封证据无法区分相邻两跳时（如封签失败的线篡改或协同伪造），归因输出 `"unattributable"`（不可归因），绝不构造“责任区间”。

---

## ADR-016 签名策略声明与剥离检测

**决定**：
1. 注册表记录可声明 `signs_every_response: true` 与 `expected_hop_count: N`。
2. 对声明 `signs_every_response: true` 的端点收到缺签响应时，按 `policy_violation` 失败即关闭拒绝（注册表已知时不受调用方宽松开关削弱）。
3. 链深少于链上各部署声明的 `expected_hop_count` 最大值（并与调用方 `expected_min_depth` 取 max）时，以 `chain_truncated` 拒绝。
4. 若信封携带可选 `hop_count`，验签器核验 `hop_count == len(chain) - layer_index`。

---

## ADR-017 origin 实算 `request_hash`

**决定**：origin 必须（MUST）对实际收到的请求字节计算 `request_hash = sha256(received_request_bytes)` 并签入信封；中转原样透传，客户端校验跨层一致性（严格模式下另比对客户端所发请求字节摘要）。

---

## ADR-018 核心协议安全不变量

**决定**：
1. 签名算法完全由信封 `v` 与 `alg` 决定（禁止从签名字节特征推断；未知 `v` 或 `alg` 以 `unsupported` 拒绝）。
2. 信封字段采用封闭白名单（未知字段以 `unknown_field` 拒绝）。
3. `nonce` 绑定请求/会话（32 位小写 hex，≥128 位 CSPRNG 熵），全链一致，重放缓存按 `(key_id, nonce)` 在时间窗内保留。
4. 未知 `v` 失败即关闭，禁止降级回退。

---

## ADR-019 参考拓扑与单实现多入口验证架构

**决定**：
- 本仓提供自包含 3 跳离线演示（`origin-demo -> relay-1-demo -> relay-2-demo`，确定性演示种子）及两套独立中转实现（`relay/litellm/` 代理插件与 `relay/standalone/` FastAPI 服务）。
- Python CLI（`verifier/cli.py`）是唯一的权威验签实现；客户端插件（`dsh-plugin-trusted-llm/`）通过 `--stdin-json` 子进程桥接该 CLI，而非另维护第二套独立验签实现。

---

## ADR-020 网关实测行为与双 `hash_mode`（`bytes` | `jcs`）

**背景**：针对 LiteLLM 1.112.2 的实测确认两项网关行为：(1) 丢弃上游响应头（`X-LLM-Signature`）；(2) 对 JSON 响应体做反序列化与确定性重序列化（重排键序、注入 `choices[].provider_specific_fields = {}`、搬移引擎特有字段）。逐字节封签因此无法跨过重序列化网关。

**决定**：
1. 支持逐层独立声明 `hash_mode`（`bytes` 默认且线上省略；`jcs` 采用 RFC 8785 规范化 JSON）。
2. 将被中转的 origin 将 `llm_signature` 嵌入响应体顶层。
3. 客户端仅复算最外层 `response_hash`（内层原始字节经重序列化后已不可得），内层依赖逐跳上游验签与已签 `child_hash`/`child_content_hash` 锚定。
4. 诚实降级：`jcs` 锚定内容等价，不再声称字节等价。

---

## ADR-021 LiteLLM 重签架构与失败即关闭处置

**决定**：
1. `LLMResponseResigner` 设置 `reads_original_response = True` 以取回变更前的上游 JSON（`original_response`），仅在缺失时回退至 `normalize_litellm_artifacts`，并置位 `metadata["return_raw_model_name"] = True` 防止钩子后覆写 `model`。
2. `async_pre_call_hook` 仅经 `extra_headers` 转发 `X-LLM-Nonce` 与 `X-LLM-Request-Digest`，并捕获 `requested_model`。
3. 任何上游验签、SPKI 固定、重放、规范化或重签失败均返回 HTTP 502（失败即关闭，绝不返回 HTTP 200 或静默透传）。
4. `relay/standalone/relay1_server.py` 提供第二套独立 FastAPI 中转实现；未鉴权 `/health` 端点不披露内部上游地址。

---

## ADR-023 链有效性语义与客户端强制阻断策略

**决定**：
1. 验签层 `status` 保持链密码学有效性语义（中转在 `jcs` 跳修改内容后如实重签，链仍密码学自洽）。
2. 客户端（`verifier/cli.py`、客户端插件）必须（MUST）执行 `client_block_policy`：凡出现 `signed_different_content=True` 证据（同模式 `child_hash != response_hash` 或 `jcs` 下 `child_content_hash != digest(jcs, final_body)`）均强制阻断，拒绝执行工具调用并拒绝将内容当作真实呈现。

---

## ADR-024 封签层错误码映射与严格规范 `parent`

**决定**：
1. 封签与解析失败统一映射为协议 `SignatureError` 错误码（`invalid_envelope`、`depth_exceeded`、`jcs_error`、`encoding_error`），确保网关返回干净的 HTTP 502 而非 500。
2. `parse_parent` 要求 `parent` 字符串与其解析结果的 `canonical_envelope_bytes` 逐字节一致，拒绝非规范表示（`invalid_envelope`）。
3. 当归因仅最内层 origin 匹配最终内容（`j == k`）时，证据指向 origin，各中转哈希异常单列为审计线索。
4. `hash_mode: "bytes"` 线上应当（SHOULD）省略以保持单一签名输入表示。

---

## ADR-025 流式签名：网关重签模式与共享聚合构造器

**决定**：
1. 流式响应采用**网关重签模式**：流结束时发出恰好一帧终端 SSE 事件 `event: llm-signature`，携带针对确定性聚合响应的规范信封。
2. 签名方与核验方必须（MUST）共用封闭白名单聚合构造器（`id`、`created`、`model`、`choices[index, delta.role, delta.content, finish_reason]`、`usage`）。
3. 流中断（缺少终端帧）或帧解析错误必须标为降级/不完整或阻断，绝不放行绿标。
4. 流式封签仍通过 `nonce` 绑定到单次请求客户端。

---

## ADR-026 重序列化网关流式传输与全流控制中转

**决定**：实测 LiteLLM 1.112.2 在 SSE 重组时会丢弃上游自定义事件，导致 LiteLLM 中转无法观测上游流式封签，故不在该路径伪造无锚定流式签名（`stream=true` 无终端帧透传，客户端标黄提示不完整）。端到端链式流式重签由掌控原始 SSE 帧的 `relay/standalone/relay1_server.py` 实现。

---

## ADR-027 混合模式边界的模式感知归因（经 ADR-031 修订）

**决定**：在 `bytes` -> `jcs` 模式边界直接比较 `child_hash`（上游模式摘要）与 `response_hash`（本层模式摘要）属跨算法不可比，`child_hash != response_hash` 仅在同模式下触发 `signed_different_content`。任何字段新增（含空容器 `provider_specific_fields: {}`）都会改变整树 JCS 摘要。边界内容篡改的检出与客户端阻断随后由 ADR-031 通过 `child_content_hash` 闭合。

---

## ADR-028 验证策略加固

**决定**：
1. 给定且注册表已知 `endpoint_deployment_id` 时，注册表的 `signs_every_response` 声明具有权威性，不可被调用方参数（`--allow-unsigned`）削弱。
2. `upstreams_allowed` 在每个中转层触发回退时强制校验。
3. `deployment_unknown` 仅在 origin 层降级为黄标，未知中转层一律红标硬拒。
4. `Attribution.signature_verified` 仅在全链签名通过时为 `True`，防止未鉴权诊断线索冒充已验证证据。
5. `signing/canonical.py` 与 `signing/wire.py` 强制落实本协议 RFC 8785 profile 限制（拒绝指数记数法、超出 `±(2^53 - 1)` 数值、重复键与孤立代理项）。

---

## ADR-029 可选严格请求绑定模式

**决定**：新增 `strict_request_binding`（`--strict-request-binding`）直接核对 origin 签名的 `request_hash` 与 `sha256(request_body)`（在期望网关不改写请求的场景下检出请求替换），并列展示所发摘要、`client_digest` 与 `request_hash`。

---

## ADR-030 客户端锚定的回退白名单信号

**决定**：校验 `upstreams_allowed` 时，同时以 `envelope.requested_model != envelope.model` 与客户端请求提取的 `client_requested_model != envelope.model` 作为回退触发信号，防止中转通过省略或伪造 `requested_model` 绕过白名单治理。

---

## ADR-031 模式标签锚 `child_content_hash`

**决定**：
1. 每个中转信封必须（MUST）携带 `child_content_hash` = 对收到的上游响应体（剥离 `llm_signature`）按该中转**自身声明**的 `hash_mode` 计算的 SHA-256（缺失报 `child_content_hash_missing`；origin 禁止携带）。
2. 声明 `bytes` 模式的中转必须原样发出所收字节（`response_hash == child_content_hash`）。
3. 下游中转在延伸链前拒绝“上游中转 `child_content_hash` 未锚定转发体”的链。
4. 在封签成立的链上，客户端对每个 `jcs` 中转复算 `digest(jcs, final_body)` 并比对 `child_content_hash`；不符则归因该跳并触发客户端强制阻断。
5. **诚实威胁模型残余**：跨 `bytes` origin → `jcs` relay 边界时，持有已注册私钥的**主动恶意中转**仍可同时伪造 `child_content_hash = response_hash = sha256(jcs(被改响应))` 并保持 `child_hash = origin.response_hash`（因客户端无法观测 origin 原始字节）。防御主动恶意边界中转需采用全同模式链、origin 侧双摘要承诺（未来版本）或带外审计锚定。

---

## ADR-033 RFC 8785 `-0` 归一化事实修正

**决定**：澄清 `-0` 归一化为 `0` 是 RFC 8785 自身的序列化规则（RFC 8785 附录 B 表 1；ECMAScript `Number::toString(-0) === "0"`），而非协议偏差。本协议相对 RFC 8785 唯一的数值序列化收紧是禁止指数表示与超出 `±(2^53 - 1)` 的数值，辅以解析层严格约束（拒绝重复键、非法 UTF-8 与孤立代理项）。

---

## ADR-035 提交前安全、隐私与合规加固

**决定**：
1. 在 `signing/wire.py`（`parse_json_strict`）与 `signing/canonical.py` 中拒绝转义孤立代理项（`\uD800`–`\uDFFF`）；在 `signing/sealing.py` 中落实 `bytes` 模式顶层重复键拒绝与有界解压（`MAX_DECOMPRESSED_BYTES = 32 MiB`）；将 `decode_header` 解码错误对齐为 `encoding_error`；在 `signing/verify.py` 与 `signing/relay.py` 中校验逐层 `hop_count` 与链深一致性。
2. 从 `relay/standalone/relay1_server.py` 的 `/health` 接口移除上游地址披露。
3. 在 `verifier/cli.py` 新增 `--stdin-json`，并将 `dsh-plugin-trusted-llm/verifier-bridge.mjs` 改为内存管道传输以避免明文 prompt 落盘；修复 `dsh-plugin-trusted-llm/index.js` 中 `endpointDeployment` 配置漏传并中立化插件 `User-Agent` 标识。
4. 在 `ietf/draft-liu-trusted-llm-signatures-00` 补充 RFC 6973 Privacy Considerations、RFC 8032/4648 `sig` 线编码、RFC 7991 规范化参考文献及 RFC 6648 HTTP 头演进说明。
