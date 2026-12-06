# 线协议 v0.7（草案）：LLM 响应签名与验签

> 状态：草案（v0.7，2026-12-06 修订）｜对应实现：`signing/` 参考实现（完整；§7 流式已按 ADR-025 定稿）
>
> 变更（v0.6，2026-12-05）：
> 1. **请求绑定**：origin **实算** `request_hash`（对其实际收到的请求字节），响应绑定到真实请求；`client_digest` 回显保留作客户端侧意图校验（**修订 ADR-003**）；
> 2. **字节层 sealing**：`response_hash` 在**字节层**仅剥顶层 `llm_signature` 一个成员，**禁反序列化→重序列化**；content-coding 先确定性移除；
> 3. **注册表密钥绑定**：注册表绑 `deployment→(key_id, SPKI, role)`，验签强制 `key_id∈注册表` 且 role 一致，`unknown_key_i` 改判 🔴；
> 4. **归因加固**：relay 必带 `child_hash`；§10bis 归因=Evidence，无审计锚定时输出"**不可归因**"而非"责任区间"；
> 5. **签名策略声明**：提供商声明"每条都签"⇒ 缺签=违规**可检出**；信封带 `hop_count`/`chain_tip`（若存在）与注册表 `expected_hop_count` 使剥离可检出（见 §16）；
> 6. **安全收敛**：算法由 `v`/`alg` 定·禁推断；白名单封闭·拒未知字段；nonce 绑会话·内层==最外层；非 BMP/数字边界向量；流式不跨客户端缓存；未知 `v` 必拒。
>
> 变更（v0.5）：
> 1. 顶层 `llm_signature` **有且仅有一个**：重签者用"自己的信封（parent=旧信封）"**替换**它，
>    不是并列追加；哈希只剥离这一个字段；
> 2. 规范化改为**严格采用 RFC 8785 (JCS)**，键序按 UTF-16 码元（不是码点）；
> 3. `issued_at` 增加**链上单调性**：外层 ≥ 内层，且都在窗口内；
> 4. `nonce` 强制小写 hex；重放缓存作用域 = `(key_id, nonce)`；
> 5. `manifest_sha256` 的 path/size 编码钉死。
>
> 历史变更（v0.4，**与正文冲突时以正文为准**——当前哈希语义见 §5.2/ADR-020/ADR-023）：
> **网关不得修改上游响应，只允许追加信息**。据此：
> 1. 删除 `transform`/`semantic` 例外——所有层 `response_hash` 必须相等；
> 2. `response_hash` 覆盖**整个响应体（除 `llm_signature` 外）**，任何字段被改都会失败；
> 3. 网关只能追加自己的 `llm_signature`；请求别名等附加信息只能写进信封，不能改 body。
>
> 历史：v0.3 允许 `transform:"semantic"`；v0.2 引入 `client_digest`/`nonce`；
> v0.1 为初稿。

---

## 1. 术语

| 术语 | 含义 |
|---|---|
| **生成者（origin）** | 实际跑模型、产生内容的引擎；链的**最内层**签名者 |
| **重签者（re-signer）** | 中转/网关：验证上游后，用自己的证书再签一层，但**不改上游内容** |
| **deployment_id** | 部署的不透明标识（如 `origin-demo-01`） |
| **model** | 对外模型名（如 `qwen3-0.6b`） |
| **信任锚** | 客户端预置的 SPKI 哈希（PoC）或 CA 根（生产） |
| **链** | 从最外层（离客户端最近）到最内层（生成者）的 `parent` 序列 |

---

## 2. 信封位置与嵌套规则

### 2.1 位置（按角色）

| 角色 | 允许的位置 | 说明 |
|---|---|---|
| **生成者**（引擎）· 直连场景 | **仅响应头** `X-LLM-Signature` | 不改响应体（ADR-008） |
| **生成者**（引擎）· 将被中转 | **body 顶层 `llm_signature`** | body 通道是唯一能跨网关的通道（v0.7/ADR-020） |
| **直通中转** | 只能**加自己的头**，不得改 body、不得动生成者信封 | nginx 类透明代理 |
| **重签者** | **写入/替换** body 顶层 `llm_signature`**（自己的信封，含 `parent`；若已有旧信封，旧信封移入 `parent`，不得并列追加——§2.4、§13 步骤 4）** | 除该字段外，响应体**内容**必须与上游一致（序列化层差异由该层 `hash_mode: jcs` 声明容忍，§5.2） |

> **多跳必须用 body 字段**（头会互相覆盖）；单跳可用头或 body，但 body 优先。
>
> ⚠️ **头通道不能跨网关（v0.7 实测，ADR-020）**：LiteLLM 1.112.2 会**丢弃上游响应头**。
> 因此 origin 若可能被中转，**必须**把信封写进 body 顶层 `llm_signature`；头通道仅适用于
> "客户端直连 origin"的场景。只有原生成者被中转时才需要 body 通道，故该位置也允许 `role=origin`
> （origin 在 body 里**禁止**携带 `parent`/`child_hash`，与头通道规则相同）。

### 2.2 生成者信封（头）

```
X-LLM-Signature: <base64url(UTF-8 JSON，无填充)>
```

```json
{
  "v": 1,
  "alg": "ed25519",
  "key_id": "9f2c1d7a4b8e0f31",
  "role": "origin",
  "deployment_id": "origin-demo-01",
  "model": "qwen3-0.6b",
  "client_digest": "sha256:5f1c…",
  "request_hash": "sha256:9b2e…",
  "nonce": "b3f1…",
  "response_hash": "sha256:8a3d…",
  "issued_at": 1764891234,
  "sig": "sXoVtBnQmCjVj2FNDw0RwgsEpsUhmQ4JNsPkRpeJNIqY1gbNaSHrse_tdemO7deXx-EuUNAuVoyfgap5Ev2LCA"
}
```

### 2.3 重签者信封（body 顶层 `llm_signature`）

```json
{
  "id": "chatcmpl-…",
  "object": "chat.completion",
  "model": "qwen3-0.6b",
  "choices": [ … ],
  "usage": { … },
  "llm_signature": {
    "v": 1,
    "alg": "ed25519",
    "key_id": "…",
    "role": "relay",
    "deployment_id": "relay-demo-01",
    "model": "qwen3-0.6b",
    "requested_model": "qwen3-0.6b",
    "client_digest": "sha256:…",
    "request_hash": "sha256:…",
    "nonce": "…",
    "response_hash": "sha256:…",
    "issued_at": 1764891234,
    "hash_mode": "jcs",
    "child_hash": "sha256:…",
    "child_content_hash": "sha256:…",
    "parent": "<canonical_json(upstream_envelope)>",
    "sig": "…"
  }
}
```

> **Wire 格式注记**：`parent` 在真实 wire 与测试向量中是**规范化 UTF-8 JSON 字符串**（`canonical_envelope_bytes(upstream).decode("utf-8")`），而不是嵌套 JSON 对象；嵌套对象会被结构校验（`validate_envelope` / `expand_chain`）拒绝。**字符串本身还须是 JCS 规范形式**：`parse_parent` 做再规范化比对（`canonical_envelope_bytes(解码结果) == 原字符串`），可解析但空白/键序/数字格式不同的替代表示同样拒绝（`invalid_envelope`）。

### 2.4 约束

| 字段 | 约束 |
|---|---|
| `role` | `origin` 或 `relay` |
| `parent` | 仅 `role=relay` 必填（规范化 JSON 字符串）；`origin` 禁止 |
| 嵌套深度 | ≤ **8**（可配置）；超限拒绝 |
| `requested_model` | 可选（relay）；记录客户端请求的别名，**不得写进 body** |
| 响应体 | **除 `llm_signature` 外不得增删改任何内容字段**（包括 `model`/`id`/`created`）；重序列化差异受 `hash_mode: jcs` 约束（§5.2） |
| `llm_signature` 数量 | 顶层**有且仅有一个**；重签者用自己信封**替换**它（旧信封进 `parent`） |
| 哈希 | 每层 `response_hash` 按其 `hash_mode` 封签该跳发出内容；跨跳通过 `child_hash == inner.response_hash`（§6 步骤 7f）锚定，连续 `bytes` 跳额外要求 `response_hash == child_hash`（§6 步骤 7g）。每个 relay 另带 `child_content_hash`（v0.7/ADR-031）：其所**收**内容的模式标签锚，按本跳自身 `hash_mode` 计算；`bytes` 中转必须原样发出所收字节（`response_hash == child_content_hash`，7g 推广） |

---

## 3. 规范化（canonical JSON）

**严格采用 RFC 8785 (JSON Canonicalization Scheme, JCS)**，不自行发明规则。关键点：

1. UTF-8；无 BOM；顶层必须是对象；
2. 对象键按 **UTF-16 码元**升序（JCS 规定；不是 Unicode 码点——emoji/增补平面会不同）；
3. 分隔符 `,` `:`，无空白；
4. 字符串按 JCS 转义（`\u2028`/`\u2029` 等按规范处理）；非 ASCII 不转 `\uXXXX`；
5. 数字按 ECMAScript `Number::toString`（JCS 附录）；整数无前导零；禁 `NaN`/`Infinity`；
   **数字序列化钉死（v0.6）**：`-0` 归一为 `0`（RFC 8785 自身的序列化行为，见下文披露）；超出安全整数范围（±2^53−1）或需指数表示的数**禁止**（协议收窄；保证两套实现逐字节一致）；`issued_at` 等时间字段为 **int 秒**（≤2^53）；
6. 重复键 → **拒绝**（不是后者覆盖）；非法 UTF-8 / lone surrogate（包括转义与原始形式）→ 拒绝（wire 严格 JSON 解析器与规范化器均拒绝，`jcs_error`；**须自写/严格解析**，不得依赖语言默认反序列化器）；
7. `null` 保留；未定义字段不写。

> **RFC 8785 之上的协议限制披露（ADR-028 / ADR-033）**：本协议是 RFC 8785 的一个 **profile（剖析子集）**，两处协议专属限制在此披露：
> （1）**数字域收窄（真正的收紧）**——RFC 8785 按 ECMAScript `Number::toString` 序列化，允许指数表示（如 `1e+21`；RFC 8785 附录 B 表 1）与超出 ±(2^53−1) 的整数（按 double 序列化）；本协议**禁止**这两类，违反者以 `jcs_error` 拒绝——参考规范化器在规范化期强制执行（域外浮点/整数直接 raise，绝不输出 Python 风格 `1e-07`）。注意：`-0` → `0` 是 **RFC 8785 自身的序列化行为**（附录 B 表 1："Minus zero" → `0`），第 5 条只是复述——**不是偏差**（ADR-033）。动机：Python/JS 两套实现必须逐字节一致，RFC 的数字规则留有实现自由度。
> （2）**解析层约束（附加限制，非偏差）**——RFC 8785 只规定"已解析 JSON"的规范序列化，对解析本身保持沉默；本协议另钉死重复键拒绝、非法 UTF-8/lone surrogate 拒绝（第 6 条），并要求严格解析。
> 后果：严格 RFC 8785 的验签器对上述被禁输入会产出不同字节——因此**禁止清单是本协议的一部分**；域内判别用例已钉入协议向量（`tiny_decimal_ecma`：`1e-5`→`0.00001`），禁止输入的拒绝由单元测试覆盖。其余规则（UTF-16 码元键序、转义、分隔符）严格照 RFC 8785，无偏差。

> 重新序列化（改空白/键序）不影响验签；字段增删改会改变哈希。
> **键序依据（v0.6）**：RFC 8785 §3.2.3 规定对象键按 **UTF-16 码元**升序，**禁止**按码点或 locale 比较——chueayen 草案记录过一起真实事故：TypeScript（UTF-16）与 Python（码点）两套参考验签器在非 BMP policy id 上分歧，且两者都"忠实于只说 lexicographic 的旧文本"。
> 所有实现必须跑同一组 JCS 测试向量（`signing/vectors/protocol_vectors.json`），不得用语言默认序列化器；**向量含非 BMP**（emoji/代理对）**与数字边界**（`-0`/`>2^53`/大整数）回归用例。

---

## 4. 签名输入（每层）

```
sign_input = canonical_json({
  v, alg, key_id, role, deployment_id, model,
  [requested_model],            // 仅 relay 且存在时
  client_digest, request_hash, nonce, response_hash, issued_at,
  [hash_mode],                  // v0.7/ADR-020：bytes（默认）| jcs
  [child_hash],                 // relay 必填（v0.6）；origin 省略
  [child_content_hash],         // relay 必填（v0.7/ADR-031）；origin 禁止
  [parent],                     // 仅 relay；parent 的 sig 视为不透明值
  [hop_count],                  // 可选（§16）：签发时链深，整数 ≥ 1
  [chain_tip]                   // 可选（§16）：链头承诺，'sha256:<64 hex>'
})
```

- **字段白名单封闭（v0.6）**：只允许上列字段；出现未知顶层字段 → REJECT(unknown_field)；`parent` 必须是规范化字符串（不是嵌套对象）；**origin 禁止携带 `parent`**；
- **算法由 `v`/`alg` 定（v0.6）**：签名算法只由信封 `v`/`alg` 决定，**禁止从 sig 字节特征推断**；`alg` 不在白名单 → REJECT(unsupported)；
- `request_hash`：**origin 实算**（对其实际收到的请求字节，§5.1），relay 原样透传；
- `hash_mode`（**v0.7/ADR-020**）：声明该层 `response_hash` 用的计算方式，取值 `bytes` | `jcs`；
  **字段缺失时默认 `bytes`**（保持 v0.6 向后兼容）；取值不在集合内 → REJECT(unsupported)；
  该字段**进签名输入**，即"用哪种方式算哈希"本身受密码学保护，篡改 `hash_mode` 必然破签；
  **互操作约定**：取值 `bytes` 时字段**应省略**——显式写 `"hash_mode":"bytes"` 与省略该字段的 `sign_input` 规范化结果不同，两者签名互不兼容；Python 参考实现与所有第三方实现均须遵循"bytes 省略"约定；
- `child_hash`：**relay 必填**（§10bis），为该跳实际收到响应的哈希——按**上游（内层）跳的 `hash_mode`** 计算，即等于上游信封的 `response_hash`（`H_up`，§5.2bis / §6 步骤 7f）；origin 省略。
- `child_content_hash`（**v0.7/ADR-031**）：**relay 必填**，收到内容的模式标签锚——该跳从上游**收到**的响应体摘要，按该跳**自身声明**的 `hash_mode` 计算（摘要前剥离 `llm_signature` 成员，与所有 `response_hash` 一致）。`child_hash` 以上游模式钉死"我收到的内容"（跨跳锚定，7f），`child_content_hash` 则以**本跳自身**模式钉死，客户端因此可在该跳复算 `digest(自身模式, 最终内容)` 并比较——这正是使混合模式边界上的内容分歧可归因、可被客户端阻断的机制（§5.2bis/§10bis，ADR-031）。**origin 不得携带**；relay 缺失 → REJECT(child_content_hash_missing)——可选字段恰恰会被这项检查要抓的对抗中转省略。该字段**进入签名输入**（篡改即破坏该层签名）。
- `hop_count` / `chain_tip`（**§16，v0.6**）：可选的剥离检测字段。`hop_count` 为整数 ≥ 1（该层签发时的链深：`len(chain) - i`）；`chain_tip` 为 `sha256:<64 hex>`（对链头的哈希承诺）。两者均**进签名输入**（篡改必破签）；格式不符 → REJECT(invalid_envelope)。当某层携带 `hop_count` 时，客户端验签器与服务器侧 `verify_upstream_chain` 均在语义上校验 `hop_count == len(chain) - i`（不足触发 `chain_truncated`，前后矛盾触发 `invalid_envelope`）；`chain_tip` 当前保持可选/预留，而参考构造器默认依赖注册表驱动的 `expected_hop_count`（§16）。

---

## 5. 哈希定义

### 5.1 `client_digest` + `request_hash` + `nonce`

客户端请求头：

```
X-LLM-Nonce:          <32 hex，每次请求唯一，绑定会话>
X-LLM-Request-Digest: sha256:<客户端发送的请求体字节>
```

- **`client_digest`（回显，客户端侧意图）**：生成者只回显、不重算（中转可合法改写**请求**，如 litellm `drop_params`）；客户端比对回显值与自己发送值 → 校验"响应对应我发的请求"；
- **`request_hash`（origin 实算，请求绑定，v0.6）**：**origin 对其实际收到的请求体字节计算** `sha256(...)` 并进信封、随响应一起签；relay **原样透传、不重算**。由此响应被**密码学绑定到引擎实际处理的请求**，堵死请求替换漏洞；
  - ⚠️ `client_digest` 与 `request_hash` **可能合法地不相等**（relay 改写过请求）；客户端**不得**要求二者相等——`client_digest` 管客户端侧意图校验，`request_hash` 管引擎侧请求绑定（审计/归因）；
  - 本项**修订 ADR-003**（回显-only → 引擎实算绑定）；
  - **严格模式（v0.7，ADR-029）**：可选的客户端检查 `request_hash == sha256(request_body)`——验签器参数 `strict_request_binding`，CLI `--strict-request-binding`。启用后不符即 `request_mismatch` 🔴：引擎处理的请求与客户端所发不同（请求替换）。默认关闭；启用即**禁止合法的中转请求改写**（上面 ⚠️ 在默认模式下仍然适用）。客户端应当展示双摘要（所发 / `client_digest` / `request_hash`）——参考 CLI（`verifier/cli.py`）三者均显示；
- **`nonce`（v0.6）**：绑定会话/请求，**内层 nonce == 最外层 nonce**（各层原样透传，不得重新生成）；重放缓存作用域 = `(key_id, nonce)`；
- 每层重签者原样透传 `client_digest`/`request_hash`/`nonce`。

### 5.2 response_hash（`hash_mode` 双模式，v0.7/ADR-020）

`response_hash` 有两种计算方式，由该层信封的 `hash_mode` **显式声明**（缺失 = `bytes`）：

#### 模式一：`bytes`（默认，v0.6 原语义——最强）

```
response_hash = sha256( 响应体原始 UTF-8 字节，仅在字节层剥除唯一顶层 llm_signature 成员 )
```

- **剥离规则**：在**原始 UTF-8 字节**上操作，必须完整扫描顶层 JSON 对象，**拒绝重复顶层键**（`invalid_envelope`）与**尾部非空白杂字节**（`encoding_error`），仅剥除顶层 `llm_signature` 成员的**标量区间**（键字符串起至值结束）与**至多一个相邻逗号**：成员前（跳过空白后）存在逗号 ⇒ 连同"该逗号＋成员"一并移除；否则移除"成员＋其后空白与至多一个逗号"；未涉及上述区间的空白与其余字节**原样**入 SHA-256，实现不得重格式化任何其他字节；
- **禁止反序列化→重序列化**：不得先解析再重新序列化（哪怕用 JCS）——那会引入空白/键序/成员序漂移，制造"篡改逃逸"面（两套实现算出不同哈希）；
- **content-coding 先确定性移除**：响应若带 `Content-Encoding: gzip/br/...`，**先进行有界解压**（参考实现 `MAX_DECOMPRESSED_BYTES = 32 MiB`，超限或流损坏 → `encoding_error`）得到原始 JSON 字节，再剥 `llm_signature` 后哈希；签发方与验签方必须算在同一份字节上（cf. Flores 草案 §3.8.2：sealed content = 去 content-coding 后、解析前的 octets）；
- 覆盖 `id`、`object`、`created`、`model`、`choices`、`usage` 等**全部字段**；唯一例外是 `llm_signature` 本身；
- 重签者必须"替换"该字段（旧信封进 `parent`），而不是并列再加一个；
- 流式：聚合为完整响应对象后计算（§7）；
- **适用**：origin 直连；或上游与下游逐字节保真的链路。

#### 模式二：`jcs`（内容锚，v0.7/ADR-020 新增——网关友好）

```
response_hash = sha256( jcs( 响应体解析后的 JSON 对象，去掉顶层 llm_signature 成员 ) )
```

- 先剥顶层 `llm_signature`，对**剩余 JSON 对象**按 RFC 8785 (JCS) 规范化（§3），再取 UTF-8 字节的 SHA-256；
- **语义**：锚的是**内容等价**，不是字节等价——字段顺序、空白等**序列化层差异不影响**哈希；**内容层差异（字段增/删/改值，包括网关注入的空容器如 `provider_specific_fields: {}`）会改变哈希**，重签跳必须如实重签（§5.2bis），改动经 §10bis 归因暴露（模式边界处的内容分歧经该 jcs 跳的 `child_content_hash` 锚同模式复算检出 ⇒ 归因 + 客户端阻断，ADR-031；ADR-027 的"边界不可归因"类仅作兜底保留）；
- **篡改检出路径分模式（ADR-023，2026-12-06 修正）**：`jcs` 跳上发生字段增/删/改值时——若改动方**如实重签**（新内容哈希 + 如实 `child_hash`），链在密码学上自洽，验证层 status 仍可为 valid；改动通过 §10bis **归因证据**暴露（该跳 `child_hash != response_hash`），**客户端 MUST 阻断**（§10bis 客户端强制阻断策略）；若改动方**保留旧哈希/谎报**，7f 失配 → 🔴。`bytes` 连续跳上任何内容改动由 §6 步骤 7g 直接链级拒绝 → 🔴 `chain_hash_mismatch`；
- **仍然禁止**"未声明就自行换算法"：验签方**必须**按信封声明的 `hash_mode` 计算，不得自己挑；
- **适用**：任何会重新序列化响应体的网关（实测 LiteLLM 1.112.2 即如此）。

#### 模式的强制规则

1. **逐层独立**：链上每一层可以用不同的 `hash_mode`（origin `bytes` + relay `jcs` 是合法且推荐的组合）；
2. **验签方按层计算**：验证第 i 层时用 E_i 的 `hash_mode`，不得用最外层的模式套所有层；
3. **`parent` 冻结内层**：E_i 的 `parent` 是 E_{i-1} 的规范化字符串，内层信封一旦被签就不可改，因此内层的 `hash_mode` 与 `response_hash` 同样不可被伪造；
4. **风险披露（诚实降级）**：`jcs` 模式**放弃了对"字节级保真"的保证**。协议不再声称"经过该跳的字节与 origin 完全相同"，只声称"内容相同"。这是为跨网关可落地性付出的代价，**必须在 §10 安全性质里明示**（见 §10）。
5. **为什么不强制单一模式**：强制 `bytes` ⇒ 任何经过 LiteLLM/Nginx/云 API 网关的链永远验不过（它们普遍反序列化再序列化）；强制 `jcs` ⇒ 放弃了 origin 直连时本可达到的最强保证。双模式让每条链**按自身能力选择并公开声明**，这正是可验证协议应有的诚实性。

**实测依据（ADR-020，2026-12-06）**：LiteLLM 1.112.2 对响应体做反序列化→重序列化：顶层键序由 `id,object,created,model,…` 变为 `id,created,model,object,…`，并**无条件注入** `choices[].provider_specific_fields = {}`，还把 sglang 的 `matched_stop` **搬进** `provider_specific_fields`。即便 body 只含标准 OpenAI 字段，`sha256(wire bytes)` 也必然 ≠ `bytes` 模式的 `response_hash`。该改写经实测是**确定性**的（同一 body 连发 3 次结构完全一致，JCS 内容哈希一致），故 `jcs` 模式可作为稳定判据。

### 5.2bis 链式哈希一致性（强制）

**核心规则：每个 `response_hash` 由"紧邻其下游的那一次观测"来复算并校验，而不是都由客户端复算。**

定义：对第 i 层信封 E_i，其 `response_hash` 描述的是"E_i 签发时，那一跳**实际发出的响应体**"。
下游第 i-1 层（更靠客户端）**必须**在重签前复算并校验它；客户端只需复算**最外层** E0 的哈希。
这不是漏洞而是必然：一旦某跳重序列化了 body，更上游的字节就**永久消失**，任何人（包括客户端）
都无法再复算它——只有当时收到它的那一跳能。

```
客户端:  H_0 = digest(E0.hash_mode, final_body);  assert H_0 == E0.response_hash
         assert E0.hash_mode ∈ {bytes, jcs}
每一跳（重签者）在写 E_i 之前:
         H_up = digest(E_up.hash_mode, 它收到的 body 字节)
         assert H_up == E_up.response_hash   // 否则拒绝重签 → ERR_CHAIN_HASH
         E_i.child_hash = H_up               // 把"我收到的内容"钉进自己的签名
         E_i.child_content_hash = digest(E_i.hash_mode, the body bytes it received)
                                             // ADR-031: mode-tagged receipt anchor (llm_signature stripped)
```

- 任一断言失败 → 🔴 `chain_hash_mismatch`；
- **`child_hash` 是跨跳的内容锚**：E_i 签了 `child_hash = H_up`，而 `parent` 又冻结了 E_up 全文；
  于是"我收到的东西 = 上游签的东西"被密码学固定，且不可事后否认。客户端即使无法复算内层
  `bytes` 哈希，也能确认**每一跳都声明收到了上游所签的内容**；
- **`child_content_hash` 是模式标签的收到内容锚（v0.7/ADR-031）**：E_i 另签其所**收**体
  的摘要，按**自身** `hash_mode` 计算。与 `child_hash`（上游模式）不同，它与客户端在该跳的
  自身复算可比：每个 **jcs** 中转处客户端检查 `digest(jcs, 最终内容) == child_content_hash`
  （§10bis 证据）；每个 **bytes** 中转处字节保持不变量 `response_hash == child_content_hash`
  为硬检查（§6 步骤 7g，推广）。中转**拒绝扩展**"最内跳收据记录未锚定所转发内容"的链
  （`verify_upstream_chain` 服务器侧检查，ADR-031）。
- **混合模式链的合法性**：origin `bytes` + relay `jcs` 完全合法。origin 签它发出的字节；
  relay 收到后内容未被改（relay 自己校验了 `bytes` 哈希才敢重签），但网关重序列化，故 relay 用 `jcs`
  签它实际发出的内容。客户端复算 `jcs` 匹配 E0 即可；
- ⚠️ **客户端不得**拿最外层的 `hash_mode` 去复算内层哈希——内层字节早已不在手上，那样做必然误报；
- **模式感知比对（ADR-027 / ADR-031）**：`child_hash` 与 `response_hash` 只在**同一 `hash_mode`** 内可比。某跳 `child_hash != response_hash` 且两者算法不同（该跳声明 `jcs` 而内层 `bytes`，或反之）时，跨算法比对无语义——基于 `child_hash` 的证据降级为"**不可归因**"（边界=该跳），其本身不触发阻断。**但模式边界上的内容分歧仍被检出**——不是靠跨算法比对，而是靠模式标签的 `child_content_hash` 锚（ADR-031）：每个 jcs 跳处客户端复算 `digest(jcs, 最终内容)` 并与该跳 `child_content_hash` 比较；不符即同模式证据，表明该跳签了与其所收不同的内容 ⇒ 归因指向该跳 + 客户端 MUST 阻断（§10bis）；bytes 跳上推广的 7g 硬不变量（§6 步骤 7g）直接链级拒绝。同模式 `child != response` → 归因指向该跳 + 客户端 MUST 阻断（ADR-023），不变。早期边界不可归因行为已被**取代**；"边界处不可归因"仅作兜底保留（封签失败链；§12 披露的协同撒谎残余）。

### 5.3 模型标签

- `body.model` 被 `response_hash` 覆盖（内容层）；`envelope.model` 是该跳的**自称**（进签名输入、**不进** `response_hash`）——两者不互证：哈希相等只证"各层签了同一 body"，**不**证 `body.model == origin.model`（已删除不成立的推断）；
- relay 改 `body.model` 并**如实重签**：`bytes` 连续跳 → §6 步骤 7g 链级拒绝 🔴 `chain_hash_mismatch`；`jcs` 跳 → 链可保持 valid，经 §10bis 归因（该跳 `child_hash != response_hash`，同模式时）+ 客户端阻断策略呈现（ADR-023）；模式边界处的内容分歧经该 jcs 跳的 `child_content_hash` 锚检出——同模式复算 ⇒ 归因 + 客户端阻断（ADR-031）；
- 模型降级检出依赖**注册表锚定**：`origin.model` 对照注册表记录（§8）与 weights/manifest（§9 `deployment_mismatch` 🔴；weights 失配属客户端策略层标注，验证 status 不动、客户端阻断——ADR-023，见 §9 注）；客户端层**应**显式比对 `body.model == origin.model` 并展示（推荐项）；
- relay 层 `model` 取值来源（钉死）：relay 的 `model` = **它实际发出的内容里的值**（即其收到的上游 body 的 `model`），`requested_model` = 客户端请求别名；两者只进信封与签名输入，不改 body；
- 客户端展示：`实际生成 = origin.model`；`请求别名 = relay.requested_model`（若有）；fallback（§14）：白名单内 → 🟢 + 标注；白名单外 → 🔴 `policy_violation`（ADR-028）。

---

## 6. 验签算法（客户端）

输入：请求体字节 `B`、响应体 `R`、最外层信封 `E0`、信任存储 `T`（含注册表密钥绑定）、重放缓存 `C`。

```
1. 解析 E0；v/alg 不支持 → REJECT(unsupported)；**未知 `v` 必拒、不得回退**
2. 沿 parent 展开链 E0…Ek（**至多 8 层**，即 k ≤ 7；深度 > max_depth（默认 8）→ REJECT(depth_exceeded)）；**origin 不得携带 `parent`**
3. 链最内层必须 role=origin；否则 REJECT(origin_missing)
4. 所有层 nonce/client_digest/request_hash 一致 → 否则 REJECT(chain_mismatch)
5. 最外层 client_digest == sha256(B) 且 nonce == 客户端所发
   → 否则 REJECT(request_mismatch)
   （request_hash 为引擎侧请求绑定，§5.1；客户端默认不复算它，只验跨层一致且被签名覆盖——**严格模式**（ADR-029）下另复算 `sha256(B)` 比对，不符 → `request_mismatch`）
6. 计算 H = digest(E0.hash_mode, R)（`bytes` 或 `jcs`，§5.2）
   E0.response_hash == H → 否则 REJECT(chain_hash_mismatch)
   ⚠️ **只复算最外层**：内层字节已不在客户端手上（可能被网关重序列化），
   内层由"该跳重签前自校验 + child_hash 锚定"保证（§5.2bis）；客户端不复算内层哈希。
   每一层的 hash_mode 必须 ∈ {bytes, jcs} → 否则 REJECT(unsupported)
7. 对每一层 i：
   a. 按 key_id 找公钥（**必须存在于注册表且绑定到该层 deployment_id**；找不到 → REJECT(unknown_key_i)，**不做在线解析回退**）
   b. issued_at ∈ [now-300, now+300]，且链上单调：E0.issued_at ≥ E1.issued_at ≥ … ≥ Ek
      → 否则 REJECT(stale_i)（单调性违例并入 `stale_i`，**无独立 `time_order` 码**——`signing/errors.py:ERR_STALE`）
   c. nonce ∉ C → 否则 REJECT(replay)
   d. 验证 sig 对 §4 输入 → 否则 REJECT(bad_signature_i)
   e. relay 层必须带 `child_hash` → 否则 REJECT(child_hash_missing)；
      且必须带 `child_content_hash`（v0.7/ADR-031）→ 否则 REJECT(child_content_hash_missing)
   f. **`child_hash` 必须等于内层信封的 `response_hash`**（v0.7/§5.2bis）→ 否则 REJECT(chain_hash_mismatch)
      （两者都由内层签名保护，客户端可离线核对；这把"我收到上游签的内容"逐跳钉死）
   g. **每个 `bytes` 中转额外要求 `response_hash == child_content_hash`**（v0.7/ADR-031）
      → 否则 REJECT(chain_hash_mismatch)（`bytes` 跳必须原样发出所收字节；
      `jcs` 跳上的内容改动经 §10bis 归因证据与客户端强制阻断策略呈现，ADR-023）
   h. **若存在 `hop_count`**：验证 `hop_count == len(chain) - i`（不足 → REJECT(chain_truncated)；不符 → REJECT(invalid_envelope)）
8. 注册表：每层 deployment_id 存在且匹配；**且 key_id∈注册表且 role 一致**；origin 缺失 → 🟡；origin 不符 → 🔴
9. 通过 → 展示链路：relay* → origin（实际生成者）
```

任何一步失败都**不得放行**。

---

## 7. 流式（2026-12-06 定稿，ADR-025）

**模式 = 网关重签**（直通被否决：探针实测 litellm 1.112.2 丢弃上游响应头并重序列化 SSE，origin 追加的自定义事件无法存活网关跳；重签不依赖上游配合——网关对它实际发出的内容签名）：

- 流结束追加**恰好一个**终端帧：

      event: llm-signature
      data: <规范信封 JSON（§5 签名信封，无新字段）>
      （空行）

- **共享聚合构造器**：签名方与核验方使用同一封闭白名单构造器（`signing/streaming.py::build_aggregated_response`：id/created/model/choices[index, delta.role, delta.content, finish_reason]/usage），两侧重构出逐字节一致的内容——"不得改动聚合内容"由构造强制；网关注入字段（`provider_specific_fields`、`system_fingerprint` 等）**永不**进入被封字节。chunk 序列 id/created/model 漂移或非字符串 content → `StreamAggregationError`，在客户端策略层判罚，**不新增 §9 线协议码**。
- 核验 = 聚合 → canonical JCS 字节 → 复用 §5/§6 全链核验（nonce 绑定、时间窗、§8 密钥 pin、§6 深度策略均不变）；seal 以 nonce 绑定请求客户端（§5.1，cf. Flores 草案 §3.8.1）：另一客户端出示该 seal → `request_mismatch` 🔴。
- **中断/取消**：不产出终端帧 → 客户端 🟡（"响应不完整"），绝不 🟢；终端帧 JSON 不可解析或重复终端帧 → fail-closed（帧错误上报，客户端不得 🟢）。
- **多跳**：每跳对自身发出的聚合重签；诚实 `child_hash`（7f）与 `child_content_hash`（ADR-031）记录及 ADR-023 客户端阻断策略对流式同样适用——流式中边界内容分歧与缓冲响应一样可归因、被阻断。
- 每 chunk `prev_hash` 哈希链：属直通模式的可选增强，重签模式**不启用**（预留）。
- 参考实现：`signing/streaming.py` + 离线单元测试（验收：篡改任一 chunk → 🔴；正常 → 🟢；中断 → 🟡）。

---

## 8. 注册表记录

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
        "manifest_sha256": "<文件清单 hash>",
        "file_count": 1,
        "total_bytes": 1234567890
      },
      "engine": {"project": "<engine-project>", "commit": "<sha>"},
      "signing_keys": [
        {"key_id": "origin-demo-01-k1", "alg": "ed25519", "spki_sha256": "<SPKI 的 SHA-256>", "valid_until": "2027-03-05T00:00:00Z"}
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
        {"key_id": "relay-demo-01-k1", "alg": "ed25519", "spki_sha256": "<SPKI 的 SHA-256>", "valid_until": "2027-03-05T00:00:00Z"}
      ]
    }
  ]
}
```

> **字段解析口径（`signing/registry.py::registry_from_dict`）**：deployment 级
> 仅解析 `deployment_id / role / model / signing_keys / signs_every_response / expected_hop_count /
> weights / engine / upstreams_allowed`；其中 `weights`/`engine` 为**信息性**字段（weights 锚定
> 属客户端策略层，见 §9 注）。**未被解析的字段不得写入**；密钥过期以 `signing_keys[].valid_until`
> （key 级）为准，过期 → 🔴 `deployment_mismatch`。在本地配置示例（如 `examples/registry/`）中，`spki_pem_path` 为本地带外文件引用，并非线协议字段。

`manifest_sha256`：对每文件取 `"path\0sha256\0size\n"` 拼接后 SHA-256，其中：

- `path`：相对路径，UTF-8 编码、Unicode **NFC** 规范化、`/` 分隔、无前导 `./`；
- `sha256`：文件内容的 64 位小写 hex；
- `size`：十进制 ASCII 字节数（无前导零）；
- 排序：按 `path` 的 **UTF-8 字节序**升序（不是本地化排序）。

**密钥绑定（v0.6，ADR-013）**：每条 deployment 记录**必须**含 `signing_keys`，把 `key_id → (alg, SPKI, valid_until)` 绑定到该 `deployment_id`。验签强制：

- 信封 `key_id` **必须存在于该层 `deployment_id` 的注册表记录**（按 `deployment_id` 查，不是全局找）；
- 信封 `role` 必须与注册表记录的 `role` 一致；
- 验签所用公钥取自注册表 `spki_sha256`（**带外 pin**，cf. chueayen 草案 §8.1），**不得在线解析 / trust-on-first-use**；
- `key_id` 不在注册表 → 🔴 `unknown_key_i`（**不再可配 🟡**）。

> 此条堵死持他处私钥伪造 origin 的攻击面。注册表自身应通过经认证、受完整性保护的通道分发（cf. Flores Serving Register）。

---

## 9. 错误码

| 码 | 含义 | 展示 |
|---|---|---|
| `unsupported` | 版本/算法不支持（**未知 `v` 必拒**）；v0.7 起也含 `hash_mode` 取值非法 | 🔴 |
| `unknown_field` | 出现未知顶层字段（白名单封闭） | 🔴 |
| `invalid_envelope` | 信封结构 malformed：字段缺失/类型错误/重复顶层键/origin 携带 `parent`/relay 缺 `parent`/`hop_count` 不一致等（结构校验先于剥离检测与注册表查找） | 🔴 |
| `encoding_error` | base64url / UTF-8 解码失败、头部通道解码失败、content-coding 解压损坏或超出大小上限、或响应体尾部存在非空白杂字节（§2.2、§2.3、§5.2） | 🔴 |
| `jcs_error` | 规范化失败：重复键/非法 UTF-8/lone surrogate/数字禁止项（§3） | 🔴 |
| `depth_exceeded` | 链深超过最大深度（默认 8 层，即 E0…E7；§6 步骤 2） | 🔴 |
| `origin_missing` | 链内没有 origin 层（最内层信封 role ≠ origin） | 🔴 |
| `chain_mismatch` | 各层 nonce/client_digest/request_hash 不一致 | 🔴 |
| `chain_hash_mismatch` | 内容被改：最外层哈希与最终 body 不符，**或**某层 `child_hash` 与其内层 `response_hash` 不符（§5.2bis 7f），**或** `bytes` 中转 `response_hash != child_content_hash`（§6 7g 推广，ADR-031），**或**最内跳中继的 `child_content_hash` 未锚定其所转发内容（服务器侧收据检查，ADR-031） | 🔴 |
| `chain_truncated` | 链深少于注册表声明的 `expected_hop_count`（§16）或内层信封 `hop_count` 声明深度 | 🔴 |
| `unknown_key_i` | 第 i 层 `key_id` 不在注册表 / 未绑定该 deployment（§8） | 🔴（**不再可配 🟡**） |
| `stale_i` | 第 i 层时间戳超窗 [now±300s] **或**链单调性违例（E_i ≥ E_{i+1}；无独立 `time_order` 码） | 🔴 |
| `replay` | nonce 已见（缓存作用域 `(key_id, nonce)`） | 🔴 |
| `request_mismatch` | client_digest/nonce 与本次请求不符；或严格模式（ADR-029）：request_hash != sha256(request_body) | 🔴 |
| `bad_signature_i` | 第 i 层签名失败 | 🔴 |
| `child_hash_missing` | relay 层缺 `child_hash` | 🔴 |
| `child_content_hash_missing` | relay 层缺 `child_content_hash`（v0.7/ADR-031——必填的模式标签收据锚；可选字段恰恰会被这项检查要抓的对抗中转省略） | 🔴 |
| `deployment_unknown` | `deployment_id` 注册表无记录；**🟡 仅限 origin 层**（降级——origin-only 信任锚缺失），非 origin 层 → 🔴（ADR-028） | 🟡（origin）/ 🔴（其余层） |
| `deployment_mismatch` | 注册表绑定不符：`key_id`/deployment/role 绑定断裂，或 `signing_keys[].valid_until` 过期 | 🔴 |
| `policy_violation` | 端点策略违规：声明 `signs_every_response` 而响应缺签（§16），或 §14 fallback 目标不在 `upstreams_allowed` 白名单（ADR-028） | 🔴 |

> **注（ADR-023 / ADR-028）**：weights/engine manifest 锚定失配**不产生错误码**——验证
> status 不动（valid/green），失配以客户端策略层阻断呈现（`policy.block=true`）；
> origin 层 `deployment_unknown` 是唯一的 🟡 降级形状（非 origin 层 unknown → 🔴）。severity 由"码 + role"决定。

---

## 10. 安全性质与边界

**覆盖**：冒名；内容篡改（检出路径分模式，见 §5.2 与 ADR-023/031：`bytes` 中转 → 7g 推广硬不变量链级拒绝；
`jcs` 跳 → §10bis 归因证据（含 `child_content_hash` 同模式复算）+ **客户端强制阻断**）；重放；降级换模型
（origin.model + 注册表）；剥离信封（**v0.6：经签名策略声明 + 跳数可检出，§16**）；多跳中转；
网关偷偷改 body（哈希不等）；**网关重序列化 body**（v0.7：`jcs` 模式使其不再导致误报，
而真实内容改动仍被检出——经归因证据与客户端阻断策略，ADR-023）；请求替换（origin 实算 `request_hash`，§5.1）。

**v0.7 `hash_mode` 带来的能力降级（诚实披露，ADR-020）**：当某层声明 `hash_mode: jcs` 时，
该层只保证"**内容**未被改动"，**不**再保证"**字节**未被改动"。具体地：
- 字段顺序、空白等**序列化层差异**在该层不视为篡改；**内容层差异会改变该跳内容哈希**——
  包括网关注入的空容器（实测 LiteLLM 注入 `choices[].provider_specific_fields: {}`）：
  如实重签则链保持 valid，改动经 §10bis 归因暴露；模式边界（bytes↔jcs）处的内容分歧经该 jcs 跳的
  `child_content_hash` 锚同模式复算检出 ⇒ 归因 + 客户端阻断（ADR-031，取代早期"边界不可归因"局限；该判定类仅作兜底保留）。部署的 LiteLLM relay 在重签前会
  规范化这些注入伪影（`normalize_litellm_artifacts`），发出的链是干净的；
- 任何字段的**增/删/改值**仍然改变该跳的内容哈希：`bytes` 连续跳 → 7g 直接 🔴；`jcs` 跳上若改动方如实重签，链可保持 valid，但 §10bis 归因指向该跳且**客户端 MUST 阻断（🔴，ADR-023）**——验证层不降级 status（ADR-023），阻断是客户端层策略；
- 客户端可看到每层的 `hash_mode` 并在 UI 上标注"该跳仅提供内容级保证"（§15）。
- ⇒ 若需要最强保证，应部署**直连**或**字节保真**的链路（全部 `bytes`）。

**不覆盖（诚实边界，v0.6）**：签名证明的是"**谁签了什么 + 未被改动**"，**不**证明：
- 内容**真实**（模型可产出错误/有害内容，签名依然成立）；
- "模型**确实**生成了它"（生成者可签"假模型名"但权重确为其声称——注册表 weights 为自报）；
- 密钥**代表某组织**（密钥层面只证完整性，cf. chueayen 草案 §8：内嵌公钥证完整性不证签发者身份）；
- 中转合法读取 prompt；端点/私钥完全失陷；客户端自身被攻陷。

> **归因 = Evidence 非 verdict**（v0.6，cf. Tsyrulnikov 草案）：§10bis 输出是**责任认定证据**而非裁决——最终责任认定需网关日志/CT 等审计锚定；无锚定时输出"不可归因"（见 §10bis）。

### 10bis 归因：错误内容出自哪一跳（v0.6：Evidence 非 verdict）

> **定位（v0.6，cf. Tsyrulnikov 草案 "Evidence not verdict"）**：本节输出是**责任认定证据**，不是裁决。
> 签名只能证明"谁签了什么 + 未被改动"；**最终责任认定需网关日志/CT/审计记录等审计锚定**。
> 无锚定时，协议诚实输出"**不可归因**"，不猜测输出"责任区间"（保守降级）。

设链 `E0…Ek`（E0 最外层，Ek=origin），最终 body 的哈希 `H = digest(E0.hash_mode, 最终 body)`。
对每层计算 `match_i ⇔ E_i.response_hash == digest(E_i.hash_mode, 最终 body)`——**按该层自己的
`hash_mode` 复算**（ADR-027：不得用最外层模式套所有层）。全部 `match_i` 为真是干净情形（如全 `jcs` 链且内容未变），**并非**每条诚实链都具备的性质：重序列化 relay 或推荐的混合拓扑（origin `bytes` + relay `jcs`）会使部分内层 `match_i` 为假而无篡改——应结合下方模式感知比对解读，而非直接视为篡改。
每个 relay 层必带 `child_hash`（§6e）：**该层实际收到的响应**（来自靠 origin 的下一跳）的哈希，钉死每层"收到视角"。每个 relay 层另必带 `child_content_hash`（§4/§6e，v0.7/ADR-031）：该收到响应的摘要，按**该层自身 `hash_mode`** 计算——模式标签的收据锚，与客户端在该跳的自身复算可比（不同于生活在上游模式中的 `child_hash`）。

| 观察 | 结论（证据） |
|---|---|
| 全部为真 | 内容就是 origin 签发的内容 → **证据指向 origin**（投毒发生在生成侧/模型行为）；责任认定仍需审计锚定 |
| 存在真、存在假 | 令 `j = max{i : match_i}`：`E_j` 是**第一个（从 origin 侧数）为这份内容背书的层**。`j < k` ⇒ **证据指向第 j 层（relay）**：它篡改后重签；其内层（j+1…k）签的是原内容，故不符 |
| 存在真、存在假（`j = k`，唯一匹配层是 origin） | 最终内容即 origin 签发 ⇒ **证据指向 origin**；各 relay 层 `response_hash` 与最终内容不符另列异常线索（`hash_mode` 漂移或该层签了不同内容），**不得表述为"指向 relay"** |
| 全为假 | 最终 body 未被任何信封覆盖（可能被整体替换）→ **不可归因**，但可判定"内容不可信" |
| 外层还签了不符的 parent | 外层（0…j-1）在明知 parent 哈希不符的情况下仍转发/重签 → 标记**违规转发者**（失职或共谋） |

> **模式感知比对（ADR-027 / ADR-031）**：上表"`E_j` 篡改后重签"的判定依赖比较
> `E_j.child_hash` 与 `E_j.response_hash`——该比较**只在两者同为某一种 `hash_mode` 的产物时
> 有效**。模式边界处（如 origin `bytes` + relay `jcs`），`child_hash`（收到内容的 bytes 摘要）
> 与 `response_hash`（发出内容的 jcs 摘要）**跨算法不可比**：协议不**单凭该比较**下"指向 relay"
> 的结论。**但边界上的内容分歧仍被检出**——经模式标签的 `child_content_hash` 锚（ADR-031）：
> 每个 **jcs** 中转处客户端复算 `digest(jcs, 最终内容)` 并与该跳 `child_content_hash` 比较——
> 不符即同模式证据，表明该跳签了与其所收不同的内容 ⇒ **证据指向该跳（relay）** +
> `signed_different_content=true` + 客户端 MUST 阻断（下文客户端强制阻断策略）；**bytes** 中转上
> 推广的 7g 硬不变量（§6 步骤 7g）直接链级拒绝（`chain_hash_mismatch`）。同模式
> `child != response` 仍 ⇒ 归因指向该跳 + 客户端 MUST 阻断（ADR-023），不变。
> 早期边界不可归因行为已被**取代**；"不可归因"在边界处仅作兜底保留
> （封签失败链——内容在最后一跳发出后被改动；§12 披露的主动恶意边界中转协同撒谎残余）。形状由
> `signing/tests/test_hash_mode.py` / `test_verify.py` 混合模式单测、混合模式向量
> （`v07_mixed_bytes_origin_jcs_relay_valid`，注入内容的期望归因现为 "relay"）与攻击矩阵混合边界对照验证。

**child_hash 收窄边界（v0.6）**：对相邻两层比对 `child_hash_{i-1}` 与 `response_hash_i`——
若第 `i` 层声称发出 `X`（`response_hash_i`）而第 `i-1` 层实收 `Y`（`child_hash_{i-1}`，`Y≠X`），
则改动发生在第 `i` 层；若 `response_hash_i ≠ child_hash_i`，则第 `i` 层签了与其所收不符的内容。
据此多数情形可区分"`j` 篡改并谎报哈希"与"`j-1` 篡改并沿用 `j` 的旧信封"。
**ADR-031 补充**：对 jcs 层，同一收窄在模式内本地可用——`digest(jcs, 最终内容) ≠ child_content_hash_i`
即证明第 i 层签了与其所收不同的内容，**即使跨模式边界**（该锚生活在第 i 层自身的模式中）；
对 bytes 层，推广的 7g 不变量（`response_hash == child_content_hash`）使任何分歧成为链级拒绝。

**边界情形（边界歧义：输出"不可归因"）**：若第 `j` 层篡改内容、却在信封里**保留旧哈希**，
且 `child_hash` 亦缺失/不一致，则单凭信封仍无法区分
"`j` 篡改并谎报哈希"与"`j-1` 篡改并沿用 `j` 的旧信封"。
- **有审计锚定时**：结合网关日志/CT/审计可判定到具体层；
- **无审计锚定时**：协议输出写成"**不可归因**"（内容不可信、无法定位到层），
  **不再输出"责任区间 [j-1,j]"**——区间不是有效的责任认定依据，
  输出区间会制造"已定位"的错觉、且可被共谋用作洗白。
- 若篡改者**如实重签**（正常情况下必然会，因为它要覆盖新内容），`child_hash` + 哈希比对即可直接定位篡改者——且自 v0.7/ADR-031 起，模式标签的 `child_content_hash` 锚使其**即使在模式边界处**也能定位（jcs 跳：同模式复算；bytes 跳：硬 7g 不变量）。

要点：
- 该判定不依赖任何一方自述，只依赖"每层签名覆盖其声明的哈希 + child_hash 钉死收到视角"这一事实；
- 内层无需提供原始 body（哈希相等性已足够）；
- 共谋场景：内层篡改、外层配合重签——`child_hash` + 审计锚定可把责任落到具体 deployment/证书；
  无锚定时**不输出确定区间**，避免洗白。

**客户端强制阻断策略（v0.7/ADR-023）**："归因 = Evidence 非 verdict"约束的是**验证层 status 语义**——验证层不因归因降级 status。**客户端层** MUST 把"某 relay 跳 `child_hash != response_hash`"（该跳签了与其所收不同内容）的归因证据转化为**阻断判定**：拒绝执行工具调用、拒绝将内容当作真实呈现；提示形如"内容在第 *j* 跳被改动（归因证据）；链其余部分有效"。实现原语：`signing/verify.py::client_block_policy()`（带回归向量）。攻击矩阵同时记录验证输出（🟢+归因）与客户端最终判定（🔴）。**触发条件（ADR-027 / ADR-031）**：阻断针对 `signed_different_content=true` 的证据——(a) **同模式可比**的 `child_hash != response_hash`，且 (b) 自 ADR-031 起，jcs 跳上的 **`child_content_hash` 不符**（`digest(jcs, 最终内容) != child_content_hash`，同模式复算，含模式边界处）。"不可归因"兜底证据（封签失败链；§12 披露的协同撒谎残余）不触发阻断。

客户端应在 UI 显示一行 **归因结论**（v0.6：证据定位 + 不可归因降级）：

```
责任方（证据）: origin（deployment origin-demo-01）—— 内容由生成侧签发，未见中转改动［责任认定需审计锚定］
责任方（证据）: relay（deployment relay-demo-01）—— 该层哈希与最终内容一致，内层不符［责任认定需审计锚定］
不可归因: 内容未被任何信封覆盖
不可归因: 边界层无法仅凭信封区分（保留旧哈希 + child_hash 不一致），需审计锚定进一步判定
第 0 层（relay）—— child_content_hash 与 digest(jcs, 最终内容) 不符（同模式复算，ADR-031）—— 该层签了与其所收不同的内容［责任认定需审计锚定］
不可归因: 仅兜底形状——封签失败链（内容在最后一跳发出后被改动）或协同撒谎残余（§12）；需审计锚定进一步判定
```

---

## 11. 版本与兼容

- 信封带 `v`；**未知 `v` 必拒（REJECT(unsupported)）、不得回退旧版本**（v0.6）——防降级攻击；
- 信封 schema 是**封闭白名单**（§9 `unknown_field` → 🔴）：信封内新增任何字段都会被旧客户端以未知字段拒绝 ⇒ **信封加字段必须升 `v`**（body 层可容忍新增成员如 `llm_signature`，而信封本身封闭）；
- body 级新成员是另一类：`llm_signature`（及未来 body 通道字段）对 v0.7 之前的客户端**不可见**（它们只解析 OpenAI 标准字段，`llm_signature` 作为未知 body 成员被透传/忽略），无需升 `v`；
- 语义变更/加必填字段升 `v`，旧客户端拒；变更见 §17。

---

## 12. 中转契约

**允许**：

| 动作 | 说明 |
|---|---|
| 生成者：加 `X-LLM-Signature` 头 | 不改 body（**仅直连场景**；将被中转时须改用 body 通道，§2.1） |
| 生成者：写 body 顶层 `llm_signature` | v0.7 起允许；可用于跨网关链 |
| 直通中转：加自己的头 | 不得动 body/生成者信封 |
| 重签者：替换 body 顶层 `llm_signature` | 仅此一个字段；body 其余**内容**不变 |
| 重签者：`hash_mode` 声明为 `jcs` | 若本跳会重序列化 body（如 LiteLLM），**必须**如实声明 |
| 重签者：以 `child_content_hash` 记录所收内容 | **必填**（v0.7/ADR-031）：所收 body 按本跳自身 `hash_mode` 的摘要；进入签名输入；`bytes` 中转必须原样发出所收字节（7g 推广） |
| 重签者：信封里写 `requested_model` 等元信息 | 追加信息只进信封 |
| 基于内容路由/fallback | 每个 origin 各自签名，链告诉客户端实际是谁 |

**禁止**：

| 动作 | 后果 |
|---|---|
| 改 `model`/`id`/`created`/`choices`/`usage` 任一字段的**值** | `bytes` 连续跳：🔴 7g `chain_hash_mismatch`；`jcs` 跳：§10bis 归因证据 + 客户端强制阻断（ADR-023） |
| 重签但 `child_hash` 与上游 `response_hash` 不等 | 🔴 `chain_hash_mismatch`（7f；重签者应在重签前预检中拒绝重签，§5.2bis） |
| 重签但 `child_content_hash` 未锚定所收 body（收据记录撒谎；v0.7/ADR-031） | 🔴 下游服务器侧收据检查拒绝扩展该链；客户端侧：jcs 跳 → §10bis 证据 + 强制阻断；bytes 跳 → 推广 7g `chain_hash_mismatch`。**已披露威胁模型残余（协同撒谎）**：跨越 `bytes` origin → `jcs` relay 边界时，持有注册私钥的主动恶意中转可伪造 `child_content_hash = response_hash = sha256(jcs(被篡改体))` 并保持 `child_hash = origin.response_hash`（客户端无法查看 origin 原始字节）；防御主动恶意边界中转需同构链路、origin 侧双重承诺（未来版本）或带外审计锚定。 |
| 用 `jcs` 声明掩盖**内容**改动（如改 `choices[].message.content`） | `jcs` 只容忍序列化差异：如实重签的内容改动 → §10bis 归因 + 客户端 MUST 阻断（ADR-023）；保留旧哈希/谎报 → 7f 失配 🔴 |
| 谎报 `hash_mode`（如实际重序列化却声明 `bytes`） | 🔴 下游复算必然失配（被迫如实声明） |
| 剥离任一层信封 | 🔴 |
| 替换 nonce/client_digest | 🔴 `chain_mismatch` |
| 回放旧响应 | 🔴 `replay` |

> 一句话：**网关只能"签名背书"，不能"编辑内容"**；想记录请求别名，写进自己的信封。

---

## 13. 重签模式

1. 网关收到上游响应，先完整验证上游链（递归到 origin）；
2. 网关**原样保留**响应体（除自己的 `llm_signature`），计算 `response_hash`；
3. 用自己的证书签名，`role=relay`，`parent` 放上游最外层信封原文；
4. **替换** body 顶层的 `llm_signature` 为本层信封，旧信封放入 `parent`（顶层始终只有一个）；
5. 客户端从最外层验到 origin，展示链路。

---

## 14. Fallback 语义（允许）

- 允许回退到另一部署，前提是 **origin 信息可验证**（注册表存在且 manifest 匹配）；
- 客户端默认 🟢 + 标注："请求 A → 实际生成 B"；
- origin 不在注册表 → 🟡；manifest 不符 → 🔴；
- **严格白名单（已执行，ADR-028）**：relay 记录声明 `upstreams_allowed` 时，其 fallback（该层 `model` ≠ 信封 `requested_model`）的目标 origin `deployment_id` **必须在列**；违规 → 🔴 `policy_violation`（客户端阻断）。**declared-only**：未声明该字段的 relay 不受此约束（前向兼容）；执行点在参考验签器 per-layer 检查，由攻击矩阵对照验证。
- **客户端锚定的回退信号（已执行，ADR-030）**：白名单触发器不得仅依赖中转自报的 `requested_model`——网关可通过**省略** `requested_model` 或**撒谎**（`requested_model` = `model`）规避它。客户端自己的请求才是检测级锚：参考 CLI best-effort 解析请求体的 `model` 字段并以 `client_requested_model` 传入；声明了 `upstreams_allowed` 的层在**任一**信号显示回退时（自报不符**或**所服模型 ≠ 客户端请求模型）都接受白名单检查。违规 → 同上 🔴 `policy_violation`。**残余（已披露）**：无锚（非 JSON 请求 / 无 `model` 字段）时仅剩自报路径——省略/撒谎规避在该模式下仍然存在；注册表治理 + 权重锚定是兜底。别名改写网关：所服模型与客户端请求合法不同的声明中转，仍必须把它可能落入的每个部署列入白名单（这正是该字段存在的治理意义）。

---

## 15. 链展示契约（客户端 UI 要求）

客户端**必须**逐层展开，不允许只给总状态；每层至少展示：

| 项 | 说明 |
|---|---|
| 层序号与角色 | `0 relay` … `k origin` |
| 签名者 | `key_id` + 信任存储显示名（v0.7 无 X.509 证书：密钥为带外 SPKI pin，§8；未来若引入证书，Subject 可作展示元数据追加，不改变验签语义） |
| 信任状态 | `pinned` / `trusted` / `unknown` / `untrusted`（注册表 pin 语义；X.509 式证书状态为预留展示项，v0.7 未实现） |
| key_id、deployment_id、model、requested_model | 该层声明值 |
| 逐项检查 | 签名、哈希、时间、重放、注册表，各自 ✅/⚠️/❌ |
| 原始信封 | 可展开查看 JSON |

聚合：**总状态 = 最差层**；另单列"内容可信度（origin）"与**归因结论**（§10bis）。

插件可配置"是否展示中转层"（只显示 origin 也可），但**归因计算与存储不得省略**；
隐藏展示不等于隐藏证据。

---

## 16. 签名策略声明（v0.6）

> 来源：受 DNS/DMARC 策略声明机制启发——让"被压制的签名"**可检出**，而非仅仅"缺失"。
> 问题：v0.5 下客户端见到"无签名/无信封"只能判"未签名"，无法区分"该端点本就不签"与"有签但被剥离"。

**机制**：

1. **签名策略声明**：提供商（origin 和/或各 relay）在注册表/信任存储中声明其签名策略：
   - `signs_every_response: true` —— 声明"我对每条响应都签名"；
   - 此时客户端见到该端点的响应**缺签名/空信封**，可判"**违规**"（🔴 `policy_violation`），而非仅"未签名"（⚪/🟡）；
   - 未声明该策略的端点仍按 v0.5 判"未签名"（不视为违规）。
2. **跳数与剥离检测**：
   - **逐层 `hop_count`（存在时强校验）**：信封可携带可选 `hop_count`（整数 ≥ 1，表示签发时链深 `len(chain) - i`）。当第 `i` 层存在该字段时，客户端验签器与 `verify_upstream_chain` 均校验 `hop_count == len(chain) - i`：链深不足触发 🔴 `chain_truncated`，数值前后矛盾触发 🔴 `invalid_envelope`。（`chain_tip` 保持可选/预留。）
   - **注册表驱动 `expected_hop_count`（2026-12-06）**：链上出现的 deployment 记录中，凡声明 `expected_hop_count` 者，客户端取其**最严**（最大）值为最小链深（与调用方显式参数亦取 max——注册表声明不可被调用方调低）；少于该值 → 🔴 `chain_truncated`。**链上可能出现的所有端点都应声明**——否则该端点信封被剥后，链上不再有声明者，仅靠注册表检测会失效；
   - **剥离外层信封**会使链长小于内层 `hop_count` 或注册表 `expected_hop_count`，从而使剥离行为可检出（🔴 `chain_truncated`）。

**验签接入**：§6 同时校验上述两类机制——端点声明 `signs_every_response` 而响应缺签 → REJECT(policy_violation)；`hop_count` 不符或链深少于声明/预期 → REJECT(chain_truncated) / REJECT(invalid_envelope)。

> 注意：基于注册表的策略强化（ADR-016）依赖注册表/信任存储中已登记端点的签名策略；未登记策略的端点不受影响，除非内层信封显式携带了 `hop_count`。

---

## 17. 变更日志

| 版本 | 日期 | 变更 |
|---|---|---|
| 0.1 | 2026-12-05 | 初稿 |
| 0.2 | 2026-12-05 | `client_digest` + `nonce`；哈希排除 model；中转契约与重签 |
| 0.3 | 2026-12-05 | 多层签名链（≤8）；fallback 允许；位置约束；链式哈希 |
| 0.4 | 2026-12-05 | 网关不得修改上游响应，仅追加信息；哈希覆盖整个 body；`requested_model` 只进信封 |
| 0.5 | 2026-12-05 | 唯一 `llm_signature`；JCS/RFC 8785（UTF-16 键序）；时间单调；nonce 小写与缓存作用域；manifest 编码 |
| 0.6 | 2026-12-05 | origin 实算 `request_hash`（ADR-003/ADR-009）；字节层 sealing；注册表密钥绑定；`child_hash` + 归因=Evidence 并降级输出不可归因；签名策略声明 |
| **0.7** | **2026-12-06** | **双 `hash_mode` 与收据锚（ADR-020 / ADR-025 / ADR-027 / ADR-028 / ADR-030 / ADR-031）**：`hash_mode`（`bytes` 默认 / `jcs`）；origin 写入 body 顶层 `llm_signature` 实现跨网关兼容；relay 必填 `child_content_hash` 模式标签收到内容锚 + `verify_upstream_chain` 服务器侧收据检查；`bytes` 中转推广 7g 硬不变量 + §10bis 模式感知归因与客户端强制阻断；封闭白名单信封严格校验（`invalid_envelope`、`encoding_error`、`jcs_error`、`chain_truncated`、`policy_violation`、`child_content_hash_missing`）；存在 `hop_count` 时语义校验；客户端请求锚定 fallback 白名单（`upstreams_allowed`）；流式 SSE 聚合签名定稿 |
