/**
 * @local/trusted-llm-verify — DSH host plugin bundle.
 *
 * Registers a custom LLM provider adapter (`trusted-openai` by default) that
 * speaks OpenAI `/v1/chat/completions` NON-STREAMING (`stream: false`)
 * directly against a configured baseURL (a signed relay or origin), verifies
 * every response by spawning the trusted-llm-service Python verifier as a
 * subprocess, and enforces the client policy decision:
 *
 *   - red / policy-block  → reject the response by throwing `LlmError`, so
 *     the response never reaches the model and no tool call can fire;
 *   - yellow              → `policy.onYellow` selects `warn` (default) or
 *     `block`;
 *   - green               → deliver.
 *
 * The exact request bytes and response bytes that travelled the wire are what
 * gets verified: the origin/relay hash the request body, so both sides are
 * captured verbatim and handed to `verifier/cli.py` through
 * `./verifier-bridge.mjs`.
 *
 * Plain ESM JavaScript with JSDoc; no TypeScript and NO package dependencies.
 * The bundle is fully self-contained: it does not import `@deepseek-ai/dsh-llm`
 * (a linked bundle directory outside the DSH installation cannot resolve it),
 * and instead implements the documented host contracts directly:
 *   - the adapter is duck-typed (`prepareCall` / `stream` / `providerInfo` /
 *     `providerRetryPolicy`, mirroring the `LlmAdapter` base-class defaults);
 *   - failures carry own-data `code` + `failure` snapshot properties — the
 *     cross-package contract `normalizeLlmFailure` (dsh-llm
 *     adapter-failure.ts) validates and trusts when class identity is absent
 *     ("cross-package copies preserve own data but not class identity");
 *   - the attribution User-Agent mirrors `attributionHeaders()` (dsh-llm
 *     attribution.ts), so provider-side telemetry is unchanged.
 *
 * @module @local/trusted-llm-verify
 */

import crypto from 'node:crypto'
import { verifyWithCli, decodeSignatureHeader } from './verifier-bridge.mjs'

/**
 * Plugin client identity sent in the User-Agent header. Uses the plugin's own
 * package identity rather than impersonating an upstream host product.
 */
const PLUGIN_IDENTITY = {
  product: 'trusted-llm-verify-plugin',
  version: '1.0.0',
}

/** RFC 9110 §10.1.5 product token validator. */
const PRODUCT_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+(?:\/[!#$%&'*+.^_`|~0-9A-Za-z-]+)?$/

/**
 * Client User-Agent header for every provider request, plus optional
 * `DSH_USER_AGENT_SUFFIX` product token read at call time.
 * @returns headers to merge into the provider request (currently just `user-agent`).
 * @throws Error when `DSH_USER_AGENT_SUFFIX` is not an RFC 9110 product token.
 */
function attributionHeaders() {
  const base = `${PLUGIN_IDENTITY.product}/${PLUGIN_IDENTITY.version}`
  const value = process.env.DSH_USER_AGENT_SUFFIX
  if (value === undefined || value === '') return { 'user-agent': base }
  if (!PRODUCT_TOKEN.test(value)) {
    throw new Error(`DSH_USER_AGENT_SUFFIX must be an RFC 9110 product token; got ${JSON.stringify(value)}`)
  }
  return { 'user-agent': `${base} ${value}` }
}

/**
 * Adapter failure honoring the host's cross-package error contract: own data
 * properties `code` and `failure` that `normalizeLlmFailure` (dsh-llm
 * adapter-failure.ts) validates and trusts even though this class is not the
 * host's `LlmError`. Custom codes (e.g. `SIGNATURE_POLICY_BLOCK`) survive
 * normalization through the frozen `failure` snapshot.
 */
class LlmError extends Error {
  /**
   * @param message - non-empty human-readable failure summary.
   * @param code - machine code; any non-empty string.
   * @param options - optional `cause` (ErrorOptions) and serializable facts:
   *   `status` (integer 100-599), mirroring dsh-llm `LlmErrorOptions`.
   */
  constructor(message, code, options = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause })
    if (typeof message !== 'string' || message.length === 0) throw new Error('LlmError message must be a non-empty string')
    if (typeof code !== 'string' || code.length === 0) throw new Error('LlmError code must be a non-empty string')
    const failure = { message, code }
    if (options.status !== undefined) {
      if (!Number.isInteger(options.status) || options.status < 100 || options.status > 599) {
        throw new Error('LlmError status must be an integer from 100 through 599')
      }
      failure.status = options.status
    }
    this.name = 'LlmError'
    // Own DATA properties (no accessors): normalizeLlmFailure reads own
    // descriptors and trusts the snapshot only when failure.code === code.
    this.failure = Object.freeze(failure)
    this.code = code
  }
}

/** Log prefix for every diagnostic this bundle emits. */
const TAG = '[trusted-llm-verify]'

/**
 * Module-level guard so an incomplete configuration warns exactly once per
 * process, never on every fiber reactivation.
 */
let warnedIdle = false

/**
 * Validate the raw row config manually (no zod: profile bundles stay
 * dependency-free). Missing required fields are not an activation error — the
 * plugin stays idle and warns once.
 * @param raw - the `config` object from the cordis row.
 * @returns the normalized config, or `undefined` when required fields are
 *   missing (caller stays idle).
 */
function normalizeConfig(raw) {
  if (typeof raw !== 'object' || raw === null) return undefined
  const baseURL = typeof raw.baseURL === 'string' && raw.baseURL.trim() !== '' ? raw.baseURL.trim().replace(/\/+$/, '') : undefined
  const registryPath = typeof raw.registryPath === 'string' && raw.registryPath.trim() !== '' ? raw.registryPath.trim() : undefined
  const verifierRepoDir = typeof raw.verifierRepoDir === 'string' && raw.verifierRepoDir.trim() !== '' ? raw.verifierRepoDir.trim() : undefined
  if (baseURL === undefined || registryPath === undefined || verifierRepoDir === undefined) return undefined
  const verifierPython = typeof raw.verifierPython === 'string' && raw.verifierPython.trim() !== '' ? raw.verifierPython.trim() : 'python3'
  const providerName = typeof raw.providerName === 'string' && raw.providerName.trim() !== '' ? raw.providerName.trim() : 'trusted-openai'
  const models = Array.isArray(raw.models) ? raw.models.filter((m) => typeof m === 'string' && m !== '') : undefined
  const apiKeyEnv = typeof raw.apiKeyEnv === 'string' && raw.apiKeyEnv.trim() !== '' ? raw.apiKeyEnv.trim() : undefined
  const policy = typeof raw.policy === 'object' && raw.policy !== null ? raw.policy : {}
  const onYellow = policy.onYellow === 'block' ? 'block' : 'warn'
  const allowUnsigned = policy.allowUnsigned === true
  const endpointDeployment = typeof raw.endpointDeployment === 'string' && raw.endpointDeployment.trim() !== '' ? raw.endpointDeployment.trim() : undefined
  const expectedMinDepth = Number.isInteger(raw.expectedMinDepth) && raw.expectedMinDepth > 0 ? raw.expectedMinDepth : undefined
  const maxDepth = Number.isInteger(raw.maxDepth) && raw.maxDepth > 0 ? raw.maxDepth : 8
  return { baseURL, registryPath, verifierRepoDir, verifierPython, providerName, models, apiKeyEnv, onYellow, allowUnsigned, endpointDeployment, expectedMinDepth, maxDepth }
}

/**
 * Concatenate the text blocks of one message content. v1 is text-only: any
 * other block type fails visibly instead of silently degrading.
 * @param content - the message's content-block array.
 * @param where - human-readable location for the failure message.
 * @returns the concatenated text.
 * @throws LlmError with `UNSUPPORTED_CONTENT` on any non-text block.
 */
function textOfContent(content, where) {
  let text = ''
  for (const block of content ?? []) {
    if (block.type !== 'text') {
      throw new LlmError(
        `${TAG} v1 is text-only: unsupported content block type ${JSON.stringify(block.type)} in ${where}`,
        'UNSUPPORTED_CONTENT',
      )
    }
    text += block.text
  }
  return text
}

/**
 * Serialize the harness request into an OpenAI chat.completions body.
 *
 * Vocabulary (see dsh-llm message.ts): roles are system / developer / user /
 * assistant / tool; content blocks are text / reasoning / image / file /
 * tool-call / tool-addition / tool-removal. v1 maps text blocks and
 * assistant tool-call blocks; every other block throws.
 * @param options - the fully-assembled request.
 * @returns the `messages` array for the OpenAI body.
 * @throws LlmError on any unsupported role or block.
 */
function serializeMessages(options) {
  const out = []
  if (typeof options.system === 'string' && options.system !== '') {
    out.push({ role: 'system', content: options.system })
  }
  for (const message of options.messages ?? []) {
    switch (message.role) {
      case 'system':
        out.push({ role: 'system', content: textOfContent(message.content, `system message ${message.id}`) })
        break
      case 'developer':
        out.push({ role: 'developer', content: textOfContent(message.content, `developer message ${message.id}`) })
        break
      case 'user':
        out.push({ role: 'user', content: textOfContent(message.content, `user message ${message.id}`) })
        break
      case 'assistant': {
        const textBlocks = (message.content ?? []).filter((b) => b.type === 'text')
        const toolCalls = (message.content ?? []).filter((b) => b.type === 'tool-call')
        const unsupported = (message.content ?? []).filter((b) => b.type !== 'text' && b.type !== 'tool-call')
        if (unsupported.length > 0) {
          throw new LlmError(
            `${TAG} v1 is text-only: unsupported content block type ${JSON.stringify(unsupported[0].type)} in assistant message ${message.id}`,
            'UNSUPPORTED_CONTENT',
          )
        }
        const text = textBlocks.map((b) => b.text).join('')
        if (toolCalls.length === 0) {
          out.push({ role: 'assistant', content: text })
        } else {
          out.push({
            role: 'assistant',
            content: text === '' ? null : text,
            tool_calls: toolCalls.map((tc) => ({
              id: tc.id,
              type: 'function',
              function: {
                name: tc.name,
                // Tool arguments are raw JSON strings; keep them verbatim.
                arguments: typeof tc.arguments === 'string' ? tc.arguments : JSON.stringify(tc.arguments),
              },
            })),
          })
        }
        break
      }
      case 'tool':
        out.push({ role: 'tool', tool_call_id: message.toolCallId, content: textOfContent(message.content, `tool message ${message.id}`) })
        break
      default:
        throw new LlmError(`${TAG} unsupported message role ${JSON.stringify(message.role)}`, 'UNSUPPORTED_CONTENT')
    }
  }
  return out
}

/**
 * OpenAI chat.completions adapter with offline ED25519 signature-chain
 * verification. NON-STREAMING ONLY (`stream: false`): the whole response is
 * buffered, verified byte-for-byte, and only then translated into the Harness
 * chunk protocol.
 *
 * Duck-typed against the host's `LlmAdapter` contract (no base-class import):
 * `prepareCall` / `stream` / `providerInfo` / `providerRetryPolicy` /
 * `listModels` mirror the base-class shapes from dsh-llm index.ts, which
 * `registerAdapter` → `prepareRoutes` validates by calling them.
 */
class TrustedOpenAiAdapter {
  /**
   * @param config - normalized plugin config from {@link normalizeConfig}.
   */
  constructor(config) {
    this.#config = config
  }

  /** @type {object} normalized config (private) */
  #config

  /**
   * Describe the provider route.
   * @param provider - the registered route name.
   * @returns display metadata whose id equals the provider.
   */
  providerInfo(provider) {
    return { id: provider, name: 'Trusted LLM (signed)' }
  }

  /**
   * No adapter-specific retry policy; the host resolves the default.
   * @param _provider - the registered route name.
   * @returns undefined (host default).
   */
  providerRetryPolicy(_provider) {
    return undefined
  }

  /**
   * No image pricing data (text-only v1).
   * @param _provider - the registered route name.
   * @param _model - the model id.
   * @returns undefined (host default).
   */
  imageRequestPricing(_provider, _model) {
    return undefined
  }

  /**
   * Image request target, mirroring the `LlmAdapter` base-class default.
   * @param _provider - the registered route name.
   * @param _model - the model id.
   * @param image - the attached image reference.
   * @returns width/height/maxBytes target.
   */
  imageRequestTarget(_provider, _model, image) {
    return { width: image.width, height: image.height, maxBytes: image.bytes }
  }

  /**
   * Advertise the configured model ids.
   * @param provider - the registered route name.
   * @returns model infos for selector surfaces.
   */
  listModels(provider) {
    return Promise.resolve((this.#config.models ?? []).map((id) => ({ provider, id, name: id })))
  }

  /**
   * Resolve a model id, mirroring the `LlmAdapter` base-class default.
   * @param provider - the registered route name.
   * @param model - the requested model id.
   * @param _signal - optional abort signal (unused).
   * @returns resolved model info {provider, id, name}.
   */
  resolveModel(provider, model, _signal) {
    return Promise.resolve({ provider, id: model, name: model })
  }

  /**
   * Prepare one call, mirroring the `LlmAdapter` base-class default: the
   * resolved model plus a dispatch closure over {@link TrustedOpenAiAdapter#stream}.
   * @param provider - the registered route name.
   * @param model - the requested model id.
   * @param _signal - optional abort signal (stream reads it from options).
   * @returns prepared call {model, stream}.
   */
  prepareCall(provider, model, _signal) {
    return Promise.resolve({
      model: { provider, id: model, name: model },
      stream: (options) => this.stream(options),
    })
  }

  /**
   * One non-streaming model call: serialize → sign headers → fetch → verify →
   * policy-enforce → translate. Any verification failure or policy block
   * throws, so the response never reaches the model (acceptance: a forged
   * response triggers no tool call).
   * @param options - the fully-assembled request.
   * @yields Harness StreamChunks: text/tool-call blocks, then usage, then
   *   the terminal finish — nothing after finish.
   */
  async *stream(options) {
    const config = this.#config

    // 1. Serialize the OpenAI request body. These exact bytes are what gets
    //    verified: the origin/relay hash the request body.
    const body = {
      model: options.model,
      messages: serializeMessages(options),
      stream: false,
    }
    if (options.temperature !== undefined) body.temperature = options.temperature
    if (options.maxTokens !== undefined) body.max_tokens = options.maxTokens
    if (options.stop !== undefined) body.stop = options.stop
    if (options.tools !== undefined && options.tools.length > 0) {
      body.tools = options.tools.map((t) => ({
        type: 'function',
        function: { name: t.name, description: t.description, parameters: t.parameters },
      }))
    }
    const bodyBytes = Buffer.from(JSON.stringify(body), 'utf8')

    // 2-3. Nonce + request digest, sent as headers the relay/origin binds
    //      into the signature envelope.
    const nonce = crypto.randomBytes(16).toString('hex')
    const digest = 'sha256:' + crypto.createHash('sha256').update(bodyBytes).digest('hex')

    // Bearer key, read at call time from the named env var — never the key
    // itself in config.
    const apiKey = config.apiKeyEnv !== undefined ? process.env[config.apiKeyEnv] : undefined

    // 4. POST to the signed relay/origin directly. baseURL must point at the
    //    signed endpoint itself: a litellm hop drops upstream response
    //    headers, so an `x-llm-signature` would not survive it (repo ADR-026).
    const url = `${config.baseURL}/v1/chat/completions`
    let response
    try {
      response = await fetch(url, {
        method: 'POST',
        signal: options.signal,
        body: bodyBytes,
        headers: {
          ...attributionHeaders(),
          'content-type': 'application/json',
          accept: 'application/json',
          'x-llm-nonce': nonce,
          'x-llm-request-digest': digest,
          ...(apiKey !== undefined && apiKey !== '' ? { authorization: `Bearer ${apiKey}` } : {}),
        },
      })
    } catch (error) {
      if (error !== null && typeof error === 'object' && error.name === 'AbortError') {
        throw new LlmError(`${TAG} request aborted`, 'ABORTED', { cause: error })
      }
      throw new LlmError(`${TAG} transport failure contacting ${url}: ${error?.message ?? String(error)}`, 'TRANSPORT', { cause: error })
    }

    // 5. HTTP failure.
    if (!response.ok) {
      const text = await response.text().catch(() => '')
      throw new LlmError(
        `${TAG} provider returned HTTP ${response.status}${text === '' ? '' : `: ${text.slice(0, 300)}`}`,
        `HTTP_${response.status}`,
        { status: response.status },
      )
    }

    // 6-7. Capture the exact response bytes; the signature source is either
    //      the `x-llm-signature` response header — base64url(canonical JSON)
    //      per §2.2 (envelope.encode_header) — or the `llm_signature` member
    //      embedded in the body. F5 (audit 2026-12-06): the header must be
    //      decoded before it reaches the CLI bridge, which parses envelope
    //      JSON strictly (duplicate keys rejected). Node's base64 decoder is
    //      lenient, so the JSON.parse below is the real validity gate.
    const respBytes = Buffer.from(await response.arrayBuffer())
    const signatureHeader = response.headers.get('x-llm-signature')
    let envelopeJson
    if (signatureHeader !== null && signatureHeader !== '') {
      try {
        envelopeJson = decodeSignatureHeader(signatureHeader)
      } catch (err) {
        throw new LlmError(`${TAG} ${err.message}`, 'MALFORMED_RESPONSE')
      }
    }

    // 8. Offline verification through the Python CLI bridge.
    const { exitCode, verdict, stderr } = await verifyWithCli({
      repoDir: config.verifierRepoDir,
      python: config.verifierPython,
      requestBytes: bodyBytes,
      responseBytes: respBytes,
      registryPath: config.registryPath,
      envelopeJson,
      nonce,
      allowUnsigned: config.allowUnsigned,
      endpointDeployment: config.endpointDeployment,
      expectedMinDepth: config.expectedMinDepth,
      maxDepth: config.maxDepth,
    })
    if (verdict === null || typeof verdict !== 'object') {
      throw new LlmError(
        `${TAG} verifier produced no JSON verdict (exit ${exitCode}): ${stderr.trim().slice(0, 400) || '(no stderr)'}`,
        'MALFORMED_RESPONSE',
      )
    }

    // 9-10. Client policy enforcement (ADR-023). Throwing here means the
    //       response never reaches the model, so no tool call can fire.
    const policy = typeof verdict.policy === 'object' && verdict.policy !== null ? verdict.policy : { block: false, reason: 'no policy decision reported' }
    const blockMessage = `signed response rejected (${verdict.code}): ${verdict.message} — client policy: ${policy.reason}`
    if (policy.block === true) {
      throw new LlmError(blockMessage, 'SIGNATURE_POLICY_BLOCK')
    }
    if (verdict.severity === 'yellow') {
      if (config.onYellow === 'block') {
        throw new LlmError(blockMessage, 'SIGNATURE_POLICY_BLOCK')
      }
      console.warn(`${TAG} yellow verdict for ${options.model}: ${verdict.code} — ${verdict.message} (policy: ${policy.reason}); delivering per onYellow=warn`)
    }

    // 11. Translate the OpenAI chat.completion JSON into StreamChunks,
    //     following the dsh-llm-deepseek translate.ts patterns: usage before
    //     the terminal finish, nothing after finish.
    let completion
    try {
      completion = JSON.parse(respBytes.toString('utf8'))
    } catch (_invalidJson) {
      throw new LlmError(`${TAG} response body is not valid JSON`, 'MALFORMED_RESPONSE')
    }
    const choice = Array.isArray(completion.choices) ? completion.choices[0] : undefined
    const message = typeof choice?.message === 'object' && choice.message !== null ? choice.message : {}
    const content = typeof message.content === 'string' ? message.content : ''
    const toolCalls = Array.isArray(message.tool_calls) ? message.tool_calls : []
    if (content === '' && toolCalls.length === 0) {
      throw new LlmError(`${TAG} completion carried no content`, 'EMPTY_RESPONSE')
    }

    let index = 0
    if (content !== '') {
      yield { type: 'block-start', index, blockType: 'text' }
      yield { type: 'text-delta', index, text: content }
      yield { type: 'block-end', index, block: { type: 'text', text: content } }
      index += 1
    }
    for (const call of toolCalls) {
      const fn = typeof call.function === 'object' && call.function !== null ? call.function : {}
      const id = typeof call.id === 'string' && call.id !== '' ? call.id : undefined
      const name = typeof fn.name === 'string' && fn.name !== '' ? fn.name : undefined
      if (id === undefined || name === undefined) {
        throw new LlmError(`${TAG} tool call is missing its id or name`, 'MALFORMED_RESPONSE')
      }
      // OpenAI carries arguments as a raw JSON string; keep it verbatim.
      const args = typeof fn.arguments === 'string' ? fn.arguments : JSON.stringify(fn.arguments ?? {})
      yield { type: 'block-start', index, blockType: 'tool-call' }
      yield { type: 'tool-call-delta', index, id, name, argumentsDelta: args }
      yield { type: 'block-end', index, block: { type: 'tool-call', id, name, arguments: args } }
      index += 1
    }

    // Usage chunk (exact TokenUsage fields), always before finish.
    const rawUsage = typeof completion.usage === 'object' && completion.usage !== null ? completion.usage : {}
    const usage = { inputTokens: 0, outputTokens: 0 }
    if (Number.isSafeInteger(rawUsage.prompt_tokens) && rawUsage.prompt_tokens >= 0) usage.inputTokens = rawUsage.prompt_tokens
    if (Number.isSafeInteger(rawUsage.completion_tokens) && rawUsage.completion_tokens >= 0) usage.outputTokens = rawUsage.completion_tokens
    if (Number.isSafeInteger(rawUsage.total_tokens) && rawUsage.total_tokens >= 0) usage.totalTokens = rawUsage.total_tokens
    yield { type: 'usage', usage }

    // Terminal finish with exact FinishReasonMap keys; nothing after it.
    switch (choice?.finish_reason) {
      case 'stop':
        yield { type: 'finish', reason: { kind: 'stop' } }
        break
      case 'length':
        yield { type: 'finish', reason: { kind: 'max-tokens' } }
        break
      case 'tool_calls':
        yield { type: 'finish', reason: { kind: 'tool-calls' } }
        break
      default:
        throw new LlmError(`${TAG} unsupported finish_reason ${JSON.stringify(choice?.finish_reason ?? null)}`, 'MALFORMED_RESPONSE')
    }
  }
}

/**
 * Plugin entry point. Validates the row config; an incomplete configuration
 * leaves the plugin IDLE (warn once, no adapter registration, never throw).
 * @param ctx - cordis context with the LLM runtime injected.
 * @param config - the raw row config object.
 */
export function apply(ctx, config) {
  const cfg = normalizeConfig(config)
  if (cfg === undefined) {
    if (!warnedIdle) {
      warnedIdle = true
      console.warn(
        `${TAG} staying IDLE: required config missing. Fill baseURL, registryPath and verifierRepoDir `
        + 'in the trusted-llm-verify row config (cordis.patch.yml), then restart DSH. '
        + 'Optional: verifierPython (default "python3"), providerName (default "trusted-openai"), models, '
        + 'apiKeyEnv (name of an env var holding the bearer key), policy.onYellow ("warn"|"block"), '
        + 'policy.allowUnsigned, endpointDeployment, expectedMinDepth, maxDepth (default 8).',
      )
    }
    return
  }
  const adapter = new TrustedOpenAiAdapter(cfg)
  // Register inside ctx.effect so the route dies with the fiber; the handle
  // is a callable disposer (mirrors dsh-llm-deepseek host.ts).
  ctx.effect(() => ctx.llm.registerAdapter([cfg.providerName], adapter), `${TAG} ${cfg.providerName} adapter`)
  ctx.logger?.info?.(`${TAG} registered provider "${cfg.providerName}" → ${cfg.baseURL} (non-streaming, signature-verified)`)
}