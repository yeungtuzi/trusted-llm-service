/**
 * Bridge from the host plugin to the trusted-llm-service Python verifier.
 *
 * Streams the exact request/response bytes (plus optional nonce and signature
 * envelope) over stdin as base64-encoded JSON (`--stdin-json`) to
 * `<repoDir>/verifier/cli.py --json`, avoiding plaintext prompt/response temp
 * files on disk, and returns the parsed verdict.
 *
 * Exit-code contract of verifier/cli.py:
 *   0 = allowed (chain valid, or degraded without a policy block)
 *   1 = blocked (invalid chain, or ADR-023 client-policy block) — a VALID red
 *       verdict; this bridge must NOT throw on it
 *   2 = verifier error (registry problem, unreadable input, …) — thrown only
 *       when stdout carries no parseable JSON verdict
 *
 * @module verifier-bridge
 */

import { spawn } from 'node:child_process'
import path from 'node:path'

/**
 * Verify one signed exchange by spawning the Python CLI verifier.
 *
 * @param options - verification inputs; `requestBytes`/`responseBytes` are the
 *   exact bytes that travelled the wire (the origin/relay hash these).
 * @param options.repoDir - absolute path to a trusted-llm-service checkout
 *   containing `verifier/` and `signing/`.
 * @param options.python - interpreter executable (must have `cryptography`).
 * @param options.requestBytes - the exact client request body bytes sent.
 * @param options.responseBytes - the exact response body bytes received.
 * @param options.registryPath - trust registry JSON (spki_pem_path resolved
 *   relative to it).
 * @param options.envelopeJson - optional signature envelope JSON string taken
 *   from the `x-llm-signature` response header; when absent the verifier reads
 *   the `llm_signature` member embedded in the response body.
 * @param options.nonce - optional client nonce bound into the request hash.
 * @param options.allowUnsigned - §16: treat a missing signature as degraded
 *   instead of a policy violation.
 * @param options.endpointDeployment - optional deployment_id of the endpoint
 *   this response came from; when the registry knows it, its
 *   signs_every_response declaration is authoritative (D2/ADR-028) and
 *   cannot be weakened by allowUnsigned.
 * @param options.expectedMinDepth - optional caller-declared minimum chain
 *   depth (can only raise, never weaken, registry policy).
 * @param options.maxDepth - maximum chain depth to walk (default 8).
 * @param options.now - optional verification instant (epoch seconds or
 *   ISO8601); frozen captures must pass their capture instant.
 * @returns a promise for `{ exitCode, verdict, stderr }`; `verdict` is the
 *   parsed `--json` payload or `null` when stdout carried no JSON.
 * @throws Error when the interpreter cannot be spawned (names the python
 *   path), or the verifier exits 2 with unparseable stdout (includes stderr).
 */
export async function verifyWithCli({
  repoDir,
  python,
  requestBytes,
  responseBytes,
  registryPath,
  envelopeJson,
  nonce,
  allowUnsigned,
  endpointDeployment,
  expectedMinDepth,
  maxDepth,
  now,
}) {
  const args = [
    path.join(repoDir, 'verifier', 'cli.py'),
    '--registry', registryPath,
    '--stdin-json',
  ]
  if (allowUnsigned === true) args.push('--allow-unsigned')
  if (endpointDeployment !== undefined && endpointDeployment !== null && endpointDeployment !== '') {
    args.push('--endpoint-deployment', endpointDeployment)
  }
  if (expectedMinDepth !== undefined && expectedMinDepth !== null) {
    args.push('--expected-min-depth', String(expectedMinDepth))
  }
  if (maxDepth !== undefined && maxDepth !== null) args.push('--max-depth', String(maxDepth))
  if (now !== undefined && now !== null) args.push('--now', String(now))
  args.push('--json')

  const stdinPayload = JSON.stringify({
    request_b64: Buffer.from(requestBytes).toString('base64'),
    response_b64: Buffer.from(responseBytes).toString('base64'),
    envelope_json:
      envelopeJson !== undefined && envelopeJson !== null && envelopeJson !== ''
        ? String(envelopeJson)
        : null,
    nonce:
      nonce !== undefined && nonce !== null && nonce !== ''
        ? String(nonce)
        : null,
  })

  const { stdout, stderr, exitCode } = await new Promise((resolve, reject) => {
    let child
    try {
      child = spawn(python, args, { stdio: ['pipe', 'pipe', 'pipe'] })
    } catch (error) {
      reject(new Error(`trusted-llm-verify: cannot spawn verifier interpreter ${JSON.stringify(python)}: ${error.message}`))
      return
    }
    let out = ''
    let err = ''
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => { out += chunk })
    child.stderr.on('data', (chunk) => { err += chunk })
    child.stdin.on('error', () => {})
    child.on('error', (error) => {
      if (error.code === 'ENOENT') {
        reject(new Error(`trusted-llm-verify: python interpreter not found: ${JSON.stringify(python)} (check verifierPython config)`))
      } else {
        reject(new Error(`trusted-llm-verify: failed to spawn ${JSON.stringify(python)}: ${error.message}`))
      }
    })
    child.on('close', (code) => {
      resolve({ stdout: out, stderr: err, exitCode: code ?? -1 })
    })
    child.stdin.end(stdinPayload, 'utf8')
  })

  let verdict = null
  const trimmed = stdout.trim()
  if (trimmed !== '') {
    try {
      verdict = JSON.parse(trimmed)
    } catch (_unparseable) {
      verdict = null
    }
  }
  if (exitCode === 2 && verdict === null) {
    throw new Error(`trusted-llm-verify: verifier exited 2 without a JSON verdict: ${stderr.trim() || '(no stderr)'}`)
  }
  return { exitCode, verdict, stderr }
}

/**
 * F5 (audit 2026-12-06): §2.2 header wire format — the `x-llm-signature`
 * response header carries base64url(canonical envelope JSON) (Python
 * `envelope.encode_header`), NOT raw JSON. Decode it here so callers hand
 * `verifyWithCli` the envelope JSON string it expects (the CLI re-parses
 * strictly: duplicate keys and NaN/Infinity literals are rejected).
 *
 * Node's base64 decoder silently skips characters outside the alphabet, so
 * the JSON.parse gate below is the real validity check.
 *
 * @param {string} headerValue - the raw `x-llm-signature` header value.
 * @returns {string} the decoded envelope JSON string.
 * @throws {Error} when the header is not base64url-encoded JSON object.
 */
export function decodeSignatureHeader(headerValue) {
  const decoded = Buffer.from(String(headerValue), 'base64url').toString('utf8')
  let parsed
  try {
    parsed = JSON.parse(decoded)
  } catch {
    throw new Error('x-llm-signature header is not base64url-encoded JSON (§2.2 wire format)')
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('x-llm-signature header decoded to a non-object JSON value')
  }
  return decoded
}