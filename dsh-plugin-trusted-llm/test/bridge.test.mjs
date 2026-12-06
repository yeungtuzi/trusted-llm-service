/**
 * node:test suite for verifier-bridge.mjs ONLY (no DSH imports).
 *
 * Uses the frozen example capture under <repo>/examples/capture:
 *   - green: exitCode 0, verdict.status 'valid', severity 'green',
 *     policy.block === false
 *   - red:   one tampered byte inside the llm_signature member →
 *     exitCode 1, verdict.status 'invalid', policy.block === true
 *
 * Run from the repo root (Node >= 22: `--test` positionals are globs, so a
 * bare directory is not searched — pass the glob or the file explicitly):
 *   VERIFIER_PYTHON=/path/to/python node --test "dsh-plugin-trusted-llm/test/*.mjs"
 */

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { verifyWithCli, decodeSignatureHeader } from '../verifier-bridge.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
/** Absolute repo root derived from this test file's location. */
const repoRoot = path.resolve(here, '../..')
const captureDir = path.join(repoRoot, 'examples', 'capture')
const registryPath = path.join(repoRoot, 'examples', 'registry', 'registry.v07.json')
const python = process.env.VERIFIER_PYTHON ?? 'python3'

const requestBytes = fs.readFileSync(path.join(captureDir, 'request.bin'))
const responseBytes = fs.readFileSync(path.join(captureDir, 'response.bin'))
const nonce = fs.readFileSync(path.join(captureDir, 'nonce.txt'), 'utf8').trim()
const meta = JSON.parse(fs.readFileSync(path.join(captureDir, 'meta.json'), 'utf8'))
const now = meta.outermost_issued_at

test('green: frozen capture verifies valid, green, non-blocking', async () => {
  const { exitCode, verdict, stderr } = await verifyWithCli({
    repoDir: repoRoot,
    python,
    requestBytes,
    responseBytes,
    registryPath,
    nonce,
    now,
  })
  assert.equal(exitCode, 0, `verifier exit code was ${exitCode}; stderr: ${stderr}`)
  assert.notEqual(verdict, null, `no JSON verdict; stderr: ${stderr}`)
  assert.equal(verdict.status, 'valid')
  assert.equal(verdict.severity, 'green')
  assert.equal(verdict.policy.block, false)
})

test('red: tampered signature byte yields invalid verdict and policy block', async () => {
  // Copy and corrupt ONE hex char of a hash inside the llm_signature member
  // (the child_hash hex right after "sha256:"), so the envelope no longer
  // matches its signed content.
  const tampered = Buffer.from(responseBytes)
  const marker = Buffer.from('"llm_signature"')
  const markerAt = tampered.indexOf(marker)
  assert.ok(markerAt >= 0, 'response capture has no llm_signature member')
  const hashPrefix = Buffer.from('sha256:')
  const hashAt = tampered.indexOf(hashPrefix, markerAt)
  assert.ok(hashAt >= 0, 'no sha256: hash found inside llm_signature to tamper')
  const at = hashAt + hashPrefix.length
  const ch = String.fromCharCode(tampered[at])
  assert.match(ch, /^[0-9a-f]$/, `expected a hex char at tamper site, got ${JSON.stringify(ch)}`)
  tampered[at] = Buffer.from(ch === 'a' ? 'b' : 'a')[0]

  const { exitCode, verdict, stderr } = await verifyWithCli({
    repoDir: repoRoot,
    python,
    requestBytes,
    responseBytes: tampered,
    registryPath,
    nonce,
    now,
  })
  assert.equal(exitCode, 1, `expected exit code 1 (blocked); got ${exitCode}; stderr: ${stderr}`)
  assert.notEqual(verdict, null, `no JSON verdict; stderr: ${stderr}`)
  assert.equal(verdict.status, 'invalid')
  assert.equal(verdict.policy.block, true)
})

test('F5: §2.2 header-mode envelope (base64url) decodes and verifies green', async () => {
  // Build the header exactly like Python envelope.encode_header: canonical
  // (sorted-key, compact) JSON of the envelope → UTF-8 → base64url no-pad.
  const bodyObj = JSON.parse(responseBytes.toString('utf8'))
  const envelope = bodyObj.llm_signature
  assert.ok(envelope !== null && typeof envelope === 'object', 'capture has no llm_signature object')
  const sorted = Object.fromEntries(
    Object.entries(envelope).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  )
  const header = Buffer.from(JSON.stringify(sorted), 'utf8').toString('base64url')
  const decoded = decodeSignatureHeader(header)

  const { exitCode, verdict, stderr } = await verifyWithCli({
    repoDir: repoRoot,
    python,
    requestBytes,
    responseBytes,
    registryPath,
    nonce,
    now,
    envelopeJson: decoded,
  })
  assert.equal(exitCode, 0, `verifier exit code was ${exitCode}; stderr: ${stderr}`)
  assert.notEqual(verdict, null, `no JSON verdict; stderr: ${stderr}`)
  assert.equal(verdict.status, 'valid')
  assert.equal(verdict.severity, 'green')
  assert.equal(verdict.policy.block, false)
})

test('F5: raw-JSON header (not base64url) is rejected cleanly', () => {
  assert.throws(
    () => decodeSignatureHeader('{"alg":"ed25519"}'),
    /base64url-encoded JSON/,
  )
})