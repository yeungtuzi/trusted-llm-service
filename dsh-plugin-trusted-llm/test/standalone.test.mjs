/**
 * Self-containment smoke tests for the trusted-llm-verify bundle.
 *
 * The bundle must import WITHOUT any installed DSH package (it is linked from
 * a workspace directory outside the DSH installation, so bare `@deepseek-ai/*`
 * specifiers cannot resolve). These tests lock that contract in:
 *   1. `index.js` imports standalone and exports exactly `apply`;
 *   2. an incomplete config leaves the plugin IDLE (no registration, no throw);
 *   3. a complete config registers a duck-typed adapter honoring the host's
 *      `prepareRoutes` contract (providerInfo / providerRetryPolicy /
 *      prepareCall → {model, stream}).
 *
 * Run: VERIFIER_PYTHON=<python-with-no-deps-needed> node --test "test/*.mjs"
 */
import test from 'node:test'
import assert from 'node:assert/strict'

const COMPLETE_CONFIG = {
  baseURL: 'http://127.0.0.1:9', // never contacted in these tests
  registryPath: '/nonexistent/registry.json',
  verifierRepoDir: '/nonexistent',
}

test('index.js imports standalone (zero unresolvable package dependencies)', async () => {
  const mod = await import('../index.js')
  assert.deepEqual(Object.keys(mod), ['apply'])
  assert.equal(typeof mod.apply, 'function')
})

test('incomplete config stays IDLE: apply neither throws nor registers', async () => {
  const mod = await import('../index.js')
  let registrations = 0
  const ctx = {
    effect: (fn) => fn(),
    llm: {
      registerAdapter: () => {
        registrations += 1
        return () => {}
      },
    },
  }
  mod.apply(ctx, {}) // missing baseURL/registryPath/verifierRepoDir → idle
  assert.equal(registrations, 0)
  mod.apply(ctx, { baseURL: '   ' }) // blank-only required fields → still idle
  assert.equal(registrations, 0)
})

test('complete config registers a duck-typed adapter (host prepareRoutes contract)', async () => {
  const mod = await import('../index.js')
  const seen = []
  const ctx = {
    effect: (fn, label) => {
      const handle = fn()
      seen.push({ label, handle })
      return handle
    },
    llm: {
      registerAdapter: (providers, adapter) => {
        seen.push({ providers, adapter })
        return () => {}
      },
    },
    logger: { info: () => {} },
  }
  mod.apply(ctx, COMPLETE_CONFIG)
  const registration = seen.find((s) => s.providers !== undefined)
  assert.ok(registration !== undefined, 'registerAdapter was called')
  assert.deepEqual(registration.providers, ['trusted-openai']) // default providerName
  const adapter = registration.adapter
  // prepareRoutes validation surface:
  assert.deepEqual(adapter.providerInfo('trusted-openai'), { id: 'trusted-openai', name: 'Trusted LLM (signed)' })
  assert.equal(adapter.providerRetryPolicy('trusted-openai'), undefined)
  assert.deepEqual(adapter.imageRequestTarget('trusted-openai', 'm', { width: 4, height: 5, bytes: 6 }), { width: 4, height: 5, maxBytes: 6 })
  // prepared-call surface:
  const call = await adapter.prepareCall('trusted-openai', 'm1')
  assert.deepEqual(call.model, { provider: 'trusted-openai', id: 'm1', name: 'm1' })
  assert.equal(typeof call.stream, 'function')
  // listModels advertises configured ids only:
  const mod2 = await import('../index.js')
  const seen2 = []
  mod2.apply({
    effect: (fn) => fn(),
    llm: { registerAdapter: (providers, adapter) => { seen2.push({ providers, adapter }); return () => {} } },
    logger: { info: () => {} },
  }, { ...COMPLETE_CONFIG, providerName: 'trusted-x', models: ['a', 'b'], endpointDeployment: 'relay-1-demo' })
  const listed = await seen2[0].adapter.listModels('trusted-x')
  assert.deepEqual(listed.map((m) => m.id), ['a', 'b'])
})
