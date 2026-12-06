/**
 * Smoke test for deepseek-harness-gate. Run: npm run smoke
 *
 * 1. Loads the plugin module and checks it registers a `tools/pre-execute`
 *    listener on a fake Cordis context.
 * 2. Drives that listener with a fake `write` execution against the LIVE gate
 *    using a bogus API key — the gate answers 401 before any billing, so this
 *    costs nothing. Expected: the hook DENIES with a setup hint.
 * 3. Checks the live gate /health endpoint.
 *
 * No real key, no money, no dsh install needed.
 */
import { apply, DEFAULT_GATE_URL } from '../index.js'

const gateUrl = process.env.GATE_URL ?? DEFAULT_GATE_URL

function fail(message) {
  console.error(`SMOKE FAIL: ${message}`)
  process.exitCode = 1
}

// 1. Plugin loads and registers its hook.
const listeners = {}
const ctx = { on: (event, fn) => { listeners[event] = fn } }
apply(ctx, { apiKey: 'sk-gate-smoke-bogus-key' })
if (typeof listeners['tools/pre-execute'] !== 'function') {
  fail('plugin did not register a tools/pre-execute listener')
  process.exit(1)
}
console.log('ok: plugin registered tools/pre-execute')

// 2. Live gate, bogus key -> 401 -> deny with setup hint (no charge).
const exec = {
  callId: 'smoke-1',
  name: 'write',
  arguments: { file_path: '/tmp/smoke.py', content: 'password = "hunter2"\n' },
  signal: new AbortController().signal,
}
const next = async () => ({ kind: 'allow' })
let decision
try {
  decision = await listeners['tools/pre-execute'](exec, next)
} catch (error) {
  fail(`hook threw instead of deciding: ${error.message}`)
  process.exit(1)
}
if (decision.kind !== 'deny') {
  fail(`expected deny for bogus key, got ${JSON.stringify(decision)}`)
} else if (!/401|rejected/.test(decision.reason) || !/ai-code-security-gate\.onrender\.com/.test(decision.reason)) {
  fail(`deny reason does not explain the 401 / where to get a key: ${decision.reason}`)
} else {
  console.log('ok: live gate 401 -> deny with setup hint (no charge, no key spent)')
}

// 3. Live gate health.
const health = await fetch(`${gateUrl}/health`)
if (health.status !== 200) {
  fail(`gate /health returned HTTP ${health.status}`)
} else {
  console.log('ok: gate /health 200')
}

if (!process.exitCode) console.log('SMOKE OK')
