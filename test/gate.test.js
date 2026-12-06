/**
 * Tests for deepseek-harness-gate. No dependencies — Node's built-in runner.
 * Nothing here touches the network except the tests that inject a stub fetch.
 * Run: npm test
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  apply,
  applyEditToContent,
  applyPatchLinesToContent,
  computeFilesForCall,
  decisionForResult,
  decisionForUnavailable,
  decideWrite,
  formatFindings,
  GateUnavailableError,
  name,
  parseApplyPatch,
  resolveConfig,
  scanWithGate,
} from '../index.js'

const GATE_URL = 'https://ai-code-security-gate.onrender.com'

function fakeExec(toolName, args, extra = {}) {
  return {
    callId: 'call-1',
    name: toolName,
    arguments: args,
    signal: new AbortController().signal,
    ...extra,
  }
}

function stubFetch(status, body, { ok = status >= 200 && status < 300 } = {}) {
  return async () => ({ status, ok, json: async () => body })
}

// --- config ----------------------------------------------------------------

test('resolveConfig applies defaults and trims the key', () => {
  const cfg = resolveConfig({})
  assert.equal(cfg.apiKey, '')
  assert.equal(cfg.gateUrl, GATE_URL)
  assert.equal(cfg.failOpen, false)
  assert.equal(cfg.timeoutMs, 15000)

  const custom = resolveConfig({ apiKey: '  sk-gate-x  ', gateUrl: 'http://localhost:8000/', failOpen: true, timeoutMs: 3000 })
  assert.equal(custom.apiKey, 'sk-gate-x')
  assert.equal(custom.gateUrl, 'http://localhost:8000')
  assert.equal(custom.failOpen, true)
  assert.equal(custom.timeoutMs, 3000)
})

test('resolveConfig ignores non-object config', () => {
  assert.equal(resolveConfig(null).apiKey, '')
  assert.equal(resolveConfig('nope').gateUrl, GATE_URL)
})

// --- patch parsing ----------------------------------------------------------

test('parseApplyPatch handles add, update, delete and move', () => {
  const input = [
    '*** Begin Patch',
    '*** Add File: new.py',
    '+print("hi")',
    '+',
    '*** Update File: old.py',
    '*** Move to: renamed.py',
    '@@',
    ' context',
    '-gone',
    '+here',
    '*** Delete File: dead.py',
    '*** End Patch',
    '',
  ].join('\n')
  const ops = parseApplyPatch(input)
  assert.equal(ops.length, 3)
  assert.equal(ops[0].kind, 'add')
  assert.equal(ops[0].path, 'new.py')
  assert.deepEqual(ops[0].lines, [{ op: '+', text: 'print("hi")' }, { op: '+', text: '' }])
  assert.equal(ops[1].kind, 'update')
  assert.equal(ops[1].path, 'renamed.py') // Move retargets the update
  assert.deepEqual(ops[1].lines, [
    { op: ' ', text: 'context' },
    { op: '-', text: 'gone' },
    { op: '+', text: 'here' },
  ])
  assert.equal(ops[2].kind, 'delete')
  assert.equal(ops[2].path, 'dead.py')
})

test('applyPatchLinesToContent applies hunks and returns null on mismatch', () => {
  const current = 'one\ntwo\nthree\nfour\n'
  const applied = applyPatchLinesToContent(current, [
    { op: ' ', text: 'one' },
    { op: '-', text: 'two' },
    { op: '+', text: 'TWO' },
    { op: ' ', text: 'three' },
  ])
  assert.equal(applied, 'one\nTWO\nthree\nfour\n')

  const mismatch = applyPatchLinesToContent(current, [
    { op: ' ', text: 'one' },
    { op: '-', text: 'NOT-THERE' },
  ])
  assert.equal(mismatch, null)
})

test('applyEditToContent replaces first or all, falls back to new text', () => {
  assert.equal(applyEditToContent('a-b-a', 'a', 'X'), 'X-b-a')
  assert.equal(applyEditToContent('a-b-a', 'a', 'X', true), 'X-b-X')
  assert.equal(applyEditToContent(null, 'a', 'NEW'), 'NEW')
  assert.equal(applyEditToContent('no match here', 'zzz', 'NEW'), 'NEW')
})

// --- content computation ----------------------------------------------------

test('computeFilesForCall: write returns the content as-is', async () => {
  const files = await computeFilesForCall(fakeExec('write', { file_path: '/tmp/a.py', content: 'x = 1\n' }))
  assert.deepEqual(files, [{ path: '/tmp/a.py', content: 'x = 1\n' }])
})

test('computeFilesForCall: edit reads the file and applies the replacement', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gate-test-'))
  const path = join(dir, 'a.py')
  await writeFile(path, 'password = "old"\nprint(1)\n')
  const files = await computeFilesForCall(fakeExec('edit', {
    file_path: path, old_string: '"old"', new_string: '"new"',
  }))
  assert.deepEqual(files, [{ path, content: 'password = "new"\nprint(1)\n' }])
})

test('computeFilesForCall: edit with replace_all replaces every occurrence', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gate-test-'))
  const path = join(dir, 'a.py')
  await writeFile(path, 'a=1\na=2\n')
  const files = await computeFilesForCall(fakeExec('edit', {
    file_path: path, old_string: 'a', new_string: 'b', replace_all: true,
  }))
  assert.deepEqual(files, [{ path, content: 'b=1\nb=2\n' }])
})

test('computeFilesForCall: str_replace_editor create/str_replace/insert/view', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gate-test-'))
  const created = await computeFilesForCall(fakeExec('str_replace_editor', {
    command: 'create', path: join(dir, 'n.py'), file_text: 'hello\n',
  }))
  assert.deepEqual(created, [{ path: join(dir, 'n.py'), content: 'hello\n' }])

  const path = join(dir, 'e.py')
  await writeFile(path, 'line1\nline2\nline3\n')
  const replaced = await computeFilesForCall(fakeExec('str_replace_editor', {
    command: 'str_replace', path, old_str: 'line2', new_str: 'LINE2',
  }))
  assert.deepEqual(replaced, [{ path, content: 'line1\nLINE2\nline3\n' }])

  const inserted = await computeFilesForCall(fakeExec('str_replace_editor', {
    command: 'insert', path, insert_line: 1, new_str: 'INSERTED',
  }))
  assert.deepEqual(inserted, [{ path, content: 'line1\nINSERTED\nline2\nline3\n' }])

  const viewed = await computeFilesForCall(fakeExec('str_replace_editor', { command: 'view', path }))
  assert.equal(viewed, null)
})

test('computeFilesForCall: apply_patch computes post-patch content per file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'gate-test-'))
  const path = join(dir, 'app.py')
  await writeFile(path, 'a = 1\nb = 2\n')
  const input = [
    '*** Begin Patch',
    '*** Add File: added.py',
    '+key = "x"',
    '*** Update File: app.py',
    '@@',
    ' a = 1',
    '-b = 2',
    '+b = 3',
    '*** Delete File: gone.py',
    '*** End Patch',
  ].join('\n')
  const files = await computeFilesForCall(fakeExec('apply_patch', { input }), dir)
  assert.equal(files.length, 2) // delete is skipped
  assert.deepEqual(files[0], { path: join(dir, 'added.py'), content: 'key = "x"' })
  assert.deepEqual(files[1], { path: join(dir, 'app.py'), content: 'a = 1\nb = 3\n' })
})

test('computeFilesForCall: non-write tools return null', async () => {
  assert.equal(await computeFilesForCall(fakeExec('read', { path: '/tmp/a.py' })), null)
  assert.equal(await computeFilesForCall(fakeExec('bash', { command: 'ls' })), null)
})

// --- decisions ---------------------------------------------------------------

test('decisionForResult maps PASS/WARN/FAIL', () => {
  assert.deepEqual(decisionForResult({ verdict: 'PASS', findings: [], reasons: [] }), { kind: 'allow' })

  const warn = decisionForResult({
    verdict: 'WARN',
    findings: [{ rule_id: 'HIGH_X', severity: 'high', title: 'Risky call', file: 'a.py', line: 3 }],
    reasons: ['1 high issue'],
  })
  assert.equal(warn.kind, 'ask')
  assert.match(warn.reason, /WARN/)
  assert.match(warn.reason, /HIGH_X/)
  assert.match(warn.displayReason.en, /WARN/)

  const fail = decisionForResult({
    verdict: 'FAIL',
    findings: [{ rule_id: 'SECRET_X', severity: 'critical', title: 'Leaked secret', file: 'a.py', line: 1 }],
    reasons: ['1 leaked secret'],
  })
  assert.equal(fail.kind, 'deny')
  assert.match(fail.reason, /FAIL/)
  assert.match(fail.reason, /SECRET_X/)
  assert.match(fail.reason, /a\.py:1/)

  // Unknown verdict fails closed.
  assert.equal(decisionForResult({ verdict: '???', findings: [], reasons: [] }).kind, 'deny')
})

test('formatFindings caps the list and counts the rest', () => {
  const findings = Array.from({ length: 12 }, (_, i) => ({
    rule_id: `R${i}`, severity: 'low', title: `t${i}`, file: 'f.py', line: i + 1,
  }))
  const text = formatFindings(findings)
  assert.match(text, /R9/)
  assert.doesNotMatch(text, /R10/)
  assert.match(text, /and 2 more/)
})

test('decisionForUnavailable denies by default, allows when failOpen', () => {
  const error = new GateUnavailableError('no gate API key is configured for this plugin')
  const denied = decisionForUnavailable(error, false)
  assert.equal(denied.kind, 'deny')
  assert.match(denied.reason, /ai-code-security-gate\.onrender\.com/)
  assert.match(denied.reason, /apiKey/)
  assert.deepEqual(decisionForUnavailable(error, true), { kind: 'allow' })
})

// --- gate client (stubbed fetch) ---------------------------------------------

test('scanWithGate sends the key and returns the verdict', async () => {
  let seenUrl
  let seenHeaders
  let seenBody
  const fetchFn = async (url, opts) => {
    seenUrl = url
    seenHeaders = opts.headers
    seenBody = JSON.parse(opts.body)
    return { status: 200, ok: true, json: async () => ({ verdict: 'PASS', counts: {}, findings: [], reasons: [] }) }
  }
  const result = await scanWithGate({
    gateUrl: GATE_URL, apiKey: 'sk-gate-test', files: [{ path: 'a.py', content: 'x=1' }], fetchFn,
  })
  assert.equal(result.verdict, 'PASS')
  assert.equal(seenUrl, `${GATE_URL}/scan`)
  assert.equal(seenHeaders['X-API-Key'], 'sk-gate-test')
  assert.deepEqual(seenBody, { files: [{ path: 'a.py', content: 'x=1' }] })
})

test('scanWithGate maps 401/402/500/network failures to GateUnavailableError', async () => {
  const err401 = await scanWithGate({ gateUrl: GATE_URL, apiKey: 'bad', files: [], fetchFn: stubFetch(401, { detail: 'invalid API key' }) }).catch((e) => e)
  assert.ok(err401 instanceof GateUnavailableError)
  assert.equal(err401.status, 401)

  const err402 = await scanWithGate({ gateUrl: GATE_URL, apiKey: 'sk-gate-x', files: [], fetchFn: stubFetch(402, { detail: 'Top up: send at least $1 USDC to 0xABC' }) }).catch((e) => e)
  assert.ok(err402 instanceof GateUnavailableError)
  assert.equal(err402.status, 402)
  assert.match(err402.message, /0xABC/)

  const err500 = await scanWithGate({ gateUrl: GATE_URL, apiKey: 'sk-gate-x', files: [], fetchFn: stubFetch(500, null) }).catch((e) => e)
  assert.ok(err500 instanceof GateUnavailableError)

  const errNet = await scanWithGate({ gateUrl: GATE_URL, apiKey: 'sk-gate-x', files: [], fetchFn: async () => { throw new Error('boom') } }).catch((e) => e)
  assert.ok(errNet instanceof GateUnavailableError)
})

// --- full hook flow ----------------------------------------------------------

test('decideWrite: FAIL denies, PASS delegates to next(), other tools pass through', async () => {
  const config = resolveConfig({ apiKey: 'sk-gate-test' })
  let nextCalled = 0
  const next = async () => { nextCalled += 1; return { kind: 'allow' } }

  const deny = await decideWrite(config, fakeExec('write', { file_path: '/tmp/a.py', content: 'x' }), next, {
    scanFn: async () => ({ verdict: 'FAIL', findings: [{ rule_id: 'SECRET_X', severity: 'critical', title: 'secret', file: 'a.py', line: 1 }], reasons: ['secret'] }),
  })
  assert.equal(deny.kind, 'deny')
  assert.equal(nextCalled, 0)

  const pass = await decideWrite(config, fakeExec('write', { file_path: '/tmp/a.py', content: 'x' }), next, {
    scanFn: async () => ({ verdict: 'PASS', findings: [], reasons: [] }),
  })
  assert.equal(pass.kind, 'allow')
  assert.equal(nextCalled, 1)

  await decideWrite(config, fakeExec('read', { path: '/tmp/a.py' }), next, {
    scanFn: async () => { throw new Error('must not be called for read tools') },
  })
  assert.equal(nextCalled, 2)
})

test('decideWrite: missing key denies with setup hint; failOpen allows', async () => {
  const noKey = resolveConfig({})
  const next = async () => ({ kind: 'allow' })
  const denied = await decideWrite(noKey, fakeExec('write', { file_path: '/tmp/a.py', content: 'x' }), next, {
    scanFn: async () => { throw new Error('must not scan without a key') },
  })
  assert.equal(denied.kind, 'deny')
  assert.match(denied.reason, /no gate API key/)
  assert.match(denied.reason, /ai-code-security-gate\.onrender\.com/)

  const open = resolveConfig({ failOpen: true })
  const allowed = await decideWrite(open, fakeExec('write', { file_path: '/tmp/a.py', content: 'x' }), next, {
    scanFn: async () => { throw new Error('must not scan without a key') },
  })
  assert.deepEqual(allowed, { kind: 'allow' })
})

test('decideWrite: empty content skips the scan and delegates', async () => {
  const config = resolveConfig({ apiKey: 'sk-gate-test' })
  let nextCalled = 0
  const next = async () => { nextCalled += 1; return { kind: 'allow' } }
  await decideWrite(config, fakeExec('write', { file_path: '/tmp/a.py', content: '' }), next, {
    scanFn: async () => { throw new Error('must not scan empty content') },
  })
  assert.equal(nextCalled, 1)
})

test('apply registers a tools/pre-execute listener on the context', () => {
  const listeners = {}
  const ctx = { on: (event, fn) => { listeners[event] = fn } }
  apply(ctx, { apiKey: 'sk-gate-test' })
  assert.equal(typeof listeners['tools/pre-execute'], 'function')
  assert.equal(name, 'ai-code-security-gate')
})
