/**
 * AI Code Security Gate — DeepSeek Harness plugin.
 *
 * A hook plugin for DeepSeek Harness (dsh) that scans every file the agent is
 * about to write or edit through the gate's live scan API, BEFORE the write
 * lands on disk:
 *
 *   gate verdict PASS -> the write proceeds
 *   gate verdict WARN -> the user is asked (approval prompt) before it proceeds
 *   gate verdict FAIL -> the write is blocked and the findings are shown
 *
 * The hook point is the documented `tools/pre-execute` waterfall
 * (see deepseek-ai/deepseek-harness docs/cookbook/extension-cookbook.md):
 * a hook plugin returns a typed decision, or delegates with `next()`.
 *
 * Intercepted tools (the file-mutating tools shipped with the harness):
 *   - `write`            { file_path, content }
 *   - `edit`             { file_path, old_string, new_string, replace_all? }
 *   - `str_replace_editor` (create / str_replace / insert; `view` is read-only)
 *   - `apply_patch`      { input } — `*** Begin Patch` format, one or more files
 *
 * For each intercepted call the plugin computes the file content AFTER the
 * call would land (reading the current file from disk when the call is an
 * edit) and sends it to POST {gateUrl}/scan with the user's own gate API key.
 * A multi-file patch is sent as ONE scan call, so it costs one scan.
 *
 * Pricing: one gate scan per intercepted write call — 5 cents per scan after
 * the 20 free scans included with every gate API key. No key is ever embedded
 * in this plugin; it comes only from the user's own dsh profile config.
 *
 * Security posture: fail-closed by default. When the gate cannot be reached,
 * the key is missing/invalid, or the balance is empty, the write is BLOCKED
 * with a clear reason telling the user how to fix it. Set `failOpen: true`
 * in the plugin config to let writes through unverified instead (not
 * recommended — the whole point of the gate is that unverified code never
 * lands silently).
 *
 * Known limitations (honest, by design):
 *   - Writes done through the `bash` tool (e.g. `echo ... > file`, `sed -i`)
 *     are NOT intercepted — only the file tools above are. Shell writes are
 *     a separate surface; the harness's sandbox/approval system owns them.
 *   - `apply_patch` hunks are applied in memory; if a hunk cannot be matched
 *     against the current file, the plugin falls back to scanning the patch's
 *     added lines for that file.
 *   - This plugin inspects file content only. It is not a sandbox.
 *
 * @module deepseek-harness-gate
 */

import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'

/** Cordis plugin name (the stable handle the profile patch file targets). */
export const name = 'ai-code-security-gate'

/** The hook needs the tool registry loaded before `apply` runs. */
export const inject = ['tools']

/** Default gate endpoint. Override with `gateUrl` in the plugin config. */
export const DEFAULT_GATE_URL = 'https://ai-code-security-gate.onrender.com'

/** Landing page — also where a user buys a gate API key. */
export const LANDING_URL = DEFAULT_GATE_URL

/** Request deadline for one gate scan when the config names none. */
export const DEFAULT_TIMEOUT_MS = 15000

/** Max findings listed in one deny/ask reason (the rest are counted). */
export const MAX_FINDINGS_IN_REASON = 10

/** File-mutating tools this plugin intercepts. */
export const WRITE_TOOL_NAMES = new Set(['write', 'edit', 'apply_patch', 'str_replace_editor'])

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/**
 * Resolve the plugin config, applying defaults. `config` arrives from the
 * profile's `cordis.patch.yml` entry for this plugin — never from this file.
 *
 * @param {object} [config] - raw config from the profile patch file
 * @returns {{ apiKey: string, gateUrl: string, failOpen: boolean, timeoutMs: number }}
 */
export function resolveConfig(config = {}) {
  const cfg = config && typeof config === 'object' ? config : {}
  return {
    apiKey: typeof cfg.apiKey === 'string' ? cfg.apiKey.trim() : '',
    gateUrl: typeof cfg.gateUrl === 'string' && cfg.gateUrl.trim()
      ? cfg.gateUrl.trim().replace(/\/+$/, '')
      : DEFAULT_GATE_URL,
    failOpen: cfg.failOpen === true,
    timeoutMs: Number.isFinite(cfg.timeoutMs) && cfg.timeoutMs > 0
      ? Math.floor(cfg.timeoutMs)
      : DEFAULT_TIMEOUT_MS,
  }
}

// ---------------------------------------------------------------------------
// Content computation — what the file will look like AFTER the call lands
// ---------------------------------------------------------------------------

/**
 * Read a file as UTF-8 text. Returns null when it cannot be read (missing,
 * binary, permission) — callers fall back to scanning the new text alone.
 *
 * @param {string} path - absolute file path
 * @returns {Promise<string|null>}
 */
export async function readCurrentFile(path) {
  try {
    return await readFile(path, 'utf8')
  } catch {
    return null
  }
}

/**
 * Apply one `edit` replacement to in-memory content.
 *
 * @param {string|null} current - current file content, or null when unreadable
 * @param {string} oldString - text to replace
 * @param {string} newString - replacement text
 * @param {boolean} [replaceAll] - replace every occurrence instead of the first
 * @returns {string} the content after the edit (or `newString` when the file
 *   could not be read or the old text was not found)
 */
export function applyEditToContent(current, oldString, newString, replaceAll = false) {
  if (typeof current !== 'string' || !oldString || !current.includes(oldString)) {
    return newString
  }
  return replaceAll ? current.split(oldString).join(newString) : current.replace(oldString, newString)
}

/**
 * Parse one `*** Begin Patch` document into per-file operations.
 * Format (from the harness `apply_patch` tool): `*** Add File: <path>` with
 * `+` lines; `*** Update File: <path>` with `@@` hunks of space-prefixed
 * context, `+` added, `-` removed lines; `*** Delete File: <path>`;
 * `*** Move to: <path>` retargets the current operation.
 *
 * @param {string} input - raw patch text
 * @returns {Array<{ kind: 'add'|'update'|'delete', path: string, lines: Array<{ op: ' ' | '+' | '-', text: string }> }>}
 */
export function parseApplyPatch(input) {
  const ops = []
  let current = null
  for (const rawLine of String(input).split('\n')) {
    const line = rawLine.replace(/\r$/, '')
    if (line.startsWith('*** Begin Patch') || line.startsWith('*** End Patch')) continue
    if (line.startsWith('*** Add File:')) {
      current = { kind: 'add', path: line.slice('*** Add File:'.length).trim(), lines: [] }
      ops.push(current)
      continue
    }
    if (line.startsWith('*** Update File:')) {
      current = { kind: 'update', path: line.slice('*** Update File:'.length).trim(), lines: [] }
      ops.push(current)
      continue
    }
    if (line.startsWith('*** Delete File:')) {
      current = { kind: 'delete', path: line.slice('*** Delete File:'.length).trim(), lines: [] }
      ops.push(current)
      continue
    }
    if (line.startsWith('*** Move to:')) {
      if (current) current.path = line.slice('*** Move to:'.length).trim()
      continue
    }
    if (line.startsWith('*** End of File') || line.startsWith('@@')) continue
    if (!current || current.kind === 'delete') continue
    if (line.startsWith('+')) current.lines.push({ op: '+', text: line.slice(1) })
    else if (line.startsWith('-')) current.lines.push({ op: '-', text: line.slice(1) })
    else current.lines.push({ op: ' ', text: line.startsWith(' ') ? line.slice(1) : line })
  }
  return ops
}

/**
 * Apply parsed patch lines to in-memory file content. Returns null when the
 * context/remove lines do not match the file (caller falls back to scanning
 * the added lines only).
 *
 * @param {string} current - current file content
 * @param {Array<{ op: ' ' | '+' | '-', text: string }>} lines - patch lines
 * @returns {string|null} the content after the patch, or null on mismatch
 */
export function applyPatchLinesToContent(current, lines) {
  const fileLines = current.split('\n')
  const out = []
  let cursor = 0
  for (const { op, text } of lines) {
    if (op === '+') {
      out.push(text)
    } else {
      if (cursor >= fileLines.length || fileLines[cursor] !== text) return null
      if (op === ' ') out.push(text)
      cursor += 1
    }
  }
  for (; cursor < fileLines.length; cursor += 1) out.push(fileLines[cursor])
  return out.join('\n')
}

/**
 * Compute the files one intercepted tool call would produce, as
 * `{ path, content }` pairs ready for POST /scan. Returns null for calls
 * this plugin does not intercept (other tools, read-only commands).
 *
 * @param {{ name: string, arguments: unknown, environment?: { cwd?: string } }} exec - the tool execution
 * @param {string} [cwd] - working directory for relative patch paths
 * @returns {Promise<Array<{ path: string, content: string }>|null>}
 */
export async function computeFilesForCall(exec, cwd = process.cwd()) {
  const args = exec.arguments && typeof exec.arguments === 'object' ? exec.arguments : {}

  if (exec.name === 'write') {
    if (typeof args.file_path !== 'string' || typeof args.content !== 'string') return null
    return [{ path: args.file_path, content: args.content }]
  }

  if (exec.name === 'edit') {
    if (typeof args.file_path !== 'string' || typeof args.new_string !== 'string') return null
    const current = await readCurrentFile(args.file_path)
    const content = applyEditToContent(current, args.old_string, args.new_string, args.replace_all === true)
    return [{ path: args.file_path, content }]
  }

  if (exec.name === 'str_replace_editor') {
    if (typeof args.path !== 'string') return null
    if (args.command === 'create') {
      if (typeof args.file_text !== 'string') return null
      return [{ path: args.path, content: args.file_text }]
    }
    if (args.command === 'str_replace') {
      if (typeof args.new_str !== 'string') return null
      const current = await readCurrentFile(args.path)
      const content = applyEditToContent(current, args.old_str, args.new_str, false)
      return [{ path: args.path, content }]
    }
    if (args.command === 'insert') {
      if (typeof args.new_str !== 'string') return null
      const current = await readCurrentFile(args.path)
      if (typeof current !== 'string') return [{ path: args.path, content: args.new_str }]
      const lines = current.split('\n')
      const at = Number.isInteger(args.insert_line) ? args.insert_line : lines.length
      lines.splice(Math.max(0, Math.min(at, lines.length)), 0, args.new_str)
      return [{ path: args.path, content: lines.join('\n') }]
    }
    return null // `view` and anything else is read-only
  }

  if (exec.name === 'apply_patch') {
    if (typeof args.input !== 'string') return null
    const files = []
    for (const op of parseApplyPatch(args.input)) {
      if (op.kind === 'delete') continue
      const path = resolve(cwd, op.path)
      if (op.kind === 'add') {
        files.push({ path, content: op.lines.filter((l) => l.op === '+').map((l) => l.text).join('\n') })
        continue
      }
      const current = await readCurrentFile(path)
      if (typeof current !== 'string') {
        files.push({ path, content: op.lines.filter((l) => l.op === '+').map((l) => l.text).join('\n') })
        continue
      }
      const applied = applyPatchLinesToContent(current, op.lines)
      files.push({
        path,
        content: applied !== null
          ? applied
          : op.lines.filter((l) => l.op === '+').map((l) => l.text).join('\n'),
      })
    }
    return files.length > 0 ? files : null
  }

  return null
}

// ---------------------------------------------------------------------------
// Gate client — POST /scan
// ---------------------------------------------------------------------------

/** Error raised when the gate cannot give a verdict (key, credit, network). */
export class GateUnavailableError extends Error {
  /**
   * @param {string} message - human-readable reason, safe to show the user
   * @param {number} [status] - HTTP status when the gate answered
   * @param {string} [detail] - the gate's own detail text (e.g. 402 instructions)
   */
  constructor(message, status, detail) {
    super(message)
    this.name = 'GateUnavailableError'
    this.status = status
    this.detail = detail
  }
}

/**
 * Scan files with the live gate. One HTTP call per intercepted write call —
 * the gate charges one scan (5 cents after the key's 20 free scans).
 *
 * @param {{ gateUrl: string, apiKey: string, files: Array<{ path: string, content: string }>, signal?: AbortSignal, timeoutMs?: number, fetchFn?: typeof fetch }} opts
 * @returns {Promise<{ verdict: string, counts: object, findings: Array<object>, reasons: Array<string> }>}
 * @throws {GateUnavailableError} when the gate answers 401/402/5xx or cannot be reached
 */
export async function scanWithGate({ gateUrl, apiKey, files, signal, timeoutMs = DEFAULT_TIMEOUT_MS, fetchFn = fetch }) {
  const timeoutSignal = AbortSignal.timeout(timeoutMs)
  const combined = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal
  let response
  try {
    response = await fetchFn(`${gateUrl}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify({ files }),
      signal: combined,
    })
  } catch (error) {
    if (signal?.aborted) throw error // the caller cancelled the tool call itself
    throw new GateUnavailableError(`could not reach the gate at ${gateUrl} (${error.message || error})`)
  }
  if (signal?.aborted) throw signal.reason ?? new Error('aborted')

  let body = null
  try { body = await response.json() } catch { body = null }

  if (response.status === 401) {
    throw new GateUnavailableError('the gate rejected the API key (401). Check the apiKey in this plugin\'s config.', 401)
  }
  if (response.status === 402) {
    const detail = typeof body?.detail === 'string' ? body.detail : ''
    throw new GateUnavailableError(
      `the gate API key is out of credit (402). ${detail}`.trim(), 402, detail)
  }
  if (!response.ok || !body || typeof body.verdict !== 'string') {
    throw new GateUnavailableError(
      `the gate answered HTTP ${response.status} without a usable verdict`, response.status)
  }
  return {
    verdict: body.verdict,
    counts: body.counts ?? {},
    findings: Array.isArray(body.findings) ? body.findings : [],
    reasons: Array.isArray(body.reasons) ? body.reasons : [],
  }
}

// ---------------------------------------------------------------------------
// Decisions — gate verdict -> tools/pre-execute decision
// ---------------------------------------------------------------------------

/**
 * Format gate findings as short `severity rule — title (file:line)` lines.
 *
 * @param {Array<object>} findings
 * @returns {string}
 */
export function formatFindings(findings) {
  const shown = findings.slice(0, MAX_FINDINGS_IN_REASON)
  const lines = shown.map((f) => {
    const sev = String(f.severity ?? 'low')
    const rule = String(f.rule_id ?? 'finding')
    const title = String(f.title ?? '').trim()
    const where = f.file ? ` (${f.file}${f.line ? `:${f.line}` : ''})` : ''
    return `- [${sev}] ${rule} — ${title}${where}`
  })
  if (findings.length > shown.length) {
    lines.push(`…and ${findings.length - shown.length} more finding(s) — see the full gate report.`)
  }
  return lines.join('\n')
}

const SETUP_HINT = `Get a key at ${LANDING_URL} (pay once in USDC on Base; 20 free scans included with every key, then 5 cents per scan), then set apiKey in this plugin's config in your dsh profile's cordis.patch.yml.`

/**
 * Build the `tools/pre-execute` decision for one intercepted call.
 *
 * @param {{ verdict: string, findings: Array<object>, reasons: Array<string> }} result - gate scan result
 * @returns {{ kind: 'allow' } | { kind: 'deny', reason: string } | { kind: 'ask', reason: string, displayReason: { en: string } }}
 */
export function decisionForResult(result) {
  const verdict = String(result.verdict ?? '').toUpperCase()
  const reasons = result.reasons.length > 0 ? result.reasons.join('; ') : verdict
  const findingsText = result.findings.length > 0 ? `\n${formatFindings(result.findings)}` : ''
  if (verdict === 'PASS') return { kind: 'allow' }
  if (verdict === 'WARN') {
    const reason = `AI Code Security Gate flagged this write (WARN): ${reasons}.${findingsText}\nReview the findings above before approving.`
    return { kind: 'ask', reason, displayReason: { en: reason } }
  }
  // FAIL (and any unknown verdict — fail closed)
  return {
    kind: 'deny',
    reason: `AI Code Security Gate blocked this write (FAIL): ${reasons}.${findingsText}\nFix the findings above and try again — the gate never lets unsafe code land silently.`,
  }
}

/**
 * Build the decision when the gate cannot give a verdict (missing/invalid
 * key, empty balance, unreachable service). Fail-closed by default.
 *
 * @param {GateUnavailableError|Error} error
 * @param {boolean} failOpen - allow the write unverified when true
 * @returns {{ kind: 'deny', reason: string } | { kind: 'allow' }}
 */
export function decisionForUnavailable(error, failOpen) {
  if (failOpen) return { kind: 'allow' }
  const detail = error instanceof GateUnavailableError && error.detail
    ? ` ${error.detail}`
    : ''
  return {
    kind: 'deny',
    reason: `AI Code Security Gate could not verify this write, so it was blocked: ${error.message}${detail}\n${SETUP_HINT}\n(To let writes through unverified, set failOpen: true in the plugin config — not recommended.)`,
  }
}

/**
 * The `tools/pre-execute` listener: intercept file writes, scan the content
 * that would land, and decide. Returns `next()` for everything that is not
 * an intercepted write, a PASS, or a fail-open fallback.
 *
 * @param {object} config - resolved plugin config
 * @param {{ name: string, arguments: unknown, signal: AbortSignal, environment?: { cwd?: string } }} exec
 * @param {() => Promise<object>} next - delegate to the next policy listener
 * @param {{ scanFn?: typeof scanWithGate, filesFn?: typeof computeFilesForCall }} [deps] - injectable for tests
 * @returns {Promise<object>}
 */
export async function decideWrite(config, exec, next, deps = {}) {
  const scanFn = deps.scanFn ?? scanWithGate
  const filesFn = deps.filesFn ?? computeFilesForCall
  if (!WRITE_TOOL_NAMES.has(exec.name)) return next()

  const cwd = exec.environment?.cwd ?? process.cwd()
  let files
  try {
    files = await filesFn(exec, cwd)
  } catch {
    files = null
  }
  if (!files || files.length === 0) return next()
  const scannable = files.filter((f) => typeof f.content === 'string' && f.content.length > 0)
  if (scannable.length === 0) return next()

  if (!config.apiKey) {
    const error = new GateUnavailableError('no gate API key is configured for this plugin')
    const decision = decisionForUnavailable(error, config.failOpen)
    if (decision.kind === 'allow') console.warn(`[ai-code-security-gate] ${error.message} — write allowed unverified (failOpen: true). ${SETUP_HINT}`)
    return decision
  }

  try {
    const result = await scanFn({
      gateUrl: config.gateUrl,
      apiKey: config.apiKey,
      files: scannable,
      signal: exec.signal,
      timeoutMs: config.timeoutMs,
    })
    const decision = decisionForResult(result)
    if (decision.kind === 'allow') return next()
    return decision
  } catch (error) {
    if (exec.signal?.aborted) throw error
    const decision = decisionForUnavailable(error, config.failOpen)
    if (decision.kind === 'allow') console.warn(`[ai-code-security-gate] ${error.message} — write allowed unverified (failOpen: true).`)
    return decision
  }
}

// ---------------------------------------------------------------------------
// Cordis plugin entry
// ---------------------------------------------------------------------------

/**
 * Cordis plugin entry. `config` comes from the profile's `cordis.patch.yml`
 * entry for this plugin — the API key is never stored in this package.
 *
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {object} [config]
 */
export function apply(ctx, config) {
  const resolved = resolveConfig(config)
  ctx.on('tools/pre-execute', (exec, next) => decideWrite(resolved, exec, next))
}
