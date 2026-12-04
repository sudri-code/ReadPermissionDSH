/**
 * The model-facing read gate.
 *
 * Registered on `tools/pre-execute`, which is a waterfall: the listener calls
 * `next()` first and may only narrow the downstream decision, never widen it.
 * That keeps the plugin composable with every other policy and means a denial
 * from another policy can never be turned back into permission here.
 *
 * @module read-confinement/gate
 */

import { CODE, DECISION, decideAll } from './policy.js'
import { extractPaths } from './extractors.js'

/** Structured error identity carried on every denial. */
const ERROR_NAME = 'ReadConfinementError'

/** Approval prompts are localized; `en` is always present. */
const ASK_TEXT = {
  en: (paths, total) => `The agent wants to read ${total} file${total === 1 ? '' : 's'} outside the workspace: ${paths}. Allow this read for the rest of this session?`,
  ru: (paths, total) => `Агент хочет прочитать ${pluralRu(total)} вне рабочей области: ${paths}. Разрешить это чтение до конца сессии?`,
  zh: (paths, total) => `Agent 想要读取工作区之外的 ${total} 个文件：${paths}。是否允许本次会话读取？`,
}

/** Text used when the call is a search root rather than a single file. */
const ASK_TEXT_ROOT = {
  en: (paths) => `The agent wants to search outside the workspace: ${paths}. Allow this search?`,
  ru: (paths) => `Агент хочет выполнить поиск вне рабочей области: ${paths}. Разрешить этот поиск?`,
  zh: (paths) => `Agent 想要在工作区之外搜索：${paths}。是否允许本次搜索？`,
}

/** Listing results above this size are blocked rather than filtered. */
const MAX_LISTED = 500

/**
 * @param {number} total - path count.
 * @returns {string} Russian plural form of "file".
 */
function pluralRu(total) {
  const mod10 = total % 10
  const mod100 = total % 100
  if (mod10 === 1 && mod100 !== 11) return '1 файл'
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${total} файла`
  return `${total} файлов`
}

/**
 * Build the gate over its environment.
 *
 * @param {object} options - gate options.
 * @param {import('./config.js').ReadConfinementConfig} options.config - normalized config.
 * @param {import('./paths.js').PathTools} options.paths - path helpers.
 * @param {string[]} options.tempRoots - canonical temp roots.
 * @param {Record<string, string[]>} options.extraTools - user-declared path fields.
 * @param {(entry: object) => void} options.record - journal sink.
 * @param {() => object | undefined} options.approval - the approval service, when mounted.
 * @param {(session: object) => string | undefined} options.workingDirectory - current directory.
 * @param {(session: object) => { mode: string, workspaceRoot: string } | undefined} options.resolvePolicy - effective sandbox policy.
 * @param {{ has: (sessionId: string, key: string) => boolean, add: (sessionId: string, key: string) => void }} options.grants - session grants.
 * @param {(toolName: string) => void} [options.onUnknownTool] - coverage-gap sink.
 * @param {string} [options.home] - canonical home directory, for the workspace guard.
 * @param {() => void} [options.refresh] - re-read live root lists before deciding.
 * @returns {{ preExecute: Function, postExecute: Function }} gate listeners.
 */
export function createGate(options) {
  /** @type {WeakMap<object, { cwd: string, allowedRoots: string[] }>} */
  const listings = new WeakMap()
  const denyRoots = options.config.denyRoots.map((root) => options.paths.canonical(root))
  /** @type {Set<string>} */
  const guardedSessions = new Set()

  /**
   * @param {object} exec - pending tool call.
   * @param {Function} next - downstream policy.
   * @returns {Promise<object>} the narrowed decision.
   */
  async function preExecute(exec, next) {
    const downstream = await next()
    if (downstream.kind !== 'allow') return downstream

    const started = Date.now()
    try {
      const outcome = await evaluate(exec, started)
      note(exec, outcome, started)
      return outcome.decision
    } catch (error) {
      options.record({
        ev: 'error',
        lv: 'error',
        tool: exec.name,
        callId: exec.callId,
        why: error instanceof Error ? error.message.slice(0, 120) : 'gate-exception',
      })
      return deny(CODE.EXTENSION_MISUSE, 'read-confinement: the read gate failed and refused the call')
    }
  }

  /**
   * @param {object} exec - pending tool call.
   * @param {number} started - decision start timestamp.
   * @returns {Promise<{ decision: object, listing: boolean, cwd: string, mode: string, rule?: string, allowedRoots?: string[] }>} the decision.
   */
  async function evaluate(exec, started) {
    options.refresh?.()
    const extraction = extractPaths({
      toolName: exec.name,
      arguments: exec.arguments,
      extraTools: options.extraTools,
    })

    if (extraction.kind === 'unknown') {
      options.onUnknownTool?.(exec.name)
      if (options.config.strictUnknownTools) {
        return {
          decision: deny(CODE.UNKNOWN_TOOL, `read-confinement: tool "${exec.name}" has no path declaration and strictUnknownTools is on`),
          listing: false,
          cwd: '',
          mode: 'unknown',
          rule: 'unknown-tool',
        }
      }
      return { decision: { kind: DECISION.ALLOW }, listing: false, cwd: '', mode: 'unknown', rule: 'unknown-tool' }
    }
    if (extraction.kind === 'unparsed') {
      return {
        decision: deny(CODE.READ_DENIED, 'read-confinement: the patch body could not be parsed, so the call was refused'),
        listing: false,
        cwd: '',
        mode: 'unknown',
        rule: 'unparsed',
      }
    }

    const session = exec.agent?.session
    if (session === undefined) {
      return {
        decision: deny(CODE.APPROVAL_UNAVAILABLE, 'read-confinement: the call has no session, so its sandbox mode cannot be resolved'),
        listing: Boolean(extraction.listing),
        cwd: '',
        mode: 'unknown',
        rule: 'no-session',
      }
    }
    const policy = options.resolvePolicy(session)
    if (policy === undefined) {
      return {
        decision: deny(CODE.APPROVAL_UNAVAILABLE, 'read-confinement: the sandbox policy service is unavailable'),
        listing: Boolean(extraction.listing),
        cwd: '',
        mode: 'unknown',
        rule: 'no-policy',
      }
    }
    const cwd = options.workingDirectory(session) ?? session.header?.cwd ?? policy.workspaceRoot
    if (!options.config.fenceModes.includes(policy.mode)) {
      return { decision: { kind: DECISION.ALLOW }, listing: Boolean(extraction.listing), cwd, mode: policy.mode, rule: 'mode-ungated' }
    }

    const entries = extraction.paths.length === 0
      ? extraction.listing ? [{ value: cwd, intent: 'read', kind: 'listing' }] : []
      : extraction.paths
    if (entries.length === 0) {
      return { decision: { kind: DECISION.ALLOW }, listing: Boolean(extraction.listing), cwd, mode: policy.mode, rule: 'no-paths' }
    }

    const sessionId = String(session.id ?? '')
    const workspaceRoot = options.paths.canonical(policy.workspaceRoot)
    warnDegenerateWorkspace(workspaceRoot, sessionId)
    const canonical = entries.map((entry) => ({ ...entry, canonicalPath: options.paths.canonical(resolve(cwd, entry.value)) }))
    const requested = {
      workspaceRoot,
      mode: policy.mode,
      config: options.config,
      tempRoots: options.tempRoots,
      paths: options.paths,
    }

    const writePaths = canonical.filter((entry) => entry.intent === 'write')
    if (writePaths.length > 0) {
      const writeDecision = decideAll({ ...requested, canonicalPaths: writePaths.map((entry) => entry.canonicalPath), intent: 'write' })
      if (writeDecision.kind === DECISION.DENY) {
        return { decision: deniedByRule(writeDecision), listing: Boolean(extraction.listing), cwd, mode: policy.mode, rule: writeDecision.rule }
      }
    }

    const readPaths = canonical.filter((entry) => entry.intent === 'read')
    if (readPaths.length === 0) {
      return { decision: { kind: DECISION.ALLOW }, listing: Boolean(extraction.listing), cwd, mode: policy.mode, rule: 'write-intent' }
    }

    const combined = decideAll({ ...requested, canonicalPaths: readPaths.map((entry) => entry.canonicalPath), intent: 'read' })

    if (combined.kind === DECISION.DENY) {
      return { decision: deniedByRule(combined), listing: Boolean(extraction.listing), cwd, mode: policy.mode, rule: combined.rule }
    }
    if (combined.kind === DECISION.ALLOW) {
      return {
        decision: { kind: DECISION.ALLOW },
        listing: Boolean(extraction.listing),
        cwd,
        mode: policy.mode,
        rule: combined.rule,
        allowedRoots: readPaths.map((entry) => entry.canonicalPath),
      }
    }
    if (options.config.sessionGrant
      && readPaths.every((entry) => entry.kind === 'file')
      && combined.paths.every((entry) => options.grants.has(sessionId, options.paths.key(entry)))) {
      return {
        decision: { kind: DECISION.ALLOW },
        listing: Boolean(extraction.listing),
        cwd,
        mode: policy.mode,
        rule: 'session-grant',
        allowedRoots: readPaths.map((entry) => entry.canonicalPath),
      }
    }
    const decision = await askApproval(exec, readPaths, combined.paths, sessionId, started)
    return {
      decision,
      listing: Boolean(extraction.listing),
      cwd,
      mode: policy.mode,
      rule: 'outside',
      allowedRoots: decision.kind === DECISION.ALLOW ? readPaths.map((entry) => entry.canonicalPath) : undefined,
    }
  }

  /**
   * A workspace that is the home directory, its parent, or a root makes the
   * fence a no-op; the boundary stays as configured, but the user is told once
   * per session instead of believing they are protected.
   *
   * @param {string} workspaceRoot - canonical workspace.
   * @param {string} sessionId - session identity.
   * @returns {void}
   */
  function warnDegenerateWorkspace(workspaceRoot, sessionId) {
    if (guardedSessions.has(sessionId)) return
    guardedSessions.add(sessionId)
    const home = options.home
    const degenerate = workspaceRoot === '/' || (home !== undefined && options.paths.isUnder(home, workspaceRoot))
    if (!degenerate) return
    options.record({
      ev: 'workspace-guard',
      lv: 'warn',
      why: 'workspace-contains-home',
      paths: [options.paths.display(workspaceRoot)],
      sid: sessionId,
    })
  }

  /**
   * Ask about every path outside the roots and remember a grant only for real
   * files. A listing root is never remembered: one approval for a directory
   * would widen the boundary to that whole tree for the session.
   *
   * @param {object} exec - pending call.
   * @param {{ canonicalPath: string, kind: string }[]} readPaths - every read path of the call.
   * @param {string[]} askedPaths - canonical paths needing consent.
   * @param {string} sessionId - session identity.
   * @param {number} started - decision start timestamp.
   * @returns {Promise<object>} allow or deny, never ask: the gate owns the prompt.
   */
  async function askApproval(exec, readPaths, askedPaths, sessionId, started) {
    const approval = options.approval()
    if (approval === undefined) {
      options.record({ ev: 'ask-unavailable', lv: 'warn', tool: exec.name, callId: exec.callId, why: 'no-approval-service' })
      return deny(CODE.APPROVAL_UNAVAILABLE, 'read-confinement: reading outside the workspace needs approval, but no approval channel is available')
    }
    const display = displayPaths(askedPaths, options.paths)
    const isListing = readPaths.some((entry) => entry.kind === 'listing')
    const displayReason = isListing
      ? {
        en: ASK_TEXT_ROOT.en(display.text),
        ru: ASK_TEXT_ROOT.ru(display.text),
        zh: ASK_TEXT_ROOT.zh(display.text),
      }
      : {
        en: ASK_TEXT.en(display.text, display.total),
        ru: ASK_TEXT.ru(display.text, display.total),
        zh: ASK_TEXT.zh(display.text, display.total),
      }
    const reason = `read-outside-workspace: ${display.total} path${display.total === 1 ? '' : 's'}`
    options.record({
      ev: 'ask',
      lv: 'info',
      tool: exec.name,
      callId: exec.callId,
      why: isListing ? 'outside-listing' : 'outside',
      paths: display.text.split(', '),
      n: display.total,
      sid: sessionId,
      ms: Date.now() - started,
    })
    let outcome
    try {
      outcome = await approval.request({
        agent: exec.agent,
        toolName: exec.name,
        callId: exec.callId,
        reason,
        displayReason,
        signal: exec.signal,
      })
    } catch (error) {
      options.record({ ev: 'ask-failed', lv: 'warn', tool: exec.name, callId: exec.callId, why: error instanceof Error ? error.message.slice(0, 80) : 'threw' })
      return deny(CODE.APPROVAL_UNAVAILABLE, 'read-confinement: the approval channel failed, so the read was refused')
    }
    if (outcome === 'allowed-once') {
      if (options.config.sessionGrant && readPaths.every((entry) => entry.kind === 'file')) {
        for (const entry of readPaths) options.grants.add(sessionId, options.paths.key(entry.canonicalPath))
      }
      options.record({ ev: 'ask-decided', lv: 'info', tool: exec.name, callId: exec.callId, act: 'allowed-once' })
      return { kind: DECISION.ALLOW }
    }
    options.record({ ev: 'ask-decided', lv: 'info', tool: exec.name, callId: exec.callId, act: String(outcome) })
    if (outcome === 'cancelled') {
      return deny(CODE.APPROVAL_CANCELLED, 'read-confinement: the read request was cancelled')
    }
    return deny(CODE.APPROVAL_REJECTED, 'read-confinement: the user refused the read')
  }

  /**
   * Record the decision and remember which roots a listing was approved for, so
   * its result can be checked against that exact scope.
   *
   * @param {object} exec - pending call.
   * @param {{ decision: object, listing: boolean, cwd: string, mode: string, rule?: string, allowedRoots?: string[] }} outcome - evaluation.
   * @param {number} started - start timestamp.
   */
  function note(exec, outcome, started) {
    if (outcome.listing && outcome.decision.kind === DECISION.ALLOW && outcome.allowedRoots !== undefined) {
      listings.set(exec, { cwd: outcome.cwd, allowedRoots: outcome.allowedRoots })
    }
    const decision = outcome.decision
    if (decision.kind === DECISION.ALLOW && !options.config.diagnostics) return
    options.record({
      ev: 'decision',
      lv: decision.kind === DECISION.DENY ? 'warn' : 'info',
      tool: exec.name,
      callId: exec.callId,
      act: decision.kind,
      why: outcome.rule ?? decision.rule,
      mode: outcome.mode,
      ms: Date.now() - started,
    })
  }

  /**
   * Block a listing result that resolves outside the scope the call was allowed
   * for: the search root passed the check, but a symlink under it did not.
   *
   * @param {object} exec - the call that ran.
   * @param {object} result - its normalized result.
   * @param {Function} next - downstream post-execute policy.
   * @returns {Promise<object>} the post-execute decision.
   */
  async function postExecute(exec, result, next) {
    const downstream = await next()
    const verdict = listings.get(exec)
    if (verdict === undefined || result.isError) return downstream
    if (downstream.kind !== 'accept') return downstream
    const listed = listPaths('value' in result ? result.value : undefined)
    if (listed === undefined) {
      options.record({ ev: 'post-skip', lv: 'warn', tool: exec.name, callId: exec.callId, why: 'unreadable-result-shape' })
      return downstream
    }
    if (listed.length > MAX_LISTED) return block(exec.name, listed.length)
    // Only a listed path that resolves into a protected root is fatal. A path
    // that merely resolves elsewhere (a workspace symlink into a package
    // store, for example) stays inside the workspace as a name; reading it
    // still needs its own approval.
    const protectedPaths = listed.filter((entry) => {
      const canonical = options.paths.canonical(resolve(verdict.cwd, entry))
      return denyRoots.some((root) => options.paths.isUnder(canonical, root))
    })
    if (protectedPaths.length === 0) return downstream
    options.record({
      ev: 'listing-blocked',
      lv: 'warn',
      tool: exec.name,
      callId: exec.callId,
      why: 'post-execute',
      n: protectedPaths.length,
    })
    return block(exec.name, protectedPaths.length)
  }

  /**
   * @param {string} tool - tool name.
   * @param {number} total - blocked path count.
   * @returns {object} a block decision with a content-free reason.
   */
  function block(tool, total) {
    return {
      kind: 'block',
      feedback: [{
        type: 'text',
        text: `read-confinement blocked the result of "${tool}": it exposes ${total} protected path${total === 1 ? '' : 's'}. Narrow the search to the workspace.`,
      }],
      info: { name: ERROR_NAME, code: CODE.LISTING_BLOCKED },
    }
  }

  return { preExecute, postExecute }
}

/**
 * @param {string} cwd - current directory.
 * @param {string} value - a model-supplied path.
 * @returns {string} an absolute path.
 */
function resolve(cwd, value) {
  return value.startsWith('/') ? value : `${cwd.replace(/\/+$/, '')}/${value}`
}

/**
 * @param {object} decision - a combined policy decision.
 * @returns {object} a denial decision.
 */
function deniedByRule(decision) {
  return deny(
    decision.code ?? CODE.READ_DENIED,
    decision.rule === 'deny-root'
      ? 'read-confinement: this path is protected and can never be read by the agent'
      : 'read-confinement: reading outside the workspace is denied by policy',
  )
}

/**
 * @param {string} code - stable error code.
 * @param {string} reason - model-facing text.
 * @returns {object} a `deny` pre-execute decision.
 */
function deny(code, reason) {
  return { kind: 'deny', reason, info: { name: ERROR_NAME, code } }
}

/**
 * @param {string[]} canonicalPaths - paths needing consent.
 * @param {import('./paths.js').PathTools} paths - path helpers.
 * @returns {{ text: string, total: number }} localized display text.
 */
function displayPaths(canonicalPaths, paths) {
  const shown = canonicalPaths.slice(0, 3).map((entry) => paths.display(entry))
  const total = canonicalPaths.length
  const suffix = total > shown.length ? ` and ${total - shown.length} more` : ''
  return { text: `${shown.join(', ')}${suffix}`, total }
}

/**
 * Read the file paths out of a listing result without guessing at arbitrary
 * strings: only the documented `paths` and `matches[].path` shapes count.
 *
 * @param {unknown} value - canonical tool value.
 * @returns {string[] | undefined} listed paths, or `undefined` for an unknown shape.
 */
function listPaths(value) {
  if (value === null || typeof value !== 'object') return undefined
  const record = /** @type {Record<string, unknown>} */ (value)
  if (Array.isArray(record.paths) && record.paths.every((entry) => typeof entry === 'string')) {
    return record.paths
  }
  if (Array.isArray(record.matches)) {
    const paths = []
    for (const match of record.matches) {
      if (match === null || typeof match !== 'object') return undefined
      const entry = /** @type {Record<string, unknown>} */ (match)
      if (typeof entry.path !== 'string') return undefined
      paths.push(entry.path)
    }
    return paths
  }
  return undefined
}
