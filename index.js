/**
 * Read confinement for DeepSeek Harness.
 *
 * Two barriers share one policy:
 * - model-facing read tools are gated on `tools/pre-execute`, where a path
 *   outside the workspace needs an approval and a protected path is refused;
 * - confined subprocesses get a read layer appended to their Seatbelt profile,
 *   so a shell command cannot read a protected root at all.
 *
 * The effective mode comes from `ctx.sandboxPolicy`, never from tool arguments,
 * and a `danger-full-access` session is left untouched.
 *
 * @module @local/dsh-read-confinement
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'

import { normalizeConfig } from './lib/config.js'
import { createPathTools } from './lib/paths.js'
import { createJournal } from './lib/journal.js'
import { createGate } from './lib/gate.js'
import { SYSTEM_READ_ROOTS, installConfineFence, readFenceForms } from './lib/sandbox.js'
import { renderCheck, renderStatus } from './lib/status.js'
import { compatibilityProfile, probeCompatibility } from './lib/compat.js'
import { changeRoot, normalizeRootInput, renderRoots } from './lib/roots.js'
import z from './vendor/schemastery.mjs'

/**
 * Row schema. Every field is declared so the loader validates the row, and the
 * two root lists are `volatile`: the settings service updates them in place, so
 * the panel and the commands change the boundary without restarting the plugin.
 */
export const Config = z.object({
  fenceModes: z.array(z.string()).default(['read-only', 'workspace-write']),
  outsideAction: z.string().default('ask'),
  readRoots: z.array(z.string()).volatile().default([]),
  denyRoots: z.array(z.string()).volatile().default([]),
  allowTempRoots: z.boolean().default(true),
  strictUnknownTools: z.boolean().default(false),
  shellReadMode: z.string().default('deny-list'),
  shellAllowRoots: z.array(z.string()).default([]),
  sessionGrant: z.boolean().default(true),
  diagnostics: z.boolean().default(false),
  compatProbe: z.boolean().default(false),
})

export const name = 'read-confinement'

/** The row id this plugin occupies; also its settings namespace. */
const ENTRY_ID = 'read-confinement'

/** Services that must exist before the gate can decide anything. */
export const inject = ['tools', 'sandbox', 'sandboxPolicy']

/** Cordis symbol that unwraps the traceable service proxy. */
const ORIGINAL = Symbol.for('cordis.original')

/** Probe canary file used to prove the read fence both allows and denies. */
const PROBE_FILE = 'probe.txt'

/**
 * Activate the plugin for one profile.
 *
 * @param {object} ctx - plugin context.
 * @param {unknown} rawConfig - the row's `config`.
 * @returns {void}
 * @throws {Error} when the platform cannot enforce reads or the config is invalid.
 */
export function apply(ctx, rawConfig) {
  if (process.platform !== 'darwin') {
    throw new Error(
      'read-confinement: this plugin enforces reads with the macOS Seatbelt backend and refuses to activate elsewhere; '
      + 'remove it or switch the session to Full access. Activating it partially would give a false sense of protection.',
    )
  }
  const stored = storedRoots(rawConfig)
  const { config, errors } = normalizeConfig(stored.overlay)
  if (errors.length > 0) {
    throw new Error(`read-confinement: invalid configuration: ${errors.join('; ')}`)
  }

  const home = os.homedir()
  const paths = createPathTools({ home })
  const tempRoots = collectTempRoots(paths)
  const journal = createJournal({
    directory: journalDirectory(ctx),
    onDegraded: (reason) => writeStderr(`[read-confinement] ${reason}`),
  })

  const warnings = [...config.warnings, ...collectConfigWarnings(config, paths, home)]
  journal.record({
    ev: 'activate',
    lv: 'info',
    act: 'active',
    why: config.shellReadMode,
    extra: {
      mode: config.fenceModes.join(','),
      outsideAction: config.outsideAction,
      readRoots: config.readRoots.length,
      denyRoots: config.denyRoots.length,
      sessionGrant: config.sessionGrant,
      journal: journal.degraded ? 'degraded' : journal.file ?? 'none',
      cfg: configHash(config),
    },
  })
  for (const warning of warnings) journal.record({ ev: 'config-warning', lv: 'warn', why: warning })

  const state = {
    config,
    rawConfig: rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {},
    paths,
    warnings,
    home: paths.canonical(home),
    tempRoots,
    journalFile: journal.file,
    journalDegraded: journal.degraded,
    probe: probeSandbox(journal),
    provider: undefined,
    fenceInstalled: false,
    gateInstalled: false,
  }

  /**
   * Re-read the volatile lists so an edit made through Settings applies to the
   * next decision without a restart. Empty lists mean "no override".
   *
   * @returns {void}
   */
  const refreshRoots = () => {
    const live = storedRoots(rawConfig)
    config.readRoots = live.read ?? []
    config.denyRoots = live.deny ?? config.defaultDenyRoots
  }
  config.defaultDenyRoots = [...config.denyRoots]

  const seenUnknownTools = new Set()
  const gate = createGate({
    config,
    paths,
    tempRoots,
    extraTools: {},
    record: (entry) => journal.record(entry),
    approval: () => ctx.get('approval'),
    workingDirectory: (session) => {
      try {
        return ctx.get('workingDirectory')?.get(session)
      } catch {
        return undefined
      }
    },
    resolvePolicy: (session) => {
      try {
        return ctx.sandboxPolicy.resolve({ session })
      } catch {
        return undefined
      }
    },
    grants: createGrantStore(),
    home: paths.canonical(home),
    refresh: refreshRoots,
    onUnknownTool: (toolName) => {
      if (seenUnknownTools.has(toolName)) return
      seenUnknownTools.add(toolName)
      journal.record({ ev: 'coverage-gap', lv: 'warn', tool: toolName, why: 'no-path-declaration' })
    },
  })

  ctx.on('tools/pre-execute', gate.preExecute, { prepend: true })
  ctx.on('tools/post-execute', gate.postExecute, { prepend: true })
  state.gateInstalled = true
  journal.record({ ev: 'selfcheck', lv: 'info', act: 'gate-installed', why: config.outsideAction })
  registerCommand(ctx, state, journal)

  if (config.shellReadMode === 'off') {
    journal.record({ ev: 'shell', lv: 'warn', why: 'shellReadMode=off: subprocess reads are not confined' })
    return
  }

  const denyRoots = config.denyRoots.map((root) => paths.canonical(root))
  const formsFor = (policy) => {
    refreshRoots()
    if (!config.fenceModes.includes(policy.mode)) return undefined
    const workspaceRoot = paths.canonical(policy.workspaceRoot)
    const allowRoots = config.shellReadMode === 'allow-list'
      ? dedupe([
        workspaceRoot,
        ...config.readRoots.map((root) => paths.canonical(root)),
        ...tempRoots,
        ...SYSTEM_READ_ROOTS.map((root) => paths.canonical(root)),
      ])
      : []
    return readFenceForms({
      mode: config.shellReadMode,
      allowRoots,
      denyRoots,
      denyMetadata: true,
    })
  }

  if (config.compatProbe) runCompatProbe(ctx, journal, formsFor, config)

  const provider = unwrap(ctx.sandbox)
  try {
    const restore = installConfineFence({ provider, formsFor })
    ctx.effect(() => restore)
    state.fenceInstalled = true
    state.provider = provider.constructor?.name
    journal.record({
      ev: 'selfcheck',
      lv: 'info',
      act: 'fence-installed',
      why: config.shellReadMode,
      extra: { provider: provider.constructor?.name ?? 'unknown', denyRoots: denyRoots.length },
    })
  } catch (error) {
    journal.record({ ev: 'activate-failed', lv: 'error', act: 'fence', why: describe(error) })
    throw error
  }
}

/**
 * Run the terminal compatibility set under the real read fence and journal
 * every failure, including the paths Seatbelt reports as denied.
 *
 * @param {object} ctx - plugin context.
 * @param {ReturnType<typeof createJournal>} journal - decision journal.
 * @param {(policy: object) => string[] | undefined} formsFor - fence builder.
 * @param {import('./lib/config.js').ReadConfinementConfig} config - normalized config.
 * @returns {void}
 */
function runCompatProbe(ctx, journal, formsFor, config) {
  let policy
  try {
    policy = ctx.sandboxPolicy.resolve({})
  } catch (error) {
    journal.record({ ev: 'compat-summary', lv: 'warn', act: 'skipped', why: describe(error) })
    return
  }
  const forms = formsFor(policy) ?? []
  const outcome = probeCompatibility({ profile: compatibilityProfile(forms) })
  for (const result of outcome.results) {
    journal.record({
      ev: 'compat',
      lv: result.exit === 0 ? 'info' : 'warn',
      act: result.name,
      why: result.exit === 0 ? 'ok' : 'failed',
      extra: {
        exit: result.exit,
        mode: config.shellReadMode,
        denied: result.denied.slice(0, 10),
        stderr: result.stderr.slice(0, 400),
      },
    })
  }
  journal.record({
    ev: 'compat-summary',
    lv: outcome.failed.length === 0 ? 'info' : 'warn',
    act: outcome.failed.length === 0 ? 'ok' : 'failed',
    why: outcome.failed.length === 0 ? 'all-passed' : outcome.failed.join(','),
  })
}

/**
 * Prove the backend both runs a confined command and denies a read, using this
 * plugin's own journal directory as the sealed canary. A failed probe stops
 * activation instead of leaving a silently unenforced profile.
 *
 * @param {ReturnType<typeof createJournal>} journal - decision journal.
 * @returns {{ ok: boolean, at: string }} what the probe proved, or why it did not run.
 * @throws {Error} when the probe cannot prove denial.
 */
function probeSandbox(journal) {
  const skipped = (why) => {
    journal.record({ ev: 'probe', lv: 'warn', act: 'skipped', why })
    return { ok: true, at: `skipped: ${why}` }
  }
  if (process.env.DSH_READ_CONFINEMENT_PROBE === '0') return skipped('disabled-by-env')
  if (journal.file === undefined) return skipped('no-journal-directory')
  const dir = path.dirname(journal.file)
  const canary = path.join(dir, PROBE_FILE)
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    fs.writeFileSync(canary, 'read-confinement probe\n', { mode: 0o600 })
  } catch (error) {
    return skipped(describe(error))
  }
  const profile = `(version 1) (allow default) (deny file-read-data (subpath ${sbpl(dir)}))`
  const positive = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '--', '/bin/echo', 'ok'], { encoding: 'utf8' })
  const negative = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '--', '/bin/cat', canary], { encoding: 'utf8' })
  try {
    fs.unlinkSync(canary)
  } catch {
    // A leftover probe file inside the profile directory is inert.
  }
  const ok = positive.status === 0 && negative.status !== 0 && negative.stdout.trim() === ''
  journal.record({
    ev: 'probe',
    lv: ok ? 'info' : 'error',
    act: ok ? 'ok' : 'failed',
    why: ok ? 'two-way' : 'read-fence-not-enforced',
    extra: { positiveExit: positive.status, negativeExit: negative.status },
  })
  if (!ok) {
    throw new Error(
      'read-confinement: the Seatbelt read fence could not be proven on this host '
      + `(echo=${positive.status}, cat=${negative.status}); refusing to run without enforcement`,
    )
  }
  return { ok, at: new Date().toISOString() }
}

/**
 * Configuration findings that are legal but weaken the boundary. They are
 * surfaced instead of silently accepted, because a protection that is on paper
 * only is worse than none.
 *
 * @param {import('./lib/config.js').ReadConfinementConfig} config - normalized config.
 * @param {import('./lib/paths.js').PathTools} paths - path helpers.
 * @param {string} home - home directory.
 * @returns {string[]} human-readable warnings.
 */
function collectConfigWarnings(config, paths, home) {
  const warnings = []
  const homeRoot = paths.canonical(home)
  for (const root of config.readRoots) {
    const canonical = paths.canonical(root)
    if (paths.isUnder(homeRoot, canonical)) warnings.push(`read root ${paths.display(canonical)} contains the home directory`)
    if (config.denyRoots.some((denied) => paths.isUnder(paths.canonical(denied), canonical))) {
      warnings.push(`read root ${paths.display(canonical)} contains a protected root; the protected root still wins`)
    }
  }
  const profileDir = process.env.DSH_PROFILE_DIR
  if (typeof profileDir === 'string' && config.readRoots.some((root) => paths.isUnder(profileDir, paths.canonical(root)))) {
    warnings.push('a read root exposes the DSH profile directory')
  }
  return warnings
}

/**
 * Stable short fingerprint of the effective boundary, so a journal can answer
 * "did the configuration change when protection weakened".
 *
 * @param {import('./lib/config.js').ReadConfinementConfig} config - normalized config.
 * @returns {string} a 16-character hex digest.
 */
function configHash(config) {
  const material = JSON.stringify({
    fenceModes: [...config.fenceModes].sort(),
    outsideAction: config.outsideAction,
    readRoots: [...config.readRoots].sort(),
    denyRoots: [...config.denyRoots].sort(),
    shellReadMode: config.shellReadMode,
    allowTempRoots: config.allowTempRoots,
    strictUnknownTools: config.strictUnknownTools,
    sessionGrant: config.sessionGrant,
  })
  return createHash('sha256').update(material).digest('hex').slice(0, 16)
}

/**
 * The journal lives with the other logs rather than under the profile: it holds
 * only paths and decisions, the user reads it there, and the model still needs
 * an approval to open it because it is outside the workspace.
 *
 * @param {object} ctx - plugin context.
 * @returns {string | undefined} the journal root directory.
 */
function journalDirectory(ctx) {
  const override = process.env.DSH_READ_CONFINEMENT_JOURNAL_DIR
  if (typeof override === 'string' && override.startsWith('/')) return override
  const home = os.homedir()
  const logs = path.join(home, 'Library', 'Logs', 'DeepSeek Harness')
  try {
    fs.mkdirSync(logs, { recursive: true, mode: 0o700 })
    return logs
  } catch {
    return ctx.get('profileContext')?.dir
  }
}

/**
 * Read the two root lists from the row config, unwrapping volatile references
 * when the loader supplied them.
 *
 * @param {unknown} rawConfig - the row's config.
 * @returns {{ read: string[] | undefined, deny: string[] | undefined, overlay: object }} stored values and the config to normalize.
 */
function storedRoots(rawConfig) {
  const raw = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig : {}
  const { readRoots: rawRead, denyRoots: rawDeny, ...rest } = raw
  const read = unwrapList(rawRead)
  const deny = unwrapList(rawDeny)
  return {
    read,
    deny,
    overlay: {
      ...rest,
      ...read === undefined ? {} : { readRoots: read },
      ...deny === undefined ? {} : { denyRoots: deny },
    },
  }
}

/**
 * @param {unknown} value - a plain array or a volatile reference.
 * @returns {string[] | undefined} the stored list, or `undefined` when unset.
 */
function unwrapList(value) {
  const inner = value !== null && typeof value === 'object' && typeof value.get === 'function' ? value.get() : value
  if (!Array.isArray(inner) || inner.length === 0) return undefined
  return inner.filter((entry) => typeof entry === 'string')
}

/**
 * @param {object} service - possibly traceable service reference.
 * @returns {object} the raw service instance.
 */
function unwrap(service) {
  return /** @type {any} */ (service)?.[ORIGINAL] ?? service
}

/**
 * @param {import('./lib/paths.js').PathTools} paths - path helpers.
 * @returns {string[]} canonical temp roots readable without approval.
 */
function collectTempRoots(paths) {
  return dedupe(['/tmp', '/private/tmp', '/dev/null', os.tmpdir()].map((entry) => paths.canonical(entry)))
}

/**
 * @param {string[]} values - possibly duplicated entries.
 * @returns {string[]} order-preserving unique entries.
 */
function dedupe(values) {
  return [...new Set(values)]
}

/**
 * @param {unknown} value - path.
 * @returns {string} an SBPL literal.
 */
function sbpl(value) {
  return `"${String(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
}

/**
 * @param {unknown} error - caught value.
 * @returns {string} a short description.
 */
function describe(error) {
  return error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)
}

/**
 * @param {string} line - diagnostics line for the host process.
 * @returns {void}
 */
function writeStderr(line) {
  process.stderr.write(`${line}\n`)
}

/**
 * Session-scoped memory of reads the user approved once. A grant is keyed by
 * the canonical path, never by a parent directory, so one approval cannot widen
 * into a whole tree.
 *
 * @returns {{ has: (sessionId: string, key: string) => boolean, add: (sessionId: string, key: string) => void }} grant store.
 */
function createGrantStore() {
  const store = new Map()
  const MAX_PER_SESSION = 200
  return {
    has(sessionId, key) {
      return store.get(sessionId)?.has(key) ?? false
    },
    add(sessionId, key) {
      let granted = store.get(sessionId)
      if (granted === undefined) {
        granted = new Set()
        store.set(sessionId, granted)
      }
      if (granted.size >= MAX_PER_SESSION) {
        const oldest = granted.values().next().value
        if (oldest !== undefined) granted.delete(oldest)
      }
      granted.add(key)
    },
  }
}

/**
 * Register the `/read-confinement` command when the commands service is
 * mounted. This is the plugin's only visible surface: the Desktop host has no
 * settings page or badge for a host-only bundle.
 *
 * @param {object} ctx - plugin context.
 * @param {object} state - live runtime state for the renderers.
 * @param {ReturnType<typeof createJournal>} journal - decision journal.
 * @returns {void}
 */
function registerCommand(ctx, state, journal) {
  if (typeof ctx.inject !== 'function') return
  // The settings document only lists ACTIVE entries, so this check must run
  // after this fiber settles; a synchronous describe() would exclude ourselves.
  const settingsTimer = setTimeout(() => {
    const settings = typeof ctx.get === 'function' ? ctx.get('settings') : undefined
    if (typeof settings?.describe !== 'function') return
    try {
      const descriptors = settings.describe()
      const form = descriptors.find((entry) => entry.ns === ENTRY_ID)
      journal.record({
        ev: 'selfcheck',
        lv: form === undefined ? 'warn' : 'info',
        act: form === undefined ? 'settings-form-absent' : 'settings-form-exposed',
        why: form === undefined ? 'namespace-not-found' : 'volatile-roots',
        extra: form === undefined
          ? { total: descriptors.length }
          : { revision: form.revision, fields: Object.keys(form.value ?? {}) },
      })
    } catch (error) {
      journal.record({ ev: 'selfcheck', lv: 'warn', act: 'settings-form-error', why: describe(error) })
    }
  }, 1000)
  if (typeof settingsTimer?.unref === 'function') settingsTimer.unref()
  ctx.effect(() => () => clearTimeout(settingsTimer))

  ctx.inject(['commands'], (sub) => {
    if (typeof sub.commands?.register !== 'function') return
    const writable = ctx.fiber?.entry !== undefined && typeof ctx.get('configEditor')?.edit === 'function'
    journal.record({ ev: 'commands', lv: 'info', act: writable ? 'writable' : 'readonly', why: writable ? 'config-editor' : 'no-config-editor' })
    sub.commands.register({
      name: 'read-confinement',
      description: 'Show read-confinement status, journal tail, a path verdict, or manage readable and protected roots',
      input: { hint: '[status|doctor|log [n]|check <path>|list|allow <path>|deny <path>|remove <path>]', attachments: false },
      handler: (invocation) => runCommand({ ctx, state, journal, invocation }),
    })
  })
}

/**
 * @param {object} input - command inputs.
 * @param {object} input.ctx - plugin context.
 * @param {object} input.state - live runtime state.
 * @param {ReturnType<typeof createJournal>} input.journal - decision journal.
 * @param {{ rawInput: string, agent: object }} input.invocation - the command invocation.
 * @returns {{ kind: 'success' | 'error', text: string }} the command result.
 */
async function runCommand(input) {
  const [word = 'status', ...rest] = input.invocation.rawInput.trim().split(/\s+/u).filter(Boolean)
  try {
    switch (word) {
      case 'status':
        return { kind: 'success', text: renderStatus(input.state, currentVersion()) }
      case 'roots':
      case 'list':
        return { kind: 'success', text: renderRoots({
          readRoots: input.state.config.readRoots,
          denyRoots: input.state.config.denyRoots,
          configuredReadRoots: asList(input.state.rawConfig.readRoots),
          configuredDenyRoots: asList(input.state.rawConfig.denyRoots),
          display: input.state.paths.display,
        }) }
      case 'allow':
      case 'deny':
      case 'remove':
        return editRoot(input, word, rest.join(' '))
      case 'doctor': {
        const status = renderStatus(input.state, currentVersion())
        const errors = input.state.journalFile === undefined
          ? 'journal: unavailable'
          : `journal writable: ${input.state.journalDegraded ? 'no' : 'yes'}`
        return { kind: 'success', text: `${status}\n${errors}` }
      }
      case 'log':
        return { kind: 'success', text: journalTail(input.state.journalFile, Number(rest[0] ?? 20)) }
      case 'check':
        return { kind: 'success', text: renderCheck(checkInput(input.ctx, input.state, rest.join(' '))) }
      default:
        return { kind: 'error', text: 'usage: /read-confinement [status|doctor|log [n]|check <path>|list|allow <path>|deny <path>|remove <path>]' }
    }
  } catch (error) {
    return { kind: 'error', text: `read-confinement: ${describe(error)}` }
  }
}

/**
 * Persist one root-list change through the profile config editor. The row is
 * the source of truth, so a successful edit restarts the plugin and the new
 * lists apply to every session.
 *
 * @param {object} input - command inputs.
 * @param {string} word - `allow`, `deny`, or `remove`.
 * @param {string} rawPath - the path argument.
 * @returns {Promise<{ kind: 'success' | 'error', text: string }>} the command result.
 */
async function editRoot(input, word, rawPath) {
  const { ctx, state } = input
  const normalized = normalizeRootInput(rawPath, {
    home: process.env.HOME ?? '',
    expand: state.paths.expand,
    canonical: state.paths.canonical,
  })
  if (normalized.root === undefined) return { kind: 'error', text: `read-confinement: ${normalized.error}` }
  const root = normalized.root
  const lists = rootListsFor(word)
  const next = {}
  const touched = []
  let warning
  for (const list of lists) {
    const effective = list === 'denyRoots' ? state.config.denyRoots : state.config.readRoots
    const result = changeRoot({ raw: {}, action: word === 'remove' ? 'remove' : 'add', list, root, effective, paths: state.paths })
    if (result.config === undefined) continue
    next[list] = result.config[list]
    touched.push(list)
    if (result.warning !== undefined) warning = result.warning
  }
  if (touched.length === 0) return { kind: 'error', text: `read-confinement: ${state.paths.display(root)} is not managed` }

  const settings = typeof ctx.get === 'function' ? ctx.get('settings') : undefined
  try {
    if (typeof settings?.update === 'function') {
      await settings.update(ENTRY_ID, next)
    } else {
      const editor = typeof ctx.get === 'function' ? ctx.get('configEditor') : undefined
      const entry = ctx.fiber?.entry
      if (editor === undefined || entry === undefined) {
        return { kind: 'error', text: 'read-confinement: this profile cannot save configuration; edit cordis.patch.yml instead' }
      }
      await editor.edit(entry, (raw) => ({ ...(raw !== null && typeof raw === 'object' ? raw : {}), ...next }))
    }
  } catch (error) {
    return { kind: 'error', text: `read-confinement: the change was not saved: ${describe(error)}` }
  }
  const where = touched.map((list) => (list === 'denyRoots' ? 'protected' : 'readable')).join(' and ')
  return {
    kind: 'success',
    text: `read-confinement: ${word === 'remove' ? 'removed' : 'added'} ${state.paths.display(root)} (${where}).${warning === undefined ? '' : `\nwarning: ${warning}`}`,
  }
}

/**
 * @param {string} word - command word.
 * @returns {('readRoots' | 'denyRoots')[]} lists the word touches.
 */
function rootListsFor(word) {
  if (word === 'allow') return ['readRoots']
  if (word === 'deny') return ['denyRoots']
  return ['readRoots', 'denyRoots']
}

/**
 * @param {unknown} value - candidate list.
 * @returns {string[]} the list's string members.
 */
function asList(value) {
  return Array.isArray(value) ? value.filter((entry) => typeof entry === 'string') : []
}

/**
 * @param {object} ctx - plugin context.
 * @param {object} state - live runtime state.
 * @param {string} target - path to classify.
 * @returns {object} renderer inputs for the current session.
 */
function checkInput(ctx, state, target) {
  const session = ctx.get('agent')?.session
  const policy = session === undefined ? undefined : safeResolve(ctx, session)
  const cwd = session === undefined ? process.cwd() : ctx.get('workingDirectory')?.get(session) ?? session.header?.cwd ?? process.cwd()
  return {
    state,
    target,
    cwd,
    mode: policy?.mode ?? state.config.fenceModes[0] ?? 'workspace-write',
    workspaceRoot: policy?.workspaceRoot ?? cwd,
  }
}

/**
 * @param {object} ctx - plugin context.
 * @param {object} session - session to resolve.
 * @returns {{ mode: string, workspaceRoot: string } | undefined} the resolved policy.
 */
function safeResolve(ctx, session) {
  try {
    return ctx.sandboxPolicy.resolve({ session })
  } catch {
    return undefined
  }
}

/**
 * @param {string | undefined} file - journal path.
 * @param {number} count - number of trailing lines.
 * @returns {string} the last `count` journal lines.
 */
function journalTail(file, count) {
  if (file === undefined) return 'journal: unavailable'
  const limit = Number.isFinite(count) && count > 0 ? Math.min(Math.trunc(count), 200) : 20
  try {
    const lines = fs.readFileSync(file, 'utf8').trim().split('\n')
    return lines.slice(-limit).join('\n')
  } catch (error) {
    return `journal: ${describe(error)}`
  }
}

/**
 * @returns {string} the installed package version, or `unknown`.
 */
function currentVersion() {
  try {
    const manifest = JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8'))
    return typeof manifest.version === 'string' ? manifest.version : 'unknown'
  } catch {
    return 'unknown'
  }
}
