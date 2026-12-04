/**
 * Human-facing status rendering for the `/read-confinement` command.
 *
 * The Desktop host gives the plugin no badge and no settings page, so a slash
 * command is the only place a user can see whether the barrier is actually
 * active or silently degraded. Rendering is pure so it can be tested without a
 * live Harness.
 *
 * @module read-confinement/status
 */

import { CODE, DECISION, decideAll } from './policy.js'

/**
 * @typedef {object} RuntimeState
 * @property {import('./config.js').ReadConfinementConfig} config - normalized config.
 * @property {import('./paths.js').PathTools} paths - path helpers.
 * @property {string[]} tempRoots - canonical temp roots.
 * @property {string | undefined} journalFile - journal path when writable.
 * @property {boolean} journalDegraded - whether journal writes failed.
 * @property {{ ok: boolean, at: string | undefined } | undefined} probe - probe outcome.
 * @property {string | undefined} provider - decorated provider class name.
 * @property {boolean} fenceInstalled - whether the provider decoration is live.
 * @property {boolean} gateInstalled - whether the tool gate is live.
 * @property {string[]} [warnings] - configuration findings surfaced at activation.
 */

/**
 * Render the activation summary.
 *
 * @param {RuntimeState} state - live plugin state.
 * @param {string} version - plugin version.
 * @returns {string} a short status block.
 */
export function renderStatus(state, version) {
  const lines = [
    `read-confinement ${version} — ${statusLabel(state)}`,
    `platform: darwin · modes: ${state.config.fenceModes.join(', ')} · outside: ${state.config.outsideAction}`,
    `roots: ${state.config.readRoots.length} readable, ${state.config.denyRoots.length} protected`,
  ]
  if (state.config.shellReadMode === 'off') {
    lines.push('shell: off — subprocess reads are not confined')
  } else {
    lines.push(`shell: ${state.config.shellReadMode} via ${state.provider ?? 'unknown provider'}${state.fenceInstalled ? '' : ' (decoration not installed)'}`)
  }
  lines.push(`tool gate: ${state.gateInstalled ? 'installed' : 'missing'}`)
  lines.push(`probe: ${probeLabel(state)}`)
  lines.push(`journal: ${state.journalFile ?? 'unavailable'}${state.journalDegraded ? ' (degraded)' : ''}`)
  const warnings = state.warnings ?? state.config.warnings
  if (warnings.length > 0) lines.push(`warnings: ${warnings.join('; ')}`)
  return lines.join('\n')
}

/**
 * @param {RuntimeState} state - live plugin state.
 * @returns {string} `ACTIVE`, `DEGRADED`, or `OFF`.
 */
function statusLabel(state) {
  if (!state.gateInstalled || !state.probe?.ok) return 'DEGRADED'
  if (state.config.shellReadMode !== 'off' && !state.fenceInstalled) return 'DEGRADED'
  if (state.journalDegraded) return 'DEGRADED'
  return 'ACTIVE'
}

/**
 * @param {RuntimeState} state - live plugin state.
 * @returns {string} probe description.
 */
function probeLabel(state) {
  if (state.probe === undefined) return 'not run'
  if (!state.probe.ok) return 'FAILED — the read fence could not be proven'
  return `ok (two-way at ${state.probe.at ?? 'startup'})`
}

/**
 * Answer "would this path be allowed?" for the given session policy.
 *
 * @param {object} input - check inputs.
 * @param {RuntimeState} input.state - live plugin state.
 * @param {string} input.target - `~`-relative or absolute path.
 * @param {string} input.cwd - current working directory.
 * @param {string} input.mode - effective sandbox mode.
 * @param {string} input.workspaceRoot - session workspace root.
 * @returns {string} the verdict with its rule.
 */
export function renderCheck(input) {
  const { state } = input
  if (input.target.trim() === '') return 'usage: /read-confinement check <path>'
  const canonical = state.paths.canonical(resolve(input.cwd, state.paths.expand(input.target.trim())))
  const decision = decideAll({
    canonicalPaths: [canonical],
    workspaceRoot: state.paths.canonical(input.workspaceRoot),
    mode: input.mode,
    config: state.config,
    tempRoots: state.tempRoots,
    paths: state.paths,
    intent: 'read',
  })
  const verdict = decision.kind === DECISION.ALLOW
    ? 'ALLOW'
    : decision.kind === DECISION.ASK
      ? 'ASK (approval prompt)'
      : `DENY (${decision.code ?? CODE.READ_DENIED})`
  return `${state.paths.display(canonical)}\n  ${verdict} — rule: ${decision.rule}${decision.root === undefined ? '' : ` ${state.paths.display(decision.root)}`}\n  mode: ${input.mode} · workspace: ${state.paths.display(state.paths.canonical(input.workspaceRoot))}`
}

/**
 * @param {string} cwd - current directory.
 * @param {string} value - path from the command.
 * @returns {string} an absolute path.
 */
function resolve(cwd, value) {
  return value.startsWith('/') ? value : `${cwd.replace(/\/+$/, '')}/${value}`
}
