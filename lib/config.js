/**
 * Configuration parsing for the read-confinement plugin.
 *
 * The row's `config` is untrusted input, so it is parsed exactly once here and
 * everything downstream works with the normalized shape produced by
 * {@link normalizeConfig}. Risky-but-legal values produce recorded warnings
 * instead of being silently accepted.
 *
 * @module read-confinement/config
 */

import os from 'node:os'
import path from 'node:path'

/** Root names that hold durable secrets on a developer's macOS account. */
export const DEFAULT_DENY_ROOTS = Object.freeze([
  '~/.ssh',
  '~/.dsh',
  '~/.aws',
  '~/.azure',
  '~/.config/gcloud',
  '~/.kube',
  '~/.gnupg',
  '~/.docker',
  '~/.netrc',
  '~/.npmrc',
  '~/.pypirc',
  '~/.git-credentials',
  '~/.config/gh',
  '~/.password-store',
  '~/.config/op',
  '~/Library/Keychains',
  '~/.local/share/keyrings',
  '~/Library/Messages',
])

/** Modes in which the read gate is on by default. */
export const DEFAULT_FENCE_MODES = Object.freeze(['read-only', 'workspace-write'])

export const OUTSIDE_ACTIONS = Object.freeze(['ask', 'deny'])
export const SHELL_READ_MODES = Object.freeze(['deny-list', 'allow-list', 'off'])
export const SANDBOX_MODES = Object.freeze(['read-only', 'workspace-write', 'danger-full-access'])

/**
 * Expand `~`, make a path absolute, and normalize its unicode form. Returns
 * `undefined` for a value that is not a non-empty string.
 *
 * @param {unknown} value - candidate root.
 * @param {string} home - home directory used for `~` expansion.
 * @returns {string | undefined} normalized absolute path.
 */
export function normalizeRoot(value, home) {
  if (typeof value !== 'string' || value.trim() === '') return undefined
  const trimmed = value.trim()
  const expanded = trimmed === '~' ? home : trimmed.startsWith('~/') ? path.join(home, trimmed.slice(2)) : trimmed
  if (!path.isAbsolute(expanded)) return undefined
  return path.resolve(expanded.normalize('NFC'))
}

/**
 * The dsh installation directory, which ships the `dsh-doc` skill sources and
 * contains no user secrets. Absent when the host does not expose it.
 *
 * @param {NodeJS.ProcessEnv} env - process environment.
 * @param {string | undefined} resourcesPath - Electron resources directory.
 * @returns {string | undefined} absolute install directory.
 */
export function defaultInstallRoot(env, resourcesPath) {
  const explicit = normalizeRoot(env.DSH_INSTALL_ROOT, os.homedir())
  if (explicit !== undefined) return explicit
  if (typeof resourcesPath !== 'string' || resourcesPath === '') return undefined
  return path.join(resourcesPath, 'app.asar', 'dsh')
}

/**
 * @typedef {object} ReadConfinementConfig
 * @property {string[]} fenceModes - sandbox modes in which reads are gated.
 * @property {'ask' | 'deny'} outsideAction - decision for a path outside every root.
 * @property {string[]} readRoots - always-readable roots outside the workspace.
 * @property {string[]} denyRoots - hard-denied roots, evaluated before every allow.
 * @property {boolean} allowTempRoots - permit temp roots without approval.
 * @property {boolean} strictUnknownTools - deny tools without a path extractor.
 * @property {string} shellReadMode - shell confinement strategy.
 * @property {boolean} sessionGrant - remember one approved read per session.
 * @property {boolean} journal - write the append-only decision journal.
 * @property {boolean} diagnostics - log per-call allow decisions too.
 * @property {boolean} compatProbe - run the shell compatibility probe at activation.
 * @property {string[]} warnings - non-fatal configuration findings.
 */

/**
 * Validate and normalize the plugin configuration.
 *
 * @param {unknown} raw - the row's `config` value.
 * @param {object} [options] - environment overrides for tests.
 * @param {string} [options.home] - home directory.
 * @param {NodeJS.ProcessEnv} [options.env] - process environment.
 * @param {string | undefined} [options.resourcesPath] - Electron resources dir.
 * @returns {{ config: ReadConfinementConfig, errors: string[] }}
 */
export function normalizeConfig(raw, options = {}) {
  const home = options.home ?? os.homedir()
  const env = options.env ?? process.env
  const resourcesPath = options.resourcesPath ?? /** @type {string | undefined} */ (process.resourcesPath)
  const errors = []
  const warnings = []
  const input = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}

  const fenceModes = modeList(input.fenceModes, DEFAULT_FENCE_MODES, 'fenceModes', errors)
  const outsideAction = enumValue(input.outsideAction, OUTSIDE_ACTIONS, 'ask', 'outsideAction', errors)
  const shellReadMode = enumValue(input.shellReadMode, SHELL_READ_MODES, 'deny-list', 'shellReadMode', errors)

  const readRoots = rootList(input.readRoots, 'readRoots', home, errors)
  const installRoot = defaultInstallRoot(env, resourcesPath)
  if (installRoot !== undefined && !readRoots.includes(installRoot)) readRoots.push(installRoot)

  const denyRoots = input.denyRoots === undefined
    ? DEFAULT_DENY_ROOTS.map((root) => normalizeRoot(root, home)).filter(isString)
    : rootList(input.denyRoots, 'denyRoots', home, errors)

  const config = {
    fenceModes,
    outsideAction,
    readRoots: dedupe(readRoots),
    denyRoots: dedupe(denyRoots),
    allowTempRoots: boolValue(input.allowTempRoots, true),
    strictUnknownTools: boolValue(input.strictUnknownTools, false),
    shellReadMode,
    sessionGrant: boolValue(input.sessionGrant, true),
    journal: boolValue(input.journal, true),
    diagnostics: boolValue(input.diagnostics, false),
    compatProbe: boolValue(input.compatProbe, false),
    warnings,
  }

  if (config.denyRoots.length === 0) warnings.push('denyRoots is empty: file secrets are not hard-denied')
  if (config.fenceModes.length === 0) warnings.push('fenceModes is empty: the read gate never engages')
  if (readRoots.includes('/')) errors.push('readRoots must not contain "/": that disables the read boundary')

  return { config, errors }
}

/**
 * @param {unknown} value - candidate list.
 * @param {string[]} fallback - value used when the field is absent.
 * @param {string} field - field name for the error text.
 * @param {string[]} errors - collected validation errors.
 * @returns {string[]} validated modes.
 */
function modeList(value, fallback, field, errors) {
  if (value === undefined) return [...fallback]
  if (!Array.isArray(value)) {
    errors.push(`${field} must be an array of sandbox modes`)
    return [...fallback]
  }
  const valid = value.filter((entry) => SANDBOX_MODES.includes(entry))
  if (valid.length !== value.length) errors.push(`${field} contains an unknown sandbox mode`)
  return valid
}

/**
 * @param {unknown} value - candidate.
 * @param {readonly string[]} allowed - vocabulary.
 * @param {string} fallback - value used when the field is absent or invalid.
 * @param {string} field - field name for the error text.
 * @param {string[]} errors - collected validation errors.
 * @returns {string} the accepted value.
 */
function enumValue(value, allowed, fallback, field, errors) {
  if (value === undefined) return fallback
  if (typeof value !== 'string' || !allowed.includes(value)) {
    errors.push(`${field} must be one of: ${allowed.join(', ')}`)
    return fallback
  }
  return value
}

/**
 * @param {unknown} value - candidate root list.
 * @param {string} field - field name for the error text.
 * @param {string} home - home directory.
 * @param {string[]} errors - collected validation errors.
 * @returns {string[]} normalized absolute roots.
 */
function rootList(value, field, home, errors) {
  if (value === undefined) return []
  if (!Array.isArray(value)) {
    errors.push(`${field} must be an array of absolute paths`)
    return []
  }
  const roots = []
  for (const entry of value) {
    const root = normalizeRoot(entry, home)
    if (root === undefined) errors.push(`${field} entry is not an absolute path: ${String(entry)}`)
    else roots.push(root)
  }
  return roots
}

/**
 * @param {unknown} value - candidate value.
 * @param {boolean} fallback - value used when the field is absent.
 * @returns {boolean} the accepted boolean.
 */
function boolValue(value, fallback) {
  return typeof value === 'boolean' ? value : fallback
}

/**
 * @param {unknown} value - candidate.
 * @returns {value is string} whether the value is a string.
 */
function isString(value) {
  return typeof value === 'string'
}

/**
 * @param {string[]} values - possibly duplicated entries.
 * @returns {string[]} order-preserving unique entries.
 */
function dedupe(values) {
  return [...new Set(values)]
}
