/**
 * Root-list management for the `/read-confinement` command.
 *
 * The lists live in the row's configuration, so a change goes through the
 * profile config editor rather than a private file. Everything here is pure:
 * it takes the row's raw config and returns the next one, so the command layer
 * stays thin and the rules are testable without a profile.
 *
 * @module read-confinement/roots
 */

import path from 'node:path'

/** Every list the command can manage. */
export const ROOT_LISTS = Object.freeze(['readRoots', 'denyRoots'])

/**
 * Normalize one user-supplied root for storage.
 *
 * @param {string} value - `~`-relative or absolute path.
 * @param {object} options - normalization inputs.
 * @param {string} options.home - home directory.
 * @param {(candidate: string) => string} options.expand - `~` expansion.
 * @param {(candidate: string) => string} options.canonical - canonical identity.
 * @returns {{ root?: string, error?: string }} the stored root, or why it was refused.
 */
export function normalizeRootInput(value, options) {
  const trimmed = value.trim()
  if (trimmed === '') return { error: 'a root is required' }
  const expanded = options.expand(trimmed)
  if (!path.isAbsolute(expanded)) return { error: `not an absolute path: ${trimmed}` }
  const canonical = options.canonical(expanded)
  if (canonical === '/') return { error: 'refusing to manage "/": it disables the read boundary' }
  return { root: canonical }
}

/**
 * Add or remove one root and return the row's next raw config.
 *
 * A removal always writes the complete effective list first, because the
 * row's raw config may omit a list that came from the plugin's defaults.
 *
 * @param {object} input - edit inputs.
 * @param {Record<string, unknown>} input.raw - the row's current raw config.
 * @param {'add' | 'remove'} input.action - what to do.
 * @param {'readRoots' | 'denyRoots'} input.list - which list to touch.
 * @param {string} input.root - canonical root.
 * @param {string[]} input.effective - the list currently in force.
 * @param {import('./paths.js').PathTools} input.paths - path helpers.
 * @returns {{ config?: Record<string, unknown>, error?: string, warning?: string }} the next config or a refusal.
 */
export function changeRoot(input) {
  const { action, list, root, effective, paths } = input
  const current = [...effective]
  if (action === 'add') {
    if (current.some((entry) => paths.key(entry) === paths.key(root))) {
      return { error: `${paths.display(root)} is already in ${list}` }
    }
    const next = [...current, root]
    return finish(input.raw, list, next, overlapWarning(input.raw, next, list, paths))
  }
  const next = current.filter((entry) => paths.key(entry) !== paths.key(root))
  if (next.length === current.length) return { error: `${paths.display(root)} is not in ${list}` }
  if (list === 'denyRoots' && next.length === 0) {
    return { config: finish(input.raw, list, next).config, warning: 'denyRoots is now empty: file secrets are no longer hard-denied' }
  }
  return finish(input.raw, list, next)
}

/**
 * @param {Record<string, unknown>} raw - current raw config.
 * @param {'readRoots' | 'denyRoots'} list - list to replace.
 * @param {string[]} values - new list.
 * @param {string | undefined} [warning] - warning to surface.
 * @returns {{ config: Record<string, unknown>, warning?: string }} the next raw config.
 */
function finish(raw, list, values, warning) {
  const next = { ...raw, [list]: values }
  return warning === undefined ? { config: next } : { config: next, warning }
}

/**
 * Warn when a readable root now covers a protected one; the deny rule still
 * wins, but the configuration says two contradictory things.
 *
 * @param {Record<string, unknown>} raw - raw config.
 * @param {string[]} nextReadRoots - proposed read roots.
 * @param {'readRoots' | 'denyRoots'} list - the edited list.
 * @param {import('./paths.js').PathTools} paths - path helpers.
 * @returns {string | undefined} a warning, when the lists overlap.
 */
function overlapWarning(raw, nextReadRoots, list, paths) {
  if (list !== 'readRoots') return undefined
  const denied = Array.isArray(raw.denyRoots) ? raw.denyRoots.filter((entry) => typeof entry === 'string') : []
  const covered = denied.find((root) => nextReadRoots.some((readRoot) => paths.isUnder(paths.canonical(root), paths.canonical(readRoot))))
  return covered === undefined
    ? undefined
    : `a protected root (${paths.display(covered)}) is inside the new read root; the deny rule still wins`
}

/**
 * Render the two lists with their origin, for the command output.
 *
 * @param {object} input - render inputs.
 * @param {string[]} input.readRoots - effective readable roots.
 * @param {string[]} input.denyRoots - effective protected roots.
 * @param {string[]} input.configuredReadRoots - roots the user set explicitly.
 * @param {string[]} input.configuredDenyRoots - protected roots the user set explicitly.
 * @param {(candidate: string) => string} input.display - `~`-relative spelling.
 * @returns {string} a two-section listing.
 */
export function renderRoots(input) {
  const readLines = input.readRoots.map((root) => `  ${input.display(root)}${input.configuredReadRoots.includes(root) ? '' : ' (plugin default)'}`)
  const denyLines = input.denyRoots.map((root) => `  ${input.display(root)}${input.configuredDenyRoots.includes(root) ? '' : ' (plugin default)'}`)
  return [
    'readable roots:',
    ...(readLines.length === 0 ? ['  (none beyond the workspace and temp)'] : readLines),
    'protected roots:',
    ...(denyLines.length === 0 ? ['  (none — every outside path only asks)'] : denyLines),
    '',
    'manage: /read-confinement allow <path> | deny <path> | remove <path>',
  ].join('\n')
}
