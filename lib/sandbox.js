/**
 * Seatbelt read fence for subprocesses.
 *
 * The base provider builds a write-only profile and hands back
 * `[sandbox-exec, '-p', profile, '--', ...argv]`. This module decorates that
 * window instead of reimplementing it, so the write grants stay exactly the
 * base provider's and only a read layer is appended. SBPL evaluates rules
 * last-match-wins — the base profile itself relies on that, since its
 * `(allow default)` precedes `(deny file-write*)` — so appending is safe and
 * the deny roots go last.
 *
 * @module read-confinement/sandbox
 */

import path from 'node:path'

/** Program name of the Seatbelt runner; the provider may report it bare or absolute. */
export const SANDBOX_EXEC = 'sandbox-exec'

/** System areas a confined subprocess needs to start and run ordinary tools. */
export const SYSTEM_READ_ROOTS = Object.freeze([
  '/usr',
  '/bin',
  '/sbin',
  '/System',
  '/Library',
  '/private/etc',
  '/private/var/db',
  '/private/var/folders',
  '/private/preboot',
  '/private/tmp',
  '/tmp',
  '/dev',
  '/opt/homebrew',
  '/usr/local',
])

/**
 * Quote one path as an SBPL string literal.
 *
 * @param {string} value - absolute path.
 * @returns {string} quoted literal.
 */
export function sbplString(value) {
  return `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
}

/**
 * Build the SBPL rules that add a read layer to an existing profile.
 *
 * `deny-list` keeps every read permitted except the deny roots, which is the
 * compatibility-safe default: `git`, `node`, `curl` and `dyld` keep working.
 * `allow-list` denies file content everywhere and re-allows the workspace,
 * configured roots, temp areas and the system roots.
 *
 * @param {object} input - fence inputs.
 * @param {'deny-list' | 'allow-list'} input.mode - shell strategy.
 * @param {string[]} input.allowRoots - canonical roots readable by subprocesses.
 * @param {string[]} input.denyRoots - canonical roots always denied.
 * @param {boolean} input.denyMetadata - also deny metadata for deny roots.
 * @returns {string[]} SBPL forms to append, in evaluation order.
 */
export function readFenceForms(input) {
  const forms = []
  if (input.mode === 'allow-list') {
    forms.push('(deny file-read-data)')
    const allow = input.allowRoots
    if (allow.length > 0) {
      forms.push(`(allow file-read-data ${allow.map((root) => `(subpath ${sbplString(root)})`).join(' ')})`)
    }
  }
  if (input.denyRoots.length > 0) {
    const literals = input.denyRoots.map((root) => `(subpath ${sbplString(root)})`).join(' ')
    forms.push(`(deny file-read-data ${literals})`)
    if (input.denyMetadata) forms.push(`(deny file-read-metadata ${literals})`)
  }
  return forms
}

/**
 * Insert the read layer into a Seatbelt runner argv.
 *
 * @param {string[]} argv - the base provider's wrapped argv.
 * @param {string[]} forms - SBPL forms to append.
 * @returns {string[]} argv whose profile now carries the read layer.
 * @throws {Error} `SANDBOX_UNAVAILABLE` when the argv is not the expected Seatbelt shape.
 */
export function withReadFence(argv, forms) {
  assertSeatbeltShape(argv)
  if (forms.length === 0) return argv
  const profile = argv[2]
  const next = [...argv]
  next[2] = `${profile} ${forms.join(' ')}`
  return next
}

/**
 * @param {string[]} argv - wrapped argv.
 * @returns {void}
 * @throws {Error} when the argv is not `sandbox-exec -p <profile> -- ...`.
 */
export function assertSeatbeltShape(argv) {
  const program = Array.isArray(argv) && typeof argv[0] === 'string' ? path.basename(argv[0]) : ''
  const ok = Array.isArray(argv)
    && argv.length >= 4
    && program === SANDBOX_EXEC
    && argv[1] === '-p'
    && typeof argv[2] === 'string'
    && argv[3] === '--'
  if (!ok) {
    const got = Array.isArray(argv) ? argv.slice(0, 4).map((part) => JSON.stringify(part)).join(' ') : 'no argv'
    const error = new Error(
      `read-confinement: the sandbox provider did not return a Seatbelt profile argument (got ${got}); `
      + 'refusing to run the command without a read fence',
    )
    error.code = 'SANDBOX_UNAVAILABLE'
    error.name = 'SandboxUnavailableError'
    throw error
  }
}

/**
 * Wrap a provider's `confine` so every confined run also carries the read fence.
 *
 * @param {object} input - decoration inputs.
 * @param {object} input.provider - raw provider instance.
 * @param {(policy: object) => string[] | undefined} input.formsFor - rules for one policy, or `undefined` to skip.
 * @returns {() => void} disposer restoring the original method.
 */
export function installConfineFence(input) {
  const { provider } = input
  const original = provider.confine
  if (typeof original !== 'function') {
    throw new Error('read-confinement: the sandbox provider exposes no confine() method')
  }
  const bound = original.bind(provider)
  /** @type {typeof original} */
  const patched = async function confineWithReadFence(argv, policy, signal) {
    const confined = await bound(argv, policy, signal)
    const forms = input.formsFor(policy)
    if (forms === undefined || forms.length === 0) return confined
    return { ...confined, argv: withReadFence(confined.argv, forms) }
  }
  provider.confine = patched
  return () => {
    if (provider.confine === patched) provider.confine = original
  }
}
