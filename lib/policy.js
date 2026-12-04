/**
 * The read decision itself.
 *
 * {@link decide} is a pure function over an already canonical path, so the same
 * rule order is testable without a filesystem and the gate cannot accidentally
 * consult a different source of truth for roots or mode.
 *
 * @module read-confinement/policy
 */

/** Every decision kind the gate can produce. */
export const DECISION = Object.freeze({ ALLOW: 'allow', ASK: 'ask', DENY: 'deny' })

/** Stable structured error codes surfaced on a denial. */
export const CODE = Object.freeze({
  PROTECTED_PATH: 'RC_PROTECTED_PATH',
  READ_DENIED: 'RC_READ_DENIED',
  APPROVAL_REJECTED: 'RC_APPROVAL_REJECTED',
  APPROVAL_CANCELLED: 'RC_APPROVAL_CANCELLED',
  APPROVAL_UNAVAILABLE: 'RC_APPROVAL_UNAVAILABLE',
  LISTING_BLOCKED: 'RC_LISTING_BLOCKED',
  UNKNOWN_TOOL: 'RC_UNKNOWN_TOOL',
  EXTENSION_MISUSE: 'RC_EXTENSION_MISUSE',
})

/**
 * @typedef {object} Decision
 * @property {'allow' | 'ask' | 'deny'} kind - what the gate should do.
 * @property {string} rule - the matched rule, for the journal.
 * @property {string} [root] - the matched root, for the journal.
 * @property {string} [code] - structured error code on a denial.
 * @property {'read' | 'write'} [intent] - why the path is touched.
 */

/**
 * Decide one canonical path.
 *
 * Priority: deny roots, then the session workspace, then configured read
 * roots, then temp roots, then the configured outside action. A `write`-intent
 * path outside every root is allowed here because the write fence owns that
 * decision; only a protected path stops it.
 *
 * @param {object} input - decision inputs.
 * @param {string} input.canonicalPath - canonical path under test.
 * @param {string} input.workspaceRoot - canonical session workspace.
 * @param {string} input.mode - effective sandbox mode.
 * @param {import('./config.js').ReadConfinementConfig} input.config - normalized config.
 * @param {string[]} input.tempRoots - canonical temp roots.
 * @param {import('./paths.js').PathTools} input.paths - path helpers.
 * @param {'read' | 'write'} input.intent - why the path is touched.
 * @returns {Decision} the decision.
 */
export function decide(input) {
  const { config, paths, intent, canonicalPath } = input
  if (!config.fenceModes.includes(input.mode)) return { kind: DECISION.ALLOW, rule: 'mode-ungated', intent }

  const denied = firstRoot(canonicalPath, config.denyRoots, paths)
  if (denied !== undefined) {
    return { kind: DECISION.DENY, rule: 'deny-root', root: denied, code: CODE.PROTECTED_PATH, intent }
  }
  if (intent === 'write') return { kind: DECISION.ALLOW, rule: 'write-intent', intent }

  if (paths.isUnder(canonicalPath, input.workspaceRoot)) {
    return { kind: DECISION.ALLOW, rule: 'workspace', intent }
  }
  const readRoot = firstRoot(canonicalPath, config.readRoots, paths)
  if (readRoot !== undefined) return { kind: DECISION.ALLOW, rule: 'read-root', root: readRoot, intent }

  if (config.allowTempRoots) {
    const tempRoot = firstRoot(canonicalPath, input.tempRoots, paths)
    if (tempRoot !== undefined) return { kind: DECISION.ALLOW, rule: 'temp-root', root: tempRoot, intent }
  }

  return {
    kind: config.outsideAction === 'deny' ? DECISION.DENY : DECISION.ASK,
    rule: 'outside',
    code: CODE.READ_DENIED,
    intent,
  }
}

/**
 * Decide a set of paths together: one protected path denies the whole call, and
 * any path needing consent turns the call into a single approval.
 *
 * @param {object} input - decision inputs shared by every path.
 * @param {string[]} input.canonicalPaths - canonical paths under test.
 * @param {import('./paths.js').PathTools} input.paths - path helpers.
 * @returns {Decision & { paths: string[] }} the combined decision.
 */
export function decideAll(input) {
  const decisions = input.canonicalPaths.map((canonicalPath) => ({
    canonicalPath,
    decision: decide({ ...input, canonicalPath }),
  }))
  const denied = decisions.find((entry) => entry.decision.kind === DECISION.DENY)
  if (denied !== undefined) return { ...denied.decision, paths: [denied.canonicalPath] }
  const asked = decisions.filter((entry) => entry.decision.kind === DECISION.ASK)
  if (asked.length > 0) {
    return { ...asked[0].decision, paths: asked.map((entry) => entry.canonicalPath) }
  }
  return { ...decisions[0].decision, paths: [] }
}

/**
 * @param {string} candidate - canonical path.
 * @param {string[]} roots - canonical roots.
 * @param {import('./paths.js').PathTools} paths - path helpers.
 * @returns {string | undefined} the first matching root.
 */
function firstRoot(candidate, roots, paths) {
  return roots.find((root) => paths.isUnder(candidate, root))
}
