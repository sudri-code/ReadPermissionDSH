/**
 * Compatibility probe for the strict `allow-list` shell mode.
 *
 * A read allowlist is a perimeter: it must name every path the tools on this
 * machine need, or the shell dies. Guessing that list from the manual is how
 * this mode becomes unusable. The probe runs a small command set under the
 * composed profile with Seatbelt's own denial reporting enabled, so the journal
 * names the paths that are missing instead of leaving a bare `SIGABRT`.
 *
 * @module read-confinement/compat
 */

import fs from 'node:fs'
import { spawnSync } from 'node:child_process'

/** Commands the probe treats as the baseline a terminal must survive. */
export const COMPAT_COMMANDS = Object.freeze([
  { name: 'bash', argv: ['/bin/bash', '-lc', 'echo ok'], candidates: ['/bin/bash'] },
  { name: 'ls', argv: ['/bin/ls', '/'], candidates: ['/bin/ls'] },
  { name: 'git', argv: ['/usr/bin/git', '--version'], candidates: ['/usr/bin/git', '/opt/homebrew/bin/git'] },
  { name: 'node', argv: ['/usr/local/bin/node', '--version'], candidates: ['/usr/local/bin/node', '/opt/homebrew/bin/node'] },
  { name: 'python3', argv: ['/usr/bin/python3', '-V'], candidates: ['/usr/bin/python3', '/opt/homebrew/bin/python3'] },
  { name: 'rg', argv: ['/usr/local/bin/rg', '--version'], candidates: ['/usr/local/bin/rg', '/opt/homebrew/bin/rg'] },
  { name: 'curl', argv: ['/usr/bin/curl', '--version'], candidates: ['/usr/bin/curl', '/opt/homebrew/bin/curl'] },
])

/** How much stderr survives per command; denials are short lines. */
const STDERR_LIMIT = 600

/**
 * Compose the probe profile: the real read fence plus Seatbelt's denial log.
 *
 * @param {string[]} forms - read-fence SBPL forms.
 * @returns {string} one SBPL profile string.
 */
export function compatibilityProfile(forms) {
  return ['(version 1)', '(allow default)', '(debug deny)', ...forms].join(' ')
}

/**
 * Run the command set under one profile.
 *
 * @param {object} input - probe inputs.
 * @param {string} input.profile - SBPL profile.
 * @param {(argv: string[], profile: string) => {status: number | null, stderr?: string}} [input.run] - runner override for tests.
 * @param {{name: string, argv: string[]}[]} [input.commands] - commands to try.
 * @returns {{results: {name: string, exit: number | null, denied: string[], stderr: string}[], failed: string[]}} probe outcome.
 */
export function probeCompatibility(input) {
  const run = input.run ?? runUnderProfile
  const commands = input.commands ?? COMPAT_COMMANDS
  const results = commands.map((command) => {
    const binary = resolveBinary(command)
    if (binary === undefined) {
      return { name: command.name, exit: 0, denied: [], stderr: '', skipped: true }
    }
    const outcome = run([binary, ...command.argv.slice(1)], input.profile)
    const stderr = clean(outcome.stderr)
    return {
      name: command.name,
      exit: outcome.status,
      denied: deniedPaths(stderr),
      stderr: stderr.slice(0, STDERR_LIMIT),
    }
  })
  return { results, failed: results.filter((entry) => entry.exit !== 0).map((entry) => entry.name) }
}

/**
 * Pick the first candidate this machine actually has; a missing optional tool
 * is not a compatibility failure.
 *
 * @param {{argv: string[], candidates?: string[]}} command - probe command.
 * @returns {string | undefined} the existing binary.
 */
function resolveBinary(command) {
  const candidates = command.candidates ?? [command.argv[0]]
  return candidates.find((candidate) => {
    try {
      return fs.statSync(candidate).isFile()
    } catch {
      return false
    }
  })
}

/**
 * @param {string[]} argv - command to confine.
 * @param {string} profile - SBPL profile.
 * @returns {{status: number | null, stderr?: string}} process outcome.
 */
function runUnderProfile(argv, profile) {
  const outcome = spawnSync('/usr/bin/sandbox-exec', ['-p', profile, '--', ...argv], { encoding: 'utf8', timeout: 10_000 })
  return { status: outcome.status, stderr: outcome.stderr ?? '' }
}

/**
 * Pull the paths out of Seatbelt's denial lines. Formats differ between
 * releases (`deny(1) file-read-data /x` and `deny file-read-data /x`), so the
 * parser is deliberately loose and the raw text is kept as a fallback.
 *
 * @param {string} stderr - one command's stderr.
 * @returns {string[]} unique paths mentioned in denial lines.
 */
export function deniedPaths(stderr) {
  const found = new Set()
  for (const line of stderr.split('\n')) {
    const match = /^\s*(?:sandbox-exec: )?deny(?:\(\d+\))?\s+\S+\s+(\/\S+)\s*$/u.exec(line)
    if (match !== null) found.add(match[1])
  }
  return [...found]
}

/**
 * @param {string | undefined} value - raw stderr.
 * @returns {string} stderr without control characters.
 */
function clean(value) {
  if (value === undefined) return ''
  // oxlint-disable-next-line no-control-regex -- stripping control bytes is the point
  return value.replace(/[\u0000-\u0008\u000b-\u001f\u007f]/gu, ' ').trim()
}
