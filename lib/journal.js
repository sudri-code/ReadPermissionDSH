/**
 * Append-only decision journal.
 *
 * The Desktop host gives a plugin no visible log channel: stdout is piped into
 * Electron and stderr only survives as a bounded crash tail. A readable,
 * content-free NDJSON journal under the profile directory is therefore the only
 * durable way to answer "what did the gate decide, and why" after the fact.
 *
 * @module read-confinement/journal
 */

import fs from 'node:fs'
import path from 'node:path'

/** Maximum journal size before it is rotated to `.1`. */
export const JOURNAL_MAX_BYTES = 1024 * 1024

/** Directory name created beneath the configured root. */
export const JOURNAL_DIRNAME = 'read-confinement'

/**
 * @typedef {object} JournalRecord
 * @property {string} ev - event name, for example `activate` or `deny`.
 * @property {string} [act] - action or decision outcome.
 * @property {string} [lv] - severity: `info`, `warn`, `error`.
 * @property {string} [tool] - tool name.
 * @property {string} [callId] - exact tool call.
 * @property {string} [why] - matched rule or short reason code.
 * @property {string[]} [paths] - at most three display paths.
 * @property {number} [n] - number of paths that did not fit.
 * @property {string} [sid] - session id.
 * @property {number} [ms] - elapsed milliseconds.
 * @property {Record<string, unknown>} [extra] - scalar facts only.
 */

/**
 * A journal that never throws into the gate: a failed write degrades the
 * journal and is reported once through the `onDegraded` callback.
 *
 * @param {object} options - journal options.
 * @param {string | undefined} options.directory - profile directory.
 * @param {string} [options.filename] - journal file name.
 * @param {(reason: string) => void} [options.onDegraded] - degradation callback.
 * @param {number} [options.maxBytes] - rotation threshold.
 * @returns {{record: (entry: JournalRecord) => void, file: string | undefined, degraded: boolean, close: () => void}} journal handle.
 */
export function createJournal(options) {
  const maxBytes = options.maxBytes ?? JOURNAL_MAX_BYTES
  const file = options.directory === undefined
    ? undefined
    : path.join(options.directory, JOURNAL_DIRNAME, options.filename ?? 'events.ndjson')
  let degraded = file === undefined
  let seq = 0
  const boot = `${Date.now().toString(36)}-${process.pid}`

  if (file !== undefined) {
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
      rotate(file, maxBytes)
    } catch (error) {
      degraded = true
      options.onDegraded?.(`journal-unusable: ${describe(error)}`)
    }
  } else {
    options.onDegraded?.('journal-unusable: profile directory unknown')
  }

  return {
    file,
    get degraded() {
      return degraded
    },
    record(entry) {
      if (file === undefined || degraded) return
      seq += 1
      const line = JSON.stringify({
        ts: new Date().toISOString(),
        v: 1,
        seq,
        boot,
        platform: process.platform,
        ...entry,
      })
      try {
        fs.appendFileSync(file, `${line}\n`, { mode: 0o600 })
        fs.chmodSync(file, 0o600)
      } catch (error) {
        degraded = true
        options.onDegraded?.(`journal-write-failed: ${describe(error)}`)
      }
    },
    close() {},
  }
}

/**
 * Keep one rotated copy and truncate a file that is still oversized.
 *
 * @param {string} file - journal path.
 * @param {number} maxBytes - rotation threshold.
 */
function rotate(file, maxBytes) {
  let size = 0
  try {
    size = fs.statSync(file).size
  } catch {
    return
  }
  if (size <= maxBytes) return
  try {
    fs.renameSync(file, `${file}.1`)
  } catch {
    fs.truncateSync(file, 0)
  }
}

/**
 * @param {unknown} error - caught value.
 * @returns {string} a short, content-free description.
 */
function describe(error) {
  return error instanceof Error ? error.message.slice(0, 120) : 'unknown error'
}
