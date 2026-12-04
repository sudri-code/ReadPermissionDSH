/**
 * Path identity for read decisions.
 *
 * `startsWith` on raw strings is not containment, and JavaScript `realpath`
 * preserves the caller's spelling on a case-insensitive volume, so `~/.SSH`
 * would slip past a `~/.ssh` deny root. Every comparison here therefore runs on
 * a canonical identity: the native real path of the nearest existing ancestor
 * with the missing suffix re-attached, unicode-normalized and case-folded on
 * the platforms whose default volume ignores case.
 *
 * @module read-confinement/paths
 */

import nodeFs from 'node:fs'
import path from 'node:path'

/**
 * @typedef {object} PathTools
 * @property {(candidate: string) => string} canonical - absolute real identity.
 * @property {(candidate: string) => string} key - comparison key for canonical paths.
 * @property {(child: string, parent: string) => boolean} isUnder - containment test.
 * @property {(candidate: string) => string} display - `~`-relative spelling for humans.
 * @property {(candidate: string) => string} expand - absolute path with `~` resolved.
 */

/**
 * Build the path helpers for one host.
 *
 * @param {object} [options] - injection points for tests.
 * @param {typeof nodeFs} [options.fs] - filesystem implementation.
 * @param {string} [options.platform] - `process.platform` value.
 * @param {string} [options.home] - home directory.
 * @returns {PathTools} path helpers.
 */
export function createPathTools(options = {}) {
  const fs = options.fs ?? nodeFs
  const platform = options.platform ?? process.platform
  const home = options.home ?? process.env.HOME ?? ''
  const caseInsensitive = platform === 'darwin' || platform === 'win32'
  const separator = path.sep

  /**
   * Canonical identity of `candidate`: the native real path when it exists,
   * otherwise the real path of its nearest existing ancestor with the missing
   * suffix re-attached. A non-ENOENT filesystem failure falls back to the same
   * walk instead of throwing inside a tool gate.
   *
   * @param {string} candidate - absolute or relative path.
   * @returns {string} canonical absolute path.
   */
  function canonical(candidate) {
    const absolute = path.resolve(candidate.normalize('NFC'))
    let current = absolute
    /** @type {string[]} */
    const missing = []
    for (;;) {
      const real = tryRealpath(current)
      if (real !== undefined) return missing.length === 0 ? real : path.join(real, ...missing)
      const parent = path.dirname(current)
      if (parent === current) return absolute
      missing.unshift(path.basename(current))
      current = parent
    }
  }

  /**
   * @param {string} candidate - path to resolve.
   * @returns {string | undefined} native real path when available.
   */
  function tryRealpath(candidate) {
    try {
      return fs.realpathSync.native(candidate)
    } catch {
      return undefined
    }
  }

  /**
   * @param {string} candidate - canonical path.
   * @returns {string} comparison key.
   */
  function key(candidate) {
    const normalized = candidate.normalize('NFC')
    return caseInsensitive ? normalized.toLowerCase() : normalized
  }

  /**
   * @param {string} child - canonical path.
   * @param {string} parent - canonical root.
   * @returns {boolean} whether `child` is `parent` or lies beneath it.
   */
  function isUnder(child, parent) {
    const childKey = key(child)
    const parentKey = key(parent)
    if (childKey === parentKey) return true
    const prefix = parentKey.endsWith(separator) ? parentKey : parentKey + separator
    return childKey.startsWith(prefix)
  }

  /**
   * @param {string} candidate - absolute path.
   * @returns {string} `~`-relative spelling when beneath home.
   */
  function display(candidate) {
    if (home === '') return candidate
    return isUnder(candidate, home) ? '~' + candidate.slice(home.length) : candidate
  }

  /**
   * @param {string} candidate - path, possibly `~`-relative.
   * @returns {string} an absolute path with `~` resolved.
   */
  function expand(candidate) {
    if (home === '') return candidate
    if (candidate === '~') return home
    return candidate.startsWith('~/') ? path.join(home, candidate.slice(2)) : candidate
  }

  return { canonical, key, isUnder, display, expand }
}
