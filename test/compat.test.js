import test from 'node:test'
import assert from 'node:assert/strict'

import { compatibilityProfile, deniedPaths, probeCompatibility } from '../lib/compat.js'

test('the profile keeps the real fence and turns Seatbelt denial reporting on', () => {
  const profile = compatibilityProfile(['(deny file-read-data (subpath "/a"))'])
  assert.match(profile, /^\(version 1\) \(allow default\) \(debug deny\) \(deny file-read-data/)
})

test('denial lines yield the missing paths in both dialects', () => {
  const stderr = [
    'sandbox-exec: deny(1) file-read-data /usr/lib/libSystem.B.dylib',
    'deny file-read-data /private/var/db/dyld',
    'deny(1) file-read-metadata /Users/a/.ssh',
    'some unrelated noise',
    'deny(1) file-read-data /usr/lib/libSystem.B.dylib',
  ].join('\n')
  assert.deepEqual(deniedPaths(stderr), [
    '/usr/lib/libSystem.B.dylib',
    '/private/var/db/dyld',
    '/Users/a/.ssh',
  ])
})

test('a failing command is reported with its stderr and denials', () => {
  const run = (argv) => {
    if (argv[0] === '/usr/bin/git') return { status: 134, stderr: 'deny(1) file-read-data /private/var/db/dyld' }
    return { status: 0, stderr: '' }
  }
  const outcome = probeCompatibility({ profile: '(version 1)', run })
  assert.deepEqual(outcome.failed, ['git'])
  const git = outcome.results.find((entry) => entry.name === 'git')
  assert.equal(git.exit, 134)
  assert.deepEqual(git.denied, ['/private/var/db/dyld'])
  assert.match(git.stderr, /file-read-data/)
})

test('a missing optional tool is skipped instead of reported as broken', () => {
  const outcome = probeCompatibility({
    profile: '(version 1)',
    run: () => ({ status: 0, stderr: '' }),
    commands: [{ name: 'ghost', argv: ['/nonexistent/ghost'], candidates: ['/nonexistent/ghost'] }],
  })
  assert.deepEqual(outcome.failed, [])
  assert.equal(outcome.results[0].skipped, true)
})

test('an all-passing run reports no failures', () => {
  const outcome = probeCompatibility({
    profile: '(version 1)',
    run: () => ({ status: 0, stderr: '' }),
    commands: [{ name: 'bash', argv: ['/bin/bash'] }],
  })
  assert.deepEqual(outcome.failed, [])
  assert.equal(outcome.results.length, 1)
})
