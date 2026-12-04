import test from 'node:test'
import assert from 'node:assert/strict'

import { normalizeConfig, DEFAULT_DENY_ROOTS } from '../lib/config.js'

const HOME = '/Users/tester'

function config(raw) {
  return normalizeConfig(raw, { home: HOME, env: {}, resourcesPath: undefined })
}

test('defaults fence the two confined modes and ask outside roots', () => {
  const { config: value, errors } = config(undefined)
  assert.deepEqual(errors, [])
  assert.deepEqual(value.fenceModes, ['read-only', 'workspace-write'])
  assert.equal(value.outsideAction, 'ask')
  assert.equal(value.shellReadMode, 'deny-list')
  assert.equal(value.sessionGrant, true)
  assert.deepEqual(value.denyRoots, DEFAULT_DENY_ROOTS.map((root) => root.replace('~', HOME)))
})

test('roots expand ~ and are normalized to absolute paths', () => {
  const { config: value } = config({ readRoots: ['~/docs'], denyRoots: ['~/.ssh'] })
  assert.deepEqual(value.readRoots.filter((root) => root === '/Users/tester/docs'), ['/Users/tester/docs'])
  assert.deepEqual(value.denyRoots, ['/Users/tester/.ssh'])
})

test('the install directory is readable without being configured', () => {
  const { config: value } = normalizeConfig({}, {
    home: HOME,
    env: {},
    resourcesPath: '/Applications/DeepSeek Harness.app/Contents/Resources',
  })
  assert.ok(value.readRoots.includes('/Applications/DeepSeek Harness.app/Contents/Resources/app.asar/dsh'))
})

test('an unknown mode or action is a validation error', () => {
  const { errors } = config({ fenceModes: ['root'], outsideAction: 'maybe', shellReadMode: 'nope' })
  assert.equal(errors.length, 3)
})

test('a root-readable / is refused instead of silently disabling the boundary', () => {
  const { errors } = config({ readRoots: ['/'] })
  assert.match(errors.join(' '), /must not contain "\/"/)
})

test('an empty deny list is legal but recorded as a warning', () => {
  const { config: value, errors } = config({ denyRoots: [] })
  assert.deepEqual(errors, [])
  assert.equal(value.warnings.some((warning) => warning.includes('denyRoots is empty')), true)
})

test('a relative root is a validation error', () => {
  const { errors } = config({ readRoots: ['relative/path'] })
  assert.match(errors.join(' '), /not an absolute path/)
})
