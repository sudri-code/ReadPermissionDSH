import test from 'node:test'
import assert from 'node:assert/strict'

import { decide, decideAll, DECISION, CODE } from '../lib/policy.js'
import { createPathTools } from '../lib/paths.js'

const paths = createPathTools({ home: '/Users/tester', platform: 'darwin' })
const config = {
  fenceModes: ['read-only', 'workspace-write'],
  outsideAction: 'ask',
  readRoots: ['/opt/shared'],
  denyRoots: ['/Users/tester/.ssh'],
  allowTempRoots: true,
  strictUnknownTools: false,
  shellReadMode: 'deny-list',
  sessionGrant: true,
  journal: true,
  diagnostics: false,
  warnings: [],
}
const tempRoots = ['/private/tmp', '/dev/null']

function decideOne(canonicalPath, overrides = {}) {
  return decide({
    canonicalPath,
    workspaceRoot: '/Users/tester/project',
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
    ...overrides,
  })
}

test('a protected path is denied before any allow rule applies', () => {
  const decision = decideOne('/Users/tester/.ssh/id_rsa')
  assert.equal(decision.kind, DECISION.DENY)
  assert.equal(decision.code, CODE.PROTECTED_PATH)
  assert.equal(decision.rule, 'deny-root')
})

test('a protected path stays denied even when listed as a read root', () => {
  const decision = decideOne('/Users/tester/.ssh/id_rsa', { config: { ...config, readRoots: ['/Users/tester/.ssh'] } })
  assert.equal(decision.kind, DECISION.DENY)
})

test('the workspace and configured roots are allowed without approval', () => {
  assert.equal(decideOne('/Users/tester/project/src/a.ts').rule, 'workspace')
  assert.equal(decideOne('/opt/shared/lib.js').rule, 'read-root')
  assert.equal(decideOne('/private/tmp/x.txt').rule, 'temp-root')
})

test('temp roots are denied without approval when disabled', () => {
  const decision = decideOne('/private/tmp/x.txt', { config: { ...config, allowTempRoots: false } })
  assert.equal(decision.kind, DECISION.ASK)
})

test('outside every root follows the configured outside action', () => {
  assert.equal(decideOne('/Users/tester/Documents/tax.pdf').kind, DECISION.ASK)
  assert.equal(decideOne('/Users/tester/Documents/tax.pdf', { config: { ...config, outsideAction: 'deny' } }).kind, DECISION.DENY)
})

test('a mode outside fenceModes is not gated', () => {
  const decision = decideOne('/Users/tester/.ssh/id_rsa', { mode: 'danger-full-access' })
  assert.equal(decision.kind, DECISION.ALLOW)
  assert.equal(decision.rule, 'mode-ungated')
})

test('a write intent leaves refusal to the write fence except for protected paths', () => {
  assert.equal(decideOne('/Users/tester/Documents/out.txt', { intent: 'write' }).rule, 'write-intent')
  assert.equal(decideOne('/Users/tester/.ssh/id_rsa', { intent: 'write' }).kind, DECISION.DENY)
})

test('one protected path denies a whole multi-path call', () => {
  const decision = decideAll({
    canonicalPaths: ['/Users/tester/project/a.ts', '/Users/tester/.ssh/id_rsa'],
    workspaceRoot: '/Users/tester/project',
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
  })
  assert.equal(decision.kind, DECISION.DENY)
})

test('every outside path is collected into one approval', () => {
  const decision = decideAll({
    canonicalPaths: ['/Users/tester/a.txt', '/Users/tester/b.txt'],
    workspaceRoot: '/Users/tester/project',
    mode: 'workspace-write',
    config,
    tempRoots,
    paths,
    intent: 'read',
  })
  assert.equal(decision.kind, DECISION.ASK)
  assert.deepEqual(decision.paths, ['/Users/tester/a.txt', '/Users/tester/b.txt'])
})

test('device files are not temp roots, so a file descriptor path asks first', () => {
  for (const path of ['/dev/fd/3', '/dev/stdin', '/dev/tty']) {
    assert.equal(decideOne(path).kind, DECISION.ASK)
  }
  assert.equal(decideOne('/dev/null').rule, 'temp-root')
})
