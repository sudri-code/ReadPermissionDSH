import test from 'node:test'
import assert from 'node:assert/strict'

import { changeRoot, normalizeRootInput, renderRoots } from '../lib/roots.js'
import { createPathTools } from '../lib/paths.js'

const paths = createPathTools({ home: '/Users/tester', platform: 'darwin' })
const base = { home: '/Users/tester', expand: paths.expand, canonical: paths.canonical }

test('a user-supplied root is expanded and canonicalized', () => {
  assert.equal(normalizeRootInput('~/docs', base).root, '/Users/tester/docs')
  assert.equal(normalizeRootInput('/etc', base).root, '/private/etc')
  assert.match(normalizeRootInput('relative/x', base).error, /not an absolute path/)
  assert.match(normalizeRootInput('/', base).error, /disables the read boundary/)
  assert.match(normalizeRootInput('  ', base).error, /root is required/)
})

test('adding a root appends it and refuses duplicates', () => {
  const first = changeRoot({ raw: {}, action: 'add', list: 'readRoots', root: '/opt/shared', effective: [], paths })
  assert.deepEqual(first.config.readRoots, ['/opt/shared'])
  const duplicate = changeRoot({ raw: first.config, action: 'add', list: 'readRoots', root: '/opt/shared', effective: ['/opt/shared'], paths })
  assert.match(duplicate.error, /already in readRoots/)
})

test('removing a default root writes the remaining list explicitly', () => {
  const result = changeRoot({
    raw: {},
    action: 'remove',
    list: 'denyRoots',
    root: '/Users/tester/.ssh',
    effective: ['/Users/tester/.ssh', '/Users/tester/.dsh'],
    paths,
  })
  assert.deepEqual(result.config.denyRoots, ['/Users/tester/.dsh'])
})

test('removing the last protected root warns that secrets are no longer denied', () => {
  const result = changeRoot({ raw: {}, action: 'remove', list: 'denyRoots', root: '/Users/tester/.ssh', effective: ['/Users/tester/.ssh'], paths })
  assert.deepEqual(result.config.denyRoots, [])
  assert.match(result.warning, /no longer hard-denied/)
})

test('a read root that covers a protected root carries a warning', () => {
  const result = changeRoot({
    raw: { denyRoots: ['/Users/tester/.ssh'] },
    action: 'add',
    list: 'readRoots',
    root: '/Users/tester',
    effective: [],
    paths,
  })
  assert.deepEqual(result.config.readRoots, ['/Users/tester'])
  assert.match(result.warning, /deny rule still wins/)
})

test('removing an absent root is an error, not a silent no-op', () => {
  const result = changeRoot({ raw: {}, action: 'remove', list: 'readRoots', root: '/opt/x', effective: ['/opt/y'], paths })
  assert.match(result.error, /is not in readRoots/)
})

test('the listing marks which roots are plugin defaults', () => {
  const text = renderRoots({
    readRoots: ['/Applications/dsh', '/opt/shared'],
    denyRoots: ['/Users/tester/.ssh'],
    configuredReadRoots: ['/opt/shared'],
    configuredDenyRoots: [],
    display: paths.display,
  })
  assert.match(text, /\/Applications\/dsh \(plugin default\)/)
  assert.match(text, /~\/.ssh \(plugin default\)/)
  assert.match(text, /allow <path>/)
})
