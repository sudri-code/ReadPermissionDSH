import test from 'node:test'
import assert from 'node:assert/strict'

import { readFenceForms, withReadFence, assertSeatbeltShape } from '../lib/sandbox.js'

const ROOT_ARGV = [
  '/usr/bin/sandbox-exec',
  '-p',
  '(version 1) (allow default) (deny file-write*)',
  '--',
  '/bin/bash',
  '-lc',
  'ls',
]

test('deny-list keeps reads open except the deny roots', () => {
  const forms = readFenceForms({ mode: 'deny-list', allowRoots: [], denyRoots: ['/Users/a/.ssh'], denyMetadata: true })
  assert.equal(forms[0], '(deny file-read-data (subpath "/Users/a/.ssh"))')
  assert.equal(forms[1], '(deny file-read-metadata (subpath "/Users/a/.ssh"))')
  assert.equal(forms.some((form) => form.includes('(allow file-read-data')), false)
})

test('allow-list denies everything first, re-allows roots, then denies secrets last', () => {
  const forms = readFenceForms({
    mode: 'allow-list',
    allowRoots: ['/Users/a/project', '/usr'],
    denyRoots: ['/Users/a/.ssh'],
    denyMetadata: false,
  })
  assert.equal(forms[0], '(deny file-read-data)')
  assert.match(forms[1], /^\(allow file-read-data \(subpath "\/Users\/a\/project"\) \(subpath "\/usr"\)\)$/)
  assert.equal(forms[2], '(deny file-read-data (subpath "/Users/a/.ssh"))')
  assert.equal(forms.length, 3)
})

test('quotes in a path cannot break out of the SBPL literal', () => {
  const [form] = readFenceForms({ mode: 'deny-list', allowRoots: [], denyRoots: ['/tmp/a"b'], denyMetadata: false })
  assert.equal(form, '(deny file-read-data (subpath "/tmp/a\\"b"))')
})

test('the read layer is appended to the existing profile argument', () => {
  const argv = withReadFence([...ROOT_ARGV], ['(deny file-read-data)'])
  assert.deepEqual(argv.slice(0, 2), ['/usr/bin/sandbox-exec', '-p'])
  assert.equal(argv[2], '(version 1) (allow default) (deny file-write*) (deny file-read-data)')
  assert.deepEqual(argv.slice(3), ROOT_ARGV.slice(3))
})

test('a non-Seatbelt argv fails closed instead of running unfenced', () => {
  assert.throws(
    () => assertSeatbeltShape(['bwrap', '--bind', '/', '/', '--', 'bash']),
    (error) => error.code === 'SANDBOX_UNAVAILABLE',
  )
  assert.throws(
    () => assertSeatbeltShape(['/usr/bin/sandbox-exec', '-p', '(version 1)', 'bash']),
    (error) => error.code === 'SANDBOX_UNAVAILABLE',
  )
})
