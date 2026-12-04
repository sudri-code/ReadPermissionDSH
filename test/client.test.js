import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { DEFAULT_DENY_ROOTS } from '../lib/config.js'

const root = path.dirname(fileURLToPath(new URL('../package.json', import.meta.url)))
const client = fs.readFileSync(path.join(root, 'client.js'), 'utf8')

/**
 * The browser half cannot import the host defaults, so it carries its own copy.
 * This test is the guard that keeps the two from drifting: the page must show
 * the roots that are actually enforced.
 */
test('the page ships exactly the host default protected roots', () => {
  const block = /const DEFAULT_DENY_ROOTS = \[([\s\S]*?)\n    \]/u.exec(client)
  assert.ok(block, 'DEFAULT_DENY_ROOTS literal is missing from client.js')
  const listed = [...block[1].matchAll(/'([^']+)'/gu)].map((match) => match[1])
  assert.deepEqual(listed, [...DEFAULT_DENY_ROOTS])
})

test('the page registers the settings section for this plugin row', () => {
  assert.match(client, /name: 'settings\.section'/)
  assert.match(client, /id: ENTRY/)
  assert.match(client, /ctx\.configForms\.get\(ENTRY\)/)
})

test('the page shows defaults when the stored list is empty', () => {
  assert.match(client, /storedDeny\.length > 0 \? storedDeny : DEFAULT_DENY_ROOTS/)
})

test('the client manifest declares the web platform and a settings dependency', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
  assert.equal(manifest.dsh.client.platform, 'web')
  assert.ok(manifest.dsh.client.inject.includes('@deepseek-ai/dsh-client-ui-settings'))
  assert.equal(manifest.exports['./client'], './client.js')
})

test('the page is offered only while the host serves its namespace', () => {
  assert.match(client, /configForms\.whileServed\(\[ENTRY\]/)
})
