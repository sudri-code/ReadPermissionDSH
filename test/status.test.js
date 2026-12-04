import test from 'node:test'
import assert from 'node:assert/strict'

import { createPathTools } from '../lib/paths.js'
import { renderStatus, renderCheck } from '../lib/status.js'

const paths = createPathTools({ home: '/Users/tester', platform: 'darwin' })

function state(overrides = {}) {
  const { config: configOverride, ...rest } = overrides
  return {
    config: {
      fenceModes: ['read-only', 'workspace-write'],
      outsideAction: 'ask',
      readRoots: ['/Applications/DeepSeek Harness.app/Contents/Resources/app.asar/dsh'],
      denyRoots: ['/Users/tester/.ssh'],
      allowTempRoots: true,
      strictUnknownTools: false,
      shellReadMode: 'deny-list',
      sessionGrant: true,
      journal: true,
      diagnostics: false,
      warnings: [],
      ...configOverride,
    },
    paths,
    tempRoots: ['/private/tmp'],
    journalFile: '/Users/tester/Library/Logs/DeepSeek Harness/read-confinement/events.ndjson',
    journalDegraded: false,
    probe: { ok: true, at: 'startup' },
    provider: 'LocalSandboxProvider',
    fenceInstalled: true,
    gateInstalled: true,
    ...rest,
  }
}

test('an healthy runtime reads as ACTIVE with its provider named', () => {
  const text = renderStatus(state(), '0.1.0')
  assert.match(text, /^read-confinement 0\.1\.0 — ACTIVE/)
  assert.match(text, /shell: deny-list via LocalSandboxProvider/)
  assert.match(text, /probe: ok/)
})

test('a failed probe or missing gate reports DEGRADED instead of looking healthy', () => {
  assert.match(renderStatus(state({ probe: { ok: false } }), '0.1.0'), /DEGRADED/)
  assert.match(renderStatus(state({ gateInstalled: false }), '0.1.0'), /DEGRADED/)
  assert.match(renderStatus(state({ journalDegraded: true }), '0.1.0'), /DEGRADED/)
})

test('shellReadMode off is stated plainly', () => {
  const text = renderStatus(state({ config: { shellReadMode: 'off' } }), '0.1.0')
  assert.match(text, /shell: off — subprocess reads are not confined/)
})

test('check explains a protected path as DENY with its rule', () => {
  const text = renderCheck({ state: state(), target: '~/.ssh/id_rsa', cwd: '/Users/tester/project', mode: 'workspace-write', workspaceRoot: '/Users/tester/project' })
  assert.match(text, /DENY \(RC_PROTECTED_PATH\)/)
  assert.match(text, /rule: deny-root/)
})

test('check explains an outside path as ASK', () => {
  const text = renderCheck({ state: state(), target: '/etc/hosts', cwd: '/Users/tester/project', mode: 'workspace-write', workspaceRoot: '/Users/tester/project' })
  assert.match(text, /ASK \(approval prompt\)/)
})

test('check explains a workspace path as ALLOW', () => {
  const text = renderCheck({ state: state(), target: 'README.md', cwd: '/Users/tester/project', mode: 'workspace-write', workspaceRoot: '/Users/tester/project' })
  assert.match(text, /ALLOW — rule: workspace/)
})

test('check needs a path', () => {
  assert.match(renderCheck({ state: state(), target: '  ', cwd: '/', mode: 'workspace-write', workspaceRoot: '/Users/tester/project' }), /usage/)
})
