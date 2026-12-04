import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { apply } from '../index.js'

/** Build a stand-in plugin context with the seams `apply` actually uses. */
function fakeContext({ withCommands = false } = {}) {
  const listeners = new Map()
  const disposers = []
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-plugin-'))
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const originalConfine = async (argv) => ({
    argv: ['sandbox-exec', '-p', '(version 1) (allow default)', '--', ...argv],
    enforcement: 'full',
    denialSignatures: ['operation not permitted'],
    runnerFailureRules: [{ fatalSignatures: ['sandbox-exec: '] }],
  })
  const provider = { confine: originalConfine }
  const commands = []
  const ctx = {
    get(name) {
      if (name === 'profileContext') return { dir: path.join(workspace, 'profile') }
      if (name === 'workingDirectory') return { get: () => workspace }
      return undefined
    },
    on(event, listener) {
      listeners.set(event, listener)
    },
    effect(factory) {
      const disposer = factory()
      if (typeof disposer === 'function') disposers.push(disposer)
    },
    inject(deps, callback) {
      if (withCommands && deps.includes('commands')) {
        callback({ commands: { register: (definition) => commands.push(definition) } })
      }
    },
    sandbox: provider,
    sandboxPolicy: { resolve: () => ({ mode: 'workspace-write', workspaceRoot: workspace }) },
    dispose() {
      for (const disposer of disposers.reverse()) disposer()
    },
  }
  return { ctx, listeners, provider, workspace, journalRoot, commands, originalConfine }
}

function withEnv(values) {
  const previous = new Map()
  for (const [key, value] of Object.entries(values)) {
    previous.set(key, process.env[key])
    process.env[key] = value
  }
  return () => {
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}

test('apply registers both listeners and wraps the provider confine', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, listeners, provider } = fakeContext()
    apply(ctx, {})

    assert.deepEqual([...listeners.keys()].sort(), ['tools/post-execute', 'tools/pre-execute'])

    const confined = await provider.confine(['/bin/bash', '-lc', 'ls'], { mode: 'workspace-write', workspaceRoot: '/tmp' })
    assert.equal(confined.argv[0], 'sandbox-exec')
    assert.match(confined.argv[2], /\(deny file-read-data \(subpath /)
    assert.match(confined.argv[2], /\(deny file-read-metadata \(subpath /)

    const journal = fs.readFileSync(path.join(journalRoot, 'read-confinement', 'events.ndjson'), 'utf8')
    assert.match(journal, /"ev":"activate"/)
    assert.match(journal, /"act":"fence-installed"/)
  } finally {
    restore()
  }
})

test('disposing the plugin restores the original confine', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, provider, originalConfine } = fakeContext()
    apply(ctx, {})
    assert.notEqual(provider.confine, originalConfine)
    ctx.dispose()
    assert.equal(provider.confine, originalConfine)
  } finally {
    restore()
  }
})

test('danger-full-access never reaches the fence', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, provider } = fakeContext()
    apply(ctx, {})
    const confined = await provider.confine(['/bin/bash'], { mode: 'danger-full-access', workspaceRoot: '/tmp' })
    assert.equal(confined.argv[2], '(version 1) (allow default)')
  } finally {
    restore()
  }
})

test('shellReadMode off leaves subprocess reads alone', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, provider, originalConfine } = fakeContext()
    apply(ctx, { shellReadMode: 'off' })
    assert.equal(provider.confine, originalConfine)
  } finally {
    restore()
  }
})

test('allow-list mode denies everything and re-allows system roots', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, provider } = fakeContext()
    apply(ctx, { shellReadMode: 'allow-list' })
    const confined = await provider.confine(['/bin/bash'], { mode: 'workspace-write', workspaceRoot: '/tmp/ws' })
    assert.match(confined.argv[2], /\(deny file-read-data\)/)
    assert.match(confined.argv[2], /\(allow file-read-data .*"\/usr"/)
  } finally {
    restore()
  }
})

test('an invalid configuration refuses activation instead of half-working', () => {
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0' })
  try {
    const { ctx } = fakeContext()
    assert.throws(() => apply(ctx, { fenceModes: ['root'] }), /invalid configuration/)
    assert.throws(() => apply(ctx, { readRoots: ['/'] }), /must not contain/)
  } finally {
    restore()
  }
})

test('the slash command is registered when the commands service is mounted', async () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx, commands } = fakeContext({ withCommands: true })
    apply(ctx, {})
    assert.equal(commands.length, 1)
    assert.equal(commands[0].name, 'read-confinement')

    const status = await commands[0].handler({ rawInput: 'status', agent: {} })
    assert.equal(status.kind, 'success')
    assert.match(status.text, /read-confinement .* — (ACTIVE|DEGRADED)/)

    const unknown = await commands[0].handler({ rawInput: 'nonsense', agent: {} })
    assert.equal(unknown.kind, 'error')
    assert.match(unknown.text, /usage/)
  } finally {
    restore()
  }
})

test('a non-macOS host refuses activation instead of protecting partially', () => {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform')
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0' })
  try {
    Object.defineProperty(process, 'platform', { value: 'linux', configurable: true })
    const { ctx } = fakeContext()
    assert.throws(() => apply(ctx, {}), /refuses to activate elsewhere/)
  } finally {
    if (descriptor !== undefined) Object.defineProperty(process, 'platform', descriptor)
    restore()
  }
})

test('activation journals a configuration fingerprint and surfaces risky roots', () => {
  const journalRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-journal-'))
  const restore = withEnv({ DSH_READ_CONFINEMENT_PROBE: '0', DSH_READ_CONFINEMENT_JOURNAL_DIR: journalRoot })
  try {
    const { ctx } = fakeContext()
    apply(ctx, { readRoots: [os.homedir()] })
    const journal = fs.readFileSync(path.join(journalRoot, 'read-confinement', 'events.ndjson'), 'utf8')
    assert.match(journal, /"cfg":"[0-9a-f]{16}"/)
    assert.match(journal, /config-warning.*contains the home directory/)
  } finally {
    restore()
  }
})
