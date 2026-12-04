import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { createGate } from '../lib/gate.js'
import { createPathTools } from '../lib/paths.js'
import { CODE } from '../lib/policy.js'

const WS = '/Users/tester/project'

function baseConfig(overrides = {}) {
  return {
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
    ...overrides,
  }
}

function setup(options = {}) {
  const records = []
  const grants = new Map()
  const calls = []
  const approval = options.approval === undefined
    ? {
      request: async (request) => {
        calls.push(request)
        return options.outcome ?? 'allowed-once'
      },
    }
    : options.approval
  const gate = createGate({
    config: baseConfig(options.config),
    paths: createPathTools({ home: '/Users/tester', platform: 'darwin' }),
    tempRoots: ['/private/tmp'],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => approval ?? undefined,
    workingDirectory: () => WS,
    resolvePolicy: () => ({ mode: options.mode ?? 'workspace-write', workspaceRoot: WS }),
    grants: {
      has: (sessionId, key) => grants.get(sessionId)?.has(key) ?? false,
      add: (sessionId, key) => {
        const granted = grants.get(sessionId) ?? new Set()
        granted.add(key)
        grants.set(sessionId, granted)
      },
    },
  })
  return { gate, records, calls, grants }
}

function exec(name, args, { id = 'c1' } = {}) {
  return {
    name,
    arguments: args,
    callId: id,
    signal: new AbortController().signal,
    agent: { session: { id: 's1', header: { cwd: WS } } },
  }
}

const allowDownstream = async () => ({ kind: 'allow' })

test('reading inside the workspace needs no approval', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('read', { file_path: `${WS}/README.md` }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('an outside read asks once and the approval is remembered for the session', async () => {
  const { gate, calls } = setup()
  const first = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.deepEqual(first, { kind: 'allow' })
  assert.equal(calls.length, 1)
  assert.match(calls[0].reason, /read-outside-workspace/)
  assert.match(calls[0].displayReason.en, /outside the workspace/)
  assert.match(calls[0].displayReason.ru, /вне рабочей области/)

  const second = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }, { id: 'c2' }), allowDownstream)
  assert.deepEqual(second, { kind: 'allow' })
  assert.equal(calls.length, 1)
})

test('a protected path is denied without a prompt', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('read', { file_path: '/Users/tester/.ssh/id_rsa' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.PROTECTED_PATH)
  assert.equal(calls.length, 0)
})

test('a rejected approval denies the call with a stable code', async () => {
  const { gate } = setup({ outcome: 'rejected' })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_REJECTED)
})

test('no approval channel fails closed', async () => {
  const { gate } = setup({ approval: null })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_UNAVAILABLE)
})

test('a downstream denial is never widened into permission', async () => {
  const { gate } = setup()
  const denied = await gate.preExecute(exec('read', { file_path: `${WS}/a` }), async () => ({ kind: 'deny', reason: 'other policy' }))
  assert.deepEqual(denied, { kind: 'deny', reason: 'other policy' })
})

test('outsideAction deny refuses without asking', async () => {
  const { gate, calls } = setup({ config: { outsideAction: 'deny' } })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(calls.length, 0)
})

test('a listing root outside the workspace asks before searching', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('glob', { pattern: '*', path: '/' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 1)
  assert.match(calls[0].displayReason.en, /outside the workspace/)
})

test('danger-full-access leaves every read alone', async () => {
  const { gate, calls } = setup({ mode: 'danger-full-access' })
  const decision = await gate.preExecute(exec('read', { file_path: '/Users/tester/.ssh/id_rsa' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('an unknown tool is allowed by default and reported as a coverage gap', async () => {
  const seen = []
  const records = []
  const gate = createGate({
    config: baseConfig(),
    paths: createPathTools({ home: '/Users/tester' }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => undefined,
    workingDirectory: () => WS,
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: WS }),
    grants: { has: () => false, add: () => {} },
    onUnknownTool: (tool) => seen.push(tool),
  })
  const decision = await gate.preExecute(exec('mcp_fs', { file: '/etc/hosts' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.deepEqual(seen, ['mcp_fs'])
})

test('strictUnknownTools denies a tool without a path declaration', async () => {
  const { gate } = setup({ config: { strictUnknownTools: true } })
  const decision = await gate.preExecute(exec('mcp_fs', { file: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.UNKNOWN_TOOL)
})

test('an unparsable patch is denied instead of reaching the filesystem', async () => {
  const { gate } = setup()
  const decision = await gate.preExecute(exec('apply_patch', { input: '*** Add File: /etc/x' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
})

test('a listing result that resolves into a protected root is blocked', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rc-gate-'))
  const ws = path.join(root, 'ws')
  const secret = path.join(root, 'secret')
  fs.mkdirSync(ws)
  fs.mkdirSync(secret)
  fs.writeFileSync(path.join(secret, 'id_rsa'), 'x')
  fs.symlinkSync(secret, path.join(ws, 'link'))
  const records = []
  const gate = createGate({
    config: baseConfig({ denyRoots: [secret] }),
    paths: createPathTools({ home: root, platform: 'darwin' }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => ({ request: async () => 'allowed-once' }),
    workingDirectory: () => ws,
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: ws }),
    grants: { has: () => false, add: () => {} },
  })
  const call = {
    name: 'glob',
    arguments: { pattern: '*', path: ws },
    callId: 'c9',
    signal: new AbortController().signal,
    agent: { session: { id: 's1', header: { cwd: ws } } },
  }
  await gate.preExecute(call, allowDownstream)
  const blocked = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['link/id_rsa'] }, content: [] },
    async () => ({ kind: 'accept' }),
  )
  assert.equal(blocked.kind, 'block')
  assert.equal(blocked.info.code, CODE.LISTING_BLOCKED)
  assert.equal(blocked.feedback[0].text.includes('id_rsa'), false)
  assert.ok(records.some((entry) => entry.ev === 'listing-blocked'))
  fs.rmSync(root, { recursive: true, force: true })
})

test('a listed path outside the workspace but not protected is left alone', async () => {
  const { gate } = setup()
  const call = exec('glob', { pattern: '*', path: WS })
  await gate.preExecute(call, allowDownstream)
  const downstream = { kind: 'accept', content: [] }
  const result = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['/etc/hosts'] }, content: [] },
    async () => downstream,
  )
  assert.deepEqual(result, downstream)
})

test('a listing approved for a root passes results under that root', async () => {
  const { gate } = setup()
  const call = exec('glob', { pattern: '*', path: '/' })
  await gate.preExecute(call, allowDownstream)
  const downstream = { kind: 'accept', content: [] }
  const result = await gate.postExecute(
    call,
    { isError: false, value: { paths: ['/etc/hosts', '/usr/lib'] }, content: [] },
    async () => downstream,
  )
  assert.deepEqual(result, downstream)
})

test('a listing root is never remembered as a session grant', async () => {
  const { gate, calls } = setup()
  await gate.preExecute(exec('glob', { pattern: '*', path: '/opt' }, { id: 'c1' }), allowDownstream)
  await gate.preExecute(exec('glob', { pattern: '*', path: '/opt' }, { id: 'c2' }), allowDownstream)
  assert.equal(calls.length, 2)
})

test('an error result is never re-blocked', async () => {
  const { gate } = setup()
  const call = exec('grep', { pattern: 'x', path: WS })
  await gate.preExecute(call, allowDownstream)
  const result = await gate.postExecute(
    call,
    { isError: true, error: { message: 'boom' }, content: [] },
    async () => ({ kind: 'accept' }),
  )
  assert.deepEqual(result, { kind: 'accept' })
})

test('a cancelled approval is reported as cancelled, not as a refusal', async () => {
  const { gate } = setup({ outcome: 'cancelled' })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_CANCELLED)
})

test('a throwing approval channel fails closed', async () => {
  const { gate } = setup({ approval: { request: async () => { throw new Error('answerer exploded') } } })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.APPROVAL_UNAVAILABLE)
})

test('an approval in one session does not leak into another', async () => {
  const grants = new Map()
  const records = []
  const calls = []
  const gate = createGate({
    config: baseConfig(),
    paths: createPathTools({ home: '/Users/tester', platform: 'darwin' }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => ({ request: async (request) => { calls.push(request); return 'allowed-once' } }),
    workingDirectory: () => WS,
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: WS }),
    grants: {
      has: (sessionId, key) => grants.get(sessionId)?.has(key) ?? false,
      add: (sessionId, key) => {
        const granted = grants.get(sessionId) ?? new Set()
        granted.add(key)
        grants.set(sessionId, granted)
      },
    },
  })
  const sessionA = { name: 'read', arguments: { file_path: '/etc/hosts' }, callId: 'a1', signal: new AbortController().signal, agent: { session: { id: 'sa', header: { cwd: WS } } } }
  const sessionB = { name: 'read', arguments: { file_path: '/etc/hosts' }, callId: 'b1', signal: new AbortController().signal, agent: { session: { id: 'sb', header: { cwd: WS } } } }
  await gate.preExecute(sessionA, allowDownstream)
  await gate.preExecute(sessionB, allowDownstream)
  assert.equal(calls.length, 2)
})

test('read-only fenced mode gates like workspace-write', async () => {
  const { gate, calls } = setup({ mode: 'read-only' })
  const decision = await gate.preExecute(exec('read', { file_path: '/etc/hosts' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 1)
})

test('a write-intent path outside the workspace is left to the write fence', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('edit', { file_path: '/Users/tester/Documents/out.txt', old_string: 'a', new_string: 'b' }), allowDownstream)
  assert.deepEqual(decision, { kind: 'allow' })
  assert.equal(calls.length, 0)
})

test('a write-intent path inside a protected root is still denied', async () => {
  const { gate, calls } = setup()
  const decision = await gate.preExecute(exec('edit', { file_path: '/Users/tester/.ssh/config', old_string: 'a', new_string: 'b' }), allowDownstream)
  assert.equal(decision.kind, 'deny')
  assert.equal(decision.info.code, CODE.PROTECTED_PATH)
  assert.equal(calls.length, 0)
})

test('a workspace that contains the home directory records a guard warning once', async () => {
  const records = []
  const gate = createGate({
    config: baseConfig({ denyRoots: ['/Users/tester/.ssh'] }),
    paths: createPathTools({ home: '/Users/tester', platform: 'darwin' }),
    tempRoots: [],
    extraTools: {},
    record: (entry) => records.push(entry),
    approval: () => ({ request: async () => 'allowed-once' }),
    workingDirectory: () => '/Users/tester',
    resolvePolicy: () => ({ mode: 'workspace-write', workspaceRoot: '/Users/tester' }),
    grants: { has: () => false, add: () => {} },
    home: '/Users/tester',
  })
  await gate.preExecute(exec('read', { file_path: '/Users/tester/a' }, { id: 'g1' }), allowDownstream)
  await gate.preExecute(exec('read', { file_path: '/Users/tester/b' }, { id: 'g2' }), allowDownstream)
  const guards = records.filter((entry) => entry.ev === 'workspace-guard')
  assert.equal(guards.length, 1)
  assert.equal(guards[0].why, 'workspace-contains-home')
})

test('an ordinary project workspace records no guard warning', async () => {
  const { gate, records } = setup()
  await gate.preExecute(exec('read', { file_path: `${WS}/a` }), allowDownstream)
  assert.equal(records.some((entry) => entry.ev === 'workspace-guard'), false)
})

test('diagnostics mode journals allowed decisions, quiet mode does not', async () => {
  const quiet = setup()
  await quiet.gate.preExecute(exec('read', { file_path: `${WS}/a` }), allowDownstream)
  assert.equal(quiet.records.some((entry) => entry.ev === 'decision' && entry.act === 'allow'), false)

  const loud = setup({ config: { diagnostics: true } })
  await loud.gate.preExecute(exec('read', { file_path: `${WS}/a` }), allowDownstream)
  const record = loud.records.find((entry) => entry.ev === 'decision' && entry.act === 'allow')
  assert.ok(record)
  assert.equal(record.why, 'workspace')
  assert.equal(record.mode, 'workspace-write')
  assert.equal('arguments' in record, false)
})
