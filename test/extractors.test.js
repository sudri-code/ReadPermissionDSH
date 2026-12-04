import test from 'node:test'
import assert from 'node:assert/strict'

import { extractPaths } from '../lib/extractors.js'

test('read and read_image expose their file path', () => {
  assert.deepEqual(extractPaths({ toolName: 'read', arguments: { file_path: '/etc/hosts' } }), {
    kind: 'paths',
    paths: [{ value: '/etc/hosts', intent: 'read', kind: 'file' }],
    listing: false,
  })
  assert.equal(extractPaths({ toolName: 'read_image', arguments: { file_path: '/a.png' } }).paths.length, 1)
})

test('a read without a path resolves nothing and stays pathless', () => {
  assert.equal(extractPaths({ toolName: 'read', arguments: {} }).kind, 'readless')
  assert.equal(extractPaths({ toolName: 'read', arguments: { file_path: '   ' } }).kind, 'readless')
})

test('glob and grep expose their search root and are listings', () => {
  const glob = extractPaths({ toolName: 'glob', arguments: { pattern: '*.ts', path: '/' } })
  assert.equal(glob.listing, true)
  assert.deepEqual(glob.paths[0], { value: '/', intent: 'read', kind: 'listing' })
  assert.equal(extractPaths({ toolName: 'grep', arguments: { pattern: 'x' } }).kind, 'listing-default')
})

test('str_replace_editor view is a read, everything else defers to the write fence', () => {
  assert.equal(extractPaths({ toolName: 'str_replace_editor', arguments: { command: 'view', path: '/a' } }).paths[0].intent, 'read')
  assert.equal(extractPaths({ toolName: 'str_replace_editor', arguments: { command: 'str_replace', path: '/a' } }).paths[0].intent, 'write')
})

test('apply_patch targets every documented header, including indented ones', () => {
  const patch = [
    '*** Begin Patch',
    ' *** Add File: /tmp/a.txt',
    '*** Update File: /tmp/b.txt',
    '*** Move to: /tmp/c.txt',
    '*** Delete File: /tmp/d.txt',
    '*** End Patch',
  ].join('\n')
  const extraction = extractPaths({ toolName: 'apply_patch', arguments: { input: patch } })
  assert.deepEqual(extraction.paths.map((entry) => entry.value), ['/tmp/a.txt', '/tmp/b.txt', '/tmp/c.txt', '/tmp/d.txt'])
})

test('an unparsable patch body is reported instead of being ignored', () => {
  assert.equal(extractPaths({ toolName: 'apply_patch', arguments: { input: '*** Add File: /tmp/a' } }).kind, 'unparsed')
})

test('known pathless tools and unknown tools are distinguishable', () => {
  assert.equal(extractPaths({ toolName: 'bash', arguments: { command: 'cat /etc/hosts' } }).kind, 'readless')
  assert.equal(extractPaths({ toolName: 'some_mcp_tool', arguments: { file: '/etc/hosts' } }).kind, 'unknown')
})

test('a user-declared extractor reads only the declared fields', () => {
  const extraction = extractPaths({
    toolName: 'my_tool',
    arguments: { input_file: '/etc/hosts', note: '/nope' },
    extraTools: { my_tool: ['input_file'] },
  })
  assert.deepEqual(extraction.paths.map((entry) => entry.value), ['/etc/hosts'])
})
