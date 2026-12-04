import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { createPathTools } from '../lib/paths.js'

function fixture() {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'rc-paths-')))
  fs.mkdirSync(path.join(root, 'workspace'))
  fs.writeFileSync(path.join(root, 'workspace', 'file.txt'), 'x')
  fs.mkdirSync(path.join(root, 'secret'))
  fs.writeFileSync(path.join(root, 'secret', 'id_rsa'), 'x')
  fs.symlinkSync(path.join(root, 'secret'), path.join(root, 'workspace', 'link'))
  return root
}

test('containment respects path segments, not string prefixes', () => {
  const root = fixture()
  const paths = createPathTools({ home: root })
  assert.equal(paths.isUnder(path.join(root, 'workspace', 'a'), path.join(root, 'workspace')), true)
  assert.equal(paths.isUnder(path.join(root, 'workspace-evil', 'a'), path.join(root, 'workspace')), false)
  assert.equal(paths.isUnder(path.join(root, 'workspace'), path.join(root, 'workspace')), true)
})

test('a symlink is classified by its target', () => {
  const root = fixture()
  const paths = createPathTools({ home: root })
  const throughLink = paths.canonical(path.join(root, 'workspace', 'link', 'id_rsa'))
  assert.equal(paths.isUnder(throughLink, path.join(root, 'secret')), true)
  assert.equal(paths.isUnder(throughLink, path.join(root, 'workspace')), false)
})

test('dot-dot segments cannot escape containment', () => {
  const root = fixture()
  const paths = createPathTools({ home: root })
  const escaped = paths.canonical(path.join(root, 'workspace', '..', 'secret', 'id_rsa'))
  assert.equal(paths.isUnder(escaped, path.join(root, 'workspace')), false)
})

test('a missing path resolves through its nearest existing ancestor', () => {
  const root = fixture()
  const paths = createPathTools({ home: root })
  const missing = paths.canonical(path.join(root, 'workspace', 'not', 'yet', 'file.txt'))
  assert.equal(missing, path.join(root, 'workspace', 'not', 'yet', 'file.txt'))
})

test('case differences are folded on macOS so a deny root still matches', () => {
  const root = fixture()
  const paths = createPathTools({ home: root, platform: 'darwin' })
  const upper = paths.canonical(path.join(root, 'SECRET', 'id_rsa'))
  assert.equal(paths.key(upper), paths.key(path.join(root, 'secret', 'id_rsa')))
  assert.equal(paths.isUnder(upper, path.join(root, 'secret')), true)
})

test('an existing file reports its on-disk case', () => {
  const root = fixture()
  const paths = createPathTools({ home: root })
  const wrongCase = paths.canonical(path.join(root, 'WORKSPACE', 'file.txt'))
  assert.equal(paths.isUnder(wrongCase, path.join(root, 'workspace')), true)
})

test('display shortens paths beneath home only', () => {
  const root = fixture()
  const paths = createPathTools({ home: path.join(root, 'workspace') })
  assert.equal(paths.display(path.join(root, 'workspace', 'file.txt')), '~/file.txt')
  assert.equal(paths.display(path.join(root, 'secret', 'id_rsa')), path.join(root, 'secret', 'id_rsa'))
})
