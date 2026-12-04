import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(fileURLToPath(new URL('../package.json', import.meta.url)))
const read = (name) => fs.readFileSync(path.join(root, name), 'utf8')
const manifest = JSON.parse(read('package.json'))

test('the manifest declares a host bundle with its patch', () => {
  assert.equal(manifest.type, 'module')
  assert.equal(manifest.dsh.bundle.patch, './cordis.patch.yml')
  assert.equal(manifest.exports['.'], './index.js')
  assert.equal(manifest.exports['./icon'], './icon.svg')
  assert.ok(manifest.exports['./locale/*.json'])
})

test('every runtime file named in the manifest exists', () => {
  const files = manifest.files.filter((entry) => !entry.includes('*') && entry !== 'docs')
  for (const file of files) {
    assert.equal(fs.existsSync(path.join(root, file)), true, `missing ${file}`)
  }
  assert.equal(fs.existsSync(path.join(root, 'lib/gate.js')), true)
  assert.equal(fs.existsSync(path.join(root, 'docs/DETAIL.md')), true)
})

test('the patch inserts one uniquely identified row without overriding a shipped row', () => {
  const patch = read('cordis.patch.yml')
  assert.match(patch, /^-\s*insert:/m)
  assert.match(patch, /id:\s*read-confinement\b/)
  assert.match(patch, /name:\s*'@local\/dsh-read-confinement'/)
  assert.equal(/- id: sandbox\b/.test(patch), false, 'the patch must not touch the shipped sandbox row')
})

test('every locale carries the display metadata the plugin manager reads', () => {
  for (const locale of ['en', 'ru', 'zh']) {
    const data = JSON.parse(read(`locale/${locale}.json`))
    assert.equal(typeof data.meta.title, 'string')
    assert.ok(data.meta.title.length > 0)
    assert.ok(data.meta.description.length > 0)
    assert.equal(data.meta.detail, 'docs/DETAIL.md')
    assert.equal(fs.existsSync(path.join(root, data.meta.detail)), true)
  }
  assert.ok(fs.statSync(path.join(root, 'docs/DETAIL.md')).size < 1024 * 1024)
})

test('the icon is a small, valid SVG', () => {
  const icon = read('icon.svg')
  assert.ok(icon.trimStart().startsWith('<svg'))
  assert.match(icon, /<\/svg>\s*$/)
  assert.ok(Buffer.byteLength(icon) < 256 * 1024)
})
