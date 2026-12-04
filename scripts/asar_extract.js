#!/usr/bin/env node
/**
 * Minimal asar reader: copies selected entries out of an Electron asar archive.
 * Usage: node asar_extract.js <archive> <outDir> [pathPrefix]
 */
const fs = require('node:fs')
const path = require('node:path')

const [archive, outDir, prefix = ''] = process.argv.slice(2)
if (!archive || !outDir) {
  console.error('usage: node asar_extract.js <archive> <outDir> [prefix]')
  process.exit(2)
}

const fd = fs.openSync(archive, 'r')
const head = Buffer.alloc(16)
fs.readSync(fd, head, 0, 16, 0)
// Layout: u32 headerSize (includes the leading size fields), then the JSON at 16.
const headerSize = head.readUInt32LE(4)
const headerBuf = Buffer.alloc(headerSize - 8)
fs.readSync(fd, headerBuf, 0, headerSize - 8, 16)
const dataOffset = 8 + headerSize
const header = JSON.parse(headerBuf.toString('utf8'))

let files = 0
let bytes = 0

function walk(node, rel) {
  if (node.files) {
    for (const [name, child] of Object.entries(node.files)) walk(child, rel ? `${rel}/${name}` : name)
    return
  }
  if (node.unpacked) return
  if (!rel.startsWith(prefix)) return
  const dest = path.join(outDir, rel)
  fs.mkdirSync(path.dirname(dest), { recursive: true })
  const offset = Number(node.offset)
  const size = Number(node.size)
  const buf = Buffer.alloc(size)
  if (size > 0) fs.readSync(fd, buf, 0, size, dataOffset + offset)
  fs.writeFileSync(dest, buf)
  files += 1
  bytes += size
}

walk(header, '')
fs.closeSync(fd)
console.log(JSON.stringify({ files, bytes, outDir }))
