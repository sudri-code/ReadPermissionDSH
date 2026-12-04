/**
 * Tool argument extraction.
 *
 * The gate knows which model-facing tools carry a filesystem path and where.
 * An unknown tool is not guessed at: it is reported as `unknown`, so the gate
 * can apply `strictUnknownTools` instead of silently trusting a name it never
 * verified. Extraction is deliberately conservative — a patch body that cannot
 * be parsed denies rather than passes.
 *
 * @module read-confinement/extractors
 */

/**
 * @typedef {object} ExtractedPath
 * @property {string} value - raw path or pattern root.
 * @property {'read' | 'write'} intent - why the tool touches it.
 * @property {'file' | 'listing'} kind - single file or search root.
 */

/**
 * @typedef {object} Extraction
 * @property {'paths' | 'readless' | 'unknown' | 'unparsed'} kind - extraction outcome.
 * @property {ExtractedPath[]} paths - extracted paths.
 * @property {boolean} [listing] - whether the tool lists or searches content.
 */

/** Tools that read a path argument but never enumerate a tree. */
export const READ_TOOLS = Object.freeze({
  read: 'file_path',
  read_image: 'file_path',
})

/** Tools that enumerate a search root rather than one file. */
export const LISTING_TOOLS = Object.freeze({
  glob: 'path',
  grep: 'path',
})

/** Tools that read their target but exist to mutate it; the write fence owns refusal. */
export const WRITE_TOOLS = Object.freeze({
  write: 'file_path',
  edit: 'file_path',
  str_replace_editor: 'path',
})

/** Tools with documented read channels that carry no filesystem path. */
export const READLESS_TOOLS = Object.freeze(new Set([
  'bash',
  'pwsh',
  'terminal',
  'job_output',
  'job_kill',
  'job_list',
  'skill',
  'todo_write',
  'goal',
  'web_search',
  'web_fetch',
  'subagent',
  'workflow',
  'session_event_read',
  'session_search',
]))

/**
 * Extract the paths a call touches.
 *
 * @param {object} input - extraction inputs.
 * @param {string} input.toolName - registered tool name.
 * @param {unknown} input.arguments - parsed tool arguments.
 * @param {Record<string, string[]>} [input.extraTools] - user-declared additions.
 * @returns {Extraction} the extraction outcome.
 */
export function extractPaths(input) {
  const args = input.arguments !== null && typeof input.arguments === 'object' ? input.arguments : {}

  if (input.toolName === 'apply_patch') return extractPatch(args)
  if (input.toolName === 'str_replace_editor') return extractEditor(args)

  const readField = READ_TOOLS[input.toolName]
  if (readField !== undefined) return single(args, readField, 'read', 'file')

  const listingField = LISTING_TOOLS[input.toolName]
  if (listingField !== undefined) return listing(args, listingField)

  const writeField = WRITE_TOOLS[input.toolName]
  if (writeField !== undefined) return single(args, writeField, 'write', 'file')

  const extraFields = input.extraTools?.[input.toolName]
  if (extraFields !== undefined) return extra(args, extraFields)

  if (READLESS_TOOLS.has(input.toolName)) return { kind: 'readless', paths: [] }
  return { kind: 'unknown', paths: [] }
}

/**
 * @param {Record<string, unknown>} args - tool arguments.
 * @param {string} field - path field name.
 * @param {'read' | 'write'} intent - why the tool touches the path.
 * @param {'file' | 'listing'} kind - path role.
 * @returns {Extraction} one path when the field holds a non-empty string.
 */
function single(args, field, intent, kind) {
  const value = args[field]
  if (typeof value !== 'string' || value.trim() === '') return { kind: 'readless', paths: [] }
  return { kind: 'paths', paths: [{ value, intent, kind }], listing: kind === 'listing' }
}

/**
 * A listing tool resolves `path` against the session working directory and
 * searches that root, so the root itself is the readable unit.
 *
 * @param {Record<string, unknown>} args - tool arguments.
 * @param {string} field - path field name.
 * @returns {Extraction} the search root, or none when the tool defaults to the cwd.
 */
function listing(args, field) {
  const value = args[field]
  if (typeof value !== 'string' || value.trim() === '') return { kind: 'listing-default', paths: [], listing: true }
  return { kind: 'paths', paths: [{ value, intent: 'read', kind: 'listing' }], listing: true }
}

/**
 * `str_replace_editor` reads in every command and mutates in most of them, so
 * only `view` is a pure read; all other commands let the write fence decide.
 *
 * @param {Record<string, unknown>} args - tool arguments.
 * @returns {Extraction} the target with its intent.
 */
function extractEditor(args) {
  const command = typeof args.command === 'string' ? args.command : ''
  const intent = command === 'view' ? 'read' : 'write'
  return single(args, 'path', intent, 'file')
}

/**
 * Patch operations name their targets in the patch body, not in an argument.
 * A body without the documented begin/end markers is unparsable, and an
 * unparsable body must not reach the filesystem.
 *
 * @param {Record<string, unknown>} args - tool arguments.
 * @returns {Extraction} extracted targets, `unparsed`, or pathless.
 */
function extractPatch(args) {
  const input = args.input
  if (typeof input !== 'string' || input.trim() === '') return { kind: 'readless', paths: [] }
  if (!input.includes('*** Begin Patch') || !input.includes('*** End Patch')) {
    return { kind: 'unparsed', paths: [] }
  }
  const paths = []
  for (const line of input.split('\n')) {
    const target = PATCH_HEADER.exec(line)
    if (target === null) continue
    paths.push({ value: target[2].trim(), intent: 'write', kind: 'file' })
  }
  return { kind: 'paths', paths }
}

/** A patch operation header; the leading spaces are legal and significant. */
const PATCH_HEADER = /^\s*\*\*\* (Add File|Update File|Delete File|Move to): (.+)$/

/**
 * User-declared extractor for a custom or MCP tool.
 *
 * @param {Record<string, unknown>} args - tool arguments.
 * @param {string[]} fields - declared path fields.
 * @returns {Extraction} every declared field that holds a path string.
 */
function extra(args, fields) {
  const paths = fields
    .filter((field) => typeof args[field] === 'string' && args[field].trim() !== '')
    .map((field) => ({ value: args[field], intent: 'read', kind: 'file' }))
  return paths.length === 0 ? { kind: 'readless', paths: [] } : { kind: 'paths', paths }
}
