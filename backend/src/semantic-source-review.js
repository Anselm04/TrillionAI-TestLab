import {isUtf8} from 'node:buffer';
import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {lstat, open} from 'node:fs/promises';
import {join} from 'node:path';
import {HcieSourceStore} from './hcie-source-store.js';
import {verifySemanticEvidenceBundle} from './semantic-evidence.js';

const scopeFields = ['tenantId', 'runId', 'revisionSha256', 'policySha256', 'inventoryDigest', 'bundleSha256'];
const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const mib = 1024 * 1024;
const bound = (value, max) => Number.isSafeInteger(value) && value >= 1 && value <= max;
const hash = data => createHash('sha256').update(data).digest('hex');
const identity = stat => [stat.dev, stat.ino, stat.size, stat.ctimeNs, stat.mtimeNs, stat.uid, stat.mode, stat.nlink].join('/');
async function currentIdentity(path) {
  try { return identity(await lstat(path, {bigint: true})); }
  catch { throw Error('SEMANTIC_SOURCE_CHANGED'); }
}

// Bound the canonical rebuild separately from source bytes. Only JSON data
// is accepted and no caller-owned mutable records survive an asynchronous wait.
function checkedBundle(bundle, expected, maxFiles, maxRecords) {
  if (!bundle || scopeFields.some(key => typeof expected?.[key] !== 'string' || expected[key] !== bundle[key])) {
    throw Error('SEMANTIC_SCOPE_MISMATCH');
  }
  for (const key of ['inventoryEntries', 'sourceFiles', 'symbols', 'references', 'dependencies']) {
    const limit = ['inventoryEntries', 'sourceFiles'].includes(key) ? maxFiles : maxRecords;
    if (!Array.isArray(bundle[key]) || bundle[key].length > limit) throw Error('SEMANTIC_RECORD_LIMIT');
  }
  if (bundle.symbols.length + bundle.references.length + bundle.dependencies.length > maxRecords) {
    throw Error('SEMANTIC_RECORD_LIMIT');
  }
  const copy = copySemanticMetadata(bundle);
  if (!verifySemanticEvidenceBundle(copy) || scopeFields.some(key => copy[key] !== expected[key])) {
    throw Error('INVALID_SEMANTIC_BUNDLE');
  }
  return copy;
}

// Apply the same metadata budget to original observations and parser replay.
export function copySemanticMetadata(value) {
  let remaining = 16 * mib;
  function measure(value, depth) {
    if (depth > 8 || remaining < 0) throw Error('SEMANTIC_METADATA_LIMIT');
    remaining -= 8;
    if (typeof value === 'string') {
      remaining -= Buffer.byteLength(value);
      if (remaining < 0 || !value.isWellFormed()) throw Error('SEMANTIC_METADATA_LIMIT');
    } else if (value && typeof value === 'object') {
      if (Array.isArray(value)) {
        if (value.length > 200000) throw Error('SEMANTIC_METADATA_LIMIT');
        for (const item of value) measure(item, depth + 1);
      } else {
        const keys = Object.keys(value);
        if (keys.length > 64 || Object.getPrototypeOf(value) !== Object.prototype) throw Error('INVALID_SEMANTIC_RECORD');
        for (const key of keys) {
          const field = Object.getOwnPropertyDescriptor(value, key);
          if (!Object.hasOwn(field, 'value')) throw Error('INVALID_SEMANTIC_RECORD');
          remaining -= Buffer.byteLength(key);
          measure(field.value, depth + 1);
        }
      }
    } else if (value !== null && typeof value !== 'boolean' && !Number.isSafeInteger(value)) {
      throw Error('INVALID_SEMANTIC_RECORD');
    }
  }
  measure(value, 0);
  return structuredClone(value);
}

function groupRecords(bundle) {
  const files = new Map(bundle.sourceFiles.map(file => [file.path, {file, rows: [], imports: [], occurrences: new Set()}]));
  const symbols = new Map(bundle.symbols.map(row => [row.symbolId, row]));
  // Walk each scope link once without recursing through worker-provided depth.
  const checked = new Set();
  for (const row of bundle.symbols) {
    const path = new Set();
    let current = row;
    while (current && !checked.has(current.symbolId)) {
      if (path.has(current.symbolId)) throw Error('SEMANTIC_SCOPE_CYCLE');
      path.add(current.symbolId);
      current = symbols.get(current.scopeId);
    }
    for (const key of path) checked.add(key);
  }
  for (const row of bundle.symbols) {
    const group = files.get(row.path);
    if (group.file.parseStatus !== 'PARSED') throw Error('UNSUPPORTED_SEMANTIC_FINDING');
    const parent = symbols.get(row.scopeId);
    if (parent && (parent.path !== row.path || parent.sourceSha256 !== row.sourceSha256 ||
        row.startByte < parent.startByte || row.endByte > parent.endByte ||
        (parent.startByte === row.startByte && parent.endByte === row.endByte))) {
      throw Error('SEMANTIC_SCOPE_NOT_ENCLOSING');
    }
    group.rows.push(row);
  }
  for (const row of bundle.references) {
    const group = files.get(row.path);
    if (group.file.parseStatus !== 'PARSED' && row.resolution !== 'UNRESOLVED') {
      throw Error('UNSUPPORTED_SEMANTIC_FINDING');
    }
    const location = [row.startByte, row.endByte].join('/');
    if (group.occurrences.has(location)) throw Error('CONFLICTING_SEMANTIC_REFERENCE');
    group.occurrences.add(location);
    group.rows.push(row);
  }
  for (const edge of bundle.dependencies) {
    if (bundle.schemaVersion === 3 && edge.kind === 'PYTHON_IMPORT') {
      files.get(edge.fromPath).imports.push(edge);
    }
    if (edge.status !== 'UNRESOLVED' && (files.get(edge.fromPath).file.parseStatus !== 'PARSED' ||
        (edge.toPath && files.get(edge.toPath).file.parseStatus !== 'PARSED'))) {
      throw Error('UNSUPPORTED_SEMANTIC_FINDING');
    }
  }
  // The registered CPython producer defines lexical scope as the nearest
  // enclosing function or class. A missing or skipped parent is inconsistent
  // even if some other ancestor contains the child's bytes.
  for (const {file, rows} of files.values()) {
    if (file.language !== 'python' || file.toolchain?.analyzerId !== 'testlab-python-ast') continue;
    const scopes = [];
    const declarations = rows.filter(row => row.symbolId).sort((a, b) => a.startByte - b.startByte || b.endByte - a.endByte);
    for (const row of declarations) {
      while (scopes.length && row.startByte >= scopes.at(-1).endByte) scopes.pop();
      if ((scopes.at(-1)?.symbolId ?? null) !== row.scopeId) throw Error('SEMANTIC_PYTHON_SCOPE_MISMATCH');
      if (row.kind === 'function' || row.kind === 'class') scopes.push(row);
    }
  }
  return files;
}

// The Python worker reports whole declarations and annotated parameters, but
// NAME_READ covers only the identifier. Its stable ID binds kind and offsets.
// Other producers must show the literal symbol in a bounded declaration prefix.
function checkName(source, row, file) {
  const {path, kind, name, startByte, endByte} = row;
  const sample = source.toString('utf8', startByte, Math.min(endByte, startByte + 8192));
  const python = file.language === 'python' && file.toolchain?.analyzerId === 'testlab-python-ast';
  if (python && (row.symbolId ?? row.referenceId) !== hash(JSON.stringify([path, kind, name, startByte, endByte]))) {
    throw Error('SEMANTIC_RECORD_ID_MISMATCH');
  }
  const identifierName = /^[_$\p{ID_Start}][_$\p{ID_Continue}]*$/u.test(name);
  if (identifierName && (row.referenceId || sample === name)) {
    const before = source.toString('utf8', Math.max(0, startByte - 4), startByte);
    const after = source.toString('utf8', endByte, endByte + 4);
    if (/[_$\p{ID_Continue}]$/u.test(before) || /^[_$\p{ID_Continue}]/u.test(after)) {
      throw Error('SEMANTIC_NAME_MISMATCH');
    }
  }
  if (row.referenceId || (python && kind === 'variable')) {
    if (endByte - startByte > 8192 || (python ? sample.normalize('NFKC') : sample) !== name) {
      throw Error('SEMANTIC_NAME_MISMATCH');
    }
  } else if (python) {
    const prefix = kind === 'class' ? /^class[ \t\f]+/ : kind === 'function' ? /^(?:async[ \t\f]+)?def[ \t\f]+/ : null;
    const offset = prefix ? prefix.exec(sample)?.[0].length : kind === 'parameter' ? 0 : undefined;
    const identifier = offset === undefined ? null : /^[_\p{ID_Start}][_\p{ID_Continue}]*/u.exec(sample.slice(offset));
    if (identifier?.[0].normalize('NFKC') !== name) throw Error('SEMANTIC_NAME_MISMATCH');
  } else if (identifierName) {
    for (const match of sample.matchAll(/[_$\p{ID_Start}][_$\p{ID_Continue}]*/gu)) {
      if (match[0] === name) return;
    }
    throw Error('SEMANTIC_NAME_MISMATCH');
  } else if (!sample.includes(name)) throw Error('SEMANTIC_NAME_MISMATCH');
}

function importMismatch() { throw Error('SEMANTIC_PYTHON_IMPORT_MISMATCH'); }

// Check the reported statement only. No module search, imports or execution.
// A plain import containing several modules has one physical span. Tokenize
// each distinct span once, including continuations and multiline member lists.
function checkImportStatement(source, edges) {
  const [first] = edges;
  const {startByte, endByte} = first;
  const text = source.toString('utf8', startByte, endByte);
  let before = startByte - 1, after = endByte;
  while (before >= 0 && [9, 12, 32].includes(source[before])) before--;
  while (after < source.length && [9, 12, 32].includes(source[after])) after++;
  if ((before >= 0 && ![10, 13, 58, 59].includes(source[before])) ||
      (after < source.length && ![10, 13, 35, 59].includes(source[after])) ||
      !/^(?:from|import)/.test(text) || /[ \t\f\r\n]$/.test(text)) importMismatch();

  const scanner = /[ \t\f]+|\\(?:\r\n?|\n)|#[^\r\n]*|[\r\n]|[.,()*]|[_\p{XID_Start}][_\p{XID_Continue}]*/uy;
  let position = 0, grouped = false;
  function next() {
    while (position < text.length) {
      scanner.lastIndex = position;
      const token = scanner.exec(text)?.[0];
      if (!token) importMismatch();
      position = scanner.lastIndex;
      if (/^[ \t\f\\]/.test(token)) continue;
      if (/^[#\r\n]/.test(token)) {
        if (!grouped) importMismatch();
        continue;
      }
      if (token.length > 8192) importMismatch();
      return token.normalize('NFKC');
    }
    return null;
  }
  let current = next();
  function take(expected) {
    if (current !== expected) importMismatch();
    current = next();
  }
  if (first.importedMembers) {
    if (edges.length !== 1) importMismatch();
    take('from');
    for (const part of first.requested.split(/(\.)/).filter(Boolean)) take(part);
    take('import');
    if (current === '(') {
      grouped = true;
      take('(');
    }
    for (const [i, {name, alias}] of first.importedMembers.entries()) {
      if (i) take(',');
      take(name);
      if (alias !== null) { take('as'); take(alias); }
    }
    if (grouped) {
      if (current === ',') take(',');
      grouped = false;
      take(')');
    }
  } else {
    if (edges.some(edge => edge.importedMembers)) importMismatch();
    const requested = new Set(edges.map(edge => edge.requested));
    take('import');
    const name = () => {
      if (!current || !/^[_\p{XID_Start}]/u.test(current)) importMismatch();
      const value = current;
      current = next();
      return value;
    };
    while (requested.size) {
      let module = name();
      while (current === '.') {
        take('.');
        module += '.' + name();
        if (module.length > 1024) importMismatch();
      }
      if (!requested.delete(module)) importMismatch();
      // The worker does not emit aliases for plain imports.
      if (current === 'as') { take('as'); name(); }
      if (requested.size) take(',');
    }
  }
  if (current !== null) importMismatch();
}

function checkPythonImports(source, imports) {
  imports.sort((a, b) => a.startByte - b.startByte);
  for (let i = 0; i < imports.length;) {
    const {startByte, endByte} = imports[i];
    let j = i + 1;
    while (j < imports.length && imports[j].startByte < endByte) {
      if (imports[j].startByte !== startByte || imports[j].endByte !== endByte) importMismatch();
      j++;
    }
    checkImportStatement(source, imports.slice(i, j));
    i = j;
  }
}

function checkRanges(source, {file, rows, imports}) {
  // Byte offsets are half-open. Both line numbers are inclusive. Index only
  // requested endpoints so a file full of newlines needs no per-line table.
  if (!['PARSED', 'PARTIAL'].includes(file.parseStatus)) return;
  if (!isUtf8(source)) throw Error('SEMANTIC_SOURCE_NOT_UTF8');
  const endpoints = [];
  for (const row of [...rows, ...imports]) {
    const {startByte, endByte, startLine, endLine} = row;
    for (const byte of [startByte, endByte]) {
      if ((source[byte] & 192) === 128 || (source[byte - 1] === 13 && source[byte] === 10)) {
        throw Error('SEMANTIC_RANGE_BOUNDARY');
      }
    }
    endpoints.push([startByte, startLine], [endByte - 1, endLine]);
  }
  endpoints.sort((a, b) => a[0] - b[0]);
  let cursor = 0, line = 1;
  for (const [position, expectedLine] of endpoints) {
    while (cursor < position) {
      const byte = source[cursor++];
      if (byte === 10 || (byte === 13 && source[cursor] !== 10)) line++;
    }
    if (line !== expectedLine) throw Error('SEMANTIC_PHYSICAL_LINE_MISMATCH');
  }
  for (const row of rows) checkName(source, row, file);
  checkPythonImports(source, imports);
}

async function readObject(root, group, guard, seen) {
  const {sourceSha256, bytes} = group.file;
  // A logical inventory path is never resolved or passed to the filesystem.
  const path = join(root, sourceSha256);
  const fd = await open(path, flags).catch(() => { throw Error('SEMANTIC_SOURCE_UNAVAILABLE'); });
  try {
    const before = await fd.stat({bigint: true});
    if (!before.isFile() || before.size !== BigInt(bytes) || before.nlink !== 1n ||
        (before.mode & 0o277n) !== 0n || before.uid !== BigInt(process.getuid())) {
      throw Error('SEMANTIC_SOURCE_NOT_IMMUTABLE');
    }
    const stamp = identity(before);
    if (seen.has(sourceSha256) && seen.get(sourceSha256) !== stamp) throw Error('SEMANTIC_SOURCE_CHANGED');
    const source = Buffer.alloc(bytes), digest = createHash('sha256');
    let position = 0;
    while (position < bytes) {
      await guard();
      const {bytesRead} = await fd.read(source, position, Math.min(65536, bytes - position), position);
      if (!bytesRead) throw Error('SEMANTIC_SOURCE_TRUNCATED');
      digest.update(source.subarray(position, position + bytesRead));
      position += bytesRead;
    }
    if (digest.digest('hex') !== sourceSha256) throw Error('SEMANTIC_SOURCE_DIGEST_MISMATCH');
    await guard();
    checkRanges(source, group);
    if (stamp !== identity(await fd.stat({bigint: true})) || stamp !== await currentIdentity(path)) {
      throw Error('SEMANTIC_SOURCE_CHANGED');
    }
    seen.set(sourceSha256, stamp);
    return source;
  } finally { await fd.close(); }
}

/**
 * Compare a bounded semantic bundle with independently selected source objects.
 * This checks physical evidence only. It never runs a parser, authorizes an
 * analyzer, resolves a name or certifies semantic coverage.
 */
export async function reviewSemanticSources(options) {
  return reviewSemanticSourcesAndReplay(options);
}

// Only trusted coordinator code supplies the replay callback. The descriptor
// is closed before replay. All previously read objects are checked again after
// the final callback. A failed review invalidates every intermediate result.
export async function reviewSemanticSourcesAndReplay({bundle, store, expected, signal, checkCapacity = () => true,
  maxFiles = 4096, maxRecords = 100000, maxFileBytes = 16 * mib, maxTotalBytes = 128 * mib} = {}, replay) {
  if (!(store instanceof HcieSourceStore) || typeof checkCapacity !== 'function' ||
      (signal !== undefined && !(signal instanceof AbortSignal)) ||
      !bound(maxFiles, 50000) || !bound(maxRecords, 200000) ||
      !bound(maxFileBytes, 64 * mib) || !bound(maxTotalBytes, 2048 * mib)) throw Error('INVALID_SEMANTIC_REVIEW');
  const abort = () => { if (signal?.aborted) throw Error('CANCELLED'); };
  const guard = async () => {
    abort();
    // Capacity can involve a delayed worker response. Cancellation also
    // interrupts that wait and never exposes a partly reviewed result.
    const stopped = signal && Promise.withResolvers();
    const cancel = () => stopped.reject(Error('CANCELLED'));
    signal?.addEventListener('abort', cancel, {once: true});
    try {
      const ready = stopped ? await Promise.race([stopped.promise, Promise.resolve().then(checkCapacity)]) : await checkCapacity();
      abort();
      if (ready !== true) throw Error('SEMANTIC_REVIEW_PAUSED');
    } finally { signal?.removeEventListener('abort', cancel); }
  };
  abort();
  const copy = checkedBundle(bundle, expected, maxFiles, maxRecords);
  let bytes = 0;
  for (const file of copy.sourceFiles) {
    if (file.bytes > maxFileBytes || file.bytes > maxTotalBytes - bytes) throw Error('SEMANTIC_SOURCE_LIMIT');
    bytes += file.bytes;
  }
  const groups = groupRecords(copy);
  await guard();
  const root = await store.root();
  const seen = new Map();
  for (const group of groups.values()) {
    await guard();
    const bytes = await readObject(root, group, guard, seen);
    if (replay !== undefined) {
      await guard();
      await replay(group.file.path, bytes);
    }
  }
  await guard();
  for (const [sha256, stamp] of seen) {
    abort();
    if (stamp !== await currentIdentity(join(root, sha256))) throw Error('SEMANTIC_SOURCE_CHANGED');
  }
  abort();
  const {coverage} = copy;
  const complete = coverage.parsedFiles === coverage.inventoriedFiles;
  return Object.freeze({
    schemaVersion: 1, scope: 'IMMUTABLE_SOURCE_RANGES', status: complete ? 'SOURCE_RANGES_VERIFIED' : 'INCOMPLETE',
    ...Object.fromEntries(scopeFields.map(key => [key, copy[key]])),
    verifiedFiles: groups.size, verifiedBytes: bytes, verifiedSymbols: copy.symbols.length,
    verifiedReferences: copy.references.length, coverage: Object.freeze(coverage),
    ...(copy.schemaVersion === 3 ? {verifiedPythonImports: copy.dependencies.filter(edge => edge.kind === 'PYTHON_IMPORT').length} : {}),
    parsingVerified: false, resolutionVerified: false, semanticCompletenessVerified: false,
    productionReady: false, deploymentAuthorized: false,
  });
}
