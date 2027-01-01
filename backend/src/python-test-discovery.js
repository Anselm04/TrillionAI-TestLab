import {isUtf8} from 'node:buffer';
import {createHash} from 'node:crypto';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
// Recompute the identifiers assigned by python-ast-worker.py stable_id().
const stableId = (path, {kind, startByte, endByte}, name) =>
  digest(JSON.stringify([path, kind, name, startByte, endByte]));
const profileId = 'isolated-python-3.12.8-ast';
const invalid = 'Inconsistent Python discovery evidence';
const sha = /^[a-f0-9]{64}$/;
const span = ({startByte, endByte, startLine, endLine}) => ({startByte, endByte, startLine, endLine});
const sameSpan = (a, b) => a.startByte === b.startByte && a.endByte === b.endByte &&
  a.startLine === b.startLine && a.endLine === b.endLine;
const requireEvidence = valid => { if (!valid) throw Error(invalid); };

// CPython offsets count UTF-8 bytes from the beginning of each physical
// line. Validate both ends, including CR-only sources and multi-byte names.
function checkRanges(source, rows) {
  const lines = [0];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === 13 && source[i + 1] === 10) i++;
    else if (source[i] !== 10 && source[i] !== 13) continue;
    lines.push(i + 1);
  }
  const within = (byte, line) => Number.isSafeInteger(byte) && Number.isSafeInteger(line) &&
    line > 0 && line <= lines.length && byte >= lines[line - 1] &&
    byte < (lines[line] ?? source.length);
  for (const {startByte, endByte, startLine, endLine} of rows) {
    requireEvidence(startByte < endByte && within(startByte, startLine) && within(endByte - 1, endLine) &&
      (source[startByte] & 192) !== 128 && (source[endByte] & 192) !== 128);
  }
}

// The AST worker does not serialize decorator or base expression trees.
// Admit only explicit simple imports and headers within signed AST ranges.
// Unmodeled module/class statements or decorators leave discovery incomplete.
function project(report, source, path) {
  const {topLevelNodes, symbols, dependencies, coverage} = report;
  requireEvidence(Array.isArray(topLevelNodes) && topLevelNodes.length <= 200000 &&
    Array.isArray(symbols) && symbols.length <= 100000 && Array.isArray(dependencies) && dependencies.length <= 50000 &&
    coverage.topLevelNodes === topLevelNodes.length && coverage.symbols === symbols.length &&
    coverage.dependencies === dependencies.length && report.diagnostics.length === 0 &&
    ['AST', 'SYMBOLS', 'IMPORTS'].every(id => report.completedCapabilities.includes(id)));
  checkRanges(source, [...topLevelNodes, ...symbols, ...dependencies]);
  const definitions = new Map();
  const methods = new Map();
  for (const symbol of symbols) {
    requireEvidence(symbol.path === path && symbol.sourceSha256 === report.sourceSha256 &&
      symbol.symbolId === stableId(path, symbol, symbol.name));
    if (!['function', 'class'].includes(symbol.kind)) continue;
    requireEvidence(!definitions.has(symbol.startByte));
    definitions.set(symbol.startByte, symbol);
    if (symbol.scopeId !== null) {
      const children = methods.get(symbol.scopeId) ?? [];
      children.push(symbol);
      methods.set(symbol.scopeId, children);
    }
  }
  const imports = new Map();
  for (const edge of dependencies) {
    requireEvidence(edge.kind === 'PYTHON_IMPORT' && edge.fromPath === path && edge.status === 'UNRESOLVED' &&
      edge.toPath === null && edge.dependencyId === stableId(path, edge, edge.requested));
    if (imports.has(edge.startByte)) return null;
    imports.set(edge.startByte, edge);
  }
  const text = (start, end) => source.toString('utf8', start, end);
  const trivia = (start, end) => start <= end && text(start, end).split(/\r\n?|\n/).every(line => /^[ \t]*(?:#.*)?$/u.test(line));
  const matchesDefinition = symbol => {
    const prefix = text(symbol.startByte, Math.min(symbol.endByte, symbol.startByte + 1024));
    return /^def[ \t]+([_\p{ID_Start}][\p{ID_Continue}]*)[ \t]*\(/u.exec(prefix)?.[1] === symbol.name;
  };
  const basename = path.slice(path.lastIndexOf('/') + 1);
  const pytestFile = /^(?:test_.*|.*_test)\.py$/.test(basename);
  const unittestFile = /^test.*\.py$/.test(basename);
  const frameworks = [];
  const tests = [];
  const locals = new Set();
  let base, framework, end = 0, declarationsStarted = false;
  for (const node of topLevelNodes) {
    requireEvidence(node.startByte >= end && node.nodeId === stableId(path, node, node.kind));
    if (!trivia(end, node.startByte)) return null;
    end = node.endByte;
    if (node.kind === 'Import' || node.kind === 'ImportFrom') {
      if (declarationsStarted) return null;
      const edge = imports.get(node.startByte);
      requireEvidence(edge && sameSpan(edge, node));
      const declaration = text(node.startByte, end);
      const plain = /^import[ \t]+(\w+)(?:[ \t]+as[ \t]+(\w+))?$/.exec(declaration);
      const member = /^from[ \t]+unittest[ \t]+import[ \t]+TestCase(?:[ \t]+as[ \t]+(\w+))?$/.exec(declaration);
      if (!plain && !member) return null;
      const module = plain ? plain[1] : 'unittest';
      const name = plain ? plain[2] ?? module : member[1] ?? 'TestCase';
      requireEvidence(edge.requested === module && (plain ? node.kind === 'Import' : node.kind === 'ImportFrom'));
      requireEvidence(plain ? edge.importedMembers === undefined :
        edge.importedMembers?.length === 1 && edge.importedMembers[0].name === 'TestCase' &&
        edge.importedMembers[0].alias === (member[1] ?? null));
      if (locals.has(name)) return null;
      locals.add(name);
      if (!['pytest', 'unittest'].includes(module)) continue;
      if (framework) return null;
      framework = module;
      base = member ? name : name + '.TestCase';
      frameworks.push({module, ...span(node)});
      continue;
    }
    declarationsStarted = true;
    if (!['FunctionDef', 'ClassDef'].includes(node.kind)) return null;
    const symbol = definitions.get(node.startByte);
    requireEvidence(symbol && sameSpan(symbol, node) && symbol.scopeId === null &&
      symbol.kind === (node.kind === 'ClassDef' ? 'class' : 'function'));
    if (locals.has(symbol.name)) return null;
    locals.add(symbol.name);
    if (node.kind === 'FunctionDef') {
      if (!matchesDefinition(symbol)) return null;
      if (framework === 'pytest' && pytestFile && symbol.name.startsWith('test_')) {
        tests.push({framework, kind: 'FUNCTION', ...span(node)});
      }
      continue;
    }
    if (framework !== 'unittest' || !unittestFile) return null;
    const header = /^class[ \t]+(\w+)[ \t]*\([ \t]*(\w+(?:\.TestCase)?)[ \t]*\)[ \t]*:/.exec(text(node.startByte, end));
    if (!header || header[1] !== symbol.name || header[2] !== base) return null;
    let cursor = node.startByte + header[0].length;
    const names = new Set();
    for (const child of methods.get(symbol.symbolId) ?? []) {
      requireEvidence(child.startByte > node.startByte && child.endByte <= end);
      if (child.kind !== 'function' || names.has(child.name) || !trivia(cursor, child.startByte) ||
          !matchesDefinition(child)) return null;
      names.add(child.name);
      if (child.name.startsWith('test')) tests.push({framework, kind: 'METHOD', ...span(child)});
      cursor = child.endByte;
    }
    if (!trivia(cursor, end)) return null;
  }
  if (!trivia(end, source.length)) return null;
  return {path, sourceSha256: report.sourceSha256, frameworks, tests};
}

// Input is the normalized CPython worker report. This projection alone
// provides no proof of who ran the parser or whether imports are installed.
export function discoverPythonTestDeclarations({files, revisionSha256} = {}) {
  requireEvidence(typeof revisionSha256 === 'string' && sha.test(revisionSha256) &&
    Array.isArray(files) && files.length > 0 && files.length <= 32);
  const result = {schemaVersion: 1, scope: 'PYTHON_STATIC_TEST_DECLARATIONS', revisionSha256,
    coordinates: 'UTF8_BYTES_HALF_OPEN', executed: false, runtimeCoverage: 'NOT_MEASURED',
    packageIdentity: 'NOT_VERIFIED', productionReady: false, files: []};
  const rows = [];
  const paths = new Set();
  let total = 0, count = 0;
  for (const {source, report} of files) {
    const path = report?.sourcePath;
    requireEvidence(source instanceof Uint8Array && source.length > 0 && source.length <= 1048576 &&
      typeof path === 'string' && path.length <= 4096 && path.isWellFormed() && path.endsWith('.py') && !paths.has(path) &&
      path.split('/').every(part => part && part !== '.' && part !== '..') && !/[\\\x00-\x1f\x7f]/.test(path) &&
      report.sourceSha256 === digest(source) && report.sourceBytes === source.length);
    paths.add(path);
    total += source.length;
    requireEvidence(total <= 4 * 1048576);
    if (report.status !== 'PARSED' || report.parseStatus !== 'PARSED' || report.coverage?.truncated !== false ||
        !isUtf8(source) || source.includes(0)) return {...result, status: 'INCOMPLETE'};
    const evidence = report.parserEvidence;
    requireEvidence(evidence?.revisionSha256 === revisionSha256 && evidence.language === 'python' &&
      evidence.languageVersion === '3.12.8' && evidence.sourcePath === path &&
      evidence.sourceSha256 === report.sourceSha256);
    const row = project({...report, topLevelNodes: evidence.topLevelNodes}, Buffer.from(source), path);
    if (!row) return {...result, status: 'INCOMPLETE'};
    count += row.tests.length;
    if (count > 256) return {...result, status: 'TRUNCATED'};
    rows.push(row);
  }
  rows.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return {...result, status: 'SCANNED', files: rows};
}

export async function discoverReviewedPythonTests({files, revisionSha256, signal, checkCapacity} = {}) {
  requireEvidence(typeof revisionSha256 === 'string' && sha.test(revisionSha256) &&
    Array.isArray(files) && files.length > 0 && files.length <= 32 && typeof checkCapacity === 'function');
  const reports = [];
  let total = 0;
  for (const {runtime, observation, source} of [...files]) {
    signal?.throwIfAborted();
    requireEvidence(observation?.profileId === profileId && observation.revisionSha256 === revisionSha256 &&
      source instanceof Uint8Array && source.length > 0 && source.length <= 1048576);
    total += source.length;
    requireEvidence(total <= 4 * 1048576 && await checkCapacity() === true);
    signal?.throwIfAborted();
    const {runId, definitionSha256} = observation;
    const bundle = await runtime.readBundle(runId);
    const expected = {runId, profileId, revisionSha256, definitionSha256};
    requireEvidence(await runtime.verifyStored(observation, expected, bundle) === true &&
      bundle.decision.body.executionEnvironment === 'QEMU_PYTHON_AST_V1');
    signal?.throwIfAborted();
    reports.push({report: bundle.report, source});
  }
  return discoverPythonTestDeclarations({files: reports, revisionSha256});
}
