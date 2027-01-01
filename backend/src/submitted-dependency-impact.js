import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {analyzeSubmittedProtobuf} from './protobuf-schema-analysis.js';
import {resolveSubmittedWebDependencies} from './web-static-dependencies.js';
import {describeDependencyGraph} from './dependency-cycles.js';
import {resolveParsedGoImports} from './go-submitted-imports.js';
import {resolveSubmittedPythonImports, submittedPythonDependencyRows} from './python-submitted-imports.js';
import {resolvedSubmittedScriptFile, resolveSubmittedJavaScriptAndTypeScriptDependencies} from './typescript-submitted-dependencies.js';

const sha = /^[a-f0-9]{64}$/;
const pathValid = value => typeof value === 'string' && value.length <= 4096 &&
  !/[\\\x00-\x1f\x7f]/.test(value) && value.split('/').every(part => part && part !== '.' && part !== '..');

function inventoryFor(inventory) {
  if (!Array.isArray(inventory) || inventory.length < 1 || inventory.length > 512) {
    throw Error('Bounded submitted dependency inventory required');
  }
  const files = new Map();
  for (const {path, sourceSha256} of inventory) {
    if (!pathValid(path) || typeof sourceSha256 !== 'string' || !sha.test(sourceSha256) || files.has(path)) {
      throw Error('Invalid submitted dependency inventory entry');
    }
    files.set(path, sourceSha256);
  }
  return files;
}

// Compose observed declarations only. A closed graph says nothing about
// runtime import hooks, build tags, FFI, external libraries or test coverage.
export function analyzeSubmittedDependencies({revisionSha256, inventory, scripts, python, go, web, protobuf} = {}) {
  if (typeof revisionSha256 !== 'string' || !sha.test(revisionSha256)) throw Error('Invalid dependency revision');
  const files = inventoryFor(inventory);
  const covered = new Map();
  let edges = 0;
  function add(path, language, sourceSha256, dependencies, complete) {
    if (!files.has(path) || files.get(path) !== sourceSha256 || covered.has(path) ||
        dependencies.some(target => !files.has(target))) throw Error('Dependency evidence does not match inventory');
    edges += dependencies.length;
    if (edges > 32768) throw Error('Submitted dependency edge budget exceeded');
    covered.set(path, {path, language, sourceSha256, dependencies: [...new Set(dependencies)].sort(), complete});
  }
  if (scripts !== undefined) {
    const analysis = resolveSubmittedJavaScriptAndTypeScriptDependencies(scripts.files, scripts.bindings);
    const sources = new Map(scripts.files.map(file => [file.path, file.source]));
    for (const file of analysis.files) {
      add(file.path, 'javascript-typescript', createHash('sha256').update(sources.get(file.path)).digest('hex'),
        file.imports.flatMap(edge => edge.resolvedPath === null ? [] : [edge.resolvedPath]),
        resolvedSubmittedScriptFile(file));
    }
  }
  if (python !== undefined) {
    const analysis = resolveSubmittedPythonImports({...python, revisionSha256});
    const sources = new Map(python.files.map(file => [file.sourceFile.path, file.sourceFile.sourceSha256]));
    for (const row of submittedPythonDependencyRows(analysis)) {
      add(row.path, 'python', sources.get(row.path), row.dependencies, row.complete);
    }
  }
  if (go !== undefined) {
    if (!Array.isArray(go.reports) || go.reports.length < 1 || go.reports.length > 128) throw Error('Invalid Go reports');
    const analysis = resolveParsedGoImports({
      ...go, revisionSha256, files: go.reports.map(report => ({path: report.sourcePath, sourceSha256: files.get(report.sourcePath)})),
    });
    const packages = new Map();
    for (const file of analysis.files) {
      const members = packages.get(file.packagePath) ?? [];
      members.push(file.path);
      packages.set(file.packagePath, members);
    }
    const conflicts = new Set(analysis.packageNameConflicts);
    for (const file of analysis.files) {
      const siblings = packages.get(file.packagePath).filter(path => path !== file.path);
      add(file.path, 'go', files.get(file.path), [...siblings, ...file.dependencies.flatMap(edge => edge.files)],
        !conflicts.has(file.packagePath) && file.dependencies.every(edge => edge.category === 'resolved'));
    }
  }
  if (protobuf !== undefined) {
    if (protobuf.revisionSha256 !== undefined && protobuf.revisionSha256 !== revisionSha256) {
      throw Error('Protobuf revision does not match dependency inventory');
    }
    const analysis = analyzeSubmittedProtobuf({revisionSha256, files: protobuf.files});
    // Retain direct edges even for invalid dependencies. Public re-exports
    // propagate through the reverse graph. Resolution uses a shared namespace,
    // so any ambiguous or incomplete input invalidates the set's closure.
    for (const report of analysis.files) {
      add(report.sourcePath, 'protobuf', report.sourceSha256,
        report.imports.filter(target => files.has(target)), analysis.status === 'DECLARATIONS_RESOLVED');
    }
  }
  if (web !== undefined) {
    for (const row of resolveSubmittedWebDependencies(web.files, files)) {
      add(row.path, row.language, row.sourceSha256, row.dependencies, row.complete);
    }
  }
  const rows = [...files.keys()].sort().map(path => covered.get(path) ?? {
    path, language: null, sourceSha256: files.get(path), dependencies: [], complete: false,
  });
  // Go package siblings are mutual analysis inputs, so graph cycles are
  // recheck groups. They do not diagnose circular runtime imports.
  const graph = describeDependencyGraph(new Map(rows.map(row => [row.path, new Set(row.dependencies)])));
  return {
    schemaVersion: 1, revisionSha256, status: rows.every(row => row.complete) ? 'DECLARATIONS_RECORDED' : 'PARTIAL',
    scope: 'SUBMITTED_STATIC_ANALYSIS_INPUTS', executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    rows, graph,
  };
}

// Reverse both graphs so removed edges and removed files still trigger recheck
// candidates. The output is advisory and never authorizes HCIE cache reuse.
export function compareSubmittedDependencyImpact(before, after) {
  const prior = analyzeSubmittedDependencies(before);
  const current = analyzeSubmittedDependencies(after);
  if (prior.revisionSha256 === current.revisionSha256) throw Error('Distinct dependency revisions required');

  const oldRows = new Map(prior.rows.map(row => [row.path, row]));
  const newRows = new Map(current.rows.map(row => [row.path, row]));
  const allPaths = [...new Set([...oldRows.keys(), ...newRows.keys()])].sort();
  const changed = allPaths.filter(path => !isDeepStrictEqual(oldRows.get(path), newRows.get(path)));
  const dependents = new Map(allPaths.map(path => [path, new Set()]));
  for (const {from, to} of [...prior.graph.edges, ...current.graph.edges]) dependents.get(to).add(from);
  const affected = new Set(changed);
  for (const path of affected) {
    for (const dependent of dependents.get(path)) affected.add(dependent);
  }
  return {
    schemaVersion: 1, beforeRevisionSha256: prior.revisionSha256, afterRevisionSha256: current.revisionSha256,
    status: prior.status === 'PARTIAL' || current.status === 'PARTIAL' ? 'PARTIAL' : 'DECLARED_IMPACT_RECORDED',
    changed, recheck: [...affected].filter(path => newRows.has(path)).sort(),
    removed: changed.filter(path => !newRows.has(path)),
    unresolved: allPaths.filter(path => oldRows.get(path)?.complete === false || newRows.get(path)?.complete === false),
    cacheReuseAuthorized: false, productionReady: false, deploymentAuthorized: false,
  };
}
