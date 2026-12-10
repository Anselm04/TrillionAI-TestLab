import ts from 'typescript';
import {resolveSubmittedTypeScriptDependencies} from './typescript-submitted-dependencies.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const resolvedImport = new Set(['EXPORTED', 'RE_EXPORTED']);
const maxCalls = 256;
const maxDepth = 8;

/**
 * Direct calls inside a caller-supplied TypeScript set.
 * createSourceFile does not execute a call. Methods, callbacks and nested
 * functions are not targets. Expansion stops at eight hops or a cycle.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedCalls(files, bindings) {
  const dependencies = resolveSubmittedTypeScriptDependencies(files, bindings);
  const functions = new Map();
  const ambiguous = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const found = new Map();
    const dupes = new Set();
    for (const statement of sourceFile.statements) collectFunction(statement, found, dupes);
    for (const name of dupes) found.delete(name);
    functions.set(file.path, found);
    ambiguous.set(file.path, dupes);
  }
  const imports = importMaps(dependencies);
  const directCalls = [];
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = (node, enclosing) => {
      const next = functionLike(node) ? node : enclosing;
      if (ts.isCallExpression(node)) recordCall(file.path, node, next, functions, ambiguous, imports, directCalls, () => { overflow = true; });
      if (!overflow) ts.forEachChild(node, child => visit(child, next));
    };
    visit(sourceFile, null);
  }
  const expansions = overflow ? [] : expand(directCalls);
  const unresolved = directCalls.some(call => call.status !== 'RESOLVED');
  return {
    schemaVersion: 1,
    status: overflow ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    directCalls,
    expansions,
    coverage: {
      scope: 'SUBMITTED_SET',
      calls: 'DIRECT_IDENTIFIER_ONLY',
      depth: maxDepth,
      nestedFunctions: 'NOT_TARGETS',
      methods: 'NOT_MODELED',
      callbacks: 'NOT_FOLLOWED',
      hostFilesystem: 'NOT_READ',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function collectFunction(statement, found, dupes) {
  if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) addFunction(found, dupes, statement.name.text, statement);
  if (!ts.isVariableStatement(statement)) return;
  for (const declaration of statement.declarationList.declarations) {
    if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
    if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) {
      addFunction(found, dupes, declaration.name.text, declaration.initializer);
    }
  }
}

function addFunction(found, dupes, name, node) {
  if (found.has(name) || dupes.has(name)) {
    dupes.add(name);
    found.delete(name);
    return;
  }
  found.set(name, {parameters: (node.parameters ?? []).length});
}

function recordCall(path, node, enclosing, functions, ambiguous, imports, directCalls, overflow) {
  if (directCalls.length >= maxCalls) {
    overflow();
    return;
  }
  const caller = callerName(enclosing);
  if (!ts.isIdentifier(node.expression)) {
    directCalls.push({fromPath: path, fromFunction: caller, callee: null, status: 'INDIRECT_NOT_MODELED', toPath: null, toFunction: null});
    return;
  }
  const callee = node.expression.text;
  if (enclosing && (enclosing.parameters ?? []).some(parameter => ts.isIdentifier(parameter.name) && parameter.name.text === callee)) {
    directCalls.push({fromPath: path, fromFunction: caller, callee, status: 'PARAMETER_NOT_FOLLOWED', toPath: null, toFunction: null});
    return;
  }
  if (ambiguous.get(path)?.has(callee)) {
    directCalls.push({fromPath: path, fromFunction: caller, callee, status: 'AMBIGUOUS', toPath: null, toFunction: null});
    return;
  }
  if (functions.get(path)?.has(callee)) {
    directCalls.push({fromPath: path, fromFunction: caller, callee, status: 'RESOLVED', toPath: path, toFunction: callee});
    return;
  }
  const imported = imports.get(path)?.get(callee);
  const target = imported && resolvedImport.has(imported.status) ? functions.get(imported.originPath)?.get(imported.originName) : null;
  if (target) {
    directCalls.push({fromPath: path, fromFunction: caller, callee, status: 'RESOLVED', toPath: imported.originPath, toFunction: imported.originName});
    return;
  }
  directCalls.push({fromPath: path, fromFunction: caller, callee, status: 'NOT_RESOLVED', toPath: null, toFunction: null});
}

function expand(directCalls) {
  const outgoing = new Map();
  for (const call of directCalls) {
    if (call.status !== 'RESOLVED' || call.fromFunction === '<module>') continue;
    const key = `${call.fromPath}\0${call.fromFunction}`;
    const next = `${call.toPath}\0${call.toFunction}`;
    const list = outgoing.get(key) ?? [];
    if (!list.includes(next)) list.push(next);
    outgoing.set(key, list);
  }
  const expansions = [];
  for (const key of outgoing.keys()) {
    const seen = new Set();
    const stack = [{key, depth: 0}];
    while (stack.length && expansions.length < maxCalls) {
      const item = stack.pop();
      if (seen.has(item.key)) {
        const [path, name] = item.key.split('\0');
        expansions.push({from: key, path, name, depth: item.depth, status: 'CYCLE'});
        continue;
      }
      if (item.depth > maxDepth) {
        const [path, name] = item.key.split('\0');
        expansions.push({from: key, path, name, depth: item.depth, status: 'DEPTH_LIMIT'});
        continue;
      }
      seen.add(item.key);
      const [path, name] = item.key.split('\0');
      expansions.push({from: key, path, name, depth: item.depth, status: 'REACHED'});
      for (const next of outgoing.get(item.key) ?? []) stack.push({key: next, depth: item.depth + 1});
    }
  }
  return expansions;
}

function importMaps(dependencies) {
  const byFile = new Map();
  for (const file of dependencies.files) {
    const names = new Map();
    for (const item of file.imports ?? []) {
      for (const name of item.names ?? []) {
        if (name.exported === '*' || names.has(name.local)) continue;
        names.set(name.local, {status: name.status, originPath: name.originPath ?? null, originName: name.originName ?? null});
      }
    }
    byFile.set(file.path, names);
  }
  return byFile;
}

function callerName(enclosing) {
  if (!enclosing) return '<module>';
  if (enclosing.name && ts.isIdentifier(enclosing.name)) return enclosing.name.text;
  const parent = enclosing.parent;
  if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
  return '<anonymous>';
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
