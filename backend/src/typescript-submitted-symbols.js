import ts from 'typescript';
import {resolveSubmittedTypeScriptDependencies} from './typescript-submitted-dependencies.js';
import {summarizeSyntacticDataFlow} from './typescript-syntactic-dataflow.js';

const resolvedImport = new Set(['EXPORTED', 'RE_EXPORTED', 'TYPE_EXPORTED']);

/**
 * Join intra-file reads with import bindings inside a caller-supplied set.
 * A direct `const alias = imported` copy is followed. Object fields, calls and
 * the host filesystem are not. This does not change pinned reaching definitions
 * and it is not catalog semantic analysis.
 */
export function summarizeSubmittedSymbols(files, bindings) {
  const dependencies = resolveSubmittedTypeScriptDependencies(files, bindings);
  const imports = importMaps(dependencies);
  const reads = [];
  const fields = [];
  let overflow = false;
  for (const file of dependencies.files) {
    for (const item of file.imports ?? []) {
      for (const name of item.names ?? []) {
        if (name.exported !== '*') continue;
        for (const field of name.fields ?? []) {
          if (fields.length >= 256) overflow = true;
          else fields.push({
            path: file.path, namespace: name.local, property: field.property, status: field.status,
            originPath: field.originPath ?? null, originName: field.originName ?? null,
          });
        }
      }
    }
    if (file.status !== 'PARSED') continue;
    const source = files.find(item => item.path === file.path)?.source;
    const flow = summarizeSyntacticDataFlow(source, file.path);
    const aliases = stableAliases(source, imports.get(file.path) ?? new Map());
    for (const read of flow.reads ?? []) {
      if (reads.length >= 2000) {
        overflow = true;
        break;
      }
      const imported = imports.get(file.path)?.get(read.name);
      const alias = aliases.get(read.name);
      if (imported?.kind === 'named' && read.status === 'NOT_MODELED') {
        reads.push({
          path: file.path, name: read.name, startByte: read.startByte, endByte: read.endByte,
          status: resolvedImport.has(imported.status) ? 'IMPORTED' : imported.status,
          originPath: imported.originPath, originName: imported.originName, intraFileStatus: read.status,
        });
      } else if (alias && (read.status === 'REACHING' || read.status === 'NOT_MODELED')) {
        reads.push({
          path: file.path, name: read.name, startByte: read.startByte, endByte: read.endByte,
          status: 'ALIAS_OF_IMPORT', originPath: alias.originPath, originName: alias.originName,
          intraFileStatus: read.status,
        });
      } else if (read.status === 'REACHING') {
        reads.push({
          path: file.path, name: read.name, startByte: read.startByte, endByte: read.endByte,
          status: 'INTRA_FILE', originPath: null, originName: null, intraFileStatus: read.status,
          definitionIds: read.definitionIds,
        });
      }
    }
  }
  return {
    schemaVersion: 1,
    status: overflow ? 'FAILED' : dependencies.status,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    reads,
    fields,
    coverage: {
      scope: 'SUBMITTED_SET',
      symbols: 'IMPORT_BINDINGS_AND_DIRECT_ALIASES',
      aliasDepth: 8,
      objectFields: 'NOT_MODELED',
      namespaceFields: 'SYNTACTIC_PROPERTY_ACCESS',
      calls: 'NOT_MODELED',
      hostFilesystem: dependencies.coverage.hostFilesystem,
      pinnedDataFlow: 'NOT_MUTATED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function importMaps(dependencies) {
  const byFile = new Map();
  for (const file of dependencies.files) {
    const names = new Map();
    for (const item of file.imports ?? []) {
      for (const name of item.names ?? []) {
        if (names.has(name.local)) continue;
        names.set(name.local, name.exported === '*'
          ? {kind: 'namespace', status: name.status}
          : {kind: 'named', status: name.status, originPath: name.originPath ?? null, originName: name.originName ?? null});
      }
    }
    byFile.set(file.path, names);
  }
  return byFile;
}

function stableAliases(source, imports) {
  const aliases = new Map();
  const unstable = new Set();
  const sourceFile = ts.createSourceFile('submitted.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const visit = node => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(node.left)) {
      unstable.add(node.left.text);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isIdentifier(node.initializer) && !imports.has(node.name.text)) {
      const origin = lookup(node.initializer.text, imports, aliases, 0);
      if (origin) aliases.set(node.name.text, origin);
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  for (const name of unstable) aliases.delete(name);
  return aliases;
}

function lookup(name, imports, aliases, depth) {
  if (depth > 8) return null;
  const imported = imports.get(name);
  if (imported?.kind === 'named' && resolvedImport.has(imported.status)) {
    return {originPath: imported.originPath, originName: imported.originName};
  }
  const alias = aliases.get(name);
  if (!alias) return null;
  return lookup(alias.originName, imports, aliases, depth + 1) ?? alias;
}
