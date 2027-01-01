import {createHash} from 'node:crypto';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const GRAMMAR = 'TYPESCRIPT_6.0.3_JAVASCRIPT_SYNTAX';
const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.js', '.mjs', '.cjs']);

const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Grammar-backed JavaScript parse. TypeScript 6.0.3 createSourceFile parses the
 * submitted text as ScriptKind.JS. This is not the ECMA-262 specification text,
 * not the bounded declaration scan, and it does not resolve, type-check or execute source.
 */
export function parseJavaScriptGrammar(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid JavaScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [{severity: 'info', message: 'Only .js, .mjs and .cjs are accepted; JSX and .jsx are unsupported'}]);
  }
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return result(path, source, 'FAILED', parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })));
  }
  if (hasTypeScriptSyntax(sourceFile)) {
    return result(path, source, 'FAILED', [{severity: 'error', message: 'TypeScript syntax is not accepted by the JavaScript grammar parser'}]);
  }
  const collected = collect(sourceFile);
  if (collected.status !== 'PARSED') return result(path, source, collected.status, collected.diagnostics);
  return result(path, source, 'PARSED', [], collected.nodes, collected.symbols, collected.dependencies);
}

function result(path, source, parseStatus, diagnostics, nodes = [], symbols = [], dependencies = []) {
  return {
    schemaVersion: 1,
    status: parseStatus,
    parseStatus,
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    language: 'javascript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    topLevelNodes: nodes,
    symbols,
    dependencies,
    completedCapabilities: parseStatus === 'PARSED' ? ['DECLARATIONS', 'IMPORTS', 'DECLARATION_RANGES'] : [],
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
      scriptKind: 'JS',
    },
    coverage: {
      truncated: false,
      grammar: GRAMMAR,
      ecma262: 'NOT_THE_OFFICIAL_GRAMMAR',
      jsx: 'UNSUPPORTED',
      boundedScan: 'UNCHANGED',
      typeChecking: 'NOT_IMPLEMENTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}

export function hasTypeScriptSyntax(sourceFile, {rejectJsx=false}={}) {
  let found = false;
  function visit(node) {
    if (found) return;
    if ((rejectJsx && (ts.isJsxElement(node) || ts.isJsxFragment(node) || ts.isJsxSelfClosingElement(node))) ||
        ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node) || ts.isEnumDeclaration(node) ||
        ts.isModuleDeclaration(node) || ts.isTypeParameterDeclaration(node) || ts.isAsExpression(node) ||
        ts.isTypeAssertionExpression(node) || ts.isSatisfiesExpression(node) || ts.isImportTypeNode(node) ||
        (ts.isHeritageClause(node) && node.token === ts.SyntaxKind.ImplementsKeyword) ||
        (ts.isImportClause(node) && node.isTypeOnly) ||
        (ts.isImportSpecifier(node) && node.isTypeOnly) ||
        (ts.isExportDeclaration(node) && node.isTypeOnly) ||
        (node.typeArguments && node.typeArguments.length > 0) ||
        (node.type && ts.isTypeNode(node.type))) {
      found = true;
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  return found;
}

function collect(sourceFile) {
  const nodes = [];
  const symbols = [];
  const dependencies = [];
  let overflow = false;
  let jsx = false;
  function pushDependency(entry) {
    dependencies.push(entry);
    if (dependencies.length > 500) overflow = true;
  }
  function visit(node) {
    if (overflow || jsx) return;
    if (ts.isJsxElement(node) || ts.isJsxFragment(node) || ts.isJsxSelfClosingElement(node)) {
      jsx = true;
      return;
    }
    if (ts.isImportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      pushDependency({specifier: node.moduleSpecifier.text, kind: 'import'});
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      pushDependency({specifier: node.moduleSpecifier.text, kind: 'export'});
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const argument = node.arguments[0];
      pushDependency(argument && ts.isStringLiteral(argument)
        ? {specifier: argument.text, kind: 'dynamic-import'}
        : {specifier: null, kind: 'dynamic-import', resolved: false});
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  if (jsx) return {status: 'UNSUPPORTED', diagnostics: [{severity: 'info', message: 'JSX is unsupported'}]};
  if (overflow) return {status: 'FAILED', diagnostics: [{severity: 'error', message: 'Import budget exceeded'}]};
  for (const statement of sourceFile.statements) {
    const extracted = statementSymbols(statement);
    if (!extracted.ok) return {status: 'UNSUPPORTED', diagnostics: [{severity: 'info', message: extracted.message}]};
    const range = span(sourceFile, statement.getStart(sourceFile, false), statement.end);
    if (extracted.node) nodes.push({...extracted.node, ...range});
    for (const symbol of extracted.symbols) {
      symbols.push({...symbol, ...range});
      if (symbols.length > 2000) return {status: 'FAILED', diagnostics: [{severity: 'error', message: 'Declaration budget exceeded'}]};
    }
  }
  return {status: 'PARSED', nodes, symbols, dependencies, diagnostics: []};
}

function statementSymbols(statement) {
  const exportedFlag = statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword) ?? false;
  if (ts.isImportDeclaration(statement)) {
    const specifier = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? statement.moduleSpecifier.text : null;
    return {ok: true, node: {kind: 'import', name: specifier, exported: false}, symbols: importSymbols(statement.importClause)};
  }
  if (ts.isExportDeclaration(statement) || ts.isExportAssignment(statement)) {
    return {ok: true, node: {kind: ts.isExportAssignment(statement) ? 'export-default' : 'export', name: null, exported: true}, symbols: []};
  }
  if (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) {
    const kind = ts.isFunctionDeclaration(statement) ? 'function' : 'class';
    const name = statement.name?.text ?? null;
    return {ok: true, node: {kind, name, exported: exportedFlag}, symbols: name ? [{name, kind, exported: exportedFlag}] : []};
  }
  if (ts.isVariableStatement(statement)) {
    const kind = variableKind(statement.declarationList);
    const symbols = [];
    for (const declaration of statement.declarationList.declarations) {
      if (!bindNames(declaration.name, kind, exportedFlag, symbols)) {
        return {ok: false, message: 'Unsupported JavaScript binding shape'};
      }
    }
    return {ok: true, node: {kind, name: symbols[0]?.name ?? null, exported: exportedFlag}, symbols};
  }
  return {ok: true, node: {kind: 'statement', name: null, exported: false}, symbols: []};
}

function variableKind(list) {
  if (list.flags & ts.NodeFlags.Const) return 'const';
  if (list.flags & ts.NodeFlags.Let) return 'let';
  return 'var';
}

function importSymbols(clause) {
  if (!clause) return [];
  const symbols = [];
  if (clause.name) symbols.push({name: clause.name.text, kind: 'import', exported: false});
  const bindings = clause.namedBindings;
  if (bindings && ts.isNamespaceImport(bindings)) symbols.push({name: bindings.name.text, kind: 'import', exported: false});
  else if (bindings) {
    for (const element of bindings.elements) symbols.push({name: element.name.text, kind: 'import', exported: false});
  }
  return symbols;
}

function bindNames(name, kind, exportedFlag, symbols) {
  if (ts.isIdentifier(name)) {
    symbols.push({name: name.text, kind, exported: exportedFlag});
    return true;
  }
  if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    for (const element of name.elements) {
      if (ts.isOmittedExpression(element)) continue;
      if (!ts.isBindingElement(element) || !bindNames(element.name, kind, exportedFlag, symbols)) return false;
    }
    return true;
  }
  return false;
}

function span(sourceFile, start, end) {
  return {
    startByte: Buffer.byteLength(sourceFile.text.slice(0, start)),
    endByte: Buffer.byteLength(sourceFile.text.slice(0, end)),
    startLine: sourceFile.getLineAndCharacterOfPosition(start).line + 1,
    endLine: sourceFile.getLineAndCharacterOfPosition(end).line + 1,
  };
}

