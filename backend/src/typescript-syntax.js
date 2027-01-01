import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import ts from 'typescript';

export const PINNED_TYPESCRIPT_VERSION = '6.0.3';
export const PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 = '569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39';
const GRAMMAR = 'TYPESCRIPT_6.0.3_PARSE_ONLY';
const require = createRequire(import.meta.url);
const implementationPath = require.resolve('typescript');
const implementationHash = createHash('sha256').update(readFileSync(implementationPath)).digest('hex');
if (ts.version !== PINNED_TYPESCRIPT_VERSION || implementationHash !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256) {
  throw Error('Unpinned TypeScript compiler');
}

const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');
const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);

/**
 * Pinned TypeScript 6.0.3 syntactic parser.
 * createSourceFile does not type-check, emit or execute the submitted source.
 * JSX and .tsx remain unsupported. This is not semantic analysis.
 */
export function extractTypeScriptDeclarations(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return result(path, source, 'FAILED', parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })));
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
    language: 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    topLevelNodes: nodes,
    symbols,
    dependencies,
    completedCapabilities: parseStatus === 'PARSED' ? ['DECLARATIONS', 'IMPORTS', 'TYPE_SYNTAX', 'DECLARATION_RANGES'] : [],
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      truncated: false,
      grammar: GRAMMAR,
      jsx: 'UNSUPPORTED',
      typeChecking: 'NOT_IMPLEMENTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}

function collect(sourceFile) {
  const nodes = [];
  const symbols = [];
  const dependencies = [];
  let overflow = false;
  function pushDependency(entry) {
    dependencies.push(entry);
    if (dependencies.length > 500) overflow = true;
  }
  function visit(node) {
    if (overflow) return;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const kind = ts.isImportDeclaration(node) ? (node.importClause?.isTypeOnly ? 'import-type' : 'import') : 'export';
      pushDependency({specifier: node.moduleSpecifier.text, kind});
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference) && ts.isStringLiteral(node.moduleReference.expression)) {
      pushDependency({specifier: node.moduleReference.expression.text, kind: 'import-equals'});
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const argument = node.arguments[0];
      pushDependency(argument && ts.isStringLiteral(argument)
        ? {specifier: argument.text, kind: 'dynamic-import'}
        : {specifier: null, kind: 'dynamic-import', resolved: false});
    } else if (ts.isImportTypeNode(node)) {
      const argument = node.argument;
      pushDependency(ts.isLiteralTypeNode(argument) && ts.isStringLiteral(argument.literal)
        ? {specifier: argument.literal.text, kind: 'import-type'}
        : {specifier: null, kind: 'import-type', resolved: false});
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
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
  const exportedFlag = exported(statement);
  if (ts.isImportDeclaration(statement)) {
    return {ok: true, node: {kind: 'import', name: statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? statement.moduleSpecifier.text : null, exported: false}, symbols: importSymbols(statement.importClause)};
  }
  if (ts.isImportEqualsDeclaration(statement) && ts.isIdentifier(statement.name)) {
    return {ok: true, node: {kind: 'import-equals', name: statement.name.text, exported: exportedFlag}, symbols: [{name: statement.name.text, kind: 'import-equals', exported: exportedFlag}]};
  }
  if (ts.isExportDeclaration(statement) || ts.isExportAssignment(statement)) {
    const kind = ts.isExportAssignment(statement) ? 'export-default' : 'export';
    return {ok: true, node: {kind, name: null, exported: true}, symbols: []};
  }
  if (ts.isEmptyStatement(statement) || ts.isExpressionStatement(statement)) {
    return {ok: true, node: {kind: 'statement', name: null, exported: false}, symbols: []};
  }
  if (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) ||
      ts.isTypeAliasDeclaration(statement) || ts.isEnumDeclaration(statement)) {
    const kind = declarationKind(statement);
    const name = statement.name?.text ?? null;
    return {ok: true, node: {kind, name, exported: exportedFlag}, symbols: name ? [{name, kind, exported: exportedFlag}] : []};
  }
  if (ts.isModuleDeclaration(statement)) {
    if (!ts.isIdentifier(statement.name)) {
      const specifier = ts.isStringLiteral(statement.name) ? statement.name.text : null;
      return {ok: true, node: {kind: 'ambient-module', name: specifier, exported: exportedFlag}, symbols: []};
    }
    return {ok: true, node: {kind: 'namespace', name: statement.name.text, exported: exportedFlag}, symbols: [{name: statement.name.text, kind: 'namespace', exported: exportedFlag}]};
  }
  if (ts.isVariableStatement(statement)) {
    const kind = variableKind(statement.declarationList);
    const symbols = [];
    for (const declaration of statement.declarationList.declarations) {
      if (!bindNames(declaration.name, kind, exportedFlag, symbols)) {
        return {ok: false, message: 'Unsupported TypeScript binding shape'};
      }
    }
    return {ok: true, node: {kind, name: symbols[0]?.name ?? null, exported: exportedFlag}, symbols};
  }
  return {ok: false, message: 'Top-level TypeScript syntax is outside the recorded declaration scan'};
}

function declarationKind(statement) {
  if (ts.isFunctionDeclaration(statement)) return 'function';
  if (ts.isClassDeclaration(statement)) return 'class';
  if (ts.isInterfaceDeclaration(statement)) return 'interface';
  if (ts.isTypeAliasDeclaration(statement)) return 'type';
  return 'enum';
}

function variableKind(list) {
  if (list.flags & ts.NodeFlags.Const) return 'const';
  if (list.flags & ts.NodeFlags.Let) return 'let';
  return 'var';
}

function exported(node) {
  return node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword) ?? false;
}

function importSymbols(clause) {
  if (!clause) return [];
  const kind = clause.isTypeOnly ? 'import-type' : 'import';
  const symbols = [];
  if (clause.name) symbols.push({name: clause.name.text, kind, exported: false});
  const bindings = clause.namedBindings;
  if (bindings && ts.isNamespaceImport(bindings)) symbols.push({name: bindings.name.text, kind, exported: false});
  else if (bindings) {
    for (const element of bindings.elements) symbols.push({name: element.name.text, kind, exported: false});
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

/**
 * Single-file type check. noLib and noResolve stop the compiler from reading
 * the host filesystem or executing submitted source. This is not semantic
 * analysis of a program and it does not accept JSX.
 */
// Use compiler-recognized directives, not text searches: strings and ordinary
// comments do not disable checking. An assurance result must not overlook a
// real compiler suppression, even if every remaining diagnostic is absent.
export function typeCheckSuppressionDiagnostics(program) {
  return program.getSourceFiles().flatMap(file => {
    const directive = file.checkJsDirective?.enabled === false ? file.checkJsDirective : file.commentDirectives?.[0]?.range;
    return directive ? [{file, code: 90001, start: directive.pos, length: directive.end - directive.pos,
      messageText: 'Type-check suppression directives are outside this assurance profile'}] : [];
  });
}

export function typeCheckTypeScriptFile(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    return typeResult(path, source, 'UNSUPPORTED', [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  const reads = [];
  const host = {
    getSourceFile: (fileName, languageVersion) => fileName === path
      ? ts.createSourceFile(fileName, source, languageVersion, false, ts.ScriptKind.TS)
      : undefined,
    getDefaultLibFileName: () => 'lib.d.ts',
    writeFile: () => { throw Error('TypeScript emit is disabled'); },
    getCurrentDirectory: () => '/',
    getCanonicalFileName: fileName => fileName,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: fileName => fileName === path,
    readFile: fileName => { reads.push(fileName); return fileName === path ? source : undefined; },
    directoryExists: () => false,
    getDirectories: () => [],
  };
  const program = ts.createProgram([path], {
    noEmit: true,
    noResolve: true,
    noLib: true,
    strict: true,
    types: [],
    typeRoots: [],
    target: ts.ScriptTarget.Latest,
    module: ts.ModuleKind.ESNext,
  }, host);
  if (reads.some(fileName => fileName !== path)) throw Error('TypeScript type check read outside the submitted file');
  const allDiagnostics = [...ts.getPreEmitDiagnostics(program), ...typeCheckSuppressionDiagnostics(program)].map(diagnostic => ({
    severity: 'error',
    code: diagnostic.code,
    message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
    start: diagnostic.start ?? 0,
    length: diagnostic.length ?? 0,
  }));
  const libOmissions = allDiagnostics.filter(diagnostic => diagnostic.code === 2318);
  const diagnostics = allDiagnostics.filter(diagnostic => diagnostic.code !== 2318).slice(0, 20);
  return typeResult(path, source, diagnostics.length ? 'FAILED' : 'CHECKED', diagnostics, libOmissions.length);
}

function typeResult(path, source, typeStatus, diagnostics, omittedLibTypes = 0) {
  return {
    schemaVersion: 1,
    status: typeStatus,
    typeStatus,
    parseStatus: typeStatus === 'UNSUPPORTED' ? 'UNSUPPORTED' : 'PARSED',
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    language: 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      grammar: GRAMMAR,
      jsx: 'UNSUPPORTED',
      typeChecking: 'SINGLE_FILE_NO_LIB',
      moduleResolution: 'DISABLED',
      omittedLibTypes,
      semanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}
