import {createHash} from 'node:crypto';
import ts from 'typescript';
import {parseJavaScriptGrammar} from './javascript-grammar.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Intra-file value bindings for one TypeScript file.
 * The sealed host cannot read any other path. Imports are recorded and not resolved.
 * This is not control-flow, data-flow, or whole-program semantic analysis.
 */
export function resolveIntraFileBindings(source, path, {includeJavaScript = false} = {}) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  const javaScript = includeJavaScript && ['.js', '.mjs', '.cjs'].includes(extension);
  if (!javaScript && !extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [], [], [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  if (javaScript) {
    const grammar = parseJavaScriptGrammar(source, path);
    if (grammar.parseStatus !== 'PARSED') return result(path, source, grammar.parseStatus, [], [], grammar.diagnostics, 'javascript');
  }
  const language = javaScript ? 'javascript' : 'typescript';
  const reads = [];
  const host = {
    getSourceFile: (fileName, languageVersion) => fileName === path
      ? ts.createSourceFile(fileName, source, languageVersion, true, javaScript ? ts.ScriptKind.JS : ts.ScriptKind.TS)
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
    ...(javaScript ? {allowJs: true} : {}),
    noResolve: true,
    noLib: true,
    strict: true,
    types: [],
    typeRoots: [],
    target: ts.ScriptTarget.Latest,
    module: ts.ModuleKind.ESNext,
  }, host);
  if (reads.some(fileName => fileName !== path)) throw Error('TypeScript binding resolution read outside the submitted file');
  const sourceFile = program.getSourceFile(path);
  const parseDiagnostics = sourceFile?.parseDiagnostics ?? [];
  if (!sourceFile || parseDiagnostics.length) {
    return result(path, source, 'FAILED', [], [], parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })), language);
  }
  const checker = program.getTypeChecker();
  const references = [];
  const modules = [];
  let overflow = false;
  function visit(node) {
    if (overflow) return;
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      modules.push({specifier: node.moduleSpecifier.text, status: 'UNRESOLVED'});
      if (modules.length > 500) overflow = true;
    }
    if (ts.isIdentifier(node) && isValueReference(node)) {
      const symbol = checker.getSymbolAtLocation(node);
      const declaration = symbol ? localDeclaration(symbol, sourceFile, includeJavaScript) : undefined;
      references.push(declaration
        ? {name: node.text, status: 'LOCAL', startByte: byte(sourceFile, node.getStart(sourceFile)), endByte: byte(sourceFile, node.end), declarationStartByte: byte(sourceFile, declaration.name?.getStart(sourceFile) ?? declaration.getStart(sourceFile))}
        : {name: node.text, status: 'UNRESOLVED', startByte: byte(sourceFile, node.getStart(sourceFile)), endByte: byte(sourceFile, node.end)});
      if (references.length > 2000) overflow = true;
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  if (overflow) return result(path, source, 'FAILED', [], [], [{severity: 'error', message: 'Binding budget exceeded'}], language);
  const status = references.some(reference => reference.status === 'UNRESOLVED') || modules.length
    ? 'UNRESOLVED_REMAINS' : 'RESOLVED_LOCAL';
  return result(path, source, status, references, modules, [], language);
}

export function isValueReference(node) {
  const parent = node.parent;
  if (!parent) return false;
  if (inTypePosition(node)) return false;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) return false;
  if (ts.isQualifiedName(parent) && parent.right === node) return false;
  if (ts.isLabeledStatement(parent) && parent.label === node) return false;
  if (ts.isImportSpecifier(parent) && (parent.name === node || parent.propertyName === node)) return false;
  if (parent.name === node && (ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) ||
      ts.isClassDeclaration(parent) || ts.isParameter(parent) || ts.isBindingElement(parent) ||
      ts.isFunctionExpression(parent) || ts.isClassExpression(parent) || ts.isImportClause(parent) ||
      ts.isNamespaceImport(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyDeclaration(parent) ||
      ts.isEnumDeclaration(parent) || ts.isInterfaceDeclaration(parent) || ts.isTypeAliasDeclaration(parent))) {
    return false;
  }
  return true;
}

function inTypePosition(node) {
  let current = node.parent;
  while (current) {
    if (ts.isTypeNode(current)) return true;
    current = current.parent;
  }
  return false;
}

function localDeclaration(symbol, sourceFile, unique) {
  const declarations = symbol.getDeclarations() ?? [];
  if (unique && declarations.length !== 1) return undefined;
  for (const declaration of declarations) {
    if (declaration.getSourceFile() === sourceFile) return declaration;
  }
  return undefined;
}

function byte(sourceFile, offset) {
  return Buffer.byteLength(sourceFile.text.slice(0, offset));
}

function result(path, source, status, references, modules, diagnostics, language = 'typescript') {
  return {
    schemaVersion: 1,
    status,
    parseStatus: status === 'UNSUPPORTED' ? 'UNSUPPORTED' : status === 'FAILED' ? 'FAILED' : 'PARSED',
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    language,
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY',
    references,
    modules,
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SINGLE_FILE',
      imports: 'NOT_RESOLVED',
      controlFlow: 'NOT_IMPLEMENTED',
      dataFlow: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
      semanticAnalysis: 'INTRA_FILE_BINDINGS_ONLY',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}
