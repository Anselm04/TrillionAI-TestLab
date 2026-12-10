import ts from 'typescript';

const extensions = new Set(['.ts', '.mts', '.cts']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Relative TypeScript dependencies inside a caller-supplied file set.
 * createSourceFile does not execute source and this module does not read the host disk.
 * Bare, node: and absolute specifiers stay unresolved. Re-exports are not followed.
 * This is not catalog semantic analysis.
 */
export function resolveSubmittedTypeScriptDependencies(files) {
  if (!Array.isArray(files) || files.length < 1 || files.length > 32) throw Error('Invalid submitted TypeScript set');
  const byPath = new Map();
  let total = 0;
  for (const file of files) {
    if (!file || !relativePath(file.path) || typeof file.source !== 'string' || byPath.has(file.path)) {
      throw Error('Invalid submitted TypeScript file');
    }
    const bytes = Buffer.byteLength(file.source);
    if (bytes > 1024 * 1024) throw Error('Submitted TypeScript file exceeds its byte budget');
    total += bytes;
    if (total > 4 * 1024 * 1024) throw Error('Submitted TypeScript set exceeds its byte budget');
    byPath.set(file.path, file.source);
  }
  const parsed = [];
  for (const [path, source] of byPath) {
    const extension = path.slice(path.lastIndexOf('.'));
    if (!extensions.has(extension)) {
      parsed.push({path, source, status: 'UNSUPPORTED', sourceFile: null, exports: emptyExports(), reexports: []});
      continue;
    }
    const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    if ((sourceFile.parseDiagnostics ?? []).length) {
      parsed.push({path, source, status: 'FAILED', sourceFile: null, exports: emptyExports(), reexports: []});
      continue;
    }
    const symbols = collectExports(sourceFile);
    parsed.push({path, source, status: 'PARSED', sourceFile, ...symbols});
  }
  const present = new Map(parsed.filter(file => file.status === 'PARSED').map(file => [file.path, file]));
  const filesOut = parsed.map(file => fileReport(file, present));
  const unresolved = filesOut.some(file => file.status !== 'PARSED' || file.imports.some(item => item.status !== 'RESOLVED_SUBMITTED' || item.names.some(name => name.status !== 'EXPORTED' && name.status !== 'TYPE_EXPORTED')));
  return {
    schemaVersion: 1,
    status: unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    files: filesOut,
    coverage: {
      scope: 'SUBMITTED_SET',
      dependencies: 'RELATIVE_SPECIFIERS_ONLY',
      reExports: 'NOT_FOLLOWED',
      hostFilesystem: 'NOT_READ',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function emptyExports() {
  return {exported: new Set(), types: new Set(), reexportNames: new Set()};
}

function collectExports(sourceFile) {
  const locals = new Set();
  const imported = new Set();
  const exported = new Set();
  const types = new Set();
  const reexportNames = new Set();
  const reexports = [];
  for (const statement of sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && statement.importClause) collectImported(statement.importClause, imported);
    const name = declarationName(statement);
    if (name && !ts.isExportDeclaration(statement)) locals.add(name);
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) locals.add(declaration.name.text);
      }
    }
  }
  for (const statement of sourceFile.statements) {
    if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement)) &&
        hasExport(statement) && statement.name) exported.add(statement.name.text);
    if ((ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) && hasExport(statement) && statement.name) {
      types.add(statement.name.text);
    }
    if (ts.isVariableStatement(statement) && hasExport(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) exported.add(declaration.name.text);
      }
    }
    if (ts.isExportAssignment(statement)) exported.add('default');
    if (!ts.isExportDeclaration(statement)) continue;
    if (statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      reexports.push(statement.moduleSpecifier.text);
      const clause = statement.exportClause;
      if (clause && ts.isNamedExports(clause)) {
        for (const element of clause.elements) reexportNames.add(element.name.text);
      } else if (clause && ts.isNamespaceExport(clause)) reexportNames.add('*');
      else if (!clause) reexportNames.add('*');
      continue;
    }
    const clause = statement.exportClause;
    if (!clause || !ts.isNamedExports(clause)) continue;
    for (const element of clause.elements) {
      const local = (element.propertyName ?? element.name).text;
      const published = element.name.text;
      if (locals.has(local)) exported.add(published);
      else if (imported.has(local)) reexportNames.add(published);
    }
  }
  return {exports: {exported, types, reexportNames}, reexports};
}

function collectImported(clause, imported) {
  if (clause.name) imported.add(clause.name.text);
  const bindings = clause.namedBindings;
  if (!bindings) return;
  if (ts.isNamespaceImport(bindings)) imported.add(bindings.name.text);
  else for (const element of bindings.elements) imported.add(element.name.text);
}

function declarationName(statement) {
  if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement) ||
      ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) && statement.name) return statement.name.text;
  return null;
}

function hasExport(node) {
  return (node.modifiers ?? []).some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword);
}

function fileReport(file, present) {
  if (file.status !== 'PARSED') {
    return {path: file.path, status: file.status, imports: []};
  }
  const imports = [];
  for (const statement of file.sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      imports.push(dependency(file.path, statement.moduleSpecifier.text, importNames(statement), present, false));
    } else if (ts.isExportDeclaration(statement) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      imports.push(dependency(file.path, statement.moduleSpecifier.text, [], present, true));
    }
  }
  return {path: file.path, status: 'PARSED', imports};
}

function importNames(statement) {
  const clause = statement.importClause;
  if (!clause) return [];
  const typeOnly = clause.isTypeOnly === true;
  const names = [];
  if (clause.name) names.push({local: clause.name.text, exported: 'default', typeOnly});
  const bindings = clause.namedBindings;
  if (ts.isNamespaceImport(bindings)) names.push({local: bindings.name.text, exported: '*', typeOnly, namespace: true});
  else if (ts.isNamedImports(bindings)) {
    for (const element of bindings.elements) {
      names.push({
        local: element.name.text,
        exported: (element.propertyName ?? element.name).text,
        typeOnly: typeOnly || element.isTypeOnly === true,
      });
    }
  }
  return names;
}

function dependency(from, specifier, names, present, reexport) {
  const resolved = resolveRelative(from, specifier, present);
  const target = resolved ? present.get(resolved) : null;
  const reportedNames = names.map(name => {
    if (name.namespace) return {local: name.local, exported: '*', status: 'NAMESPACE_NOT_EXPANDED'};
    if (!target) return {local: name.local, exported: name.exported, status: 'UNRESOLVED'};
    if (name.typeOnly && target.exports.types.has(name.exported)) return {local: name.local, exported: name.exported, status: 'TYPE_EXPORTED'};
    if (target.exports.exported.has(name.exported)) return {local: name.local, exported: name.exported, status: name.typeOnly ? 'TYPE_EXPORTED' : 'EXPORTED'};
    if (target.exports.reexportNames.has(name.exported) || target.exports.reexportNames.has('*')) {
      return {local: name.local, exported: name.exported, status: 'RE_EXPORT_NOT_FOLLOWED'};
    }
    return {local: name.local, exported: name.exported, status: 'NOT_EXPORTED'};
  });
  let status = 'UNRESOLVED';
  if (reexport) status = resolved ? 'RE_EXPORT_NOT_FOLLOWED' : 'UNRESOLVED';
  else if (resolved) status = 'RESOLVED_SUBMITTED';
  else if (specifier.startsWith('./') || specifier.startsWith('../')) status = 'UNRESOLVED';
  else status = 'EXTERNAL_UNRESOLVED';
  return {specifier, status, resolvedPath: resolved, names: reportedNames};
}

function resolveRelative(from, specifier, present) {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return null;
  if (specifier.includes('\\') || specifier.includes('\0')) return null;
  const directory = from.includes('/') ? from.slice(0, from.lastIndexOf('/')) : '';
  const parts = [];
  for (const part of `${directory}/${specifier}`.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (!parts.length) return null;
      parts.pop();
      continue;
    }
    parts.push(part);
  }
  const normalized = parts.join('/');
  const candidates = [normalized];
  const extension = normalized.slice(normalized.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    candidates.push(`${normalized}.ts`, `${normalized}.mts`, `${normalized}.cts`, `${normalized}/index.ts`);
  }
  return candidates.find(candidate => present.has(candidate)) ?? null;
}
