import ts from 'typescript';
import {cyclicDependencyGroups} from './dependency-cycles.js';
import {hasTypeScriptSyntax} from './javascript-grammar.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const javaScriptExtensions = new Set(['.js', '.mjs']);
const sourceExtensions = new Map([
  ['.js', ['.ts', '.d.ts']],
  ['.mjs', ['.mts', '.d.mts']],
  ['.cjs', ['.cts', '.d.cts']],
]);
const maxReExportHops = 8;
const maxLookupSteps = 256;
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Relative TypeScript dependencies inside a caller-supplied file set.
 * createSourceFile does not execute source and this module does not read the host disk.
 * Named re-exports and `export *` are followed only inside the set, at most eight hops.
 * Bare, node: and absolute specifiers resolve only when `bindings` maps them to a submitted path.
 * Namespace fields are syntactic property accesses, not object-property data flow.
 * This is not catalog semantic analysis.
 */
export function resolveSubmittedTypeScriptDependencies(files, bindings) {
  return resolveDependencies(files, bindings, false);
}

export function resolveSubmittedJavaScriptAndTypeScriptDependencies(files, bindings) {
  return resolveDependencies(files, bindings, true);
}

function resolveDependencies(files, bindings, includeJavaScript) {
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
  const bound = normalizeBindings(bindings, byPath);
  const parsed = [];
  for (const [path, source] of byPath) {
    const extension = path.slice(path.lastIndexOf('.'));
    const javaScript = includeJavaScript && javaScriptExtensions.has(extension);
    if (!extensions.has(extension) && !javaScript) {
      parsed.push({path, source, status: 'UNSUPPORTED', sourceFile: null, exports: emptyExports()});
      continue;
    }
    const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, javaScript ? ts.ScriptKind.JS : ts.ScriptKind.TS);
    if ((sourceFile.parseDiagnostics ?? []).length || (javaScript && hasTypeScriptSyntax(sourceFile))) {
      parsed.push({path, source, status: 'FAILED', sourceFile: null, exports: emptyExports()});
      continue;
    }
    parsed.push({path, source, status: 'PARSED', sourceFile, exports: collectExports(sourceFile)});
  }
  const present = new Map(parsed.filter(file => file.status === 'PARSED').map(file => [file.path, file]));
  const resolve = (path, specifier) => resolveSubmittedSpecifier(path, specifier, present, bound, includeJavaScript);
  const resolveExport = includeJavaScript ? resolve : (path, specifier) => resolveRelative(path, specifier, present);
  const filesOut = parsed.map(file => fileReport(file, present, resolve, resolveExport, includeJavaScript));
  const unresolved = filesOut.some(file => file.status !== 'PARSED' || file.unmodeled?.length || file.imports.some(item => !edgeResolved(item)));
  return {
    schemaVersion: 1,
    status: unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    files: filesOut,
    ...(includeJavaScript ? {graph: dependencyGraph(filesOut, unresolved)} : {}),
    coverage: {
      scope: 'SUBMITTED_SET',
      dependencies: 'RELATIVE_AND_CALLER_BOUND',
      reExports: includeJavaScript ? 'BOUNDED_RELATIVE_AND_CALLER_BOUND' : 'BOUNDED_RELATIVE',
      ...(includeJavaScript ? {moduleSyntax: 'STATIC_ES_MODULE_DECLARATIONS'} : {}),
      reExportDepth: maxReExportHops,
      aliases: 'IMPORT_RENAME_ONLY',
      namespaceFields: 'SYNTACTIC_PROPERTY_ACCESS',
      bareSpecifiers: 'CALLER_BOUND_OR_EXTERNAL',
      hostFilesystem: 'NOT_READ',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function dependencyGraph(files, unresolved) {
  const nodes = files.filter(file => file.status === 'PARSED').map(file => file.path).sort();
  const neighbors = new Map(nodes.map(path => [path, new Set()]));
  for (const file of files) {
    for (const entry of file.imports) {
      if (entry.resolvedPath !== null) neighbors.get(file.path).add(entry.resolvedPath);
    }
  }
  return {
    scope: 'SUBMITTED_STATIC_MODULE_DECLARATIONS',
    status: unresolved ? 'PARTIAL' : 'RECORDED',
    nodes,
    edges: nodes.flatMap(from => [...neighbors.get(from)].sort().map(to => ({from, to}))),
    cycles: cyclicDependencyGroups(neighbors),
  };
}

function normalizeBindings(bindings, byPath) {
  if (bindings == null) return new Map();
  if (typeof bindings !== 'object' || Array.isArray(bindings)) throw Error('Invalid submitted bindings');
  const map = new Map();
  for (const [specifier, target] of Object.entries(bindings)) {
    if (typeof specifier !== 'string' || specifier.length < 1 || specifier.length > 4096) throw Error('Invalid submitted binding');
    if (specifier.startsWith('./') || specifier.startsWith('../') || specifier.includes('\\') || specifier.includes('\0')) {
      throw Error('Invalid submitted binding');
    }
    if (!relativePath(target) || !byPath.has(target) || map.has(specifier)) throw Error('Invalid submitted binding');
    map.set(specifier, target);
  }
  if (map.size > 32) throw Error('Invalid submitted bindings');
  return map;
}

function emptyExports() {
  return {exported: new Set(), types: new Set(), named: new Map(), stars: [], namespaces: new Map()};
}

function collectExports(sourceFile) {
  const locals = new Set();
  const imported = new Map();
  const exported = new Set();
  const types = new Set();
  const named = new Map();
  const stars = [];
  const namespaces = new Map();
  for (const statement of sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && statement.importClause && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      collectImported(statement, imported);
    }
    const name = declarationName(statement);
    if (name && !ts.isExportDeclaration(statement) && !hasModifier(statement, ts.SyntaxKind.DefaultKeyword)) locals.add(name);
    if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) locals.add(declaration.name.text);
      }
    }
  }
  for (const statement of sourceFile.statements) {
    const isDefault = hasModifier(statement, ts.SyntaxKind.DefaultKeyword);
    if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement)) &&
        (hasExport(statement) || isDefault)) {
      if (isDefault) exported.add('default');
      else if (statement.name) exported.add(statement.name.text);
    }
    if ((ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) &&
        (hasExport(statement) || isDefault) && statement.name) {
      types.add(isDefault ? 'default' : statement.name.text);
    }
    if (ts.isVariableStatement(statement) && hasExport(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) exported.add(declaration.name.text);
      }
    }
    if (ts.isExportAssignment(statement)) exported.add('default');
    if (!ts.isExportDeclaration(statement)) continue;
    const typeOnly = statement.isTypeOnly === true;
    if (statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      const specifier = statement.moduleSpecifier.text;
      const clause = statement.exportClause;
      if (clause && ts.isNamedExports(clause)) {
        for (const element of clause.elements) rememberNamed(named, element.name.text, {
          local: (element.propertyName ?? element.name).text,
          specifier,
          typeOnly: typeOnly || element.isTypeOnly === true,
        });
      } else if (clause && ts.isNamespaceExport(clause)) {
        if (!namespaces.has(clause.name.text)) namespaces.set(clause.name.text, specifier);
      } else if (!clause) stars.push({specifier, typeOnly});
      continue;
    }
    const clause = statement.exportClause;
    if (!clause || !ts.isNamedExports(clause)) continue;
    for (const element of clause.elements) {
      const local = (element.propertyName ?? element.name).text;
      const published = element.name.text;
      const elementType = typeOnly || element.isTypeOnly === true;
      const binding = imported.get(local);
      if (binding?.namespace) {
        if (!namespaces.has(published)) namespaces.set(published, binding.specifier);
      } else if (binding) {
        rememberNamed(named, published, {
          local: binding.exported,
          specifier: binding.specifier,
          typeOnly: elementType || binding.typeOnly,
        });
      } else if (locals.has(local)) {
        if (elementType) types.add(published);
        else exported.add(published);
      }
    }
  }
  return {exported, types, named, stars, namespaces};
}

function rememberNamed(named, published, record) {
  if (!named.has(published)) named.set(published, record);
}

function collectImported(statement, imported) {
  const clause = statement.importClause;
  const specifier = statement.moduleSpecifier.text;
  const typeOnly = clause.isTypeOnly === true;
  if (clause.name) imported.set(clause.name.text, {specifier, exported: 'default', typeOnly, namespace: false});
  const bindings = clause.namedBindings;
  if (!bindings) return;
  if (ts.isNamespaceImport(bindings)) {
    imported.set(bindings.name.text, {specifier, exported: '*', typeOnly, namespace: true});
    return;
  }
  for (const element of bindings.elements) {
    imported.set(element.name.text, {
      specifier,
      exported: (element.propertyName ?? element.name).text,
      typeOnly: typeOnly || element.isTypeOnly === true,
      namespace: false,
    });
  }
}

function declarationName(statement) {
  if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isEnumDeclaration(statement) ||
      ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)) && statement.name) return statement.name.text;
  return null;
}

function hasExport(node) {
  return hasModifier(node, ts.SyntaxKind.ExportKeyword);
}

function hasModifier(node, kind) {
  return (node.modifiers ?? []).some(modifier => modifier.kind === kind);
}

function fileReport(file, present, resolve, resolveExport, includeJavaScript) {
  if (file.status !== 'PARSED') return {path: file.path, status: file.status, imports: []};
  const imports = [];
  for (const statement of file.sourceFile.statements) {
    if (ts.isImportDeclaration(statement) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      imports.push(dependency(file, statement.moduleSpecifier.text, importNames(statement), present, false, resolve, resolveExport, includeJavaScript));
    } else if (ts.isExportDeclaration(statement) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)) {
      imports.push(dependency(file, statement.moduleSpecifier.text, [], present, true, resolve, resolveExport, includeJavaScript));
    }
  }
  return {path: file.path, status: 'PARSED', imports,
    ...(includeJavaScript ? {unmodeled: unmodeledModuleSyntax(file.sourceFile)} : {})};
}

function unmodeledModuleSyntax(sourceFile) {
  const kinds = new Set();
  const pending = [sourceFile];
  while (pending.length) {
    const node = pending.pop();
    if (ts.isImportEqualsDeclaration(node) || (ts.isExportAssignment(node) && node.isExportEquals)) {
      kinds.add('COMMONJS');
    } else if (ts.isIdentifier(node) && ['require', 'module', 'exports'].includes(node.text)) {
      kinds.add('POSSIBLE_COMMONJS');
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      kinds.add('DYNAMIC_IMPORT');
    } else if (ts.isImportTypeNode(node)) {
      kinds.add('IMPORT_TYPE_EXPRESSION');
    } else if (ts.isJsxElement(node) || ts.isJsxFragment(node) || ts.isJsxSelfClosingElement(node)) {
      kinds.add('JSX');
    }
    ts.forEachChild(node, child => { pending.push(child); });
  }
  return [...kinds].sort();
}

function importNames(statement) {
  const clause = statement.importClause;
  if (!clause) return [];
  const typeOnly = clause.isTypeOnly === true;
  const names = [];
  if (clause.name) names.push({local: clause.name.text, exported: 'default', typeOnly, namespace: false});
  const bindings = clause.namedBindings;
  if (ts.isNamespaceImport(bindings)) names.push({local: bindings.name.text, exported: '*', typeOnly, namespace: true});
  else if (ts.isNamedImports(bindings)) {
    for (const element of bindings.elements) {
      names.push({
        local: element.name.text,
        exported: (element.propertyName ?? element.name).text,
        typeOnly: typeOnly || element.isTypeOnly === true,
        namespace: false,
      });
    }
  }
  return names;
}

function dependency(file, specifier, names, present, reexport, resolve, resolveExport, requireAllStars) {
  const resolved = resolve(file.path, specifier);
  const reportedNames = names.map(name => {
    if (name.namespace) return namespaceReport(file.sourceFile, name, resolved, present, resolveExport, requireAllStars);
    if (!resolved) {
      return {local: name.local, exported: name.exported, alias: name.local !== name.exported, status: 'UNRESOLVED', originPath: null, originName: null};
    }
    const found = lookupExport(resolved, name.exported, present, new Set(), 0, name.typeOnly, {steps: 0, resolveExport, requireAllStars});
    return {
      local: name.local,
      exported: name.exported,
      alias: name.local !== name.exported,
      status: found.status,
      originPath: found.originPath,
      originName: found.originName,
    };
  });
  let status = 'UNRESOLVED';
  if (resolved && reexport) status = 'RE_EXPORTED';
  else if (resolved) status = 'RESOLVED_SUBMITTED';
  else if (specifier.startsWith('./') || specifier.startsWith('../')) status = 'UNRESOLVED';
  else status = 'EXTERNAL_UNRESOLVED';
  return {specifier, status, resolvedPath: resolved, names: reportedNames};
}

function namespaceReport(sourceFile, name, resolved, present, resolveExport, requireAllStars) {
  const properties = referencedProperties(sourceFile, name.local);
  if (!resolved) {
    return {
      local: name.local, exported: '*', alias: false, status: 'UNRESOLVED',
      fields: properties.map(property => ({property, status: 'UNRESOLVED', originPath: null, originName: null})),
    };
  }
  if (!properties.length) return {local: name.local, exported: '*', alias: false, status: 'NAMESPACE_NOT_EXPANDED', fields: []};
  const fields = properties.map(property => {
    const found = lookupExport(resolved, property, present, new Set(), 0, name.typeOnly, {steps: 0, resolveExport, requireAllStars});
    return {property, status: found.status, originPath: found.originPath, originName: found.originName};
  });
  return {local: name.local, exported: '*', alias: false, status: 'NAMESPACE_EXPANDED', fields};
}

function referencedProperties(sourceFile, local) {
  const found = [];
  const seen = new Set();
  const visit = (node, shadowed) => {
    if (shadowed || shadowsBinding(node, local)) return;
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === local && ts.isIdentifier(node.name)) {
      if (!seen.has(node.name.text)) {
        seen.add(node.name.text);
        found.push(node.name.text);
      }
    }
    ts.forEachChild(node, child => visit(child, false));
  };
  visit(sourceFile, false);
  return found;
}

function shadowsBinding(node, local) {
  if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) || ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node)) {
    if ((node.parameters ?? []).some(parameter => bindsName(parameter.name, local))) return true;
    if (node.body && declaresName(node.body, local)) return true;
  }
  if ((ts.isClassDeclaration(node) || ts.isClassExpression(node)) && node.name?.text === local) return true;
  if (ts.isCatchClause(node) && node.variableDeclaration && bindsName(node.variableDeclaration.name, local)) return true;
  return false;
}

function declaresName(node, local) {
  let found = false;
  const visit = current => {
    if (found) return;
    if (ts.isVariableDeclaration(current) && bindsName(current.name, local)) found = true;
    else if ((ts.isFunctionDeclaration(current) || ts.isClassDeclaration(current)) && current.name?.text === local) found = true;
    else if (ts.isParameter(current) && bindsName(current.name, local)) found = true;
    else ts.forEachChild(current, visit);
  };
  ts.forEachChild(node, visit);
  return found;
}

function bindsName(name, local) {
  if (!name) return false;
  if (ts.isIdentifier(name)) return name.text === local;
  if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    return name.elements.some(element => element.name && bindsName(element.name, local));
  }
  return false;
}

function lookupExport(path, name, present, stack, depth, typeOnly, budget) {
  const missed = {status: 'NOT_EXPORTED', originPath: null, originName: null};
  if (depth > maxReExportHops || budget.steps >= maxLookupSteps) {
    budget.exhausted = true;
    return {status: 'CYCLE', originPath: null, originName: null};
  }
  const key = `${path}\0${name}\0${typeOnly ? 't' : 'v'}`;
  if (stack.has(key)) return {status: 'CYCLE', originPath: null, originName: null};
  budget.steps += 1;
  const file = present.get(path);
  if (!file) return {status: 'UNRESOLVED', originPath: null, originName: null};
  if (file.exports.namespaces.has(name)) return {status: 'NAMESPACE_NOT_EXPANDED', originPath: null, originName: null};
  if (file.exports.exported.has(name)) {
    return {status: typeOnly ? 'TYPE_EXPORTED' : 'EXPORTED', originPath: path, originName: name};
  }
  if (file.exports.types.has(name)) {
    return typeOnly
      ? {status: 'TYPE_EXPORTED', originPath: path, originName: name}
      : missed;
  }
  const link = file.exports.named.get(name);
  if (link) {
    if (link.typeOnly && !typeOnly) return missed;
    const next = budget.resolveExport(path, link.specifier);
    if (!next) return {status: 'UNRESOLVED', originPath: null, originName: null};
    stack.add(key);
    const found = lookupExport(next, link.local, present, stack, depth + 1, typeOnly || link.typeOnly, budget);
    stack.delete(key);
    return followResult(found, typeOnly || link.typeOnly);
  }
  if (name === 'default') return missed;
  let cycle = false;
  let incomplete = false;
  let candidate = null;
  for (const star of file.exports.stars) {
    if (star.typeOnly && !typeOnly) continue;
    const next = budget.resolveExport(path, star.specifier);
    if (!next) {
      if (budget.requireAllStars) incomplete = true;
      continue;
    }
    stack.add(key);
    const found = lookupExport(next, name, present, stack, depth + 1, typeOnly || star.typeOnly, budget);
    stack.delete(key);
    if (found.status === 'CYCLE') {
      cycle = true;
      continue;
    }
    if (found.status === 'AMBIGUOUS_EXPORT') return found;
    if (found.status === 'UNRESOLVED') incomplete = true;
    if (found.status === 'EXPORTED' || found.status === 'TYPE_EXPORTED' || found.status === 'RE_EXPORTED') {
      if (candidate && (candidate.originPath !== found.originPath || candidate.originName !== found.originName)) {
        return {status: 'AMBIGUOUS_EXPORT', originPath: null, originName: null};
      }
      candidate = followResult(found, typeOnly || star.typeOnly);
    }
  }
  if (budget.exhausted || (cycle && !candidate)) return {status: 'CYCLE', originPath: null, originName: null};
  if (incomplete) return {status: 'UNRESOLVED', originPath: null, originName: null};
  return candidate ?? missed;
}

function followResult(found, typeOnly) {
  if (found.status !== 'EXPORTED' && found.status !== 'TYPE_EXPORTED' && found.status !== 'RE_EXPORTED') return found;
  if (typeOnly) return {status: 'TYPE_EXPORTED', originPath: found.originPath, originName: found.originName};
  if (found.status === 'TYPE_EXPORTED') return {status: 'NOT_EXPORTED', originPath: null, originName: null};
  return {status: 'RE_EXPORTED', originPath: found.originPath, originName: found.originName};
}

function edgeResolved(item) {
  if (item.status !== 'RESOLVED_SUBMITTED' && item.status !== 'RE_EXPORTED') return false;
  return item.names.every(name => {
    if (name.status === 'EXPORTED' || name.status === 'TYPE_EXPORTED' || name.status === 'RE_EXPORTED') return true;
    if (name.status !== 'NAMESPACE_EXPANDED') return false;
    return name.fields.every(field => field.status === 'EXPORTED' || field.status === 'TYPE_EXPORTED' || field.status === 'RE_EXPORTED');
  });
}

export function resolveSubmittedSpecifier(from, specifier, present, bindings, includeJavaScript = false) {
  const relative = resolveRelative(from, specifier, present, includeJavaScript);
  if (relative) return relative;
  const bound = bindings.get(specifier);
  return bound && present.has(bound) ? bound : null;
}

function resolveRelative(from, specifier, present, includeJavaScript) {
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
  const substitutions = sourceExtensions.get(extension);
  if (substitutions) {
    const basename = normalized.slice(0, -extension.length);
    candidates.push(...substitutions.map(suffix => basename + suffix));
  } else if (!extensions.has(extension)) {
    candidates.push(`${normalized}.ts`, `${normalized}.mts`, `${normalized}.cts`, `${normalized}/index.ts`);
    if (includeJavaScript) candidates.push(`${normalized}.js`, `${normalized}.mjs`, `${normalized}.cjs`, `${normalized}/index.js`);
  }
  return candidates.find(candidate => present.has(candidate)) ?? null;
}
