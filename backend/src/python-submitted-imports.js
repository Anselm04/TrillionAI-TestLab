const identifier = /^[_\p{XID_Start}][\p{XID_Continue}]*$/u;
const sha = /^[a-f0-9]{64}$/;
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');
const statuses = new Set(['PARSED', 'PARTIAL', 'FAILED', 'UNSUPPORTED']);

function modulePath(parts) {
  if (parts.at(-1) === '__init__.py') return {parts: parts.slice(0, -1), packageFile: true};
  if (parts.at(-1).endsWith('.py')) {
    return {parts: [...parts.slice(0, -1), parts.at(-1).slice(0, -3)], packageFile: false};
  }
  return {parts: [], packageFile: false};
}

// Resolves module declarations from the pinned AST adapter against one
// explicitly rooted regular-package layout. This never imports customer code.
export function resolveSubmittedPythonImports({files, revisionSha256, sourceRoot = ''} = {}) {
  if (!Array.isArray(files) || files.length < 1 || files.length > 128 ||
      typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
      (sourceRoot !== '' && !relativePath(sourceRoot))) throw Error('Invalid submitted Python set');
  const prefix = sourceRoot ? sourceRoot + '/' : '';
  const paths = new Set();
  const modules = new Map();
  const layouts = new Map();
  let dependencyCount = 0;
  for (const file of files) {
    const path = file?.sourceFile?.path;
    if (!relativePath(path) || !path.startsWith(prefix) || path === sourceRoot || paths.has(path) ||
        file.sourceFile.language !== 'python' || !statuses.has(file.parseStatus) || !Array.isArray(file.dependencies)) {
      throw Error('Invalid submitted Python parser result');
    }
    const complete = file.parseStatus === 'PARSED';
    if (complete && (file.coverage?.truncated !== false || file.parserEvidence?.revisionSha256 !== revisionSha256 ||
        file.parserEvidence.sourcePath !== path || !sha.test(file.sourceFile.sourceSha256) ||
        file.parserEvidence.sourceSha256 !== file.sourceFile.sourceSha256)) {
      throw Error('Submitted Python parser evidence does not match the revision');
    }
    paths.add(path);
    dependencyCount += file.dependencies.length;
    if (dependencyCount > 4096) throw Error('Submitted Python import budget exceeded');
    const layout = modulePath(path.slice(prefix.length).split('/'));
    if (!layout.parts.length || layout.parts.length > 32 || !layout.parts.every(part => identifier.test(part))) continue;
    layouts.set(path, layout);
    const name = layout.parts.join('.');
    const entries = modules.get(name) ?? [];
    entries.push({path, packageFile: layout.packageFile, complete});
    modules.set(name, entries);
  }

  function lookup(parts) {
    for (let index = 1; index <= parts.length; index++) {
      const entries = modules.get(parts.slice(0, index).join('.')) ?? [];
      if (entries.length > 1) return {reason: 'AMBIGUOUS_SUBMITTED_MODULE'};
      const entry = entries[0];
      if (!entry) return {reason: 'NO_SUBMITTED_REGULAR_MODULE'};
      if (!entry.complete) return {reason: 'INCOMPLETE_PARSER_EVIDENCE'};
      if (index === parts.length) return {path: entry.path, module: parts.join('.')};
      if (!entry.packageFile) return {reason: 'PARENT_IS_NOT_A_REGULAR_PACKAGE'};
    }
    return {reason: 'NO_SUBMITTED_REGULAR_MODULE'};
  }

  function resolve(path, requested) {
    const relative = requested.match(/^\.+/)?.[0].length ?? 0;
    const suffix = requested.slice(relative);
    const parts = suffix ? suffix.split('.') : [];
    if (parts.length > 32 || parts.some(part => !identifier.test(part))) return {reason: 'UNSUPPORTED_IMPORT_NAME'};
    if (!relative) return lookup(parts);
    const layout = layouts.get(path);
    if (!layout) return {reason: 'IMPORTER_PACKAGE_UNKNOWN'};
    const parent = layout.packageFile ? layout.parts : layout.parts.slice(0, -1);
    if (relative > parent.length) return {reason: 'RELATIVE_IMPORT_OUTSIDE_PACKAGE'};
    const context = lookup(parent);
    if (!context.path) return {reason: context.reason};
    const resolved = [...parent.slice(0, parent.length - relative + 1), ...parts];
    return resolved.length <= 32 ? lookup(resolved) : {reason: 'UNSUPPORTED_IMPORT_NAME'};
  }

  return {
    schemaVersion: 1, revisionSha256, sourceRoot, scope: 'SUBMITTED_REGULAR_PACKAGES',
    executed: false, runtimeResolution: 'NOT_EVALUATED', importedMembers: 'NOT_EVALUATED',
    files: files.map(file => {
      const path = file.sourceFile.path;
      return {
        path, parseStatus: file.parseStatus,
        imports: file.dependencies.map(dependency => {
          const requested = dependency?.requested;
          if (dependency?.kind !== 'PYTHON_IMPORT' || dependency.fromPath !== path ||
              typeof requested !== 'string' || requested.length < 1 || requested.length > 4096 ||
              typeof dependency.dependencyId !== 'string' || dependency.dependencyId.length > 128) {
            throw Error('Invalid submitted Python import declaration');
          }
          const result = file.parseStatus === 'PARSED' ? resolve(path, requested) : {reason: 'INCOMPLETE_PARSER_EVIDENCE'};
          return {dependencyId: dependency.dependencyId, requested, status: result.path ? 'MATCHED_SUBMITTED_PATH' : 'UNRESOLVED',
            toPath: result.path ?? null, module: result.module ?? null, unresolvedReason: result.reason ?? null};
        })
      };
    })
  };
}

function declaredTargets(imports, rootDepth) {
  const targets = new Set();
  for (const edge of imports) {
    if (edge.toPath === null) continue;
    targets.add(edge.toPath);
    const parts = edge.toPath.split('/');
    for (let depth = rootDepth + 1; depth < parts.length; depth++) {
      targets.add(parts.slice(0, depth).join('/') + '/__init__.py');
    }
  }
  return targets;
}

export function submittedPythonDependencyRows(resolution) {
  const rootDepth = resolution.sourceRoot ? resolution.sourceRoot.split('/').length : 0;
  return resolution.files.map(file => ({
    path: file.path,
    dependencies: [...declaredTargets(file.imports, rootDepth)].sort(),
    complete: file.parseStatus === 'PARSED' && file.imports.every(edge => edge.toPath !== null),
  }));
}

// Trace parser-declared imports only. A matching package contributes its
// submitted parent initializers, even if the importing file names only a leaf.
export function traceSubmittedPythonDependencies(input = {}) {
  const resolution = resolveSubmittedPythonImports(input);
  const {entryPath} = input;
  const sources = new Map(input.files.map(file => [file.sourceFile.path, file.sourceFile]));
  const byPath = new Map(resolution.files.map(file => [file.path, file]));
  const entry = byPath.get(entryPath);
  if (!entry) throw Error('Invalid submitted Python entry path');

  const result = {
    schemaVersion: 1, revisionSha256: resolution.revisionSha256, sourceRoot: resolution.sourceRoot,
    entryPath, scope: 'TRANSITIVE_SUBMITTED_IMPORT_DECLARATIONS',
    executed: false, runtimeResolution: 'NOT_EVALUATED', importedMembers: 'NOT_EVALUATED',
    status: 'INCOMPLETE_ENTRY_PARSER_EVIDENCE', files: [], unresolvedImports: []
  };
  if (entry.parseStatus !== 'PARSED') return result;

  const seen = new Set();
  const paths = [];
  function include(path) {
    if (!seen.has(path)) {
      seen.add(path);
      paths.push(path);
    }
  }
  include(entryPath);
  const neighbors = new Map(submittedPythonDependencyRows(resolution).map(file => [file.path, file.dependencies]));
  for (const path of paths) {
    for (const target of neighbors.get(path)) include(target);
  }
  for (const path of paths.sort()) {
    const {imports} = byPath.get(path);
    result.files.push({path, sourceSha256: sources.get(path).sourceSha256, imports});
    for (const edge of imports) {
      if (edge.status === 'UNRESOLVED') result.unresolvedImports.push({fromPath: path, ...edge});
    }
  }
  result.status = result.unresolvedImports.length ? 'UNRESOLVED_IMPORTS_REMAIN' : 'SUBMITTED_DECLARATIONS_TRACED';
  return result;
}

// These are syntactic declaration candidates. A package initializer, rebind,
// module hook, cycle, or a submodule fallback can change the runtime result.
export function matchSubmittedPythonMemberDeclarations(input = {}) {
  const resolution = resolveSubmittedPythonImports(input);
  const declared = new Map();
  for (const file of input.files) {
    const {path, sourceSha256} = file.sourceFile;
    if (file.parseStatus !== 'PARSED' || !Array.isArray(file.parserEvidence.topLevelNodes) ||
        !Array.isArray(file.symbols)) continue;
    if (file.symbols.length > 50000 || file.parserEvidence.topLevelNodes.length > 50000) {
      throw Error('Submitted Python declaration budget exceeded');
    }
    const ranges = new Set(file.parserEvidence.topLevelNodes
      .filter(node => ['FunctionDef', 'AsyncFunctionDef', 'ClassDef'].includes(node.kind))
      .map(node => `${node.startByte}:${node.endByte}:${node.kind === 'ClassDef' ? 'class' : 'function'}`));
    const names = new Map();
    for (const symbol of file.symbols) {
      if (symbol?.scopeId !== null || symbol.path !== path || symbol.sourceSha256 !== sourceSha256 ||
          typeof symbol.symbolId !== 'string' || !/^[A-Za-z0-9._:+-]{1,128}$/.test(symbol.symbolId) ||
          typeof symbol.name !== 'string' || !identifier.test(symbol.name) ||
          !ranges.has(`${symbol.startByte}:${symbol.endByte}:${symbol.kind}`)) continue;
      const prior = names.get(symbol.name);
      names.set(symbol.name, prior === undefined ? symbol.symbolId : null);
    }
    declared.set(path, names);
  }

  const members = [];
  for (const [index, file] of input.files.entries()) {
    const {path, imports} = resolution.files[index];
    for (const [edgeIndex, edge] of imports.entries()) {
      const imported = file.dependencies[edgeIndex].importedMembers;
      if (imported === undefined) continue;
      if (!Array.isArray(imported) || !imported.length || members.length + imported.length > 4096) {
        throw Error('Invalid Python imported member list');
      }
      for (const member of imported) {
        const {name, alias} = member ?? {};
        if (typeof name !== 'string' || name.length > 4096 || (name !== '*' && !identifier.test(name)) ||
            (alias !== null && (typeof alias !== 'string' || alias.length > 4096 || !identifier.test(alias))) ||
            (name === '*' && (alias !== null || imported.length !== 1))) {
          throw Error('Invalid Python imported member');
        }
        const candidates = edge.toPath === null ? undefined : declared.get(edge.toPath);
        const symbolId = candidates?.get(name);
        let status;
        if (name === '*') status = 'STAR_IMPORT_UNRESOLVED';
        else if (edge.toPath === null) status = 'MODULE_UNRESOLVED';
        else if (!candidates) status = 'DECLARATION_EVIDENCE_UNAVAILABLE';
        else if (symbolId === undefined) status = 'NO_DIRECT_DECLARATION';
        else if (symbolId === null) status = 'AMBIGUOUS_DECLARATION';
        else status = 'DECLARATION_CANDIDATE';
        members.push({fromPath: path, toPath: edge.toPath, dependencyId: edge.dependencyId,
          name, localName: name === '*' ? null : alias ?? name, status, symbolId: symbolId ?? null});
      }
    }
  }
  return {schemaVersion: 1, revisionSha256: resolution.revisionSha256, sourceRoot: resolution.sourceRoot,
    scope: 'SUBMITTED_IMPORT_DECLARATION_CANDIDATES', executed: false, runtimeResolution: 'NOT_EVALUATED', members};
}
