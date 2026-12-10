import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
const extensions = new Set(['.ts', '.mts', '.cts']);
const extensionKind = new Map([['.ts', ts.Extension.Ts], ['.mts', ts.Extension.Mts], ['.cts', ts.Extension.Cts]]);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Type check a caller-supplied TypeScript set.
 * The host can read only those files. noLib omits the default library.
 * Bare specifiers resolve only through caller bindings into the set.
 * This does not execute source and it is not catalog semantic analysis.
 */
export function typeCheckSubmittedTypeScript(files, bindings) {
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
  const unsupported = [];
  const accepted = new Map();
  for (const [path, source] of byPath) {
    const extension = path.slice(path.lastIndexOf('.'));
    if (!extensions.has(extension)) unsupported.push(path);
    else accepted.set(path, source);
  }
  if (!accepted.size) {
    return report('UNSUPPORTED', [...byPath.keys()].sort().map(path => ({path, status: 'UNSUPPORTED'})), [], 0, total);
  }
  const reads = [];
  const host = {
    getSourceFile: (fileName, languageVersion) => {
      const source = accepted.get(fileName);
      return source === undefined ? undefined : ts.createSourceFile(fileName, source, languageVersion, false, ts.ScriptKind.TS);
    },
    getDefaultLibFileName: () => 'lib.d.ts',
    writeFile: () => { throw Error('TypeScript emit is disabled'); },
    getCurrentDirectory: () => '/',
    getCanonicalFileName: fileName => fileName,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: fileName => accepted.has(fileName),
    readFile: fileName => {
      reads.push(fileName);
      if (!accepted.has(fileName)) throw Error('TypeScript type check read outside the submitted set');
      return accepted.get(fileName);
    },
    directoryExists: () => false,
    getDirectories: () => [],
    readDirectory: () => [],
    realpath: fileName => fileName,
    getEnvironmentVariable: () => undefined,
    resolveTypeReferenceDirectives: names => names.map(() => undefined),
    resolveModuleNames: (moduleNames, containingFile) => moduleNames.map(specifier => {
      const resolved = resolveSpecifier(containingFile, specifier, accepted, bound);
      if (!resolved) return undefined;
      const extension = resolved.slice(resolved.lastIndexOf('.'));
      return {resolvedFileName: resolved, extension: extensionKind.get(extension), isExternalLibraryImport: false};
    }),
  };
  const roots = [...accepted.keys()].sort();
  const program = ts.createProgram(roots, {
    noEmit: true,
    noLib: true,
    strict: true,
    types: [],
    typeRoots: [],
    target: ts.ScriptTarget.Latest,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
  }, host);
  if (reads.some(fileName => !accepted.has(fileName))) throw Error('TypeScript type check read outside the submitted set');
  const seen = new Set(program.getSourceFiles().map(file => file.fileName));
  if ([...seen].some(fileName => !accepted.has(fileName))) throw Error('TypeScript type check loaded a file outside the submitted set');
  const allDiagnostics = ts.getPreEmitDiagnostics(program).map(diagnostic => ({
    severity: 'error',
    code: diagnostic.code,
    path: diagnostic.file?.fileName ?? null,
    message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
    start: diagnostic.start ?? 0,
    length: diagnostic.length ?? 0,
  }));
  const omittedLibTypes = allDiagnostics.filter(diagnostic => diagnostic.code === 2318).length;
  const diagnostics = allDiagnostics.filter(diagnostic => diagnostic.code !== 2318)
    .sort((left, right) => String(left.path).localeCompare(String(right.path)) || left.start - right.start)
    .slice(0, 20);
  const failed = new Set(diagnostics.map(diagnostic => diagnostic.path).filter(Boolean));
  const filesOut = [
    ...roots.map(path => ({path, status: failed.has(path) ? 'FAILED' : 'CHECKED'})),
    ...unsupported.sort().map(path => ({path, status: 'UNSUPPORTED'})),
  ];
  const typeStatus = diagnostics.length ? 'FAILED' : unsupported.length ? 'UNRESOLVED_REMAINS' : 'CHECKED';
  return report(typeStatus, filesOut, diagnostics, omittedLibTypes, total);
}

function report(typeStatus, files, diagnostics, omittedLibTypes, sourceBytes) {
  return {
    schemaVersion: 1,
    status: typeStatus,
    typeStatus,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    files,
    diagnostics,
    sourceBytes,
    language: 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SUBMITTED_SET',
      typeChecking: 'SUBMITTED_SET_NO_LIB',
      moduleResolution: 'SUBMITTED_RELATIVE_OR_CALLER_BOUND',
      hostFilesystem: 'NOT_READ',
      omittedLibTypes,
      libTypes: 'OMITTED',
      jsx: 'UNSUPPORTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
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

function resolveSpecifier(from, specifier, present, bindings) {
  const relative = resolveRelative(from, specifier, present);
  if (relative) return relative;
  const bound = bindings.get(specifier);
  return bound && present.has(bound) ? bound : null;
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
