import {discoverSubmittedTests} from './typescript-test-discovery.js';
import ts from 'typescript';
import {loadPinnedStandardLibrary} from './typescript-standard-library.js';
import {isValueReference} from './typescript-bindings.js';
import {resolveSubmittedSpecifier} from './typescript-submitted-dependencies.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION, typeCheckSuppressionDiagnostics} from './typescript-syntax.js';
const extensionKind = new Map([
  ['.ts', ts.Extension.Ts], ['.mts', ts.Extension.Mts], ['.cts', ts.Extension.Cts],
  ['.js', ts.Extension.Js], ['.mjs', ts.Extension.Mjs], ['.cjs', ts.Extension.Cjs],
]);
const jsExtensions = new Set(['.js', '.mjs', '.cjs']);

export function submittedTypeExtension(path, includeJavaScript) {
  const extension = path.slice(path.lastIndexOf('.'));
  return extensionKind.has(extension) && (includeJavaScript || !jsExtensions.has(extension)) ? extension : null;
}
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
  return typeCheckSubmittedFiles(files, bindings, false);
}

export function typeCheckSubmittedJavaScriptAndTypeScript(files, bindings) {
  return typeCheckSubmittedFiles(files, bindings, true);
}

export function resolveSubmittedJavaScriptAndTypeScriptBindings(files, bindings) {
  return typeCheckSubmittedFiles(files, bindings, true, true);
}

// Explicit opt-in profile; preserve the older no-library sample contract.
export function typeCheckSubmittedWithES2022(files, bindings) {
  return typeCheckSubmittedFiles(files, bindings, true, false, true);
}

function typeCheckSubmittedFiles(files, bindings, includeJavaScript, includeBindings = false, useStandardLibrary = false) {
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
    if (!submittedTypeExtension(path, includeJavaScript)) unsupported.push(path);
    else accepted.set(path, source);
  }
  if (!accepted.size) {
    const unsupportedReport = report('UNSUPPORTED', [...byPath.keys()].sort().map(path => ({path, status: 'UNSUPPORTED'})), [], 0, total, 0, includeJavaScript);
    return includeBindings ? {...bindingReport(unsupportedReport),
      testDiscovery:discoverSubmittedTests(null,bound,unsupported.sort())} : unsupportedReport;
  }
  const library = useStandardLibrary ? loadPinnedStandardLibrary() : null;
  const available = new Map([...accepted, ...(library?.sources ?? [])]);
  const reads = [];
  const host = {
    getSourceFile: (fileName, languageVersion) => {
      const source = available.get(fileName);
      if (source === undefined) return undefined;
      const extension = submittedTypeExtension(fileName, includeJavaScript);
      const scriptKind = jsExtensions.has(extension) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
      return ts.createSourceFile(fileName, source, languageVersion, false, scriptKind);
    },
    getDefaultLibFileName: () => 'lib.d.ts',
    writeFile: () => { throw Error('TypeScript emit is disabled'); },
    getCurrentDirectory: () => '/',
    getCanonicalFileName: fileName => fileName,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: fileName => available.has(fileName),
    readFile: fileName => {
      reads.push(fileName);
      if (!available.has(fileName)) throw Error('TypeScript type check read outside the registered inputs');
      return available.get(fileName);
    },
    directoryExists: () => false,
    getDirectories: () => [],
    readDirectory: () => [],
    realpath: fileName => fileName,
    getEnvironmentVariable: () => undefined,
    resolveTypeReferenceDirectives: names => names.map(() => undefined),
    resolveModuleNames: (moduleNames, containingFile) => moduleNames.map(specifier => {
      const resolved = resolveSubmittedSpecifier(containingFile, specifier, accepted, bound, includeJavaScript);
      if (!resolved) return undefined;
      const extension = resolved.slice(resolved.lastIndexOf('.'));
      return {resolvedFileName: resolved, extension: extensionKind.get(extension), isExternalLibraryImport: false};
    }),
  };
  const roots = [...accepted.keys()].sort();
  const program = ts.createProgram([...roots, ...(library?.sources.keys() ?? [])], {
    noEmit: true,
    ...(includeJavaScript ? {allowJs: true, checkJs: true} : {}),
    noLib: true,
    strict: true,
    types: [],
    typeRoots: [],
    target: useStandardLibrary ? ts.ScriptTarget.ES2022 : ts.ScriptTarget.Latest,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
  }, host);
  if (reads.some(fileName => !available.has(fileName))) throw Error('TypeScript type check read outside the submitted set');
  const seen = new Set(program.getSourceFiles().map(file => file.fileName));
  if ([...seen].some(fileName => !available.has(fileName))) throw Error('TypeScript type check loaded a file outside the submitted set');
  const allDiagnostics = ts.getPreEmitDiagnostics(program);
  const relevant = library ? [...allDiagnostics] : allDiagnostics.filter(diagnostic => diagnostic.code !== 2318);
  const omittedLibTypes = allDiagnostics.length - relevant.length;
  relevant.push(...typeCheckSuppressionDiagnostics(program));
  if (library) for (const file of program.getSourceFiles()) {
    if (!accepted.has(file.fileName)) continue;
    for (const reference of file.libReferenceDirectives ?? []) {
      const name = 'lib.' + reference.fileName.toLowerCase() + '.d.ts';
      if (![...library.sources.keys()].some(path => path.endsWith('/' + name))) {
        relevant.push({file, code: 90002, start: reference.pos, length: reference.end - reference.pos,
          messageText: 'Library reference is outside the pinned ES2022 profile'});
      }
    }
  }
  const failed = new Set(relevant.flatMap(diagnostic => diagnostic.file ? [diagnostic.file.fileName] : []));
  const diagnostics = relevant
    .sort((left, right) => String(left.file?.fileName ?? null).localeCompare(String(right.file?.fileName ?? null)) ||
      (left.start ?? 0) - (right.start ?? 0))
    .slice(0, 20).map(diagnostic => ({
      severity: 'error',
      code: diagnostic.code,
      path: diagnostic.file?.fileName ?? null,
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    }));
  const filesOut = [
    ...roots.map(path => ({path, status: failed.has(path) ? 'FAILED' : 'CHECKED'})),
    ...unsupported.sort().map(path => ({path, status: 'UNSUPPORTED'})),
  ];
  const typeStatus = relevant.length ? 'FAILED' : unsupported.length ? 'UNRESOLVED_REMAINS' : 'CHECKED';
  const typeReport = report(typeStatus, filesOut, diagnostics, omittedLibTypes, total, relevant.length - diagnostics.length, includeJavaScript);
  if (library) Object.assign(typeReport.coverage, {
    typeChecking: 'SUBMITTED_SET_CHECK_JS_PINNED_ES2022',
    hostFilesystem: 'PINNED_TOOLCHAIN_DECLARATIONS_ONLY',
    libTypes: 'PINNED_ES2022', standardLibrary: library.scope,
  });
  if (!includeBindings) return typeReport;
  return {...bindingReport(typeReport, typeStatus === 'CHECKED' ? program : undefined),
    testDiscovery:discoverSubmittedTests(program,bound,[...byPath.keys()].sort())};
}

function bindingReport(typeCheck, program) {
  const coverage = {
    scope: 'SUBMITTED_SET', bindings: 'IDENTIFIER_REFERENCES_WITH_SINGLE_VALUE_DECLARATION',
    coordinates: 'UTF16_CODE_UNITS', reachingDefinitions: 'NOT_DECIDED',
    hostFilesystem: 'NOT_READ', semanticAnalysis: 'NOT_IMPLEMENTED',
    calls: 'DIRECT_CROSS_MODULE_DECLARED_SIGNATURES',
    arguments: 'FIXED_POSITIONAL_IDENTIFIER_TO_PARAMETER',
    runtimeDispatch: 'NOT_DECIDED',
  };
  const result = {schemaVersion: 1, status: 'NOT_APPLICABLE', executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED', typeCheck, coverage, references: [], calls: []};
  if (!program) return result;

  const checker = program.getTypeChecker();
  const files = program.getSourceFiles();
  const submitted = new Set(files);
  const references = [];
  const calls = [];
  for (const file of files) {
    const pending = [file];
    while (pending.length) {
      const node = pending.pop();
      if (ts.isCallExpression(node)) {
        const call = crossModuleCall(node, file, checker, submitted);
        if (call) {
          if (calls.length >= 256) return {...result, status: 'TRUNCATED'};
          calls.push(call);
        }
      }
      if (ts.isIdentifier(node) && isValueReference(node) && !isModuleBindingOrPropertyName(node)) {
        if (references.length >= 2000) return {...result, status: 'TRUNCATED'};
        const symbol = ts.isShorthandPropertyAssignment(node.parent)
          ? checker.getShorthandAssignmentValueSymbol(node.parent)
          : checker.getSymbolAtLocation(node);
        const target = symbol && (symbol.flags & ts.SymbolFlags.Alias) ? checker.getAliasedSymbol(symbol) : symbol;
        const declarations = target?.getDeclarations() ?? [];
        const declaration = declarations.length === 1 && (target.flags & ts.SymbolFlags.Value) ? declarations[0] : null;
        const owner = declaration?.getSourceFile();
        const origin = submitted.has(owner) ? {
          path: owner.fileName, start: declaration.name?.getStart(owner) ?? declaration.getStart(owner),
        } : null;
        references.push({
          path: file.fileName, name: node.text, start: node.getStart(file), end: node.end,
          status: origin ? (owner === file ? 'LOCAL' : 'SUBMITTED_MODULE') : 'UNRESOLVED',
          origin,
        });
      }
      const children = [];
      ts.forEachChild(node, child => { children.push(child); });
      for (let index = children.length - 1; index >= 0; index--) pending.push(children[index]);
    }
  }
  return {...result,
    status: references.some(reference => !reference.origin) ? 'UNRESOLVED_REMAINS' : 'RECORDED',
    references, calls,
  };
}

function crossModuleCall(node, file, checker, submitted) {
  if (!ts.isIdentifier(node.expression) || node.questionDotToken) return null;
  const alias = checker.getSymbolAtLocation(node.expression);
  if (!alias || !(alias.flags & ts.SymbolFlags.Alias)) return null;
  const symbol = checker.getAliasedSymbol(alias);
  const target = symbol.valueDeclaration;
  const declaration = checker.getResolvedSignature(node)?.getDeclaration();
  if (!target || !declaration || !ts.isFunctionDeclaration(target) || !target.body ||
      declaration !== target || symbol.getDeclarations()?.length !== 1) return null;
  const owner = target.getSourceFile();
  if (owner === file || !submitted.has(owner)) return null;

  const parameters = target.parameters;
  const fixed = parameters.length === node.arguments.length &&
    parameters.every(parameter => ts.isIdentifier(parameter.name) && !parameter.dotDotDotToken &&
      !parameter.initializer && !parameter.questionToken && parameter.name.text !== 'this') &&
    node.arguments.every(argument => ts.isIdentifier(argument));
  return {
    path: file.fileName,
    start: node.expression.getStart(file),
    target: {path: owner.fileName, start: target.name?.getStart(owner) ?? target.getStart(owner)},
    status: fixed ? 'POSITIONAL_ARGUMENTS_BOUND' : 'SIGNATURE_ONLY',
    arguments: fixed ? node.arguments.map((argument, index) => ({
      name: argument.text, start: argument.getStart(file),
      parameter: parameters[index].name.text, parameterStart: parameters[index].name.getStart(owner),
    })) : [],
  };
}

function isModuleBindingOrPropertyName(node) {
  const parent = node.parent;
  return ts.isExportSpecifier(parent) || ts.isNamespaceExport(parent) || ts.isImportEqualsDeclaration(parent) ||
    (ts.isPropertyAssignment(parent) && parent.name === node) ||
    ((ts.isBreakStatement(parent) || ts.isContinueStatement(parent)) && parent.label === node);
}

function report(typeStatus, files, diagnostics, omittedLibTypes, sourceBytes, omittedDiagnostics, includeJavaScript) {
  return {
    schemaVersion: 1,
    status: typeStatus,
    typeStatus,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    files,
    diagnostics,
    sourceBytes,
    language: includeJavaScript ? 'javascript-typescript' : 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SUBMITTED_SET',
      typeChecking: includeJavaScript ? 'SUBMITTED_SET_CHECK_JS_NO_LIB' : 'SUBMITTED_SET_NO_LIB',
      moduleResolution: 'SUBMITTED_RELATIVE_OR_CALLER_BOUND',
      hostFilesystem: 'NOT_READ',
      omittedLibTypes,
      omittedDiagnostics,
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
