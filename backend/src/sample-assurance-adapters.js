import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {isAbsolute} from 'node:path';
import {canonicalGoSample, canonicalGoSyntaxReport, goSyntaxRequest} from './go-sample-assurance.js';
import {extractTypeScriptDeclarations, PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function pinnedBinary(binary) {
  if (typeof binary !== 'string' || !isAbsolute(binary) || binary.includes('\0') || binary.split('/').includes('..')) {
    throw Error('Pinned sample worker binary required');
  }
  return binary;
}

export function goSyntaxSampleAdapter({binary} = {}) {
  const worker = pinnedBinary(binary);
  return {
    id: 'isolated-go-1.27.5-syntax',
    language: 'go',
    mode: 'single-file-syntax',
    toolchain: 'go1.27.5',
    passingStatuses: Object.freeze(['PARSED']),
    bind: canonicalGoSample,
    canonicalize: canonicalGoSyntaxReport,
    async observe(bound) {
      const output = spawnSync(worker, [], {
        input: JSON.stringify(goSyntaxRequest(bound)),
        encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024,
        env: {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'}, shell: false
      });
      if (output.error || output.status !== 0 || !output.stdout) throw Error('Go syntax worker failed');
      return JSON.parse(output.stdout);
    }
  };
}

function canonicalTypeScriptReport(report, bound) {
  try {
    if (!report || report.schemaVersion !== 1 || report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        report.language !== 'typescript' || report.languageVersion !== `typescript@${PINNED_TYPESCRIPT_VERSION}` ||
        report.sourcePath !== bound.path || report.sourceSha256 !== bound.sourceSha256 ||
        report.sourceBytes !== bound.source.length || report.status !== report.parseStatus ||
        !['PARSED', 'FAILED', 'UNSUPPORTED'].includes(report.parseStatus) ||
        report.compiler?.name !== 'typescript' || report.compiler.version !== PINNED_TYPESCRIPT_VERSION ||
        report.compiler.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
        report.coverage?.jsx !== 'UNSUPPORTED' || report.coverage?.typeChecking !== 'NOT_IMPLEMENTED' ||
        report.coverage?.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.coverage?.grammar !== 'TYPESCRIPT_6.0.3_PARSE_ONLY') {
      return null;
    }
    const canonical = {
      schemaVersion: 1, status: report.status, parseStatus: report.parseStatus, sourcePath: report.sourcePath,
      sourceSha256: report.sourceSha256, sourceBytes: report.sourceBytes, language: report.language,
      languageVersion: report.languageVersion, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      topLevelNodes: report.topLevelNodes, symbols: report.symbols, dependencies: report.dependencies,
      completedCapabilities: report.completedCapabilities, diagnostics: report.diagnostics,
      compiler: report.compiler, coverage: report.coverage
    };
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

export function typeScriptSyntaxSampleAdapter() {
  return {
    id: 'isolated-typescript-6.0.3-syntax',
    language: 'typescript',
    mode: 'single-file-syntax',
    toolchain: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    passingStatuses: Object.freeze(['PARSED']),
    bind(sample) {
      const source = sample?.source;
      const path = sample?.path;
      if (typeof path !== 'string' || !['.ts', '.mts', '.cts'].includes(path.slice(path.lastIndexOf('.'))) ||
          path.length > 4096 || path.includes('\\') || path.includes('\0') ||
          path.split('/').some(part => !part || part === '.' || part === '..') ||
          typeof sample?.revisionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sample.revisionSha256) ||
          !(source instanceof Uint8Array) || source.length < 1 || source.length > 1024 * 1024) {
        throw Error('Invalid immutable TypeScript sample');
      }
      const bytes = Buffer.from(source);
      new TextDecoder('utf-8', {fatal: true}).decode(bytes);
      return Object.freeze({path, revisionSha256: sample.revisionSha256, sourceSha256: digest(bytes), source: bytes});
    },
    canonicalize: canonicalTypeScriptReport,
    async observe(bound) {
      return extractTypeScriptDeclarations(new TextDecoder('utf-8', {fatal: true}).decode(bound.source), bound.path);
    }
  };
}

const packagePathPattern = /^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9][A-Za-z0-9._~-]*){0,16}$/;
const typeStatuses = new Set(['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS', 'SYNTAX_ERROR', 'UNSUPPORTED_LAYOUT', 'TRUNCATED']);
const packageStatuses = new Set(['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS']);

function validGoPath(path) {
  if (typeof path !== 'string' || path.length < 4 || path.length > 4096 || path.includes('\\') || path.includes('\0') ||
      !path.endsWith('.go') || path.endsWith('_test.go')) return false;
  for (let index = 0; index < path.length; index += 1) {
    const code = path.charCodeAt(index);
    if (code < 32 || code === 127) return false;
  }
  return path.split('/').every(part => part && part !== '.' && part !== '..');
}

function submittedTypeManifest(source) {
  const text = new TextDecoder('utf-8', {fatal: true}).decode(source);
  const parsed = JSON.parse(text);
  if (!parsed || parsed.schemaVersion !== 1 || typeof parsed.modulePath !== 'string' ||
      parsed.modulePath.length > 256 || !packagePathPattern.test(parsed.modulePath) ||
      !Array.isArray(parsed.files) || parsed.files.length < 1 || parsed.files.length > 32) {
    throw Error('Invalid submitted Go type manifest');
  }
  const seen = new Set();
  let total = 0;
  const files = parsed.files.map(file => {
    if (!validGoPath(file?.path) || typeof file.sourceBase64 !== 'string' || seen.has(file.path)) {
      throw Error('Invalid submitted Go type manifest');
    }
    const bytes = Buffer.from(file.sourceBase64, 'base64');
    if (bytes.length < 1 || bytes.length > 64 * 1024 || bytes.toString('base64') !== file.sourceBase64) {
      throw Error('Invalid submitted Go type manifest');
    }
    total += bytes.length;
    new TextDecoder('utf-8', {fatal: true}).decode(bytes);
    seen.add(file.path);
    return {path: file.path, sourceSha256: digest(bytes), sourceBase64: file.sourceBase64};
  });
  if (total > 512 * 1024) throw Error('Invalid submitted Go type manifest');
  files.sort((left, right) => left.path < right.path ? -1 : left.path > right.path ? 1 : 0);
  const canonical = Buffer.from(JSON.stringify({schemaVersion: 1, modulePath: parsed.modulePath, files}));
  return {modulePath: parsed.modulePath, files, canonical};
}

function canonicalSubmittedTypeReport(report, bound) {
  try {
    const manifest = JSON.parse(Buffer.from(bound.source).toString('utf8'));
    const reason = report?.reason;
    const reasoned = {
      SYNTAX_ERROR: 'SUBMITTED_SOURCE_NOT_PARSED',
      TRUNCATED: 'AST_NODE_BUDGET_EXCEEDED'
    };
    if (!report || report.schemaVersion !== 1 || !typeStatuses.has(report.status) || report.executed !== false ||
        report.scope !== 'EXPLICIT_SUBMITTED_GO_FILES' || report.toolchain !== 'go1.27.5' || report.target !== 'gc/amd64' ||
        report.buildSelection !== 'NOT_EVALUATED' || report.modulePath !== manifest.modulePath ||
        report.revisionSha256 !== bound.revisionSha256 || report.semanticAnalysis !== undefined) return null;
    if (['CHECKED', 'TYPE_ERRORS', 'UNRESOLVED_IMPORTS'].includes(report.status)) {
      if (reason !== undefined) return null;
    } else if (report.status === 'UNSUPPORTED_LAYOUT') {
      if (!['INVALID_PACKAGE_DIRECTORY', 'PACKAGE_NAME_CONFLICT'].includes(reason)) return null;
    } else if (reason !== reasoned[report.status]) return null;
    if (!Array.isArray(report.files) || report.files.length !== manifest.files.length ||
        !Array.isArray(report.packages) || report.packages.length > 32 ||
        !Array.isArray(report.diagnostics) || report.diagnostics.length > 20 ||
        !Number.isSafeInteger(report.omittedDiagnostics) || report.omittedDiagnostics < 0 || report.omittedDiagnostics > 100000) {
      return null;
    }
    const files = [];
    for (let index = 0; index < manifest.files.length; index += 1) {
      const file = report.files[index];
      if (file?.path !== manifest.files[index].path || file.sourceSha256 !== manifest.files[index].sourceSha256) return null;
      files.push({path: file.path, sourceSha256: file.sourceSha256});
    }
    const packages = [];
    const seen = new Set();
    for (const item of report.packages) {
      if (typeof item?.packagePath !== 'string' || !packagePathPattern.test(item.packagePath) || seen.has(item.packagePath) ||
          !packageStatuses.has(item.status) ||
          !(item.packagePath === manifest.modulePath || item.packagePath.startsWith(manifest.modulePath + '/'))) return null;
      seen.add(item.packagePath);
      packages.push({packagePath: item.packagePath, status: item.status});
    }
    const packageOrder = [...packages].sort((left, right) => left.packagePath < right.packagePath ? -1 : 1);
    if (JSON.stringify(packages) !== JSON.stringify(packageOrder)) return null;
    if (report.status === 'CHECKED' && (packages.length < 1 || packages.some(item => item.status !== 'CHECKED') ||
        report.diagnostics.length !== 0 || report.omittedDiagnostics !== 0)) return null;
    if (report.status === 'TYPE_ERRORS' && !packages.some(item => item.status === 'TYPE_ERRORS')) return null;
    if (report.status === 'UNRESOLVED_IMPORTS' && !packages.some(item => item.status === 'UNRESOLVED_IMPORTS')) return null;
    const diagnostics = [];
    for (const item of report.diagnostics) {
      const {fileIndex, byteOffset, line, byteColumn} = item ?? {};
      if (![fileIndex, byteOffset, line, byteColumn].every(Number.isInteger) ||
          fileIndex < 0 || fileIndex >= files.length || byteOffset < 0 || line < 1 || byteColumn < 1 ||
          Object.keys(item).length !== 4) return null;
      diagnostics.push({fileIndex, byteOffset, line, byteColumn});
    }
    const canonical = {
      schemaVersion: 1, status: report.status, ...(reason === undefined ? {} : {reason}),
      scope: report.scope, toolchain: report.toolchain, target: report.target, buildSelection: report.buildSelection,
      modulePath: report.modulePath, revisionSha256: report.revisionSha256, files, packages, diagnostics,
      omittedDiagnostics: report.omittedDiagnostics, executed: false
    };
    return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
  } catch {
    return null;
  }
}

export function goSubmittedTypesSampleAdapter({binary} = {}) {
  const worker = pinnedBinary(binary);
  return {
    id: 'isolated-go-1.27.5-submitted-types',
    language: 'go',
    mode: 'submitted-module-types',
    toolchain: 'go1.27.5',
    passingStatuses: Object.freeze(['CHECKED']),
    bind(sample) {
      if (sample?.path !== 'submitted-types.json' || typeof sample.revisionSha256 !== 'string' ||
          !/^[a-f0-9]{64}$/.test(sample.revisionSha256) || !(sample.source instanceof Uint8Array) ||
          sample.source.length < 2 || sample.source.length > 1024 * 1024) {
        throw Error('Invalid submitted Go type manifest');
      }
      const manifest = submittedTypeManifest(Buffer.from(sample.source));
      return Object.freeze({
        path: 'submitted-types.json', revisionSha256: sample.revisionSha256,
        sourceSha256: digest(manifest.canonical), source: manifest.canonical
      });
    },
    canonicalize: canonicalSubmittedTypeReport,
    async observe(bound) {
      const manifest = submittedTypeManifest(Buffer.from(bound.source));
      const output = spawnSync(worker, ['--submitted-types'], {
        input: JSON.stringify({
          schemaVersion: 1, modulePath: manifest.modulePath, revisionSha256: bound.revisionSha256, files: manifest.files
        }),
        encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024,
        env: {PATH: '/usr/bin:/bin', LANG: 'C.UTF-8'}, shell: false
      });
      if (output.error || output.status !== 0 || !output.stdout) throw Error('Go submitted-type worker failed');
      return JSON.parse(output.stdout);
    }
  };
}

export function sampleAssuranceAdapter(id, options = {}) {
  if (id === 'go-syntax') return goSyntaxSampleAdapter(options);
  if (id === 'go-submitted-types') return goSubmittedTypesSampleAdapter(options);
  if (id === 'typescript-syntax') return typeScriptSyntaxSampleAdapter();
  throw Error('Unregistered sample adapter');
}
