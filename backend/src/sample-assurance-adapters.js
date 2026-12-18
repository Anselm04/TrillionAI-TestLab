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

export function sampleAssuranceAdapter(id, options = {}) {
  if (id === 'go-syntax') return goSyntaxSampleAdapter(options);
  if (id === 'typescript-syntax') return typeScriptSyntaxSampleAdapter();
  throw Error('Unregistered sample adapter');
}
