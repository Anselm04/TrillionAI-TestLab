import {createHash} from 'node:crypto';
import {isAbsolute, normalize} from 'node:path';

const sha = /^[a-f0-9]{64}$/;
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');
const hash = value => createHash('sha256').update(value).digest('hex');
const statuses = new Set(['STRUCTURED', 'UNRESOLVED_REMAINS', 'FAILED', 'TRUNCATED']);

/**
 * Bounded Python flow adapter. The executor MUST run the pinned analyzer inside
 * TestLab's approved isolated worker. This module never starts Python on the
 * coordinator and it rejects any claim of semantic analysis, proof, execution,
 * or whole-system assurance.
 */
export function createPythonBoundedFlowAdapter({
  execute, workerPath, approvedToolchain, maxSourceBytes = 8 * 1024 * 1024,
  maxOutputBytes = 384 * 1024, timeoutMs = 15000,
} = {}) {
  if (typeof execute !== 'function' || typeof workerPath !== 'string' || !isAbsolute(workerPath) ||
      normalize(workerPath) !== workerPath || workerPath.split('/').includes('..') || workerPath.includes('\0') ||
      /[\r\n]/.test(workerPath) || !approvedToolchain || approvedToolchain.pythonVersion !== '3.12.8' ||
      ![approvedToolchain.analyzerSha256, approvedToolchain.runtimeSha256].every(value => typeof value === 'string' && sha.test(value)) ||
      !Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 1 || maxSourceBytes > 8 * 1024 * 1024 ||
      maxOutputBytes !== 384 * 1024 || timeoutMs !== 15000) {
    throw Error('Invalid pinned Python bounded-flow adapter configuration');
  }
  const pinnedToolchain = Object.freeze({...approvedToolchain});
  return async function analyzePythonBoundedFlow({path, sourceBytes, revisionSha256, signal} = {}) {
    if (!relativePath(path) || typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
        !(Buffer.isBuffer(sourceBytes) || sourceBytes instanceof Uint8Array)) {
      throw Error('Invalid Python source scope');
    }
    const bytes = Buffer.from(sourceBytes);
    if (bytes.length > maxSourceBytes) throw Error('Python source byte budget exceeded');
    if (signal?.aborted) throw Error('Python bounded-flow analysis cancelled');
    const sourceSha256 = hash(bytes);
    const request = Buffer.from(JSON.stringify({
      schemaVersion: 1, path, revisionSha256, sourceSha256, sourceBase64: bytes.toString('base64'),
    }));
    if (request.length > 12 * 1024 * 1024) throw Error('Python bounded-flow request byte budget exceeded');
    const result = await execute({
      command: '/usr/local/bin/python3',
      args: ['-I', '-S', '-B', workerPath],
      input: request,
      timeoutMs, outputLimit: maxOutputBytes, signal,
      network: 'none', memoryMiB: 256, cpuSeconds: 10,
      readOnlySource: true, noSecrets: true,
    });
    if (signal?.aborted || result?.cleanupVerified !== true || result.exitCode !== 0 ||
        result.error || result.timedOut === true || result.truncated === true ||
        typeof result.stdout !== 'string' || Buffer.byteLength(result.stdout) > maxOutputBytes) {
      throw Error('Isolated Python flow execution or cleanup was not verified');
    }
    let parsed;
    try {
      parsed = JSON.parse(result.stdout);
    } catch {
      throw Error('Python flow analyzer returned invalid JSON');
    }
    const analyzer = parsed?.analyzer;
    const runtime = parsed?.runtime;
    const assurance = parsed?.assurance;
    if (parsed?.schemaVersion !== 1 || !statuses.has(parsed.status) ||
        parsed.executed !== false || parsed.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        parsed.sourcePath !== path || parsed.sourceSha256 !== sourceSha256 ||
        parsed.sourceBytes !== bytes.length || parsed.revisionSha256 !== revisionSha256 ||
        parsed.language !== 'python' || parsed.languageVersion !== pinnedToolchain.pythonVersion ||
        analyzer?.analyzerId !== 'testlab-python-bounded-flow' || analyzer?.analyzerVersion !== '0.1.0' ||
        analyzer.analyzerSha256 !== pinnedToolchain.analyzerSha256 ||
        analyzer.grammarId !== 'cpython-ast' || analyzer.grammarVersion !== '3.12.8' ||
        analyzer.runtimeSha256 !== pinnedToolchain.runtimeSha256 ||
        runtime?.implementation !== 'CPython' || runtime?.version !== pinnedToolchain.pythonVersion ||
        runtime?.uid !== 1000 || runtime?.gid !== 1000 ||
        runtime.runtimeSha256 !== pinnedToolchain.runtimeSha256 ||
        assurance?.wholeSystem !== 'NOT_ASSURED' || assurance?.proof !== 'NOT_A_PROOF' ||
        assurance?.semanticAnalysis !== 'NOT_IMPLEMENTED' || assurance?.executed !== false ||
        assurance?.customerRunStatus !== 'NOT_EXECUTED' ||
        parsed.coverage?.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        parsed.coverage?.wholeSystem !== 'NOT_ASSURED' || parsed.coverage?.proof !== 'NOT_A_PROOF' ||
        !Array.isArray(parsed.functions) || !Array.isArray(parsed.mutations) ||
        !Array.isArray(parsed.properties) || !Array.isArray(parsed.calls) ||
        !Array.isArray(parsed.flows) || !Array.isArray(parsed.recursion) ||
        !Array.isArray(parsed.dependencies) || !Array.isArray(parsed.diagnostics)) {
      throw Error('Python flow evidence does not match the approved toolchain and source');
    }
    const observed = (parsed.status === 'STRUCTURED' || parsed.status === 'UNRESOLVED_REMAINS') &&
      parsed.coverage.truncated !== true;
    return {
      status: parsed.status,
      sourceSha256,
      sourceBytes: bytes.length,
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      executionReportId: result.reportId ?? null,
      flowEvidence: observed ? {
        schemaVersion: 1,
        revisionSha256,
        sourcePath: path,
        sourceSha256,
        status: parsed.status,
        functions: parsed.functions,
        mutations: parsed.mutations,
        properties: parsed.properties,
        calls: parsed.calls,
        flows: parsed.flows,
        recursion: parsed.recursion,
        dependencies: parsed.dependencies,
        assurance: parsed.assurance,
        coverage: parsed.coverage,
      } : null,
      diagnostics: parsed.diagnostics,
      assurance: parsed.assurance,
      coverage: parsed.coverage,
      runtime: {
        implementation: runtime.implementation, version: runtime.version, uid: runtime.uid, gid: runtime.gid,
        executableSha256: runtime.executableSha256, librarySha256: runtime.librarySha256,
        runtimeSha256: runtime.runtimeSha256,
      },
    };
  };
}
