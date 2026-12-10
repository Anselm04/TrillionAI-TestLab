import {createHash} from 'node:crypto';
import {isAbsolute, normalize} from 'node:path';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const sha = /^[a-f0-9]{64}$/;
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');
const hash = value => createHash('sha256').update(value).digest('hex');

/**
 * Syntactic control-flow adapter. The executor must be the approved isolated worker.
 * This module never starts Node for customer source on the coordinator.
 * It rejects a result that claims execution, data flow, or semantic analysis.
 */
export function createTypeScriptControlFlowAdapter({execute, workerPath, maxSourceBytes = 1024 * 1024, timeoutMs = 10000} = {}) {
  if (typeof execute !== 'function' || typeof workerPath !== 'string' || !isAbsolute(workerPath) ||
      normalize(workerPath) !== workerPath || workerPath.includes('\0') || /[\r\n]/.test(workerPath) ||
      !Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 1 || maxSourceBytes > 1024 * 1024 || timeoutMs !== 10000) {
    throw Error('Invalid TypeScript control-flow adapter configuration');
  }
  return async function analyzeTypeScriptControlFlow({path, sourceBytes, revisionSha256, signal} = {}) {
    if (!relativePath(path) || typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
        !(Buffer.isBuffer(sourceBytes) || sourceBytes instanceof Uint8Array)) throw Error('Invalid TypeScript source scope');
    const bytes = Buffer.from(sourceBytes);
    if (bytes.length > maxSourceBytes) throw Error('TypeScript source byte budget exceeded');
    if (signal?.aborted) throw Error('TypeScript control-flow analysis cancelled');
    const sourceSha256 = hash(bytes);
    const request = Buffer.from(JSON.stringify({schemaVersion: 1, path, revisionSha256, sourceSha256, sourceBase64: bytes.toString('base64')}));
    const result = await execute({
      command: '/usr/local/bin/node', args: [workerPath], input: request, timeoutMs, outputLimit: 256 * 1024, signal,
      network: 'none', memoryMiB: 256, cpuSeconds: 10, readOnlySource: true, noSecrets: true,
    });
    if (signal?.aborted || result?.cleanupVerified !== true || result.exitCode !== 0 || result.error || result.timedOut === true ||
        result.truncated === true || typeof result.stdout !== 'string') {
      throw Error('Isolated TypeScript control-flow execution or cleanup was not verified');
    }
    let parsed;
    try { parsed = JSON.parse(result.stdout); } catch { throw Error('TypeScript control-flow worker returned invalid JSON'); }
    if (parsed?.schemaVersion !== 1 || parsed.executed !== false || parsed.sourcePath !== path || parsed.sourceSha256 !== sourceSha256 ||
        parsed.revisionSha256 !== revisionSha256 || !['STRUCTURED', 'UNRESOLVED_REMAINS', 'FAILED', 'UNSUPPORTED'].includes(parsed.status) ||
        parsed.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        parsed.compiler?.version !== PINNED_TYPESCRIPT_VERSION ||
        parsed.compiler?.implementationSha256 !== PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256 ||
        parsed.coverage?.controlFlow !== 'SYNTACTIC_SUCCESSORS' || parsed.coverage?.dataFlow !== 'NOT_IMPLEMENTED' ||
        parsed.coverage?.catalogSemanticAnalysis !== 'NOT_IMPLEMENTED' || parsed.coverage?.finallyPropagation !== 'SYNTACTIC_NOT_DUPLICATED') {
      throw Error('TypeScript control-flow evidence does not match the pinned compiler or source');
    }
    return {
      status: parsed.status, sourceSha256, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      regions: parsed.regions ?? [], nodes: parsed.nodes ?? [], edges: parsed.edges ?? [],
      diagnostics: parsed.diagnostics ?? [], coverage: parsed.coverage, compiler: parsed.compiler,
    };
  };
}
