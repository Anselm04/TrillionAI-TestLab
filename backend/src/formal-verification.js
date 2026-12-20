import {createHash} from 'node:crypto';
import {mkdtemp, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {runGuestProcess} from './guest-sandbox.js';
import {buildBoundedQuery, checkReachability, formalDigest, normalizeFormalModel} from './formal-model.js';

const sha = /^[0-9a-f]{64}$/;
const versionPattern = /^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/;
const bridge = fileURLToPath(new URL('./z3-formal-bridge.py', import.meta.url));
const outcomes = new Set(['sat', 'unsat', 'unknown', 'timeout']);
const methods = Object.freeze({
  solver: 'Z3_QF_UF_BOUNDED_SAFETY',
  independentCheck: 'FINITE_BOOLEAN_REACHABILITY_V1'
});

// Only the registered model compiler can reach the solver bridge. The
// bridge receives no customer paths, bytecode, SMT-LIB or process settings.
export function createFormalVerifier({library, librarySha256, version} = {}, implementation) {
  if (typeof library !== 'string' || !isAbsolute(library) ||
      typeof librarySha256 !== 'string' || !sha.test(librarySha256) ||
      typeof version !== 'string' || !versionPattern.test(version)) {
    throw Error('Pinned Z3 library configuration required');
  }
  const projection = implementation && {...implementation};
  if (implementation !== undefined && (!projection || typeof projection.id !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/.test(projection.id) ||
      !Number.isSafeInteger(projection.maxTransitions) || projection.maxTransitions < 1 ||
      projection.maxTransitions > 64 || typeof projection.observe !== 'function')) {
    throw Error('Bounded registered implementation projection required');
  }
  const tool = Object.freeze({name: 'Z3', version, librarySha256});

  async function solve(query, signal) {
    if (signal?.aborted) return 'cancelled';
    if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0) return 'unavailable';
    if (Buffer.byteLength(query) > 65536) return 'budget';
    if (await realpath(library) !== library) return 'unavailable';
    const root = await mkdtemp(join(tmpdir(), 'testlab-z3-'));
    try {
      const source = join(root, 'model.smt2');
      await writeFile(source, query, {flag: 'wx', mode: 0o600});
      const result = await runGuestProcess('/usr/bin/python3',
        ['-I', '-B', bridge, library, librarySha256, version, source],
        {timeoutMs: 5000, outputLimit: 4096, signal});
      if (signal?.aborted) return 'cancelled';
      if (!result.cleanupVerified) return 'cleanup-unconfirmed';
      if (result.timedOut) return 'timeout';
      if (result.exitCode !== 0 || result.error || result.truncated) return 'unavailable';
      const parsed = JSON.parse(result.stdout);
      return parsed.version === version && outcomes.has(parsed.status) ? parsed.status : 'unavailable';
    } finally {
      await rm(root, {recursive: true, force: true});
    }
  }

  async function evaluate(input, {signal} = {}) {
    const model = normalizeFormalModel(input);
    const query = buildBoundedQuery(model);
    const certificate = {
      schemaVersion: 1, modelId: model.id, revisionSha256: model.revisionSha256,
      requirementIds: model.requirements, modelSha256: formalDigest(model),
      querySha256: createHash('sha256').update(query).digest('hex'),
      bound: {transitions: model.steps, booleanVariables: model.variables.length},
      assumptions: [
        'Initial states and transition guards and effects are exactly the registered model.',
        'Each step applies one enabled action atomically or stutters.',
        'Claims apply to the model. Source conformance requires separate evidence.'
      ],
      tool, methods
    };
    function result(status, reason, evidence = {}) {
      return {...certificate, status, reason, ...evidence};
    }
    if (signal?.aborted) return result('NOT_EVALUATED', 'CANCELLED_BEFORE_EVALUATION');
    const transitions = [];
    const checked = checkReachability(model, projection ? {
      observeTransition(transition) {
        if (transitions.length <= projection.maxTransitions) transitions.push(transition);
      },
    } : undefined);
    if (checked.status === 'VACUOUS_INITIAL_STATE') return result('INCONCLUSIVE', checked.status);
    if (projection) {
      if (!transitions.length || transitions.length > projection.maxTransitions) {
        return result('INCONCLUSIVE', 'IMPLEMENTATION_WITNESS_COVERAGE_LIMIT');
      }
      for (const {trace, action, enabled, state} of transitions) {
        if (signal?.aborted) return result('INCONCLUSIVE', 'CANCELLED_DURING_EVALUATION');
        let observed;
        try {
          observed = await projection.observe({
            revisionSha256: model.revisionSha256, trace: structuredClone(trace), action, signal,
          });
        } catch {
          return result('INCONCLUSIVE', 'IMPLEMENTATION_WITNESS_UNAVAILABLE');
        }
        if (!isDeepStrictEqual(observed, {before: trace.at(-1).state, enabled, state})) {
          return result('INCONCLUSIVE', 'IMPLEMENTATION_TRANSITION_MISMATCH');
        }
      }
      certificate.implementation = {
        status: 'MATCHED_BOUNDED_TRANSITION_WITNESSES', projectionId: projection.id,
        transitionsChecked: transitions.length, scope: 'REACHABLE_MODEL_TRANSITIONS_INSPECTED',
      };
      certificate.assumptions.push('Concrete transition evidence is scoped to the registered projection and inspected model traces.');
    }
    const solver = await solve(query, signal).catch(() => 'unavailable');
    if (solver === 'cancelled') return result('INCONCLUSIVE', 'CANCELLED_DURING_EVALUATION');
    if (solver === 'timeout') return result('TIMED_OUT', 'SOLVER_DEADLINE');
    if (solver === 'budget') return result('UNSUPPORTED', 'QUERY_BUDGET_EXCEEDED');
    if (solver !== 'sat' && solver !== 'unsat') return result('INCONCLUSIVE', solver.toUpperCase());
    if (checked.status === 'COUNTEREXAMPLE' && solver === 'sat') {
      return result('DISPROVEN_WITH_COUNTEREXAMPLE', 'REPLAYED_REACHABLE_VIOLATION', {counterexample: checked.trace});
    }
    if (checked.status === 'COUNTEREXAMPLE' || solver === 'sat') {
      return result('INCONCLUSIVE', 'SOLVER_AND_REPLAY_DISAGREE');
    }
    if (checked.status === 'FIXED_POINT') {
      return result('PROVEN_WITHIN_STATED_ASSUMPTIONS', 'REACHABLE_STATE_FIXED_POINT', {statesChecked: checked.states});
    }
    return result('BOUNDED_VERIFICATION_PASSED', 'NO_VIOLATION_WITHIN_TRANSITION_BOUND', {statesChecked: checked.states});
  }

  // Replay the exact model using the pinned solver and independent state
  // enumeration. Inconclusive or cancelled evidence cannot verify a verdict.
  async function verify(input, evidence, options) {
    if (!['DISPROVEN_WITH_COUNTEREXAMPLE', 'PROVEN_WITHIN_STATED_ASSUMPTIONS',
      'BOUNDED_VERIFICATION_PASSED'].includes(evidence?.status)) return false;
    return formalDigest(evidence) === formalDigest(await evaluate(input, options));
  }

  return Object.freeze({evaluate, verify});
}
