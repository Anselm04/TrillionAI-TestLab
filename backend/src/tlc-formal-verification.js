import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';
import {checkFormalTransitionWitnesses, registerTransitionProjection} from './formal-transition-witnesses.js';
import {formalDigest, normalizeFormalModel} from './formal-model.js';

export const TLC_SHA256 = '936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const javaPattern = /^\/[^\x00-\x1f]+$/;
const methods = Object.freeze({solver: 'TLC_FINITE_BOUNDED_SAFETY', independentCheck: 'FINITE_BOOLEAN_REACHABILITY_V1'});
const tool = Object.freeze({name: 'TLC', version: '1.7.4', librarySha256: TLC_SHA256});
const jarBytes = 2274532;
const operators = {not: '~', and: '/\\', or: '\\/', implies: '=>', equals: '='};

function compileModel(model) {
  const variables = model.variables.map((_, index) => 'v' + index);
  const names = new Map(model.variables.map((name, index) => [name, variables[index]]));
  function term(value) {
    if (typeof value === 'boolean') return value ? 'TRUE' : 'FALSE';
    if (typeof value === 'string') return names.get(value);
    const [operator, left, right] = value;
    if (operator === 'not') return '(~' + term(left) + ')';
    return '(' + term(left) + ' ' + operators[operator] + ' ' + term(right) + ')';
  }
  const tuple = '<<depth, ' + variables.join(', ') + '>>';
  const tick = Array.from({length: model.steps}, (_, index) => 'depth = "' + index + '" -> "' + (index + 1) + '"').join(' [] ');
  const lines = [
    '---- MODULE Safety ----',
    'VARIABLES depth, ' + variables.join(', '),
    'Init == ' + ['depth = "0"', ...variables.map(variable => variable + ' \\in {TRUE, FALSE}'), term(model.initial)].join(' /\\ '),
    'Step == CASE ' + tick + ' [] OTHER -> depth',
    ...model.actions.map((action, index) =>
      'Action' + index + ' == depth # "' + model.steps + '" /\\ depth\' = Step /\\ ' +
      [term(action.when), ...action.updates.map((update, at) => variables[at] + "' = " + term(update))].join(' /\\ ')),
    'Next == ' + model.actions.map((_, index) => 'Action' + index).join(' \\/ ') + ' \\/ UNCHANGED ' + tuple,
    'Inv == ' + term(model.invariant),
    '===='
  ];
  return {module: lines.join('\n') + '\n', config: 'INIT Init\nNEXT Next\nINVARIANT Inv\n'};
}

export function createTlcFormalVerifier({library, librarySha256, version, java} = {}, implementation) {
  if (typeof library !== 'string' || !isAbsolute(library) || librarySha256 !== TLC_SHA256 ||
      version !== tool.version || typeof java !== 'string' || !javaPattern.test(java)) {
    throw Error('Pinned TLC 1.7.4 library and Java configuration required');
  }
  const projection = registerTransitionProjection(implementation);

  async function solve(query, signal) {
    if (signal?.aborted) return 'CANCELLED_DURING_EVALUATION';
    if (process.platform !== 'linux' || !process.getuid || process.getuid() === 0 ||
        await realpath(java) !== java || await realpath(library) !== library) return 'TOOL_UNAVAILABLE';
    const file = await open(library, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes;
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size !== jarBytes) return 'TOOL_UNAVAILABLE';
      bytes = Buffer.alloc(jarBytes);
      let offset = 0;
      while (offset < jarBytes) {
        const {bytesRead} = await file.read(bytes, offset, jarBytes - offset, offset);
        if (!bytesRead) return 'TOOL_UNAVAILABLE';
        offset += bytesRead;
      }
    } finally {
      await file.close();
    }
    if (digest(bytes) !== TLC_SHA256) return 'TOOL_DIGEST_MISMATCH';
    const dir = await mkdtemp(join(tmpdir(), 'testlab-tlc-'));
    try {
      const jar = join(dir, 'tla2tools.jar');
      const module = join(dir, 'Safety.tla');
      const config = join(dir, 'Safety.cfg');
      await Promise.all([[jar, bytes], [module, query.module], [config, query.config]].map(([path, data]) =>
        writeFile(path, data, {flag: 'wx', mode: 0o600})));
      const result = await runGuestProcess(java, [
        '-Xmx128m', '-XX:+UseParallelGC', '-Djava.io.tmpdir=' + dir, '-Djava.rmi.server.hostname=127.0.0.1',
        '-jar', jar, '-workers', '1', '-seed', '0', '-fp', '0', '-metadir', join(dir, 'states'), '-config', config, module
      ], {signal, timeoutMs: 10000, outputLimit: 32768});
      if (signal?.aborted) return 'CANCELLED_DURING_EVALUATION';
      if (!result.cleanupVerified) return 'CLEANUP_UNCONFIRMED';
      if (result.timedOut) return 'SOLVER_DEADLINE';
      if (result.error || result.truncated) return 'TOOL_UNAVAILABLE';
      const lines = result.stdout.split(/\r?\n/);
      if (result.exitCode === 0 && lines.some(line => line.startsWith('Model checking completed. No error has been found.'))) return 'SAFE';
      // TLC 1.7.4 uses the same violation exit code but emits a distinct
      // exact diagnostic for a bad initial state (before any transition).
      if (result.exitCode === 12 && (lines.includes('Error: Invariant Inv is violated.') ||
          lines.includes('Error: Invariant Inv is violated by the initial state:'))) return 'VIOLATION';
      return 'UNRECOGNIZED_SOLVER_OUTCOME';
    } finally {
      await rm(dir, {recursive: true, force: true});
    }
  }

  async function evaluate(input, {signal} = {}) {
    const model = normalizeFormalModel(input);
    const query = compileModel(model);
    const certificate = {
      schemaVersion: 1, modelId: model.id, revisionSha256: model.revisionSha256, requirementIds: model.requirements,
      modelSha256: formalDigest(model), querySha256: formalDigest(query),
      bound: {transitions: model.steps, booleanVariables: model.variables.length},
      assumptions: [
        'The generated TLA+ module represents the registered Boolean state, guards and effects.',
        'Each step applies one enabled action atomically or stutters.',
        'Claims apply to the model. Source conformance requires separate evidence.'
      ],
      tool, methods
    };
    const verdict = (status, reason, details = {}) => ({...certificate, status, reason, ...details});
    if (signal?.aborted) return verdict('NOT_EVALUATED', 'CANCELLED_BEFORE_EVALUATION');
    const {checked: independent, reason, implementation} = await checkFormalTransitionWitnesses(model, projection, signal);
    if (reason) return verdict('INCONCLUSIVE', reason);
    if (implementation) {
      certificate.implementation = implementation;
      certificate.assumptions.push('Concrete transition evidence is scoped to the registered projection and inspected model traces.');
    }
    const observed = await solve(query, signal).catch(() => 'TOOL_UNAVAILABLE');
    if (observed === 'SOLVER_DEADLINE') return verdict('TIMED_OUT', observed);
    if (observed !== 'SAFE' && observed !== 'VIOLATION') return verdict('INCONCLUSIVE', observed);
    if (observed === 'VIOLATION' && independent.status === 'COUNTEREXAMPLE') {
      return verdict('DISPROVEN_WITH_COUNTEREXAMPLE', 'REPLAYED_REACHABLE_VIOLATION', {counterexample: independent.trace});
    }
    if (observed === 'VIOLATION' || independent.status === 'COUNTEREXAMPLE') {
      return verdict('INCONCLUSIVE', 'SOLVER_AND_REPLAY_DISAGREE');
    }
    const closed = independent.status === 'FIXED_POINT';
    return verdict(closed ? 'PROVEN_WITHIN_STATED_ASSUMPTIONS' : 'BOUNDED_VERIFICATION_PASSED',
      closed ? 'REACHABLE_STATE_FIXED_POINT' : 'NO_VIOLATION_WITHIN_TRANSITION_BOUND', {statesChecked: independent.states});
  }
  return Object.freeze({
    evaluate,
    async verify(input, evidence, options) {
      if (!['DISPROVEN_WITH_COUNTEREXAMPLE', 'PROVEN_WITHIN_STATED_ASSUMPTIONS',
        'BOUNDED_VERIFICATION_PASSED'].includes(evidence?.status)) return false;
      return formalDigest(evidence) === formalDigest(await evaluate(input, options));
    }
  });
}
