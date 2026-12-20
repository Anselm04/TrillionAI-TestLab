import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {executionPlanAdmissionModel} from '../src/formal-plan-admission.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';

const revision = createHash('sha256')
  .update(readFileSync(new URL('../src/durable-execution.js', import.meta.url))).digest('hex');
const definition = 'a'.repeat(64);
const primary = 'b'.repeat(64);
const other = 'c'.repeat(64);
const profiles = [{id: 'fixture', definitionSha256: definition, async execute() {}, async verify() { return false; }}];
const input = action => ({
  profileId: 'fixture',
  revisionSha256: revision,
  expectedDefinitionSha256: definition,
  planCycle: {
    cycleId: 'fixture-cycle',
    scopeDigest: action === 'submitAlternate' ? other : primary,
    testId: action === 'submitSecond' ? 'second' : 'first'
  }
});

function witness(path, trace, action) {
  let journal = new DurableExecution(path, {profiles});
  const accepted = {first: false, second: false, alternate: false};
  function apply(operation) {
    if (operation === 'reopen') {
      journal.close();
      journal = new DurableExecution(path, {profiles});
      return true;
    }
    try {
      journal.submit(input(operation));
    } catch (error) {
      if (error.message === 'Execution plan cycle scope mismatch') return false;
      throw error;
    }
    const slot = {submitFirst: 'first', submitSecond: 'second', submitAlternate: 'alternate'}[operation];
    accepted[slot] = true;
    return true;
  }
  try {
    for (const step of trace.slice(1)) assert.equal(apply(step.action), true, step.action);
    const state = () => ({
      ...accepted, duplicate: journal.historyPage().entries.length > Object.values(accepted).filter(Boolean).length,
    });
    const before = state();
    const enabled = apply(action);
    return {before, enabled, state: state()};
  } finally {
    journal.close();
  }
}

test('all reachable plan admission states match committed SQLite transition witnesses', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-plan-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const model = normalizeFormalModel(executionPlanAdmissionModel(revision));
  const edges = [];
  const result = checkReachability(model, {observeTransition: edge => edges.push(edge)});
  assert.deepEqual(result, {status: 'FIXED_POINT', states: 5});
  assert.equal(edges.length, result.states * model.actions.length);
  for (const [index, {trace, action, enabled, state}] of edges.entries()) {
    assert.deepEqual(witness(join(root, index + '.sqlite'), trace, action), {before: trace.at(-1).state, enabled, state},
      trace.map(step => step.action).concat(action).join('/'));
  }
  for (const [mutation, action] of [['duplicate', 'submitFirst'], ['scope', 'submitAlternate']]) {
    const faulty = checkReachability(normalizeFormalModel(executionPlanAdmissionModel(revision, mutation)));
    assert.equal(faulty.status, 'COUNTEREXAMPLE');
    assert.equal(faulty.trace.at(-1).action, action);
    assert.notDeepEqual(witness(join(root, mutation + '.sqlite'), faulty.trace.slice(0, -1), action).state,
      faulty.trace.at(-1).state);
  }
});

test('pinned Z3 agrees on plan admission and detects both negative controls',
  {skip: !process.env.TESTLAB_Z3_LIBRARY}, async t => {
    const config = {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
      librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION};
    const root = await mkdtemp(join(tmpdir(), 'testlab-plan-projection-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    const definitionSha256 = createHash('sha256').update(readFileSync(new URL(import.meta.url))).digest('hex');
    const projection = role => {
      let counter = 0;
      return {id: 'plan-admission-sqlite', definitionSha256, maxTransitions: 20,
        observe: ({revisionSha256, trace, action}) => {
          assert.equal(revisionSha256, revision);
          return witness(join(root, role + '-' + counter++ + '.sqlite'), trace, action);
        }};
    };
    const verifier = createRegisteredFormalVerifier(config);
    const worker = createRegisteredFormalVerifier(config, projection('worker'));
    const reviewer = createRegisteredFormalVerifier(config, projection('reviewer'));
    const model = executionPlanAdmissionModel(revision);
    const good = await worker.evaluate(model);
    assert.equal(good.implementation?.transitionsChecked, 20);
    assert.equal(good.implementation.projectionSha256, definitionSha256);
    assert.match(good.implementation.witnessesSha256, /^[a-f0-9]{64}$/);
    assert.equal(await reviewer.verify(model, good), true);
    const limited = createRegisteredFormalVerifier(config, {...projection('limited'), maxTransitions: 19});
    assert.equal((await limited.evaluate(model)).reason, 'IMPLEMENTATION_WITNESS_COVERAGE_LIMIT');
    const altered = {...good, implementation: {...good.implementation, projectionSha256: 'f'.repeat(64)}};
    assert.equal(await reviewer.verify(model, altered), false);
    assert.equal(good.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(good));
    for (const mutation of ['duplicate', 'scope']) {
      const bad = await verifier.evaluate(executionPlanAdmissionModel(revision, mutation));
      assert.equal(bad.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(bad));
    }
  });
