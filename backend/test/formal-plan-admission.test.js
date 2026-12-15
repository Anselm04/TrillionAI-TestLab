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
    const enabled = apply(action);
    const rows = journal.historyPage().entries.length;
    return {enabled, state: {...accepted, duplicate: rows > Object.values(accepted).filter(Boolean).length}};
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
    assert.deepEqual(witness(join(root, index + '.sqlite'), trace, action), {enabled, state},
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
  {skip: !process.env.TESTLAB_Z3_LIBRARY}, async () => {
    const verifier = createRegisteredFormalVerifier({kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
      librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION});
    const good = await verifier.evaluate(executionPlanAdmissionModel(revision));
    assert.equal(good.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(good));
    for (const mutation of ['duplicate', 'scope']) {
      const bad = await verifier.evaluate(executionPlanAdmissionModel(revision, mutation));
      assert.equal(bad.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(bad));
    }
  });
