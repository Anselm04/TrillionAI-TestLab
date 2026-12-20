import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableDeviceLeases} from '../src/durable-device-leases.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const revisionSha256 = createHash('sha256')
  .update(readFileSync(new URL('../src/durable-device-leases.js', import.meta.url))).digest('hex');
const variables = ['leased', 'quarantined', 'issuedFirst', 'issuedSecond', 'badHeartbeat', 'badRelease'];
const and = (...terms) => terms.reduce((left, right) => ['and', left, right]);
const not = term => ['not', term];

function leaseModel({mutateHeartbeat = false, mutateRelease = false} = {}) {
  return {
    version: 1, id: 'device-lease-fencing', revisionSha256,
    requirements: ['FV-03', 'STALE-DEVICE-LEASE-CANNOT-RENEW-OR-RELEASE'], steps: 8, variables,
    initial: and(...variables.map(not)),
    invariant: and(not('badHeartbeat'), not('badRelease'), not(and('leased', 'quarantined'))),
    actions: [
      {id: 'issueFirst', when: and(not('issuedFirst'), not('leased'), not('quarantined')),
        set: {issuedFirst: true, leased: true}},
      {id: 'issueSecond', when: and('issuedFirst', not('issuedSecond'), not('leased'), not('quarantined')),
        set: {issuedSecond: true, leased: true}},
      {id: 'releaseCurrent', when: 'leased', set: {leased: false}},
      {id: 'expire', when: 'leased', set: {leased: false, quarantined: true}},
      {id: 'heartbeatFirst', when: and('issuedFirst', 'leased', mutateHeartbeat ? true : not('issuedSecond')),
        set: {badHeartbeat: ['or', 'badHeartbeat', 'issuedSecond']}},
      {id: 'releaseFirst', when: and('issuedFirst', 'leased', mutateRelease ? true : not('issuedSecond')),
        set: {leased: false, badRelease: ['or', 'badRelease', 'issuedSecond']}}
    ]
  };
}

test('finite lease fencing model reaches closure and exposes both stale-operation mutations', () => {
  const observe = model => checkReachability(normalizeFormalModel(model));
  assert.equal(observe(leaseModel()).status, 'FIXED_POINT');
  for (const [mutation, action] of [['mutateHeartbeat', 'heartbeatFirst'], ['mutateRelease', 'releaseFirst']]) {
    const faulty = observe(leaseModel({[mutation]: true}));
    assert.equal(faulty.status, 'COUNTEREXAMPLE');
    assert.deepEqual(faulty.trace.map(step => step.action), [null, 'issueFirst', 'releaseCurrent', 'issueSecond', action]);
  }
});

// Reconstruct each reachable abstract state using one concrete witness trace,
// then compare the real SQLite operation and resulting projected state.
function observeLeaseTransition(path, witness, action) {
  let now = 10000;
  const leases = new DurableDeviceLeases(path, {clock: () => now});
  const deviceId = 'device-a';
  let first, second, badHeartbeat = false, badRelease = false;
  function apply(actionId) {
    const current = second ?? first;
    if (actionId === 'issueFirst' || actionId === 'issueSecond') {
      if ((actionId === 'issueFirst' && first) || (actionId === 'issueSecond' && (!first || second))) return false;
      const result = leases.acquire({deviceId, runId: actionId, durationMs: 1000});
      if (!result) return false;
      if (actionId === 'issueFirst') first = result;
      else second = result;
      return true;
    }
    if (actionId === 'releaseCurrent') {
      return Boolean(current && leases.release({...current, cleanupVerified: true}));
    }
    if (actionId === 'expire') {
      const wasLeased = leases.status(deviceId) === 'LEASED';
      now += 1000;
      leases.status(deviceId);
      return wasLeased;
    }
    if (actionId === 'heartbeatFirst') {
      const accepted = Boolean(first && leases.heartbeat({...first, durationMs: 1000}));
      badHeartbeat ||= accepted && Boolean(second);
      return accepted;
    }
    assert.equal(actionId, 'releaseFirst');
    const accepted = Boolean(first && leases.release({...first, cleanupVerified: true}));
    badRelease ||= accepted && Boolean(second);
    return accepted;
  }
  try {
    leases.register(deviceId);
    for (const step of witness.slice(1)) assert.equal(apply(step.action), true, step.action);
    const state = () => {
      const status = leases.status(deviceId);
      return {leased: status === 'LEASED', quarantined: status === 'QUARANTINED',
        issuedFirst: Boolean(first), issuedSecond: Boolean(second), badHeartbeat, badRelease};
    };
    const before = state();
    const enabled = apply(action);
    return {before, enabled, state: state()};
  } finally {
    leases.close();
  }
}

test('SQLite transition witnesses agree with the finite device lease model', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-model-refinement-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const observations = [];
  const model = normalizeFormalModel(leaseModel());
  const result = checkReachability(model, {observeTransition: edge => observations.push(edge)});
  assert.equal(result.status, 'FIXED_POINT');
  assert.equal(observations.length, result.states * model.actions.length);
  for (const [index, {trace, action, enabled, state}] of observations.entries()) {
    const observed = observeLeaseTransition(join(root, `witness-${index}.sqlite`), trace, action);
    assert.deepEqual(observed, {before: trace.at(-1).state, enabled, state}, `${trace.map(step => step.action).join('/')} -> ${action}`);
  }

  // An invented stale token acceptance disagrees with the real operation.
  for (const [mutation, action] of [['mutateHeartbeat', 'heartbeatFirst'], ['mutateRelease', 'releaseFirst']]) {
    const faulty = checkReachability(normalizeFormalModel(leaseModel({[mutation]: true})));
    assert.equal(faulty.trace.at(-1).action, action);
    const actual = observeLeaseTransition(join(root, mutation + '.sqlite'), faulty.trace.slice(0, -1), action);
    assert.equal(actual.enabled, false);
    assert.notDeepEqual(actual.state, faulty.trace.at(-1).state);
  }
});

const configurations = [
  {
    kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
    librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION
  },
  {
    kind: 'tlc', java: process.env.TESTLAB_TLC_JAVA, library: process.env.TESTLAB_TLC_LIBRARY,
    librarySha256: TLC_SHA256, version: '1.7.4'
  }
];
for (const config of configurations) {
  test(`${config.kind} agrees on device fencing and produces both mutation counterexamples`, {skip: !config.library}, async t => {
    const root = await mkdtemp(join(tmpdir(), 'testlab-device-projection-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    let counter = 0;
    const definitionSha256 = createHash('sha256').update(readFileSync(new URL(import.meta.url))).digest('hex');
    const verifier = createRegisteredFormalVerifier(config);
    const projected = createRegisteredFormalVerifier(config, {
      id: 'device-lease-sqlite', definitionSha256, maxTransitions: 64,
      observe({revisionSha256: revision, trace, action}) {
        assert.equal(revision, revisionSha256);
        return observeLeaseTransition(join(root, counter++ + '.sqlite'), trace, action);
      },
    });
    const safe = await projected.evaluate(leaseModel());
    assert.equal(safe.implementation?.transitionsChecked, counter);
    assert.equal(safe.implementation?.projectionSha256, definitionSha256);
    assert.match(safe.implementation?.witnessesSha256 ?? '', /^[a-f0-9]{64}$/);
    const mismatch = await projected.evaluate(leaseModel({mutateRelease: true}));
    assert.equal(mismatch.reason, 'IMPLEMENTATION_TRANSITION_MISMATCH');
    assert.equal(safe.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(safe));
    for (const [mutation, field] of [['mutateHeartbeat', 'badHeartbeat'], ['mutateRelease', 'badRelease']]) {
      const faulty = await verifier.evaluate(leaseModel({[mutation]: true}));
      assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
      assert.equal(faulty.counterexample.at(-1).state[field], true);
    }
  });
}
