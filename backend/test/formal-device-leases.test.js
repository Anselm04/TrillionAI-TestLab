import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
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
  test(`${config.kind} agrees on device fencing and produces both mutation counterexamples`, {skip: !config.library}, async () => {
    const verifier = createRegisteredFormalVerifier(config);
    const safe = await verifier.evaluate(leaseModel());
    assert.equal(safe.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(safe));
    for (const [mutation, field] of [['mutateHeartbeat', 'badHeartbeat'], ['mutateRelease', 'badRelease']]) {
      const faulty = await verifier.evaluate(leaseModel({[mutation]: true}));
      assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
      assert.equal(faulty.counterexample.at(-1).state[field], true);
    }
  });
}
