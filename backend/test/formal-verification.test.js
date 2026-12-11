import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {createFormalVerifier} from '../src/formal-verification.js';
import {buildBoundedQuery, checkReachability, normalizeFormalModel} from '../src/formal-model.js';

function accountingModel(changes = {}) {
  return {
    version: 1, id: 'reservation-settlement', revisionSha256: 'a'.repeat(64),
    requirements: ['CREDIT-NO-DUPLICATE-SETTLEMENT'], steps: 4,
    variables: ['held', 'settled', 'duplicate'],
    initial: ['and', 'held', ['and', ['not', 'settled'], ['not', 'duplicate']]],
    actions: [
      {id: 'settle', when: ['and', 'held', ['not', 'settled']], set: {held: false, settled: true}},
      {id: 'replay', when: 'held', set: {duplicate: 'settled'}}
    ],
    invariant: ['not', 'duplicate'], ...changes
  };
}

const faulty = accountingModel({
  actions: [
    {id: 'settle', when: 'held', set: {settled: true}},
    {id: 'replay', when: 'held', set: {duplicate: 'settled'}}
  ]
});

test('finite reachability produces a deterministic counterexample and rejects vacuity', () => {
  assert.deepEqual(checkReachability(normalizeFormalModel(accountingModel())), {status: 'FIXED_POINT', states: 2});
  const invalid = checkReachability(normalizeFormalModel(faulty));
  assert.equal(invalid.status, 'COUNTEREXAMPLE');
  assert.deepEqual(invalid.trace.map(step => step.action), [null, 'settle', 'replay']);
  assert.equal(invalid.trace.at(-1).state.duplicate, true);
  assert.equal(checkReachability(normalizeFormalModel(accountingModel({initial: false}))).status, 'VACUOUS_INITIAL_STATE');
  assert.equal(checkReachability(normalizeFormalModel(faultyWithSafeFirstStep())).status, 'BOUND_EXHAUSTED');
});

function faultyWithSafeFirstStep() {
  return {...faulty, steps: 1};
}

test('operator model data cannot supply solver commands, namespaces or unbounded expressions', () => {
  const model = normalizeFormalModel(accountingModel());
  const query = buildBoundedQuery(model);
  assert.match(query, /\(check-sat\)/);
  assert.doesNotMatch(query, /held|settled|duplicate/);
  assert.throws(() => normalizeFormalModel(accountingModel({invariant: '(load "/tmp/custom")'})), /Invalid formal expression/);
  assert.throws(() => normalizeFormalModel(accountingModel({steps: 100})), /Invalid registered formal model/);
  assert.throws(() => normalizeFormalModel(accountingModel({
    invariant: Array.from({length: 20}).reduce(value => ['not', value], 'held')
  })), /expression budget/);
});


function deletionBindingModel({allowReplacement = false} = {}) {
  const revision = createHash('sha256');
  for (const file of ['api-resources.js', 'account-deletion-requests.js']) {
    const source = readFileSync(new URL('../src/' + file, import.meta.url));
    revision.update(JSON.stringify([file, source.length])).update(source);
  }
  return {
    version: 1, id: 'account-deletion-binding-fence', revisionSha256: revision.digest('hex'),
    requirements: ['FV-03', 'STALE-DELETION-REQUEST-REJECTED'], steps: 5,
    variables: ['open', 'scanned', 'cancelled', 'replacement', 'staleBound'],
    initial: ['and', 'open', ['and', ['not', 'scanned'],
      ['and', ['not', 'cancelled'], ['and', ['not', 'replacement'], ['not', 'staleBound']]]]],
    actions: [
      {id: 'capture', when: 'open', set: {scanned: true}},
      {id: 'cancel', when: 'open', set: {open: false, cancelled: true}},
      {id: 'replace', when: 'cancelled', set: {replacement: true}},
      {id: 'commit', when: ['and', 'scanned', allowReplacement ? ['or', 'open', 'replacement'] : 'open'],
        set: {staleBound: ['or', 'staleBound', 'cancelled']}}
    ],
    invariant: ['not', 'staleBound']
  };
}

test('the deletion binding model rejects a captured request after withdrawal and replacement', () => {
  const valid = checkReachability(normalizeFormalModel(deletionBindingModel()));
  assert.equal(valid.status, 'FIXED_POINT');
  const faulty = checkReachability(normalizeFormalModel(deletionBindingModel({allowReplacement: true})));
  assert.equal(faulty.status, 'COUNTEREXAMPLE');
  assert.deepEqual(faulty.trace.map(step => step.action), [null, 'capture', 'cancel', 'replace', 'commit']);
});

const library = process.env.TESTLAB_Z3_LIBRARY;
test('pinned Z3 and independent finite-state replay agree on proof, bounds and counterexample', {skip: !library}, async () => {
  const configuration = {
    library, librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION
  };
  const verifier = createFormalVerifier(configuration);
  const safe = await verifier.evaluate(accountingModel());
  assert.equal(safe.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(safe));
  assert.equal(await verifier.verify(accountingModel(), safe), true);
  assert.equal(await verifier.verify(accountingModel(), {...safe, statesChecked: 99}), false);
  assert.equal(await verifier.verify(accountingModel({revisionSha256: 'b'.repeat(64)}), safe), false);
  assert.equal((await verifier.evaluate(faultyWithSafeFirstStep())).status, 'BOUNDED_VERIFICATION_PASSED');
  const failure = await verifier.evaluate(faulty);
  assert.equal(failure.status, 'DISPROVEN_WITH_COUNTEREXAMPLE');
  assert.equal(failure.counterexample.at(-1).state.duplicate, true);
  assert.equal(await verifier.verify(faulty, failure), true);
  const wrong = createFormalVerifier({...configuration, librarySha256: '0'.repeat(64)});
  assert.equal((await wrong.evaluate(accountingModel())).status, 'INCONCLUSIVE');
  assert.equal((await verifier.evaluate(accountingModel(), {signal: AbortSignal.abort()})).status, 'NOT_EVALUATED');
});

test('pinned Z3 reproduces the deletion request fence and its negative control', {skip: !library}, async () => {
  const verifier = createFormalVerifier({
    library, librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION
  });
  const fixed = await verifier.evaluate(deletionBindingModel());
  assert.equal(fixed.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(fixed));
  const faulty = await verifier.evaluate(deletionBindingModel({allowReplacement: true}));
  assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
  assert.equal(faulty.counterexample.at(-1).state.staleBound, true);
});
