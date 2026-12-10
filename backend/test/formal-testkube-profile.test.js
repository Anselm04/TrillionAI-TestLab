import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';
import {createFormalTestkubeProfile} from '../src/formal-testkube-profile.js';
import {createFormalVerifier} from '../src/formal-verification.js';
import {TestkubeSupervisor} from '../src/testkube-supervisor.js';

const library = process.env.TESTLAB_Z3_LIBRARY;
const solverSha256 = process.env.TESTLAB_Z3_SHA256 ?? 'c'.repeat(64);
const model = {
  version: 1, id: 'queued-authorization', revisionSha256: 'a'.repeat(64),
  requirements: ['RUN-DISPATCH-PERMISSION'], variables: ['allowed', 'dispatched'],
  initial: ['and', ['not', 'allowed'], ['not', 'dispatched']], steps: 3,
  invariant: ['implies', 'dispatched', 'allowed'],
  actions: [{id: 'start', when: true, set: {dispatched: true}}]
};

async function run({verifier, wrongTenant = false, wrongArtifact = false}) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-fv-testkube-'));
  const workerKeys = generateKeyPairSync('ed25519');
  const reviewerKeys = generateKeyPairSync('ed25519');
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'), verifier, privateKey: workerKeys.privateKey});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'reviewer.sqlite'), verifier,
    workerPublicKey: workerKeys.publicKey, privateKey: reviewerKeys.privateKey});
  const supervisor = new TestkubeSupervisor(join(root, 'supervisor.sqlite'));
  let proof, submitted = 0, witnessed = 0;
  function fixtureBundle(context) {
    proof ??= (async () => {
      const scope = {...context, tenantId: wrongTenant ? 'different-tenant' : context.tenantId};
      const observation = await worker.produce({model, scope});
      return reviewer.review({model, scope, observation});
    })();
    return proof;
  }
  const profile = createFormalTestkubeProfile({
    model, tenantId: 'fixture-tenant', solverSha256, workloadFixtureSha256: 'b'.repeat(64),
    profileId: 'formal-engine', testId: 'queued-auth', environmentId: 'isolated-fixture', testName: 'formal-check',
    workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey, supervisor,
    client: {
      async submit(testName, {executionName}) {
        submitted++;
        return {engine: 'testkube-v1.16.0', testName, executionId: 'fixture-execution',
          executionName, executionNumber: 1, engineExecutionName: executionName + '-1', status: 'ENGINE_REPORTED_PASS'};
      },
      async inspect() { assert.fail('The simulated execution is already complete'); }
    },
    checkCapacity: () => true,
    verifyFixture: context => context.revisionSha256 === model.revisionSha256 && context.solverSha256 === solverSha256,
    readFormalBundle: (_execution, context) => fixtureBundle(context),
    async collectWorkloadEvidence(execution, context) {
      return {...context, executionId: execution.executionId, engineExecutionName: execution.engineExecutionName,
        exitCode: 0, artifactSha256: wrongArtifact ? 'd'.repeat(64) : formalDigest(await fixtureBundle(context))};
    },
    async verifyWorkloadEvidence({execution, evidence}) {
      witnessed++;
      return evidence.executionId === execution.executionId && evidence.artifactSha256 === formalDigest(await proof);
    }
  });
  const journal = new DurableExecution(join(root, 'journal.sqlite'), {profiles: [profile]});
  try {
    const queued = journal.submit({profileId: profile.id, revisionSha256: model.revisionSha256});
    await journal.runNext({expectedRunId: queued.runId, checkCapacity: () => true});
    return {observed: journal.get(queued.runId), supervised: supervisor.get(queued.runId), submitted, witnessed};
  } finally {
    journal.close();
    supervisor.close();
    reviewer.close();
    worker.close();
    await rm(root, {recursive: true, force: true});
  }
}

const report = {
  modelId: model.id, modelSha256: formalDigest(normalizeFormalModel(model)), revisionSha256: model.revisionSha256,
  tool: {librarySha256: solverSha256}, status: 'BOUNDED_VERIFICATION_PASSED'
};
const simulated = {evaluate: async () => report, verify: async () => true};

test('formal orchestration preserves a bounded result and binds workload evidence to both signer roles', async () => {
  const result = await run({verifier: simulated});
  assert.equal(result.observed.state, 'VERIFIED');
  assert.equal(result.observed.result.observation.formalStatus, 'BOUNDED_VERIFICATION_PASSED');
  assert.equal(result.supervised.settled, true);
  assert.equal(result.submitted, 1);
  assert.equal(result.witnessed, 1);
  for (const constraints of [{wrongTenant: true}, {wrongArtifact: true}]) {
    const excluded = await run({verifier: simulated, ...constraints});
    assert.equal(excluded.observed.state, 'BLOCKED');
    assert.equal(excluded.supervised.settled, false);
  }
});

test('an actual Z3 counterexample stays failed even when the simulated Testkube process exits successfully', {skip: !library}, async () => {
  const verifier = createFormalVerifier({library, librarySha256: solverSha256, version: process.env.TESTLAB_Z3_VERSION});
  const {observed} = await run({verifier});
  assert.equal(observed.state, 'VERIFIED');
  assert.equal(observed.result.observation.status, 'FAILED');
  assert.equal(observed.result.observation.formalStatus, 'DISPROVEN_WITH_COUNTEREXAMPLE');
  assert.equal(observed.result.observation.report.evidence.formal.observation.report.counterexample.length, 2);
});
