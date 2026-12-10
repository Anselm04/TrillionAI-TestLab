import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {chmod, mkdir, mkdtemp, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';
import {openFormalResultsCatalog} from '../src/formal-results-catalog.js';

const model = {
  version: 1, id: 'approved-workflow', revisionSha256: 'a'.repeat(64), requirements: ['FV-REQ-01'],
  variables: ['approved'], initial: 'approved', invariant: 'approved', steps: 1,
  actions: [{id: 'retain', when: 'approved', set: {approved: true}}]
};
const scope = {runId: '00000000-0000-4000-9000-000000000001', tenantId: 'tenant-a', solverSha256: 'c'.repeat(64)};
const user = {tenantId: 'tenant-a', projects: ['fixture'], permissions: ['runs:read'], local: false};

test('formal result access verifies both signatures and enforces tenant and project scope', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-results-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot);
  const workerKeys = generateKeyPairSync('ed25519'), reviewerKeys = generateKeyPairSync('ed25519');
  const workerKey = join(root, 'worker.pub'), reviewerKey = join(root, 'reviewer.pub');
  const file = join(root, 'evidence.json'), path = join(root, 'catalog.json');
  await Promise.all([
    writeFile(workerKey, workerKeys.publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600}),
    writeFile(reviewerKey, reviewerKeys.publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600}),
    writeFile(path, JSON.stringify({version: 1, entries: [
      {scope, model, project: 'fixture', evidenceFile: file, workerPublicKey: workerKey, reviewerPublicKey: reviewerKey}
    ]}), {mode: 0o600})
  ]);
  const report = {status: 'BOUNDED_VERIFICATION_PASSED', modelSha256: formalDigest(normalizeFormalModel(model)),
    modelId: model.id, revisionSha256: model.revisionSha256, tool: {librarySha256: scope.solverSha256},
    assumptions: ['The registered finite model applies.']};
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'), verifier: {evaluate: async () => report},
    privateKey: workerKeys.privateKey});
  const reviewers = [true, false].map((reproduced, i) => createFormalEvidenceReviewer({
    database: join(root, 'reviewer-' + i + '.sqlite'), verifier: {verify: async () => reproduced},
    privateKey: reviewerKeys.privateKey, workerPublicKey: workerKeys.publicKey
  }));
  try {
    const observation = await worker.produce({model, scope});
    const catalog = await openFormalResultsCatalog({path, workspaceRoot});
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
    await writeFile(file, JSON.stringify({observation}), {mode: 0o600});
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
    const definitive = await reviewers[0].review({model, scope, observation});
    await writeFile(file, JSON.stringify(definitive), {mode: 0o600});
    const permitted = await catalog.get(user, scope.runId);
    assert.equal(permitted.status, 'BOUNDED_VERIFICATION_PASSED');
    assert.equal(permitted.review, 'INDEPENDENTLY_REPRODUCED');
    assert.deepEqual(permitted.requirementIds, ['FV-REQ-01']);
    assert.equal(await catalog.get({...user, tenantId: 'tenant-b'}, scope.runId), null);
    assert.equal(await catalog.get({...user, projects: []}, scope.runId), null);
    await assert.rejects(catalog.get({...user, permissions: []}, scope.runId), /ACCESS_DENIED/);
    const unconfirmed = await reviewers[1].review({model, scope, observation});
    await writeFile(file, JSON.stringify(unconfirmed));
    assert.equal((await catalog.get(user, scope.runId)).status, 'INCONCLUSIVE');
    definitive.observation.report.status = 'PROVEN_WITHIN_STATED_ASSUMPTIONS';
    await writeFile(file, JSON.stringify(definitive));
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
  } finally {
    for (const reviewer of reviewers) reviewer.close();
    worker.close();
  }
});

test('formal result registrations require separate trust roots in private operator storage', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-trust-roots-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'workspace');
  const keys = join(root, 'keys');
  await Promise.all([mkdir(workspaceRoot, {mode: 0o700}), mkdir(keys, {mode: 0o700})]);
  const workerPublicKey = join(keys, 'worker.pub');
  const reviewerPublicKey = join(keys, 'reviewer.pub');
  const sharedPublicKey = join(keys, 'shared.pub');
  const repeatedWorkerKey = join(keys, 'same-worker.pub');
  const submittedPublicKey = join(workspaceRoot, 'reviewer.pub');
  const symlinkedKeys = join(root, 'symlinked-keys');
  const workerPem = generateKeyPairSync('ed25519').publicKey.export({type: 'spki', format: 'pem'});
  const reviewerPem = generateKeyPairSync('ed25519').publicKey.export({type: 'spki', format: 'pem'});
  await Promise.all([
    writeFile(workerPublicKey, workerPem, {mode: 0o600}),
    writeFile(reviewerPublicKey, reviewerPem, {mode: 0o600}),
    writeFile(sharedPublicKey, reviewerPem, {mode: 0o644}),
    writeFile(repeatedWorkerKey, workerPem, {mode: 0o600}),
    writeFile(submittedPublicKey, reviewerPem, {mode: 0o600}),
    symlink(keys, symlinkedKeys)
  ]);
  await chmod(sharedPublicKey, 0o644);
  const path = join(root, 'catalog.json');
  const evidenceFile = join(root, 'evidence.json');
  async function openWith(pathToReviewerKey) {
    await writeFile(path, JSON.stringify({version: 1, entries: [
      {scope, model, project: 'fixture', evidenceFile, workerPublicKey, reviewerPublicKey: pathToReviewerKey}
    ]}), {mode: 0o600});
    return openFormalResultsCatalog({path, workspaceRoot});
  }

  assert.equal(typeof (await openWith(reviewerPublicKey)).get, 'function');
  await assert.rejects(openWith(submittedPublicKey), /outside submitted sources/);
  await assert.rejects(openWith(sharedPublicKey), /Private database file required/);
  await assert.rejects(openWith(join(symlinkedKeys, 'reviewer.pub')), /Canonical private directory required/);
  await assert.rejects(openWith(repeatedWorkerKey), /Distinct formal worker and reviewer trust roots required/);
});
