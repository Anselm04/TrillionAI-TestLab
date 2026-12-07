import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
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
