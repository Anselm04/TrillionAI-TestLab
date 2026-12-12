import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';

function model(revisionSha256, changes = {}) {
  return {
    version: 1, id: 'reservation-settlement', revisionSha256,
    requirements: ['CREDIT-NO-DUPLICATE-SETTLEMENT'], steps: 2,
    variables: ['held', 'settled'],
    initial: ['and', 'held', ['not', 'settled']],
    actions: [{id: 'settle', when: 'held', set: {held: false, settled: true}}],
    invariant: ['not', 'settled'], ...changes
  };
}

const source = revisionSha256 => ({kind: 'hcie', tenantId: 'tenant-a', recordId: 'analysis-1', revisionSha256});

test('a formal model is bound to one recorded source revision and invalidated when that digest changes', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-source-link-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const revision = 'a'.repeat(64);
  const next = 'b'.repeat(64);
  let links = openSourceLinkedModels(join(root, 'links.sqlite'));
  try {
    const linked = model(revision);
    const evidence = {modelId: linked.id, modelSha256: formalDigest(normalizeFormalModel(linked)), revisionSha256: revision};
    assert.equal(links.link(linked, source(revision)).status, 'CURRENT');
    assert.equal(links.link(linked, source(revision)).status, 'CURRENT');
    const current = links.assess(linked, source(revision), evidence);
    assert.equal(current.evidenceCurrent, true);
    assert.equal(current.implementationLinked, false);
    assert.equal(current.sourceProved, false);
    assert.throws(() => links.link(model(next), source(revision)), /does not match the recorded source/);
    assert.equal(links.assess(linked, {kind: 'submission', tenantId: 'tenant-a', recordId: 'analysis-1', revisionSha256: revision}).status, 'NOT_LINKED');
    assert.equal(links.assess(linked, {...source(revision), tenantId: 'tenant-b'}).status, 'NOT_LINKED');
    const invalidated = links.assess(linked, source(next), evidence);
    assert.equal(invalidated.status, 'INVALIDATED');
    assert.equal(invalidated.reason, 'SOURCE_DIGEST_CHANGED');
    assert.equal(invalidated.evidenceCurrent, false);
    assert.equal(invalidated.sourceProved, false);
    assert.equal(links.assess(linked, source(revision), evidence).status, 'NOT_LINKED');
    const replacement = model(next);
    assert.equal(links.link(replacement, source(next)).status, 'CURRENT');
    const stale = {...evidence, revisionSha256: revision};
    assert.equal(links.assess(replacement, source(next), stale).evidenceCurrent, false);
    const changedModel = model(next, {steps: 3});
    assert.equal(links.assess(changedModel, source(next)).reason, 'MODEL_DIGEST_CHANGED');
    links.close();
    links = openSourceLinkedModels(join(root, 'links.sqlite'));
    assert.equal(links.assess(replacement, source(next)).status, 'NOT_LINKED');
    assert.equal(links.assess(changedModel, source(next)).status, 'NOT_LINKED');
  } finally {
    links.close();
  }
});

test('a delayed assessment of a superseded model preserves the current source link', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-source-link-replay-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const database = join(root, 'links.sqlite');
  const operator = openSourceLinkedModels(database);
  const reader = openSourceLinkedModels(database);
  const first = 'a'.repeat(64);
  const next = 'b'.repeat(64);
  const oldModel = model(first);
  const currentModel = model(next);
  const sameSourceReplacement = model(next, {steps: 3});
  try {
    operator.link(oldModel, source(first));
    operator.link(currentModel, source(next));
    assert.equal(reader.assess(oldModel, source(first)).reason, 'SUPERSEDED_MODEL_LINK');
    assert.equal(reader.assess(oldModel, source(next)).reason, 'MODEL_REVISION_MISMATCH');
    assert.equal(operator.assess(currentModel, source(next)).status, 'CURRENT');

    operator.link(sameSourceReplacement, source(next));
    const delayed = reader.assess(currentModel, source(next));
    assert.equal(delayed.reason, 'SUPERSEDED_MODEL_LINK');
    assert.equal(delayed.evidenceCurrent, false);
    assert.equal(operator.assess(sameSourceReplacement, source(next)).status, 'CURRENT');
  } finally {
    reader.close();
    operator.close();
  }
});
