import test from 'node:test';
import assert from 'node:assert/strict';
import {assessKnowledgeRetrieval as assess} from '../src/knowledge-provenance-accounting.js';
const digest = 'a'.repeat(64);
const revision = 'b'.repeat(64);
const record = {id: 'skill-1', tenant: 'tenant-a', sourceDigest: digest, revision, deleted: false, poisoned: false};
const retrieval = {tenant: 'tenant-a', sourceDigest: digest, revision, isolated: true, reproduced: true};
test('a matching isolated retrieval is retained and is not deployment authority', () => {
  const result = assess(record, retrieval);
  assert.equal(result.status, 'RETAINED');
  assert.equal(result.reason, 'RETAINED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});
test('deletion, poisoning, tenant, provenance, revision, isolation and reproduction fail separately', () => {
  assert.equal(assess({...record, deleted: true}, retrieval).reason, 'DELETED');
  assert.equal(assess({...record, poisoned: true}, retrieval).reason, 'POISONED');
  assert.equal(assess(record, {...retrieval, tenant: 'tenant-b'}).reason, 'TENANT_MISMATCH');
  assert.equal(assess(record, {...retrieval, sourceDigest: 'c'.repeat(64)}).reason, 'PROVENANCE_MISMATCH');
  assert.equal(assess(record, {...retrieval, revision: 'd'.repeat(64)}).reason, 'REVISION_MISMATCH');
  assert.equal(assess(record, {...retrieval, isolated: false}).reason, 'NOT_ISOLATED');
  assert.equal(assess(record, {...retrieval, reproduced: false}).reason, 'NOT_REPRODUCED');
});
test('a secret or an incomplete record is rejected', () => {
  assert.throws(() => assess({...record, body: 'customer knowledge'}, retrieval));
  assert.throws(() => assess(record, {...retrieval, reproduced: 'yes'}));
});
