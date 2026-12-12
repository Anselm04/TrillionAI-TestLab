import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createIsabelleVerifier, ISABELLE_TARBALL_SHA256, ISABELLE_VERSION, isabelleAuthorizationTheory} from '../src/isabelle-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Isabelle rejects an unpinned archive and does not treat the authorization lemma as TestLab proof', async () => {
  const holds = isabelleAuthorizationTheory(false);
  const fails = isabelleAuthorizationTheory(true);
  assert.match(holds, /if fst s then \(fst s, True\) else s/);
  assert.match(fails, /step_accept s = \(fst s, True\)/);
  assert.equal(fails.includes('if fst s then'), false);
  assert.equal(holds.includes('sorry') || fails.includes('sorry') || holds.includes('oops'), false);
  assert.equal(isabelleAuthorizationTheory('customer.thy'), null);
  assert.throws(() => createIsabelleVerifier({archive: 'isabelle.tar.gz', archiveSha256: ISABELLE_TARBALL_SHA256, version: ISABELLE_VERSION}), /Pinned Isabelle2025-2/);
  assert.throws(() => createIsabelleVerifier({archive: '/opt/isabelle.tar.gz', archiveSha256: '0'.repeat(64), version: ISABELLE_VERSION}), /Pinned Isabelle2025-2/);
  const verifier = createIsabelleVerifier({archive: '/opt/Isabelle2025-2_linux.tar.gz', archiveSha256: ISABELLE_TARBALL_SHA256, version: ISABELLE_VERSION});
  await assert.rejects(() => verifier.check('customer.thy'), /Unknown Isabelle fixture/);
  const result = await verifier.check('invariant-holds');
  assert.equal(result.proof, 'MODEL_LEMMA_NOT_IMPLEMENTATION');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.releaseAuthorized, false);
  assert.equal(result.modelId, 'testlab-authorization');
  assert.match(result.modelSha256, /^[0-9a-f]{64}$/);
  assert.notEqual(result.status, 'MODEL_LEMMA_PROVED');
  const isabelle = describeMathematicalToolchain().find(tool => tool.id === 'isabelle-hol');
  assert.equal(isabelle.adapter, 'ISABELLE_AUTHORIZATION_INVARIANT');
  assert.equal(isabelle.qualification, 'NOT_QUALIFIED');
  assert.notEqual(isabelle.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const archive = process.env.TESTLAB_ISABELLE_ARCHIVE;
test('pinned Isabelle checks the authorization invariant and rejects the faulty guard', {skip: !archive}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createIsabelleVerifier({archive, archiveSha256: ISABELLE_TARBALL_SHA256, version: ISABELLE_VERSION});
  const proved = await verifier.check('invariant-holds');
  const failed = await verifier.check('invariant-fails');
  assert.equal(proved.status, 'MODEL_LEMMA_PROVED', JSON.stringify(proved));
  assert.equal(failed.status, 'LEMMA_NOT_PROVED', JSON.stringify(failed));
  assert.equal(proved.implementationLinked, false);
  assert.equal(failed.proof, 'MODEL_LEMMA_NOT_IMPLEMENTATION');
  assert.equal(proved.modelSha256, failed.modelSha256);
});
