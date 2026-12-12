import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createDafnyVerifier, DAFNY_VERSION, DAFNY_ZIP_SHA256} from '../src/dafny-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Dafny rejects an unpinned archive and caller-supplied source', async () => {
  assert.throws(() => createDafnyVerifier({archive: 'dafny.zip', archiveSha256: DAFNY_ZIP_SHA256, version: DAFNY_VERSION}), /Pinned Dafny/);
  assert.throws(() => createDafnyVerifier({archive: '/opt/dafny.zip', archiveSha256: '0'.repeat(64), version: DAFNY_VERSION}), /Pinned Dafny/);
  const verifier = createDafnyVerifier({archive: '/opt/dafny-4.11.0.zip', archiveSha256: DAFNY_ZIP_SHA256, version: DAFNY_VERSION});
  await assert.rejects(() => verifier.check('customer.dfy'), /Unknown Dafny fixture/);
  const result = await verifier.check('postcondition-holds');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.proof, 'NOT_A_PROOF_OF_TESTLAB');
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'VERIFIED_METHOD_POSTCONDITION');
  const dafny = describeMathematicalToolchain().find(tool => tool.id === 'dafny');
  assert.equal(dafny.adapter, 'DAFNY_METHOD_POSTCONDITION');
  assert.equal(dafny.qualification, 'NOT_QUALIFIED');
  assert.notEqual(dafny.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const archive = process.env.TESTLAB_DAFNY_ARCHIVE;
test('pinned Dafny verifies one generated postcondition and rejects the false one', {skip: !archive}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createDafnyVerifier({archive, archiveSha256: DAFNY_ZIP_SHA256, version: DAFNY_VERSION});
  const proved = await verifier.check('postcondition-holds');
  const failed = await verifier.check('postcondition-fails');
  assert.equal(proved.status, 'VERIFIED_METHOD_POSTCONDITION', JSON.stringify(proved));
  assert.equal(failed.status, 'POSTCONDITION_NOT_PROVED', JSON.stringify(failed));
  assert.equal(proved.implementationLinked, false);
  assert.equal(failed.proof, 'NOT_A_PROOF_OF_TESTLAB');
});
