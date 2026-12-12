import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createRocqVerifier} from '../src/rocq-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Rocq rejects an unpinned coqc and caller-supplied vernacular', async () => {
  assert.throws(() => createRocqVerifier({binary: 'coqc', binarySha256: 'a'.repeat(64), version: '8.18.0'}), /Pinned coqc/);
  assert.throws(() => createRocqVerifier({binary: '/usr/bin/coqc', binarySha256: 'zz', version: '8.18.0'}), /Pinned coqc/);
  const verifier = createRocqVerifier({binary: '/usr/bin/coqc', binarySha256: 'ab'.repeat(32), version: '8.18.0'});
  await assert.rejects(() => verifier.check('customer.v'), /Unknown Rocq fixture/);
  const result = await verifier.check('equality-holds');
  assert.equal(result.proof, 'NOT_A_PROOF_OF_TESTLAB');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'COMPILED_EQUALITY_PROVED');
  const rocq = describeMathematicalToolchain().find(tool => tool.id === 'rocq');
  assert.equal(rocq.adapter, 'COQ_COMPILED_EQUALITY');
  assert.equal(rocq.qualification, 'NOT_QUALIFIED');
  assert.notEqual(rocq.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const binary = process.env.TESTLAB_COQC_BINARY;
test('pinned coqc compiles one generated equality and rejects the false one', {skip: !binary}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createRocqVerifier({
    binary, binarySha256: process.env.TESTLAB_COQC_SHA256, version: process.env.TESTLAB_COQC_VERSION
  });
  const proved = await verifier.check('equality-holds');
  const failed = await verifier.check('equality-fails');
  assert.equal(proved.status, 'COMPILED_EQUALITY_PROVED', JSON.stringify(proved));
  assert.equal(failed.status, 'EQUALITY_NOT_PROVED', JSON.stringify(failed));
  assert.equal(proved.implementationLinked, false);
  assert.equal(failed.proof, 'NOT_A_PROOF_OF_TESTLAB');
  const wrong = createRocqVerifier({binary, binarySha256: '0'.repeat(64), version: process.env.TESTLAB_COQC_VERSION});
  assert.equal((await wrong.check('equality-holds')).reason, 'TOOL_ABSENT_OR_UNPINNED');
});
