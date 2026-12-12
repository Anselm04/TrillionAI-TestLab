import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createCbmcVerifier} from '../src/cbmc-formal-verification.js';

test('CBMC configuration rejects unpinned binaries and caller-supplied source', async () => {
  assert.throws(() => createCbmcVerifier({binary: 'cbmc', binarySha256: 'a'.repeat(64), version: '5.95.1'}), /Pinned CBMC/);
  assert.throws(() => createCbmcVerifier({binary: '/usr/bin/cbmc', binarySha256: 'zz', version: '5.95.1'}), /Pinned CBMC/);
  const verifier = createCbmcVerifier({binary: '/usr/bin/cbmc', binarySha256: 'ab'.repeat(32), version: '5.95.1'});
  await assert.rejects(() => verifier.check('customer-file.c'), /Unknown CBMC fixture/);
  const result = await verifier.check('safe-increment');
  assert.equal(result.proof, 'NOT_A_PROOF');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.binaryCorrespondence, 'NOT_CLAIMED');
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'BOUNDED_VERIFICATION_PASSED');
  assert.notEqual(result.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS');
});

const binary = process.env.TESTLAB_CBMC_BINARY;
test('pinned CBMC agrees on a holding assertion and a failing assertion', {skip: !binary}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createCbmcVerifier({
    binary, binarySha256: process.env.TESTLAB_CBMC_SHA256, version: process.env.TESTLAB_CBMC_VERSION
  });
  const safe = await verifier.check('safe-increment');
  const unsafe = await verifier.check('unsafe-increment');
  assert.equal(safe.status, 'BOUNDED_VERIFICATION_PASSED', JSON.stringify(safe));
  assert.equal(unsafe.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(unsafe));
  assert.equal(safe.proof, 'NOT_A_PROOF');
  assert.equal(unsafe.implementationLinked, false);
  const wrong = createCbmcVerifier({binary, binarySha256: '0'.repeat(64), version: process.env.TESTLAB_CBMC_VERSION});
  assert.equal((await wrong.check('safe-increment')).reason, 'TOOL_ABSENT_OR_UNPINNED');
});
