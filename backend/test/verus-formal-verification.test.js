import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createVerusVerifier, VERUS_VERSION, VERUS_ZIP_SHA256} from '../src/verus-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Verus rejects an unpinned archive and caller-supplied source', async () => {
  assert.throws(() => createVerusVerifier({
    archive: 'verus.zip', archiveSha256: VERUS_ZIP_SHA256, version: VERUS_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  }), /Pinned Verus/);
  assert.throws(() => createVerusVerifier({
    archive: '/opt/verus.zip', archiveSha256: '0'.repeat(64), version: VERUS_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  }), /Pinned Verus/);
  const verifier = createVerusVerifier({
    archive: '/opt/verus.zip', archiveSha256: VERUS_ZIP_SHA256, version: VERUS_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  });
  await assert.rejects(() => verifier.check('customer.rs'), /Unknown Verus fixture/);
  const result = await verifier.check('postcondition-holds');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.proof, 'NOT_A_PROOF_OF_TESTLAB');
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'VERIFIED_FUNCTION_POSTCONDITION');
  const verus = describeMathematicalToolchain().find(tool => tool.id === 'verus');
  assert.equal(verus.adapter, 'VERUS_FUNCTION_POSTCONDITION');
  assert.equal(verus.qualification, 'NOT_QUALIFIED');
  assert.notEqual(verus.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const archive = process.env.TESTLAB_VERUS_ARCHIVE;
test('pinned Verus verifies one generated postcondition and rejects the false one', {skip: !archive}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createVerusVerifier({
    archive, archiveSha256: VERUS_ZIP_SHA256, version: VERUS_VERSION,
    rustupHome: process.env.TESTLAB_RUSTUP_HOME, cargoHome: process.env.TESTLAB_CARGO_HOME
  });
  const proved = await verifier.check('postcondition-holds');
  const failed = await verifier.check('postcondition-fails');
  assert.equal(proved.status, 'VERIFIED_FUNCTION_POSTCONDITION', JSON.stringify(proved));
  assert.equal(failed.status, 'POSTCONDITION_NOT_PROVED', JSON.stringify(failed));
  assert.equal(proved.implementationLinked, false);
  assert.equal(failed.proof, 'NOT_A_PROOF_OF_TESTLAB');
});
