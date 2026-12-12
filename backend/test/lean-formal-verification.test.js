import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createLeanVerifier, LEAN_TARBALL_SHA256, LEAN_VERSION} from '../src/lean-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Lean rejects an unpinned archive and caller-supplied source', async () => {
  assert.throws(() => createLeanVerifier({archive: 'lean.tar.zst', archiveSha256: LEAN_TARBALL_SHA256, version: LEAN_VERSION}), /Pinned Lean/);
  assert.throws(() => createLeanVerifier({archive: '/opt/lean.tar.zst', archiveSha256: '0'.repeat(64), version: LEAN_VERSION}), /Pinned Lean/);
  const verifier = createLeanVerifier({archive: '/opt/lean-4.36.0.tar.zst', archiveSha256: LEAN_TARBALL_SHA256, version: LEAN_VERSION});
  await assert.rejects(() => verifier.check('customer.lean'), /Unknown Lean fixture/);
  const result = await verifier.check('theorem-holds');
  assert.equal(result.proof, 'NOT_A_PROOF_OF_TESTLAB');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'COMPILED_THEOREM_PROVED');
  const lean = describeMathematicalToolchain().find(tool => tool.id === 'lean');
  assert.equal(lean.adapter, 'LEAN_COMPILED_THEOREM');
  assert.equal(lean.qualification, 'NOT_QUALIFIED');
  assert.notEqual(lean.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const archive = process.env.TESTLAB_LEAN_ARCHIVE;
test('pinned Lean compiles one generated theorem and rejects the false one', {skip: !archive}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createLeanVerifier({archive, archiveSha256: LEAN_TARBALL_SHA256, version: LEAN_VERSION});
  const proved = await verifier.check('theorem-holds');
  const failed = await verifier.check('theorem-fails');
  assert.equal(proved.status, 'COMPILED_THEOREM_PROVED', JSON.stringify(proved));
  assert.equal(failed.status, 'THEOREM_NOT_PROVED', JSON.stringify(failed));
  assert.equal(proved.implementationLinked, false);
  assert.equal(failed.proof, 'NOT_A_PROOF_OF_TESTLAB');
});
