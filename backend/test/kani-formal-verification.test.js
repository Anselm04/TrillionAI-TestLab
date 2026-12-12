import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createKaniVerifier, KANI_TARBALL_SHA256, KANI_VERSION} from '../src/kani-formal-verification.js';
import {describeMathematicalToolchain} from '../src/mathematical-toolchain-gate.js';

test('Kani rejects an unpinned archive and caller-supplied source', async () => {
  assert.throws(() => createKaniVerifier({
    archive: 'kani.tar.gz', archiveSha256: KANI_TARBALL_SHA256, version: KANI_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  }), /Pinned Kani/);
  assert.throws(() => createKaniVerifier({
    archive: '/opt/kani.tar.gz', archiveSha256: '0'.repeat(64), version: KANI_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  }), /Pinned Kani/);
  const verifier = createKaniVerifier({
    archive: '/opt/kani-0.68.0.tar.gz', archiveSha256: KANI_TARBALL_SHA256, version: KANI_VERSION,
    rustupHome: '/opt/rustup', cargoHome: '/opt/cargo'
  });
  await assert.rejects(() => verifier.check('customer.rs'), /Unknown Kani fixture/);
  const result = await verifier.check('assertion-holds');
  assert.equal(result.proof, 'NOT_A_PROOF');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.releaseAuthorized, false);
  assert.notEqual(result.status, 'BOUNDED_VERIFICATION_PASSED');
  const kani = describeMathematicalToolchain().find(tool => tool.id === 'kani');
  assert.equal(kani.adapter, 'KANI_BOUNDED_RUST_ASSERTION');
  assert.equal(kani.qualification, 'NOT_QUALIFIED');
  assert.notEqual(kani.reason, 'ADAPTER_NOT_IMPLEMENTED');
});

const archive = process.env.TESTLAB_KANI_ARCHIVE;
test('pinned Kani agrees on a holding assertion and a failing assertion', {skip: !archive}, async () => {
  assert.notEqual(process.getuid(), 0);
  const verifier = createKaniVerifier({
    archive, archiveSha256: KANI_TARBALL_SHA256, version: KANI_VERSION,
    rustupHome: process.env.TESTLAB_RUSTUP_HOME, cargoHome: process.env.TESTLAB_CARGO_HOME
  });
  const safe = await verifier.check('assertion-holds');
  const unsafe = await verifier.check('assertion-fails');
  assert.equal(safe.status, 'BOUNDED_VERIFICATION_PASSED', JSON.stringify(safe));
  assert.equal(unsafe.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(unsafe));
  assert.equal(safe.proof, 'NOT_A_PROOF');
  assert.equal(unsafe.implementationLinked, false);
});
