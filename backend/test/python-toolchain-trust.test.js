import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {createPythonToolchainTrust, signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {createPythonVmExecutor} from '../src/vm-python-ast-runner.js';

const manifest = {
  schemaVersion: 1, pythonVersion: '3.12.8', baseImage: 'python@sha256:' + 'a'.repeat(64),
  analyzerSha256: 'b'.repeat(64), grammarSha256: 'c'.repeat(64), runtimeSha256: 'd'.repeat(64),
  kernelSha256: 'e'.repeat(64), initrdSha256: 'f'.repeat(64)
};
const {privateKey, publicKey} = generateKeyPairSync('ed25519');
const approval = signPythonToolchainApproval({manifest, privateKey, approvalId: 'python-approved', notBefore: 100, notAfter: 200});

test('Python toolchain approval binds the complete executor manifest and enrolled signing authority', () => {
  const authorize = createPythonToolchainTrust({publicKey, clock: () => 100});
  assert.equal(authorize(manifest, approval), true);
  for (const field of ['analyzerSha256', 'grammarSha256', 'runtimeSha256', 'kernelSha256', 'initrdSha256']) {
    assert.equal(authorize({...manifest, [field]: '0'.repeat(64)}, approval), false);
  }
  const different = generateKeyPairSync('ed25519').publicKey;
  assert.equal(createPythonToolchainTrust({publicKey: different, clock: () => 150})(manifest, approval), false);
  assert.equal(createPythonToolchainTrust({publicKey, clock: () => 99})(manifest, approval), false);
  assert.equal(createPythonToolchainTrust({publicKey, clock: () => 150,
    revokedApprovalIds: ['python-approved']})(manifest, approval), false);
  const withFlow = {...manifest, flowAnalyzerSha256: '9'.repeat(64)};
  const flowApproval = signPythonToolchainApproval({manifest: withFlow, privateKey, approvalId: 'python-flow-approved', notBefore: 100, notAfter: 200});
  assert.equal(authorize(withFlow, flowApproval), true);
  assert.equal(authorize(manifest, flowApproval), false);
  assert.equal(authorize({...withFlow, flowAnalyzerSha256: '8'.repeat(64)}, flowApproval), false);
  const withProfiles = {...withFlow, exceptionAnalyzerSha256: '7'.repeat(64), sameScopeAnalyzerSha256: '6'.repeat(64), lexicalAnalyzerSha256: '3'.repeat(64), straightLineAnalyzerSha256: '1'.repeat(64)};
  const profileApproval = signPythonToolchainApproval({manifest: withProfiles, privateKey, approvalId: 'python-profile-approved', notBefore: 100, notAfter: 200});
  assert.equal(authorize(withProfiles, profileApproval), true);
  assert.equal(authorize(withFlow, profileApproval), false);
  assert.equal(authorize({...withProfiles, exceptionAnalyzerSha256: '5'.repeat(64)}, profileApproval), false);
  assert.equal(authorize({...withProfiles, sameScopeAnalyzerSha256: '4'.repeat(64)}, profileApproval), false);
  assert.equal(authorize({...withProfiles, lexicalAnalyzerSha256: '2'.repeat(64)}, profileApproval), false);
  assert.equal(authorize({...withProfiles, straightLineAnalyzerSha256: '0'.repeat(64)}, profileApproval), false);
});

test('the Python VM executor refuses invalid enrollment and enforces expiry after startup', async () => {
  let now = 150;
  const toolchainTrust = {publicKey, clock: () => now};
  assert.throws(() => createPythonVmExecutor({toolchainManifest: manifest, toolchainTrust}),
    /toolchain approval required/);
  const execute = createPythonVmExecutor({toolchainManifest: manifest, toolchainTrust, toolchainApproval: approval});
  now = 200;
  assert.equal((await execute()).error, 'PYTHON_TOOLCHAIN_APPROVAL_INVALID');
});
