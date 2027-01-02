import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash, generateKeyPairSync} from 'node:crypto';
import * as native from '../src/native-object-replay.js';
import {signBuildObservation, verifyReproducibleBuild} from '../src/reproducible-build-evidence.js';
const digest = value => createHash('sha256').update(value).digest('hex');
const revisionSha256 = digest('registered-interface-fixture-revision');
const enabled = process.env.TESTLAB_SYSTEMS_COMPILERS === '1' || process.env.TESTLAB_NATIVE_REPRO === '1';

test('native interface link refuses unregistered source, flags, tools and cancelled work', async () => {
  assert.equal(typeof native.observeRegisteredNativeInterface, 'function');
  for (const input of [{fixtureId:'custom'}, {source:'int main(){}'}, {flags:['-o','/tmp/custom']}, {linker:'/tmp/custom'}]) {
    const result = await native.observeRegisteredNativeInterface({fixtureId:'compatible', revisionSha256, expectedToolchainSha256:digest('pin'), ...input});
    assert.equal(result.status, 'BLOCKED');
    assert.equal(result.compilerInvoked, false);
    assert.equal(result.executed, false);
    assert.equal(result.artifact, undefined);
  }
  const cancelled = await native.observeRegisteredNativeInterface({fixtureId:'compatible', revisionSha256, expectedToolchainSha256:digest('pin'), signal:AbortSignal.abort()});
  assert.equal(cancelled.reason, 'CANCELLED');
});

test('real C/C++ declaration agreement and linker resolution reproduce signed artifact bytes', {skip:!enabled}, async () => {
  const toolchain = await native.registerNativeInterfaceToolchain();
  assert.equal(toolchain.compilers.length, 2);
  assert.match(toolchain.linker.sha256, /^[a-f0-9]{64}$/);
  const input = {fixtureId:'compatible', revisionSha256, expectedToolchainSha256:toolchain.toolchainSha256};
  const [first, second] = await Promise.all([native.observeRegisteredNativeInterface(input), native.observeRegisteredNativeInterface(input)]);
  assert.equal(first.status, 'LINK_OBSERVED', JSON.stringify(first));
  assert.equal(second.status, 'LINK_OBSERVED', JSON.stringify(second));
  assert.equal(first.executed, false);
  assert.equal(first.runtimeAbi, 'NOT_EVALUATED');
  assert.equal(first.elf.fileType, 2);
  assert.deepEqual(first.scope, second.scope);
  assert.deepEqual(first.artifact, second.artifact);
  const a = generateKeyPairSync('ed25519'), b = generateKeyPairSync('ed25519');
  const primaryTrust = {builderId:'interface-worker',publicKey:a.publicKey};
  const independentTrust = {builderId:'interface-reviewer',publicKey:b.publicKey};
  const primary = signBuildObservation({scope:first.scope,artifactSha256:digest(first.artifact),builderId:primaryTrust.builderId,privateKey:a.privateKey});
  const independent = signBuildObservation({scope:second.scope,artifactSha256:digest(second.artifact),builderId:independentTrust.builderId,privateKey:b.privateKey});
  const proof = {scope:first.scope,artifact:first.artifact,primary,independent,primaryTrust,independentTrust};
  assert.equal(verifyReproducibleBuild(proof).status, 'REPRODUCIBLE_BYTES_OBSERVED');
  const changed = Buffer.from(first.artifact); changed[changed.length - 1] ^= 1;
  assert.equal(verifyReproducibleBuild({...proof,artifact:changed}).status, 'PRIMARY_ARTIFACT_SUBSTITUTED');
  const wrong = await native.observeRegisteredNativeInterface({...input,expectedToolchainSha256:digest('wrong')});
  assert.equal(wrong.reason, 'TOOLCHAIN_MISMATCH');
  assert.equal(wrong.compilerInvoked, false);
});

test('real compiler and linker reject incompatible declarations, missing exports and mangled names', {skip:!enabled}, async () => {
  const toolchain = await native.registerNativeInterfaceToolchain();
  for (const [fixtureId, reason] of [['incompatible-declaration','DECLARATION_REJECTED'],['missing-export','SYMBOL_LINK_REJECTED'],['cpp-mangling','SYMBOL_LINK_REJECTED']]) {
    const result = await native.observeRegisteredNativeInterface({fixtureId, revisionSha256, expectedToolchainSha256:toolchain.toolchainSha256});
    assert.equal(result.status, 'INTERFACE_REJECTED', JSON.stringify(result));
    assert.equal(result.reason, reason);
    assert.equal(result.executed, false);
    assert.equal(result.runtimeAbi, 'NOT_EVALUATED');
    assert.equal(result.artifact, undefined);
  }
});
