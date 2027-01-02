import {createHash, randomUUID} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp, open, realpath, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute, join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {inspectElfArtifact} from './elf-artifact.js';

// Operator-owned, fixed fixtures only. This profile compiles objects as data;
// it never accepts or executes customer code and does not imply host isolation.
const profiles = Object.freeze({
  c: Object.freeze({driver: '/usr/bin/gcc', frontend: 'cc1', filename: 'fixture.c', standard: 'c11'}),
  cpp: Object.freeze({driver: '/usr/bin/g++', frontend: 'cc1plus', filename: 'fixture.cpp', standard: 'c++17'}),
});
const fixtures = Object.freeze({
  increment: 'int testlab_fixture(int value) { return value + 1; }\n',
  'increment-drift': 'int testlab_fixture(int value) { return value + 2; }\n',
  'invalid-syntax': 'int testlab_fixture(int value) { return value + ; }\n',
});
const sha = /^[a-f0-9]{64}$/;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const maxArtifact = 1024 * 1024;
const completed = observation => observation.status === 'COMMAND_SUCCEEDED' &&
  observation.exitCode === 0 && observation.terminationConfirmed && !observation.outputTruncated;
const allowedInput = new Set(['language', 'fixtureId', 'revisionSha256', 'expectedToolchainSha256', 'signal']);

async function trustedDigest(path, maxBytes = 128 * 1024 * 1024) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = await file.stat();
    if (!before.isFile() || before.size < 1 || before.size > maxBytes) throw Error('Invalid toolchain component');
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(64 * 1024);
    let position = 0;
    while (position < before.size) {
      const {bytesRead} = await file.read(buffer, 0, Math.min(buffer.length, before.size - position), position);
      if (!bytesRead) throw Error('Toolchain component was truncated');
      hash.update(buffer.subarray(0, bytesRead));
      position += bytesRead;
    }
    const {bytesRead} = await file.read(Buffer.alloc(1), 0, 1, before.size);
    if (bytesRead) throw Error('Toolchain component grew during inspection');
    const after = await file.stat();
    if (before.size !== after.size || before.mtimeMs !== after.mtimeMs || before.ino !== after.ino) {
      throw Error('Toolchain component changed during inspection');
    }
    return hash.digest('hex');
  } finally {
    await file.close();
  }
}

async function readBoundedObject(path) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size < 1 || stat.size > maxArtifact) throw Error('Object exceeds artifact budget');
    const artifact = Buffer.alloc(stat.size);
    let read = 0;
    while (read < artifact.length) {
      const {bytesRead} = await file.read(artifact, read, artifact.length - read, read);
      if (!bytesRead) throw Error('Object was truncated');
      read += bytesRead;
    }
    const {bytesRead} = await file.read(Buffer.alloc(1), 0, 1, stat.size);
    const after = await file.stat();
    if (bytesRead || after.size !== stat.size || after.mtimeMs !== stat.mtimeMs) throw Error('Object changed during inspection');
    return artifact;
  } finally { await file.close(); }
}

async function readToolField(binary, args, signal) {
  const response = await runBoundedProcess({binary, args, timeoutMs: 5000, outputLimit: 4000, signal});
  if (!completed(response)) throw Error('Toolchain metadata unavailable');
  const value = response.output.trim();
  if (!value || value.length > 4000 || value.includes('\0')) throw Error('Invalid toolchain metadata');
  return value;
}

/** Observe the local fixed compiler driver, frontend and assembler for operator enrollment.
 * Enrollment is not an independent trust verdict or a production toolchain pin.
 */
export async function registerNativeObjectToolchain(language, {signal} = {}) {
  const profile = Object.hasOwn(profiles, language) ? profiles[language] : null;
  if (!profile || process.platform !== 'linux') throw Error('Unsupported registered native build profile');
  const driver = await realpath(profile.driver);
  if (!driver.startsWith('/usr/bin/')) throw Error('Unregistered compiler driver path');
  const driverSha256 = await trustedDigest(driver);
  const frontendValue = await readToolField(driver, ['-print-prog-name=' + profile.frontend], signal);
  if (!isAbsolute(frontendValue)) throw Error('Unregistered compiler frontend path');
  const frontend = await realpath(frontendValue);
  if (!(frontend.startsWith('/usr/lib/gcc/') || frontend.startsWith('/usr/libexec/gcc/')) ||
      !frontend.endsWith('/' + profile.frontend)) throw Error('Unregistered compiler frontend path');
  const assemblerValue = await readToolField(driver, ['-print-prog-name=as'], signal);
  const assembler = await realpath(assemblerValue === 'as' ? '/usr/bin/as' : assemblerValue);
  if (!assembler.startsWith('/usr/bin/')) throw Error('Unregistered assembler path');
  const version = (await readToolField(driver, ['--version'], signal)).split('\n')[0].slice(0, 160);
  const target = await readToolField(driver, ['-dumpmachine'], signal);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$/.test(target)) throw Error('Invalid compiler target');
  const components = [
    {role: 'driver', path: driver, sha256: driverSha256},
    {role: 'frontend', path: frontend, sha256: await trustedDigest(frontend)},
    {role: 'assembler', path: assembler, sha256: await trustedDigest(assembler)},
  ];
  if (await trustedDigest(driver) !== driverSha256) throw Error('Compiler changed during enrollment');
  const enrollment = {schemaVersion: 1, language, target, version, components};
  return {...enrollment, toolchainSha256: digest(JSON.stringify(enrollment))};
}

function blocked(reason, compilerInvoked = false) {
  return {status: 'BLOCKED', reason, compilerInvoked, executed: false, productionReady: false, deploymentAuthorized: false};
}

/** Compile a registered object fixture, retaining scope for independent replay.
 * The expected pin must be enrolled by the trusted operator, not customer input.
 */
export async function observeRegisteredNativeBuild(input = {}) {
  if (!input || Object.keys(input).some(key => !allowedInput.has(key)) ||
      !Object.hasOwn(profiles, input.language) || !Object.hasOwn(fixtures, input.fixtureId) ||
      typeof input.revisionSha256 !== 'string' || typeof input.expectedToolchainSha256 !== 'string' ||
      !sha.test(input.revisionSha256) || !sha.test(input.expectedToolchainSha256)) return blocked('UNREGISTERED_BUILD_INPUT');
  const {language, fixtureId, revisionSha256, expectedToolchainSha256, signal} = input;
  if (signal?.aborted) return blocked('CANCELLED');
  const profile = profiles[language];
  let enrolled;
  try { enrolled = await registerNativeObjectToolchain(language, {signal}); }
  catch { return blocked('TOOLCHAIN_UNAVAILABLE'); }
  if (enrolled.toolchainSha256 !== expectedToolchainSha256) return blocked('TOOLCHAIN_MISMATCH');
  if (signal?.aborted) return blocked('CANCELLED');
  const source = fixtures[fixtureId];
  const args = ['-std=' + profile.standard, '-c', '-g0', '-fno-ident', '-nostdinc',
    ...(language === 'cpp' ? ['-nostdinc++', '-fno-exceptions', '-fno-rtti'] : []),
    '-o', 'fixture.o', profile.filename];
  const configuration = {args, target: enrolled.target, format: 'ELF_RELOCATABLE', fixtureId};
  const scope = {revisionSha256, inputsSha256: digest(JSON.stringify([[profile.filename, digest(source)]])),
    dependenciesSha256: digest(JSON.stringify({fixtureId, externalIncludes: [], linkedLibraries: [], stage: 'compile-only'})),
    configurationSha256: digest(JSON.stringify(configuration)), toolchainSha256: enrolled.toolchainSha256,
    target: enrolled.target};
  const directory = await mkdtemp(join(tmpdir(), 'testlab-native-object-'));
  let compilerInvoked = false;
  try {
    const sourcePath = join(directory, profile.filename);
    await writeFile(sourcePath, source, {mode: 0o600, flag: 'wx'});
    if (signal?.aborted) return blocked('CANCELLED');
    compilerInvoked = true;
    const result = await runBoundedProcess({binary: enrolled.components[0].path, args, cwd: directory,
      timeoutMs: 15000, outputLimit: 16000, signal});
    if (!completed(result)) return blocked('COMPILER_REJECTED_OR_UNCONFIRMED', true);
    if (signal?.aborted) return blocked('CANCELLED', true);
    if (await trustedDigest(sourcePath, 65536) !== digest(source)) return blocked('SOURCE_CHANGED', true);
    const fresh = await registerNativeObjectToolchain(language, {signal});
    if (fresh.toolchainSha256 !== enrolled.toolchainSha256) return blocked('TOOLCHAIN_CHANGED', true);
    const artifact = await readBoundedObject(join(directory, 'fixture.o'));
    const elf = inspectElfArtifact(artifact);
    if (elf.fileType !== 1 || !elf.sections.some(section => section.name === '.text' && section.occupiesFileBytes && section.size !== '0')) {
      return blocked('INVALID_RELOCATABLE_OBJECT', true);
    }
    if (signal?.aborted) return blocked('CANCELLED', true);
    return {status: 'OBJECT_OBSERVED', observationId: randomUUID(), language, fixtureId, scope, artifact, elf,
      compilerInvoked: true, executed: false, proof: 'NOT_A_PROOF', productionReady: false, deploymentAuthorized: false,
      toolchain: enrolled, configuration, outputSha256: digest(result.output),
      limitations: ['Fixed local fixture only', 'No customer execution', 'Shared host and compiler dependencies remain unqualified']};
  } catch { return blocked('BUILD_EVIDENCE_UNCONFIRMED', compilerInvoked); }
  finally { await rm(directory, {recursive: true, force: true}); }
}
