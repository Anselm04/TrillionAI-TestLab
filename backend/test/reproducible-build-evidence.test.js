import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {signBuildObservation, verifyReproducibleBuild} from '../src/reproducible-build-evidence.js';

const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const tool = process.env.TESTLAB_REPRO_GO;
const a = generateKeyPairSync('ed25519');
const b = generateKeyPairSync('ed25519');
const primaryTrust = {builderId: 'primary', publicKey: a.publicKey};
const independentTrust = {builderId: 'independent', publicKey: b.publicKey};

function check(scope, artifact, primaryArtifact, independentArtifact) {
  const primary = signBuildObservation({scope, artifactSha256: digest(primaryArtifact), builderId: 'primary', privateKey: a.privateKey});
  const independent = signBuildObservation({scope, artifactSha256: digest(independentArtifact), builderId: 'independent', privateKey: b.privateKey});
  const input = {scope, artifact, primary, independent, primaryTrust, independentTrust};
  return {result: verifyReproducibleBuild(input), input};
}

test('build receipts reject substituted artifacts, changed inputs and duplicate authorities', () => {
  const scope = {
    revisionSha256: digest('revision'), inputsSha256: digest('inputs'), dependenciesSha256: digest('dependencies'),
    configurationSha256: digest('configuration'), toolchainSha256: digest('toolchain'), target: 'linux-amd64'
  };
  const artifact = Buffer.from('artifact');
  const other = Buffer.from('substitute');
  const {input, result} = check(scope, artifact, artifact, artifact);
  assert.equal(result.status, 'REPRODUCIBLE_BYTES_OBSERVED');
  assert.equal(result.productionReady, false);
  for (const field of Object.keys(scope).filter(name => name.endsWith('Sha256'))) {
    assert.equal(verifyReproducibleBuild({...input, scope: {...scope, [field]: digest(field)}}).status, 'INCOMPLETE_SIGNED_EVIDENCE');
  }
  assert.equal(verifyReproducibleBuild({...input, artifact: other}).status, 'PRIMARY_ARTIFACT_SUBSTITUTED');
  assert.equal(check(scope, artifact, artifact, other).result.status, 'REPRODUCIBILITY_MISMATCH');
  assert.throws(() => verifyReproducibleBuild({...input, independentTrust: {...independentTrust, publicKey: a.publicKey}}), /Distinct enrolled/);
});

test('separate pinned Go compiler invocations reproduce the same ELF bytes', {skip: !tool}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-reproduce-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const source = 'package main\nfunc main() { println("TestLab fixture") }\n';
  const module = 'module example.test/testlab/fixture\n\ngo 1.27.5\n';
  const compilerEnv = {
    ...process.env, GO111MODULE: 'on', GOENV: 'off', GOTOOLCHAIN: 'local', GOPROXY: 'off',
    GOSUMDB: 'off', CGO_ENABLED: '0', GOOS: 'linux', GOARCH: 'amd64', GOFLAGS: ''
  };
  const args = ['build', '-trimpath', '-buildvcs=false', '-o', 'fixture', '.'];
  const version = execFileSync(tool, ['version'], {encoding: 'utf8', env: compilerEnv}).trim();
  assert.match(version, /^go version go1\.27\.5 /);
  const toolDir = execFileSync(tool, ['env', 'GOTOOLDIR'], {encoding: 'utf8', env: compilerEnv}).trim();
  const build = async name => {
    const path = join(root, name);
    await mkdir(path);
    await writeFile(join(path, 'main.go'), source);
    await writeFile(join(path, 'go.mod'), module);
    execFileSync(tool, args, {cwd: path, env: {...compilerEnv, GOCACHE: join(path, 'cache')}, timeout: 90000});
    return readFile(join(path, 'fixture'));
  };
  const [first, second] = await Promise.all([build('primary'), build('replica')]);
  const scope = {
    revisionSha256: digest(source), inputsSha256: digest(JSON.stringify([['go.mod', digest(module)], ['main.go', digest(source)]])),
    dependenciesSha256: digest(JSON.stringify({moduleDependencies: [], implicitGoRuntime: version})),
    configurationSha256: digest(JSON.stringify({args, target: 'linux-amd64', cgo: false, goModule: 'example.test/testlab/fixture'})),
    toolchainSha256: digest(JSON.stringify(await Promise.all([tool, join(toolDir, 'compile'), join(toolDir, 'link')]
      .map(async path => digest(await readFile(path)))))),
    target: 'linux-amd64'
  };
  assert.ok(first.subarray(1, 4).equals(Buffer.from('ELF')));
  assert.equal(check(scope, first, first, second).result.status, 'REPRODUCIBLE_BYTES_OBSERVED');
});
