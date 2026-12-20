import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {createAppForgeQualificationPlan, runAppForgeQualification} from '../src/appforge-qualification.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createGeneratedArtifactExecutionProfile, registerGeneratedArtifact} from '../src/generated-artifact-assurance.js';
import {signBuildObservation} from '../src/reproducible-build-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const generated = {
  'source.js': 'export const answer = 42;',
  'package-lock.json': '{"lockfileVersion":3}',
  'config.json': '{"output":"fixture"}',
  'schema.sql': 'CREATE TABLE sample(id INT);',
  'injected.js': 'export const fixture = true;',
};
const entries = Object.entries(generated).map(([path, text]) => ({
  path, bytes: Buffer.byteLength(text), sha256: hash(text), type: 'file',
}));
const build = () => Buffer.from(Object.values(generated).join('\n'));
const builder = generateKeyPairSync('ed25519');
const reproducer = generateKeyPairSync('ed25519');
const artifact = {
  tenantId: 'fixture-tenant', entries, target: 'offline-node', artifactSha256: hash(build()),
  toolchainSha256: hash('fixture toolchain'), dependencyPaths: ['package-lock.json'], configurationPaths: ['config.json'],
  schemaPaths: ['schema.sql'], injectedPaths: ['injected.js'],
};

test('generated artifact registration pins role inputs, target and final injected files', () => {
  const baseline = registerGeneratedArtifact(artifact);
  assert.deepEqual(registerGeneratedArtifact({...artifact, entries: [...entries].reverse()}), baseline);
  for (const revised of [
    {...artifact, target: 'other-target'}, {...artifact, schemaPaths: []}, {...artifact, injectedPaths: []},
  ]) assert.notEqual(registerGeneratedArtifact(revised).registrationSha256, baseline.registrationSha256);
  assert.throws(() => registerGeneratedArtifact({...artifact, dependencyPaths: ['missing.lock']}), /admitted manifest/);
});

test('AppForge journal dispatches only the enrolled artifact and rechecks the independently witnessed workload', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-generated-artifact-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const {scope} = registerGeneratedArtifact(artifact);
  const testId = 'exported-artifact';
  const environmentId = 'offline';
  let fetchedArtifact = build();
  let actualArtifact = build();
  let runs = 0;
  const observedWorkloads = new Map();
  const inner = {
    id: 'export-fixture', definitionSha256: hash('verify output fixture'),
    async execute(context) {
      runs++;
      const testedArtifactSha256 = hash(actualArtifact);
      observedWorkloads.set(context.runId, testedArtifactSha256);
      return {
        ...context, testId, environmentId, evidenceId: hash(context.runId),
        status: actualArtifact.includes('export const answer = 42;') ? 'PASSED' : 'FAILED',
        testedArtifactSha256,
      };
    },
    async verify(result, context) {
      return result.definitionSha256 === inner.definitionSha256 && result.runId === context.runId &&
        result.testedArtifactSha256 === observedWorkloads.get(context.runId);
    },
  };
  const profile = createGeneratedArtifactExecutionProfile({
    artifact, profile: inner,
    primaryTrust: {builderId: 'builder', publicKey: builder.publicKey},
    independentTrust: {builderId: 'reviewer', publicKey: reproducer.publicKey},
    async readBuildEvidence(registration) {
      assert.deepEqual(registration.scope, scope);
      const artifactSha256 = hash(fetchedArtifact);
      const primary = signBuildObservation({scope, artifactSha256, builderId: 'builder', privateKey: builder.privateKey});
      const independent = signBuildObservation({scope, artifactSha256, builderId: 'reviewer', privateKey: reproducer.privateKey});
      return {artifact: fetchedArtifact, primary, independent};
    },
    async verifyTestedArtifact(observation, registration) {
      return observedWorkloads.get(observation.runId) === registration.artifactSha256;
    },
  });

  const path = join(root, 'journal.sqlite');
  let journal = new DurableExecution(path, {profiles: [profile]});
  const binding = {testId, profileId: profile.id, definitionSha256: profile.definitionSha256, environmentId};
  const plan = createAppForgeQualificationPlan({
    revisionSha256: scope.revisionSha256, tests: [{...binding, id: testId, requirementIds: ['AF-013']}],
  });
  const qualify = cycleId => runAppForgeQualification({
    cycleId, plan, journal, bindings: [binding], checkCapacity: () => true, verifyObservation: () => true,
  });
  try {
    const result = await qualify('valid');
    assert.equal(result.execution.coverage.counts.PASSED, 1);
    assert.equal(result.execution.coverage.counts.NOT_TESTED, 18);
    journal.close();
    journal = new DurableExecution(path, {profiles: [profile]});
    assert.equal((await qualify('valid')).execution.attempts, 0);
    assert.equal(runs, 1);

    fetchedArtifact = Buffer.concat([build(), Buffer.from('\n// replacement')]);
    assert.equal((await qualify('substituted-build')).execution.coverage.counts.PASSED, 0);
    assert.equal(runs, 1);
    fetchedArtifact = build();
    actualArtifact = Buffer.concat([actualArtifact, Buffer.from('\n// altered at runtime')]);
    assert.equal((await qualify('substituted-workload')).execution.coverage.counts.PASSED, 0);
    assert.equal(runs, 2);
  } finally {
    journal.close();
  }
});
