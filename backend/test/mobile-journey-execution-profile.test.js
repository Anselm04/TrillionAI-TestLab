import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {appForgeQualificationTemplate, createAppForgeQualificationPlan, runAppForgeQualification} from '../src/appforge-qualification.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createIosReviewOrchestrator} from '../src/ios-review-orchestrator.js';
import {MobileEvidenceStore} from '../src/mobile-evidence.js';
import {createMobileJourneyExecutionProfile} from '../src/mobile-journey-execution-profile.js';
import {compileMaestro} from '../src/mobile-journey.js';
import {MobileReviewOrchestrator} from '../src/mobile-review-orchestrator.js';
import {createReplayProtectedReviewer, ReviewChallengeStore} from '../src/review-challenges.js';

const hash = text => createHash('sha256').update(text).digest('hex');
const screenshot = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jZT0AAAAASUVORK5CYII=', 'base64');
const revisionSha256 = hash('fixture source');
const worker = generateKeyPairSync('ed25519');
const reviewer = generateKeyPairSync('ed25519');

test('AppForge requirement journal consumes sealed Android and iOS fixture receipts and rechecks them on resume', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-mobile-assurance-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const store = new MobileEvidenceStore(join(root, 'evidence'));
  const challenges = new ReviewChallengeStore(join(root, 'challenges.sqlite'));
  const review = createReplayProtectedReviewer({
    challenges, store, workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
  });
  const keys = {workerPrivateKey: worker.privateKey, reviewerPublicKey: reviewer.publicKey};
  const journey = {id: 'welcome', packageName: 'org.example.fixture', steps: [
    {action: 'launch'}, {action: 'assertVisible', text: 'Welcome'}, {action: 'stop'},
  ]};
  const devices = [
    {platform: 'android', deviceId: 'emulator-5554', flowSha256: hash(compileMaestro(journey)), requirementId: 'AF-001'},
    {platform: 'ios', deviceId: 'fixture-ios', flowSha256: hash('xcuitest fixture'), requirementId: 'AF-003'},
  ];
  let provenanceAvailable = true;
  let artifactAvailable = true;
  let replay = false;
  const previous = new Map();
  let starts = 0;
  const profiles = devices.map(({platform, deviceId, flowSha256, requirementId}) => {
    const buildSha256 = hash('fixture build ' + platform);
    const signedDeviceId = platform === 'ios' ? 'ios:' + deviceId : deviceId;
    const manifest = input => store.capture({
      deviceId: signedDeviceId, buildSha256, flowSha256, reviewChallengeId: input.reviewChallengeId,
      screenshot, log: 'Fixture journey observed.',
    });
    const common = {status: 'SMOKE_OBSERVED', cleanupVerified: true, leaseReleased: true};
    const run = platform === 'android'
      ? input => new MobileReviewOrchestrator({
        ...keys, store, review,
        supervisor: {async smoke(command) {
          const evidenceManifest = await manifest(command);
          return {...common, journeyReport: {
            deviceId, buildSha256, flowSha256, journeyId: journey.id,
            status: 'COMMAND_SUCCEEDED', evidenceStatus: 'CHECKSUM_VERIFIED', evidenceManifest,
          }};
        }},
      }).run({...input, packageName: journey.packageName, apkSha256: buildSha256, journey})
      : createIosReviewOrchestrator({
        ...keys, store, review, testRunSha256: flowSha256,
        supervisor: {async smoke(command) {
          return {
            ...common, deviceId, artifactSha256: buildSha256,
            execution: {deviceId, artifactSha256: buildSha256, testRunSha256: flowSha256,
              status: 'COMMAND_SUCCEEDED', evidenceStatus: 'CHECKSUM_VERIFIED', evidenceManifest: await manifest(command)},
          };
        }},
      });
    return createMobileJourneyExecutionProfile({
      profileId: platform, runtimeProfileId: platform + '-fixture', testId: requirementId + '-fixture',
      environmentId: platform + '-offline', revisionSha256, platform, deviceId, buildSha256, flowSha256,
      workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey,
      evidenceStore: {verify: evidence => artifactAvailable && store.verify(evidence)},
      verifyArtifactBinding: scope => provenanceAvailable &&
        scope.revisionSha256 === revisionSha256 && scope.buildSha256 === buildSha256,
      runtime: {async execute(request) {
        starts++;
        assert.equal(request.platform, platform);
        assert.equal(request.deviceId, deviceId);
        assert.equal(request.expectedBuildSha256, buildSha256);
        assert.equal(request.expectedFlowSha256, flowSha256);
        if (replay) return previous.get(platform);
        const challenge = challenges.issue({
          deviceId: signedDeviceId, buildSha256, flowSha256, challengeId: request.journalRunId,
        });
        const result = await run({deviceId, artifactSha256: buildSha256, reviewChallengeId: challenge.challengeId});
        assert.equal(result.status, 'EVIDENCE_REVIEWED');
        previous.set(platform, result);
        return result;
      }},
    });
  });
  const tests = devices.map((device, index) => ({
    id: device.requirementId + '-fixture', environmentId: device.platform + '-offline',
    definitionSha256: profiles[index].definitionSha256, requirementIds: [device.requirementId],
  }));
  const plan = createAppForgeQualificationPlan({revisionSha256, tests});
  const registry = createReviewedCapabilityRegistry({revisionSha256, registrations: tests.map((item, index) => ({
    profile: profiles[index], testId: item.id, environmentId: item.environmentId,
    componentId: devices[index].platform, domain: 'compatibility', revisionSha256, requirementIds: item.requirementIds,
  }))});
  assert.deepEqual(registry.plan(appForgeQualificationTemplate().requirements).plan, plan);
  assert.equal(registry.catalog().domains.find(domain => domain.id === 'compatibility').registeredProfiles.length, 2);
  const path = join(root, 'execution.sqlite');
  let journal = new DurableExecution(path, {profiles: registry.profiles});
  const execute = (cycleId, options) => runAppForgeQualification({
    registry, journal, cycleId, checkCapacity: () => true, verifyObservation: () => true, ...options,
  });
  try {
    await assert.rejects(execute('ambiguous', {plan}), /Ambiguous AppForge qualification plan/);
    assert.equal(starts, 0);
    const partial = await execute('fixture', {maxTests: 1});
    assert.equal(partial.execution.coverage.counts.PASSED, 1);
    journal.close();
    journal = new DurableExecution(path, {profiles: registry.profiles});
    const result = await execute('fixture');
    assert.equal(result.execution.coverage.counts.PASSED, 2);
    assert.equal(result.execution.coverage.counts.NOT_TESTED, 17);
    assert.equal(result.productionReady, false);
    assert.equal(starts, 2);
    artifactAvailable = false;
    assert.equal((await execute('fixture')).execution.coverage.counts.PASSED, 0);
    assert.equal(starts, 2);
    artifactAvailable = true;
    provenanceAvailable = false;
    assert.equal((await execute('wrong-revision')).execution.coverage.counts.PASSED, 0);
    assert.equal(starts, 2);
    provenanceAvailable = true;
    replay = true;
    assert.equal((await execute('replay')).execution.coverage.counts.PASSED, 0);
    assert.equal(starts, 3);
    await assert.rejects(execute('changed-plan', {registry: undefined, plan: {...plan, planSha256: hash('foreign plan')}}), /plan mismatch/);
  } finally {
    journal.close();
    challenges.close();
  }
});
