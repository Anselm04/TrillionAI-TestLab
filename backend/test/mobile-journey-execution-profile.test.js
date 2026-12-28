import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {appForgeQualificationTemplate, createAppForgeQualificationPlan, runAppForgeQualification} from '../src/appforge-qualification.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createIosReviewOrchestrator} from '../src/ios-review-orchestrator.js';
import {MobileEvidenceStore} from '../src/mobile-evidence.js';
import {createMobileJourneyExecutionProfile} from '../src/mobile-journey-execution-profile.js';
import {createMobileProfileRuntime} from '../src/mobile-profile-runtime.js';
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

test('profile fences a late verdict after cancellation', async () => {
  const controller = new AbortController();
  const buildSha256 = hash('build');
  const flowSha256 = hash('flow');
  const profile = createMobileJourneyExecutionProfile({
    profileId: 'android', runtimeProfileId: 'android-fixture', testId: 'AF-001-fixture',
    environmentId: 'android-offline', revisionSha256, platform: 'android', deviceId: 'emulator-5554',
    buildSha256, flowSha256, workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey,
    evidenceStore: {verify: async () => true},
    verifyArtifactBinding: async () => true,
    runtime: {async execute(_request, signal) {
      assert.equal(signal, controller.signal);
      controller.abort();
      return {status: 'EVIDENCE_REVIEWED', report: {cleanupVerified: true, leaseReleased: true}};
    }},
  });
  await assert.rejects(profile.execute({
    profileId: 'android', revisionSha256, definitionSha256: profile.definitionSha256,
    runId: '00000000-0000-4000-8000-000000000010',
  }, controller.signal), /cleanup unconfirmed/);
});

test('mobile runtime forwards cancellation into the leased Android driver', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-mobile-cancel-'));
  const apkPath = join(root, 'app.apk');
  const bytes = Buffer.from('fixture');
  await writeFile(apkPath, bytes);
  const apkSha256 = hash(bytes);
  const journey = {id: 'welcome', packageName: 'com.test.app', steps: [
    {action: 'launch'}, {action: 'assertVisible', text: 'Welcome'}, {action: 'stop'},
  ]};
  let release;
  const started = new Promise(resolve => { release = resolve; });
  const controller = new AbortController();
  let present = false;
  const calls = [];
  const success = output => ({exitCode: 0, output, timedOut: false});
  const runner = async (binary, args, options = {}) => {
    calls.push([binary, ...args]);
    if (binary === 'apksigner') return success('Signer #1 certificate SHA-256 digest: ' + 'a'.repeat(64) + '\n');
    if (binary === 'aapt2') return success("package: name='com.test.app' versionCode='1'\n");
    if (binary === 'maestro') {
      release();
      await new Promise(resolve => options.signal?.aborted ? resolve() : options.signal?.addEventListener('abort', resolve, {once: true}));
      return success('late success');
    }
    const command = args.slice(2).join(' ');
    if (command === 'get-state') return success('device\n');
    if (command === 'shell pm list packages com.test.app') return success(present ? 'package:com.test.app\n' : '');
    if (command.startsWith('install ')) { present = true; return success('Success\n'); }
    if (command === 'shell pm path com.test.app') return success('package:/data/app/base.apk\n');
    if (command === 'uninstall com.test.app') { present = false; return success('Success\n'); }
    throw Error('Unexpected command ' + binary);
  };
  let reviewed = false;
  const runtime = await createMobileProfileRuntime({
    platform: 'android', approvedDevices: ['device-1'], isolationConfirmed: true, runner,
    leasePath: join(root, 'leases.db'), evidenceRoot: join(root, 'evidence'),
    workerPrivateKey: worker.privateKey, reviewerPublicKey: reviewer.publicKey,
    issueChallenge: async request => request,
    review: async () => { reviewed = true; throw Error('review must not accept a cancelled journey'); },
    profiles: [{id: 'journey', platform: 'android', apkPath, apkSha256, signerSha256: ['a'.repeat(64)], packageName: 'com.test.app', journey, engine: 'maestro'}],
  });
  t.after(() => { runtime.close(); return rm(root, {recursive: true, force: true}); });
  const pending = runtime.execute({
    profileId: 'journey', platform: 'android', deviceId: 'device-1',
    journalRunId: '00000000-0000-4000-8000-000000000011', expectedBuildSha256: apkSha256,
  }, controller.signal);
  await started;
  controller.abort();
  controller.abort();
  const first = await pending;
  assert.equal(reviewed, false);
  assert.equal(first.status, 'BLOCKED');
  assert.equal(first.reason, 'Execution cancelled');
  assert.equal(first.report?.observationFenced, true);
  assert.equal(first.report?.leaseReleased, false);
  assert.equal(first.report?.cleanupVerified, true);
  assert.notEqual(first.report?.journeyReport?.status, 'COMMAND_SUCCEEDED');
  assert.ok(calls.some(call => call[0] === 'adb' && call[3] === 'uninstall' && call[4] === 'com.test.app'));
  const blocked = await runtime.execute({
    profileId: 'journey', platform: 'android', deviceId: 'device-1',
    journalRunId: '00000000-0000-4000-8000-000000000012', expectedBuildSha256: apkSha256,
  });
  assert.equal(blocked.status, 'BLOCKED');
  assert.equal(blocked.report?.reason, 'Device not available');
  assert.equal(reviewed, false);
});

