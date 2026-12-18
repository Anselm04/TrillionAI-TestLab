import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmod, chown, mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {DurableExecution} from '../src/durable-execution.js';
import {
  attestSample, createIsolatedSampleRuntime, reviewSample, sampleDefinition, verifySampleDecision
} from '../src/isolated-sample-assurance.js';
import {goSyntaxSampleAdapter, typeScriptSyntaxSampleAdapter} from '../src/sample-assurance-adapters.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const workerKeys = generateKeyPairSync('ed25519');
const reviewerKeys = generateKeyPairSync('ed25519');
const identities = {controllerUid: 21021, workerUid: 21022, reviewerUid: 21023};
const source = Buffer.from('package sample\n');
const sample = {path: 'sample.go', revisionSha256: digest('isolated-sample'), source};

function fakeAdapter() {
  return {
    id: 'fixture-sample',
    language: 'fixture',
    mode: 'single-file-syntax',
    toolchain: 'fixture-1',
    bind(input) {
      const bytes = Buffer.from(input.source);
      return {path: input.path, revisionSha256: input.revisionSha256, sourceSha256: digest(bytes), source: bytes};
    },
    canonicalize(report, bound) {
      if (report?.status !== 'PARSED' || report.executed !== false || report.sourceSha256 !== bound.sourceSha256 ||
          !['A', 'B'].includes(report.note)) return null;
      const canonical = {schemaVersion: 1, status: 'PARSED', sourceSha256: bound.sourceSha256, executed: false, note: report.note};
      return JSON.stringify(canonical) === JSON.stringify(report) ? canonical : null;
    },
    async observe() { throw Error('coordinator must not observe'); }
  };
}

function report(bound, note) {
  return {schemaVersion: 1, status: 'PARSED', sourceSha256: bound.sourceSha256, executed: false, note};
}

test('reviewer disagreement, tampering and a shared signing key are refused', async () => {
  const adapter = fakeAdapter();
  const {bound, definitionSha256} = sampleDefinition(adapter, {...sample, path: 'fixture.txt'});
  const expected = {runId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: report(bound, 'A'), expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: report(bound, 'A'), attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: async () => report(bound, 'B')
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(disagreed.decision.body.productionReady, false);
  assert.equal(disagreed.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(verifySampleDecision({
    decision: disagreed.decision, independentReport: disagreed.independentReport, attestation,
    report: report(bound, 'A'), expected, sample: bound, adapter, workerPublicKey: workerKeys.publicKey,
    reviewerPublicKey: reviewerKeys.publicKey, identities
  }), true);
  const forged = structuredClone(disagreed.decision);
  forged.body.productionReady = true;
  assert.equal(verifySampleDecision({
    decision: forged, independentReport: disagreed.independentReport, attestation, report: report(bound, 'A'),
    expected, sample: bound, adapter, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey, identities
  }), false);
  const tampered = structuredClone(attestation);
  tampered.body.reportSha256 = digest('tampered');
  assert.equal(verifySampleDecision({
    decision: disagreed.decision, independentReport: disagreed.independentReport, attestation: tampered,
    report: report(bound, 'A'), expected, sample: bound, adapter, workerPublicKey: workerKeys.publicKey,
    reviewerPublicKey: reviewerKeys.publicKey, identities
  }), false);
  await assert.rejects(reviewSample({
    adapter, sample: bound, report: report(bound, 'A'), attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: workerKeys.privateKey, identities,
    rerun: async () => { throw Error('same authority must not rerun'); }
  }), /Independent review refused/);
});

test('distinct accounts isolate keys and re-parse Go and TypeScript samples', {skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1', timeout: 30000}, async t => {
  assert.equal(process.getuid(), 0);
  const root = await mkdtemp(join(tmpdir(), 'isolated-sample-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  await chmod(root, 0o755);
  const workerDir = join(root, 'worker');
  const reviewerDir = join(root, 'reviewer');
  const bundleRoot = join(root, 'bundles');
  await mkdir(workerDir, {mode: 0o700});
  await mkdir(reviewerDir, {mode: 0o700});
  await chown(workerDir, identities.workerUid, identities.workerUid);
  await chown(reviewerDir, identities.reviewerUid, identities.reviewerUid);
  async function keyFile(directory, name, key, uid, mode) {
    const path = join(directory, name);
    await writeFile(path, key.export({type: key.type === 'private' ? 'pkcs8' : 'spki', format: 'pem'}), {mode});
    await chown(path, uid, uid);
    return path;
  }
  const workerPrivate = await keyFile(workerDir, 'worker.pem', workerKeys.privateKey, identities.workerUid, 0o600);
  const workerPublic = await keyFile(root, 'worker.pub', workerKeys.publicKey, 0, 0o644);
  const reviewerPrivate = await keyFile(reviewerDir, 'reviewer.pem', reviewerKeys.privateKey, identities.reviewerUid, 0o600);
  const denied = spawnSync(process.execPath, ['--input-type=module', '-e', 'import {readFile} from "node:fs/promises"; try { await readFile(process.argv.at(-1)); } catch (error) { process.stdout.write(error.code ?? ""); process.exit(1); }', workerPrivate], {
    uid: identities.reviewerUid, gid: identities.reviewerUid, encoding: 'utf8', env: {PATH: '/usr/bin:/bin'}
  });
  assert.notEqual(denied.status, 0);
  assert.match(denied.stdout, /EACCES/);
  async function config(directory, uid, body) {
    const path = join(directory, 'config.json');
    await writeFile(path, JSON.stringify(body), {mode: 0o600});
    await chown(path, uid, uid);
    return path;
  }
  const workerKeyId = digestOfKey(workerKeys.publicKey);
  const reviewerKeyId = digestOfKey(reviewerKeys.publicKey);
  async function runAdapter(adapter, adapterName, options, input) {
    const workerConfig = await config(workerDir, identities.workerUid, {
      ...identities, adapter: adapterName, adapterOptions: options, workerPrivateKey: workerPrivate, workerKeyId
    });
    const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
      ...identities, adapter: adapterName, adapterOptions: options, workerPublicKey: workerPublic,
      reviewerPrivateKey: reviewerPrivate, workerKeyId, reviewerKeyId
    });
    const runtime = await createIsolatedSampleRuntime({
      adapter, sample: input, identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
      workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir, bundleRoot
    });
    const journal = new DurableExecution(join(root, adapter.id + '.sqlite'), {profiles: runtime.profiles});
    try {
      const queued = journal.submit({profileId: adapter.id, revisionSha256: input.revisionSha256});
      const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
      assert.equal(completed.state, 'VERIFIED', runtime.lastRoleError()?.message ?? JSON.stringify(completed));
      assert.equal(completed.result.observation.status, 'PASSED');
      assert.equal(completed.productionReady, false);
      const bundle = await runtime.readBundle(queued.runId);
      assert.equal(bundle.decision.body.decision, 'ACCEPTED');
      assert.equal(bundle.decision.body.identitySeparation, 'OS_ACCOUNT');
      assert.equal(bundle.decision.body.workerUid, identities.workerUid);
      assert.equal(bundle.decision.body.reviewerUid, identities.reviewerUid);
      assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
      assert.notEqual(bundle.decision.body.workerKeyId, bundle.decision.body.reviewerKeyId);
      const original = await readFile(join(bundleRoot, queued.runId + '.json'));
      await writeFile(join(bundleRoot, queued.runId + '.json'), original.toString('utf8').replace('ACCEPTED', 'ALTERED'));
      assert.equal(await runtime.verifyStored(completed.result.observation, queued), false);
    } finally { journal.close(); }
  }
  await runAdapter(typeScriptSyntaxSampleAdapter(), 'typescript-syntax', {}, {
    path: 'sample.ts', revisionSha256: digest('typescript-sample'),
    source: Buffer.from('export const answer: number = 1;\n')
  });
  const goBinary = process.env.TESTLAB_GO_SYNTAX;
  if (goBinary) {
    await runAdapter(goSyntaxSampleAdapter({binary: goBinary}), 'go-syntax', {binary: goBinary}, sample);
  }
  const stall = join(root, 'stall.sh');
  await writeFile(stall, '#!/bin/sh\nsleep 60\n', {mode: 0o755});
  const workerConfig = await config(workerDir, identities.workerUid, {
    ...identities, adapter: 'go-syntax', adapterOptions: {binary: stall}, workerPrivateKey: workerPrivate, workerKeyId
  });
  const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
    ...identities, adapter: 'go-syntax', adapterOptions: {binary: stall}, workerPublicKey: workerPublic,
    reviewerPrivateKey: reviewerPrivate, workerKeyId, reviewerKeyId
  });
  const stalled = await createIsolatedSampleRuntime({
    adapter: goSyntaxSampleAdapter({binary: stall}), sample, identities,
    workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
    workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir,
    bundleRoot: join(root, 'stall-bundles')
  });
  const stalledJournal = new DurableExecution(join(root, 'stall.sqlite'), {profiles: stalled.profiles});
  try {
    const queued = stalledJournal.submit({profileId: stalled.profiles[0].id, revisionSha256: sample.revisionSha256});
    const ac = new AbortController();
    const started = Date.now();
    const pending = stalledJournal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true, signal: ac.signal});
    await delay(750);
    ac.abort();
    const completed = await pending;
    assert.equal(completed.state, 'BLOCKED', JSON.stringify(completed));
    assert.ok(Date.now() - started < 4500, 'cancellation did not stop the worker');
    assert.equal((await stalledJournal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true})).status, 'IDLE_OR_BUSY');
    assert.equal(stalledJournal.get(queued.runId).state, 'BLOCKED');
  } finally { stalledJournal.close(); }
  const brokenConfig = await config(workerDir, identities.workerUid, {
    ...identities, adapter: 'missing', workerPrivateKey: workerPrivate, workerKeyId
  });
  const broken = await createIsolatedSampleRuntime({
    adapter: typeScriptSyntaxSampleAdapter(),
    sample: {path: 'sample.ts', revisionSha256: digest('typescript-sample'), source: Buffer.from('export const answer: number = 1;\n')},
    identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
    workerConfig: brokenConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir,
    bundleRoot: join(root, 'broken-bundles')
  });
  const brokenJournal = new DurableExecution(join(root, 'broken.sqlite'), {profiles: broken.profiles});
  try {
    const queued = brokenJournal.submit({profileId: broken.profiles[0].id, revisionSha256: digest('typescript-sample')});
    const completed = await brokenJournal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
    assert.equal(completed.state, 'BLOCKED');
    assert.equal(brokenJournal.get(queued.runId).result.reason, 'EXECUTION_OR_VERIFICATION_FAILED');
  } finally { brokenJournal.close(); }
});

function digestOfKey(key) {
  return createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');
}
