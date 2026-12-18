import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {generateKeyPairSync, createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DurableExecution} from '../src/durable-execution.js';
import {
  attestGoSample, canonicalGoSample, createGoSampleRuntime, goSampleDefinition, goSyntaxRequest,
  reviewGoSample, verifyGoSampleDecision
} from '../src/go-sample-assurance.js';

const worker = generateKeyPairSync('ed25519');
const reviewer = generateKeyPairSync('ed25519');
const source = Buffer.from('package sample\nfunc Answer() int { return 1 }\n');
const sample = canonicalGoSample({
  path: 'sample.go',
  revisionSha256: createHash('sha256').update('TrillionAI-TestLab go syntax sample v1').digest('hex'),
  source
});
const definitionSha256 = goSampleDefinition(sample);
const expected = () => ({
  runId: '11111111-1111-4111-8111-111111111111',
  profileId: 'go-1.27.5-syntax-sample',
  definitionSha256,
  revisionSha256: sample.revisionSha256
});

function report(status = 'PARSED', packageName = 'sample') {
  const body = {schemaVersion: 1, status};
  if (status === 'FAILED') body.reason = 'GO_SYNTAX_ERROR';
  body.language = 'go';
  body.toolchain = 'go1.27.5';
  body.sourcePath = sample.path;
  body.revisionSha256 = sample.revisionSha256;
  body.sourceSha256 = sample.sourceSha256;
  body.sourceBytes = sample.source.length;
  if (status === 'PARSED') body.packageName = packageName;
  body.declarations = status === 'PARSED' ? [{
    kind: 'FUNCTION', name: 'Answer', startByte: 15, endByte: source.length, startLine: 2, endLine: 2
  }] : [];
  body.imports = [];
  body.executed = false;
  return body;
}

test('independent review signs only the matching immutable sample', async () => {
  const context = expected();
  const observed = report();
  const attestation = attestGoSample({sample, report: observed, expected: context, workerPrivateKey: worker.privateKey});
  let reviews = 0;
  const accepted = await reviewGoSample({
    sample, report: observed, attestation, expected: context,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
    rerun: async () => { reviews += 1; return report(); }
  });
  assert.equal(reviews, 1);
  assert.equal(accepted.decision.body.decision, 'ACCEPTED');
  assert.equal(accepted.decision.body.kind, 'INTERNAL_RELEASE_DECISION');
  assert.equal(accepted.decision.body.executed, false);
  assert.equal(accepted.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(accepted.decision.body.catalogRunStatus, 'NOT_EXECUTED');
  assert.equal(accepted.decision.body.qemuGuest, false);
  assert.equal(accepted.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(accepted.decision.body.productionReady, false);
  assert.equal(accepted.decision.body.deploymentAuthorized, false);
  assert.equal(verifyGoSampleDecision({
    ...accepted, attestation, report: observed, expected: context, sample,
    workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey
  }), true);
  const blocked = await reviewGoSample({
    sample, report: observed, attestation, expected: context,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
    rerun: async () => report('PARSED', 'other')
  });
  assert.equal(blocked.decision.body.decision, 'BLOCKED');
  assert.equal(blocked.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(verifyGoSampleDecision({
    ...blocked, attestation, report: observed, expected: context, sample,
    workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey
  }), true);
  const forged = structuredClone(accepted.decision);
  forged.body.productionReady = true;
  assert.equal(verifyGoSampleDecision({
    decision: forged, independentReport: accepted.independentReport, attestation, report: observed,
    expected: context, sample, workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey
  }), false);
  await assert.rejects(() => reviewGoSample({
    sample, report: observed, attestation, expected: context,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: worker.privateKey,
    rerun: async () => assert.fail('same authority reran')
  }), /Independent review refused/);
  const executed = report();
  executed.executed = true;
  assert.throws(() => attestGoSample({sample, report: executed, expected: context, workerPrivateKey: worker.privateKey}), /not eligible/);
});

test('registered execution keeps a signed sample decision and blocks disagreement', async t => {
  const root = await mkdtemp(join(tmpdir(), 'go-sample-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const observed = report();
  let workerRuns = 0;
  let reviewRuns = 0;
  const review = input => {
    reviewRuns += 1;
    return reviewGoSample({
      ...input, workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
      rerun: async () => observed
    });
  };
  const runtime = await createGoSampleRuntime({
    sample, workerPrivateKey: worker.privateKey, reviewerPublicKey: reviewer.publicKey,
    bundleRoot: join(root, 'bundles'), review,
    parse: async () => { workerRuns += 1; return observed; }
  });
  const journal = new DurableExecution(join(root, 'runs.sqlite'), {profiles: runtime.profiles});
  try {
    const queued = journal.submit({profileId: 'go-1.27.5-syntax-sample', revisionSha256: sample.revisionSha256});
    const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
    assert.equal(completed.state, 'VERIFIED');
    assert.equal(completed.result.observation.status, 'PASSED');
    assert.equal(completed.productionReady, false);
    assert.equal(completed.deploymentAuthorized, false);
    assert.equal(workerRuns, 1);
    assert.equal(reviewRuns, 1);
    assert.equal(await runtime.verifyStored(completed.result.observation, queued), true);
    const bundle = await runtime.readBundle(queued.runId);
    assert.equal(bundle.decision.body.decision, 'ACCEPTED');
    assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
    assert.equal(bundle.independentReport.executed, false);
  } finally { journal.close(); }

  const disagree = await createGoSampleRuntime({
    sample, workerPrivateKey: worker.privateKey, reviewerPublicKey: reviewer.publicKey,
    bundleRoot: join(root, 'disagree'),
    parse: async () => observed,
    review: input => reviewGoSample({
      ...input, workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
      rerun: async () => report('FAILED')
    })
  });
  const second = new DurableExecution(join(root, 'disagree.sqlite'), {profiles: disagree.profiles});
  try {
    const queued = second.submit({profileId: 'go-1.27.5-syntax-sample', revisionSha256: sample.revisionSha256});
    const completed = await second.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
    assert.equal(completed.state, 'BLOCKED');
    assert.equal(completed.result.observation, undefined);
    const bundle = await disagree.readBundle(queued.runId);
    assert.equal(bundle.decision.body.decision, 'BLOCKED');
    assert.equal(bundle.decision.body.productionReady, false);
  } finally { second.close(); }
});

const binary = process.env.TESTLAB_GO_SYNTAX;
test('one real Go 1.27.5 sample is registered, independently parsed and signed', {skip: !binary}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'go-sample-real-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const parse = async () => {
    const output = spawnSync(binary, [], {
      input: JSON.stringify(goSyntaxRequest(sample)),
      encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024
    });
    assert.ifError(output.error);
    assert.equal(output.status, 0);
    return JSON.parse(output.stdout);
  };
  let workerRuns = 0;
  let reviewerEntries = 0;
  let reviewerParses = 0;
  const runtime = await createGoSampleRuntime({
    sample, workerPrivateKey: worker.privateKey, reviewerPublicKey: reviewer.publicKey,
    bundleRoot: join(root, 'bundles'),
    parse: async () => { workerRuns += 1; return parse(); },
    review: input => {
      reviewerEntries += 1;
      return reviewGoSample({
        ...input, workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey,
        rerun: async () => { reviewerParses += 1; return parse(); }
      });
    }
  });
  const journal = new DurableExecution(join(root, 'runs.sqlite'), {profiles: runtime.profiles});
  try {
    const queued = journal.submit({profileId: 'go-1.27.5-syntax-sample', revisionSha256: sample.revisionSha256});
    const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
    assert.equal(completed.state, 'VERIFIED');
    assert.equal(workerRuns, 1);
    const bundle = await runtime.readBundle(queued.runId);
    assert.equal(bundle.report.status, 'PARSED');
    assert.equal(bundle.report.packageName, 'sample');
    assert.equal(bundle.report.executed, false);
    assert.equal(bundle.report.toolchain, 'go1.27.5');
    assert.equal(bundle.decision.body.decision, 'ACCEPTED');
    assert.equal(bundle.decision.body.productionReady, false);
    assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
    assert.equal(workerRuns, 1);
    assert.equal(reviewerEntries, 1);
    assert.equal(reviewerParses, 1);
  } finally { journal.close(); }
});
