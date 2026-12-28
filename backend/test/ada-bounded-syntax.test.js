import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, sampleDefinition, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {analyzeAdaSource, canonicalAdaReport, adaSampleObservation} from '../src/ada-bounded-syntax.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const source = 'function Add(Left : Integer; Right : Integer) return Integer is\n   Sum : Integer := Left + Right;\nbegin\n   if Sum > 0 then\n      return Sum;\n   else\n      return 0;\n   end if;\nend Add;\n';

test('bounded Ada records declarations and syntactic successors without executing', () => {
  const report = adaSampleObservation(source, 'lib/add.adb');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-ada-subset-1');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.functions[0].name, 'Add');
  assert.deepEqual(report.functions[0].parameters.map(item => item.name), ['Left', 'Right']);
  assert.equal(report.symbols.find(symbol => symbol.kind === 'LOCAL').name, 'Sum');
  assert.equal(report.controlFlow.successors.some(item => item.edge === 'THEN'), true);
  assert.equal(report.controlFlow.successors.some(item => item.edge === 'ELSE'), true);
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.deepEqual(report.completedCapabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
  const name = report.symbols.find(symbol => symbol.kind === 'FUNCTION');
  assert.equal(Buffer.from(source).subarray(name.startByte, name.endByte).toString('utf8'), 'Add');
  assert.equal(canonicalAdaReport(report)?.status, 'PARSED');
  assert.equal(canonicalAdaReport(analyzeAdaSource(source, 'lib/add.adb')), null);
});

test('Ada context clauses, packages, calls and broken syntax stay outside semantic analysis', () => {
  const imported = analyzeAdaSource('with Ada.Text_IO;\n', 'main.adb');
  assert.equal(imported.status, 'REJECTED');
  assert.equal(imported.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(imported.executed, false);
  const packaged = analyzeAdaSource('package Counter is end Counter;\n', 'counter.ads');
  assert.equal(packaged.status, 'UNSUPPORTED');
  const called = analyzeAdaSource('function Run return Integer is begin return Other(1); end Run;\n', 'run.adb');
  assert.equal(called.status, 'SYNTAX_ERROR');
  assert.equal(called.executed, false);
  const broken = analyzeAdaSource('function Broken return Integer is begin return 1; end;\n', 'broken.adb');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  assert.equal(broken.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.throws(() => analyzeAdaSource('function F return Integer is begin return 1; end F;\n', '../f.adb'));
  assert.equal(analyzeAdaSource('function F return Integer is begin return 1; end F;\n', 'f.zig').status, 'UNSUPPORTED');
});

test('independent sample review reproduces the Ada report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('ada-bounded-syntax');
  const sample = {path: 'lib/add.adb', revisionSha256: digest('ada-sample'), source: Buffer.from(source)};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '44444444-4444-4444-8444-444444444444',
    profileId: adapter.id,
    definitionSha256: sampleDefinition(adapter, sample).definitionSha256,
    revisionSha256: bound.revisionSha256,
  };
  const attestation = attestSample({
    adapter, sample: bound, report, expected, workerPrivateKey: worker.privateKey, workerUid: identities.workerUid,
  });
  const accepted = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => adapter.observe(bound),
  });
  assert.equal(accepted.decision.body.decision, 'ACCEPTED');
  assert.equal(accepted.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(accepted.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(accepted.decision.body.executed, false);
  assert.equal(verifySampleDecision({
    decision: accepted.decision, independentReport: accepted.independentReport, attestation, report, expected,
    sample: bound, adapter, workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey, identities,
  }), true);
  const blocked = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => ({...report, functions: []}),
  });
  assert.equal(blocked.decision.body.decision, 'BLOCKED');
});
