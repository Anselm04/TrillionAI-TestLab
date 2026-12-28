import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, sampleDefinition, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {analyzeKotlinSource, canonicalKotlinReport, kotlinSampleObservation} from '../src/kotlin-bounded-syntax.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const source = 'fun add(left: Int, right: Int): Int {\n  val sum: Int = left + right\n  if (sum > 0) {\n    return sum\n  } else {\n    return 0\n  }\n}\n';

test('bounded Kotlin records declarations and syntactic successors without compiling', () => {
  const report = kotlinSampleObservation(source, 'lib/add.kt');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-kotlin-subset-1');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.functions[0].name, 'add');
  assert.deepEqual(report.functions[0].parameters.map(item => item.name), ['left', 'right']);
  assert.equal(report.symbols.find(symbol => symbol.kind === 'LOCAL').name, 'sum');
  assert.equal(report.controlFlow.successors.some(item => item.edge === 'THEN'), true);
  assert.equal(report.controlFlow.successors.some(item => item.edge === 'ELSE'), true);
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(report.dataFlow.reads.some(item => item.name === 'left'), true);
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.deepEqual(report.completedCapabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
  const name = report.symbols.find(symbol => symbol.kind === 'FUNCTION');
  assert.equal(Buffer.from(source).subarray(name.startByte, name.endByte).toString('utf8'), 'add');
  assert.equal(canonicalKotlinReport(report)?.status, 'PARSED');
  assert.equal(canonicalKotlinReport(analyzeKotlinSource(source, 'lib/add.kt')), null);
});

test('Kotlin imports, classes, calls and broken syntax stay outside semantic analysis', () => {
  const imported = analyzeKotlinSource('import kotlin.math.max\n', 'main.kt');
  assert.equal(imported.status, 'REJECTED');
  assert.equal(imported.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(imported.dependencies.edges[0].status, 'NOT_FOLLOWED');
  assert.equal(imported.executed, false);
  const packaged = analyzeKotlinSource('package demo\n', 'demo.kt');
  assert.equal(packaged.status, 'REJECTED');
  const structured = analyzeKotlinSource('class Counter\n', 'counter.kt');
  assert.equal(structured.status, 'UNSUPPORTED');
  const called = analyzeKotlinSource('fun run(): Int {\n  return other()\n}\n', 'run.kt');
  assert.equal(called.status, 'SYNTAX_ERROR');
  assert.equal(called.executed, false);
  const looped = analyzeKotlinSource('fun run(): Int {\n  while (true) { return 1 }\n}\n', 'loop.kt');
  assert.equal(looped.status, 'UNSUPPORTED');
  const broken = analyzeKotlinSource('fun broken(: Int {\n  return 1\n}\n', 'broken.kt');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  assert.equal(broken.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.throws(() => analyzeKotlinSource('fun f(): Int { return 1 }\n', '../f.kt'));
  assert.equal(analyzeKotlinSource('fun f(): Int { return 1 }\n', 'f.kts').status, 'UNSUPPORTED');
});

test('independent sample review reproduces the Kotlin report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('kotlin-bounded-syntax');
  const sample = {path: 'lib/add.kt', revisionSha256: digest('kotlin-sample'), source: Buffer.from(source)};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '66666666-6666-4666-8666-666666666666',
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
  assert.equal(accepted.decision.body.productionReady, false);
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
