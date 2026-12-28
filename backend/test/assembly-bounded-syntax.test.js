import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, sampleDefinition, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {analyzeAssemblySource, canonicalAssemblyReport, assemblySampleObservation} from '../src/assembly-bounded-syntax.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const source = '.text\n.globl start\nstart:\nnop\nret\n';

test('bounded assembly records labels and syntactic successors without assembling', () => {
  const report = assemblySampleObservation(source, 'lib/start.s');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-assembly-subset-1');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.architecture, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.functions[0].name, 'start');
  assert.equal(report.symbols.find(symbol => symbol.kind === 'GLOBAL').name, 'start');
  assert.equal(report.symbols.find(symbol => symbol.kind === 'LABEL').name, 'start');
  assert.equal(report.nodes.map(node => node.kind).join(','), 'NOP,RET');
  assert.equal(report.controlFlow.status, 'SYNTACTIC_SUCCESSORS');
  assert.deepEqual(report.controlFlow.successors, [{from: 's0', to: 's1', edge: 'NEXT'}]);
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.deepEqual(report.dataFlow.reads, []);
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.deepEqual(report.completedCapabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
  const label = report.symbols.find(symbol => symbol.kind === 'LABEL');
  assert.equal(Buffer.from(source).subarray(label.startByte, label.endByte).toString('utf8'), 'start');
  assert.equal(canonicalAssemblyReport(report)?.status, 'PARSED');
  assert.equal(canonicalAssemblyReport(analyzeAssemblySource(source, 'lib/start.s')), null);
});

test('assembly includes, other instructions and broken syntax stay outside an assembler', () => {
  const included = analyzeAssemblySource('.include "lib.s"\n', 'main.s');
  assert.equal(included.status, 'REJECTED');
  assert.equal(included.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(included.dependencies.edges[0].status, 'NOT_FOLLOWED');
  assert.equal(included.executed, false);
  const header = analyzeAssemblySource('#include "lib.h"\n', 'main.S');
  assert.equal(header.status, 'REJECTED');
  assert.equal(header.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  const moved = analyzeAssemblySource('mov\n', 'move.asm');
  assert.equal(moved.status, 'UNSUPPORTED');
  assert.equal(moved.executed, false);
  const operand = analyzeAssemblySource('nop %rax\n', 'operand.s');
  assert.equal(operand.status, 'UNSUPPORTED');
  const section = analyzeAssemblySource('.data\n', 'data.s');
  assert.equal(section.status, 'UNSUPPORTED');
  const empty = analyzeAssemblySource('.text\n', 'empty.s');
  assert.equal(empty.status, 'SYNTAX_ERROR');
  assert.equal(empty.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(analyzeAssemblySource(':\n', 'broken.s').status, 'SYNTAX_ERROR');
  assert.throws(() => analyzeAssemblySource('nop\n', '../a.s'));
  assert.equal(analyzeAssemblySource('nop\n', 'a.zig').status, 'UNSUPPORTED');
});

test('independent sample review reproduces the assembly report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('assembly-bounded-syntax');
  const sample = {path: 'lib/start.s', revisionSha256: digest('assembly-sample'), source: Buffer.from(source)};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.architecture, 'NOT_DETERMINED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '55555555-5555-4555-8555-555555555555',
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
