import {registerCSharpIntervalToolchain} from '../src/csharp-interval-analysis.js';
import {registerJavaIntervalToolchain} from '../src/java-interval-analysis.js';
import {registerNativeCIntervalToolchain} from '../src/native-c-interval-analysis.js';
import {prepareSubmittedIntegerIntervalCheck,prepareSubmittedLoopProgressCheck} from '../src/submission-interval-check.js';
import {registeredScriptIntervalToolchainSha256} from '../src/integer-interval-sample-adapter.js';
import {registerPythonIntervalToolchain} from '../src/python-interval-analysis.js';
import {registerGoIntervalToolchain} from '../src/go-interval-analysis.js';
import {discoverReviewedPythonTests} from '../src/python-test-discovery.js';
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
  attestSample, createIsolatedSampleRuntime, reviewSample, sampleDefinition, verifySampleAttestation, verifySampleDecision
} from '../src/isolated-sample-assurance.js';
import {goSubmittedTypesSampleAdapter, goSyntaxSampleAdapter, pythonAstSampleAdapter, pythonBoundedFlowSampleAdapter, pythonExceptionSampleAdapter, pythonLexicalSampleAdapter, pythonScopeSampleAdapter, pythonStraightSampleAdapter, sampleAssuranceAdapter, typeScriptSubmittedTypesSampleAdapter, typeScriptSyntaxSampleAdapter} from '../src/sample-assurance-adapters.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {createReviewedScriptGrammarEvidence} from '../src/reviewed-script-grammar-evidence.js';
import {signPythonToolchainApproval} from '../src/python-toolchain-trust.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {prepareSubmittedScriptCheck} from '../src/submission-script-check.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';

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
    passingStatuses: Object.freeze(['PARSED']),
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

function submittedTypeSample(revisionLabel, files) {
  const encoded = Object.entries(files).map(([path, text]) => ({
    path, sourceBase64: Buffer.from(text).toString('base64')
  }));
  return {
    path: 'submitted-types.json',
    revisionSha256: digest(revisionLabel),
    source: Buffer.from(JSON.stringify({schemaVersion: 1, modulePath: 'example.com/app', files: encoded}))
  };
}

test('submitted Go types stay unexecuted and are refused when the report is altered', {skip: !process.env.TESTLAB_GO_SYNTAX}, async () => {
  const adapter = goSubmittedTypesSampleAdapter({binary: process.env.TESTLAB_GO_SYNTAX});
  assert.equal(sampleAssuranceAdapter('go-submitted-types', {binary: process.env.TESTLAB_GO_SYNTAX}).id, adapter.id);
  const checked = submittedTypeSample('isolated-go-types-checked', {
    'main.go': 'package main\nimport "example.com/app/lib"\nvar result int = lib.Read()\n',
    'lib/lib.go': 'package lib\nfunc Read() int { return 7 }\n'
  });
  const {bound, definitionSha256} = sampleDefinition(adapter, checked);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'CHECKED');
  assert.equal(report.executed, false);
  assert.equal(report.buildSelection, 'NOT_EVALUATED');
  assert.equal(report.semanticAnalysis, undefined);
  const expected = {runId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const reviewed = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(reviewed.decision.body.decision, 'ACCEPTED');
  assert.equal(reviewed.decision.body.observationStatus, 'CHECKED');
  assert.equal(reviewed.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(reviewed.decision.body.catalogRunStatus, 'NOT_EXECUTED');
  assert.equal(reviewed.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(reviewed.decision.body.productionReady, false);
  assert.equal(reviewed.decision.body.deploymentAuthorized, false);
  assert.equal(reviewed.decision.body.qemuGuest, false);
  const wrong = submittedTypeSample('isolated-go-types-error', {
    'main.go': 'package main\nimport "example.com/app/lib"\nvar result int = lib.Read("incorrect")\n',
    'lib/lib.go': 'package lib\nfunc Read() int { return 7 }\n'
  });
  const failedBound = sampleDefinition(adapter, wrong).bound;
  const failed = adapter.canonicalize(await adapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'TYPE_ERRORS');
  assert.equal(failed.files[failed.diagnostics[0].fileIndex].path, 'main.go');
  assert.equal(failed.diagnostics[0].line, 3);
  const external = submittedTypeSample('isolated-go-types-external', {
    'main.go': 'package main\nimport "fmt"\nvar output int = fmt.Println()\n'
  });
  const unresolvedBound = sampleDefinition(adapter, external).bound;
  const unresolved = adapter.canonicalize(await adapter.observe(unresolvedBound), unresolvedBound);
  assert.equal(unresolved.status, 'UNRESOLVED_IMPORTS');
  const altered = structuredClone(failed);
  altered.status = 'CHECKED';
  assert.equal(adapter.canonicalize(altered, failedBound), null);
  const executed = structuredClone(failed);
  executed.executed = true;
  assert.equal(adapter.canonicalize(executed, failedBound), null);
  const digested = structuredClone(report);
  digested.files[0].sourceSha256 = 'b'.repeat(64);
  assert.equal(adapter.canonicalize(digested, bound), null);
});

function submittedTypeScriptSample(revisionLabel, files, bindings) {
  return {
    path: 'submitted-typescript.json',
    revisionSha256: digest(revisionLabel),
    source: Buffer.from(JSON.stringify({
      schemaVersion: 1,
      files: Object.entries(files).map(([path, source]) => ({path, source})),
      ...(bindings ? {bindings} : {})
    }))
  };
}

test('submitted TypeScript types stay inside the set and are not semantic analysis', async () => {
  const adapter = typeScriptSubmittedTypesSampleAdapter();
  assert.equal(sampleAssuranceAdapter('typescript-submitted-types').id, adapter.id);
  const library = 'export function read(value: number): number { return value; }\n';
  const checkedInput = submittedTypeScriptSample('isolated-typescript-types-checked', {
    'src/app.ts': 'import { read } from "./lib";\nexport const value: number = read(1);\n',
    'src/lib.ts': library
  });
  const {bound, definitionSha256} = sampleDefinition(adapter, checkedInput);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'CHECKED');
  assert.equal(report.executed, false);
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.coverage.catalogSemanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.coverage.hostFilesystem, 'NOT_READ');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const reviewed = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(reviewed.decision.body.decision, 'ACCEPTED');
  assert.equal(reviewed.decision.body.observationStatus, 'CHECKED');
  assert.equal(reviewed.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(reviewed.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(reviewed.decision.body.productionReady, false);
  assert.equal(reviewed.decision.body.deploymentAuthorized, false);
  const failedBound = sampleDefinition(adapter, submittedTypeScriptSample('isolated-typescript-types-error', {
    'src/app.ts': 'import { read } from "./lib";\nexport const value: number = read("no");\n',
    'src/lib.ts': library
  })).bound;
  const failed = adapter.canonicalize(await adapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'FAILED');
  assert.ok(failed.diagnostics.some(item => item.code === 2345 && item.path === 'src/app.ts'));
  const promoted = structuredClone(failed);
  promoted.status = 'CHECKED';
  promoted.typeStatus = 'CHECKED';
  assert.equal(adapter.canonicalize(promoted, failedBound), null);
  const boundSpecifier = sampleDefinition(adapter, submittedTypeScriptSample('isolated-typescript-types-bound', {
    'src/app.ts': 'import { read } from "pkg";\nexport const value: number = read(1);\n',
    'src/lib.ts': library
  }, {pkg: 'src/lib.ts'})).bound;
  assert.equal(adapter.canonicalize(await adapter.observe(boundSpecifier), boundSpecifier).status, 'CHECKED');
  const mixed = sampleDefinition(adapter, submittedTypeScriptSample('isolated-typescript-types-jsx', {
    'src/ok.ts': 'export const value: number = 1;\n',
    'src/view.tsx': 'export const view = 1;\n'
  })).bound;
  const unresolved = adapter.canonicalize(await adapter.observe(mixed), mixed);
  assert.equal(unresolved.status, 'UNRESOLVED_REMAINS');
  assert.equal(unresolved.coverage.jsx, 'UNSUPPORTED');
});

test('Python guest evidence stays a parse and rejects toolchain, cleanup and reviewer conflicts', async () => {
  const toolchain = {pythonVersion: '3.12.8', analyzerSha256: 'a'.repeat(64), grammarSha256: 'b'.repeat(64), runtimeSha256: 'c'.repeat(64)};
  const text = 'import math\nvalue = 1\n';
  const bytes = Buffer.from(text);
  const guest = (parseStatus, extra = {}) => ({
    schemaVersion: 1, status: parseStatus, parseStatus, sourcePath: 'src/example.py', sourceSha256: digest(bytes),
    sourceBytes: bytes.length, revisionSha256: digest('python-sample'), language: 'python', languageVersion: '3.12.8',
    analyzer: {
      analyzerId: 'testlab-python-ast', analyzerVersion: '0.1.0', analyzerSha256: toolchain.analyzerSha256,
      grammarId: 'cpython-peg-python', grammarVersion: '3.12.8', grammarSha256: toolchain.grammarSha256,
      runtimeSha256: toolchain.runtimeSha256
    },
    runtime: {
      implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000, runtimeSha256: toolchain.runtimeSha256,
      executableSha256: 'e'.repeat(64), librarySha256: 'f'.repeat(64)
    },
    topLevelNodes: parseStatus === 'PARSED' ? [{nodeId: digest('node'), kind: 'Import', startByte: 0, endByte: 11, startLine: 1, endLine: 1}] : [],
    symbols: [], references: [], dependencies: parseStatus === 'PARSED' ? [{
      dependencyId: digest('math'), fromPath: 'src/example.py', toPath: null, kind: 'PYTHON_IMPORT', status: 'UNRESOLVED',
      requested: 'math', unresolvedReason: 'PROJECT_AND_ENVIRONMENT_MODULE_RESOLUTION_REQUIRED',
      startByte: 0, endByte: 11, startLine: 1, endLine: 1
    }] : [],
    completedCapabilities: parseStatus === 'PARSED' ? ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS'] : [],
    diagnostics: parseStatus === 'FAILED' ? [{code: 'SYNTAX_ERROR', message: 'invalid syntax', line: 1, column: 1, endLine: 1, endColumn: 4}] : [],
    coverage: {astNodesVisited: parseStatus === 'PARSED' ? 2 : 0, topLevelNodes: parseStatus === 'PARSED' ? 1 : 0, symbols: 0, references: 0, dependencies: parseStatus === 'PARSED' ? 1 : 0, truncated: false},
    ...extra
  });
  const replies = [guest('PARSED'), guest('FAILED')];
  const adapter = pythonAstSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.command, '/usr/local/bin/python3');
      assert.equal(request.network, 'none');
      assert.equal(request.noSecrets, true);
      const next = replies.shift() ?? guest('PARSED');
      if (request.input.includes(Buffer.from('mismatch').toString('base64'))) {
        next.analyzer = {...next.analyzer, grammarSha256: 'd'.repeat(64)};
      }
      return {exitCode: 0, stdout: JSON.stringify(next), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256: digest('python-sample'), source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const parsed = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(parsed.status, 'PARSED');
  assert.equal(parsed.executed, false);
  assert.equal(parsed.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(parsed.classification.typeChecking, 'NOT_PERFORMED');
  assert.equal(parsed.classification.formalVerification, 'NOT_PERFORMED');
  assert.equal(parsed.runtime.uid, 1000);
  assert.equal(parsed.dependencies[0].status, 'UNRESOLVED');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: parsed, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: parsed, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.qemuGuest, true);
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_AST_V1');
  assert.equal(disagreed.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(disagreed.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  const agreedAdapter = pythonAstSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('FAILED')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const failedBound = sampleDefinition(agreedAdapter, input).bound;
  const failed = agreedAdapter.canonicalize(await agreedAdapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'FAILED');
  assert.equal(failed.parserEvidence, null);
  assert.equal(failed.diagnostics[0].code, 'SYNTAX_ERROR');
  const failedExpected = {...expected, definitionSha256: sampleDefinition(agreedAdapter, input).definitionSha256};
  const failedAttestation = attestSample({
    adapter: agreedAdapter, sample: failedBound, report: failed, expected: failedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreed = await reviewSample({
    adapter: agreedAdapter, sample: failedBound, report: failed, attestation: failedAttestation, expected: failedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => agreedAdapter.observe(failedBound)
  });
  assert.equal(agreed.decision.body.decision, 'ACCEPTED');
  assert.equal(agreed.decision.body.observationStatus, 'FAILED');
  const tampered = structuredClone(failed);
  tampered.diagnostics[0].line = 9;
  assert.equal(verifySampleAttestation({
    attestation: failedAttestation, report: tampered, expected: failedExpected, sample: failedBound, adapter: agreedAdapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const mismatch = pythonAstSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({
      exitCode: 0, stdout: JSON.stringify(guest('PARSED', {analyzer: {...guest('PARSED').analyzer, grammarSha256: 'd'.repeat(64)}})),
      stderr: '', cleanupVerified: true, timedOut: false, truncated: false
    })
  });
  await assert.rejects(mismatch.observe(sampleDefinition(mismatch, input).bound), /approved toolchain/);
  const guestFailure = pythonAstSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(guestFailure.observe(sampleDefinition(guestFailure, input).bound), /not verified/);
  const dirty = pythonAstSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('PARSED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  });
  await assert.rejects(dirty.observe(sampleDefinition(dirty, input).bound), /cleanup was not verified/);
});

test('Python bounded-flow guest evidence is not semantic analysis and rejects conflicts', async () => {
  const toolchain = {
    pythonVersion: '3.12.8', analyzerSha256: 'a'.repeat(64), grammarSha256: 'b'.repeat(64),
    runtimeSha256: 'c'.repeat(64), flowAnalyzerSha256: '9'.repeat(64)
  };
  const text = 'x = 1\n';
  const bytes = Buffer.from(text);
  const assurance = {
    wholeSystem: 'NOT_ASSURED', proof: 'NOT_A_PROOF', semanticAnalysis: 'NOT_IMPLEMENTED', scope: 'SINGLE_FILE',
    imports: 'NOT_FOLLOWED', exceptions: 'NOT_MODELED', concurrency: 'NOT_MODELED', reachability: 'NOT_DECIDED',
    order: 'SYNTACTIC_LINE_ORDER_NOT_PATH_SENSITIVE', executed: false, customerRunStatus: 'NOT_EXECUTED'
  };
  const guest = (status, extra = {}) => ({
    schemaVersion: 1, status, sourcePath: 'src/example.py', sourceSha256: digest(bytes), sourceBytes: bytes.length,
    revisionSha256: digest('python-flow-sample'), language: 'python', languageVersion: '3.12.8',
    executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    analyzer: {
      analyzerId: 'testlab-python-bounded-flow', analyzerVersion: '0.1.0', analyzerSha256: toolchain.flowAnalyzerSha256,
      grammarId: 'cpython-ast', grammarVersion: '3.12.8', runtimeSha256: toolchain.runtimeSha256
    },
    runtime: {
      implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000, runtimeSha256: toolchain.runtimeSha256,
      executableSha256: 'e'.repeat(64), librarySha256: 'f'.repeat(64)
    },
    functions: [], mutations: [], properties: [], calls: [], flows: [], recursion: [],
    dependencies: [], diagnostics: status === 'FAILED' ? [{code: 'SYNTAX_ERROR', message: 'invalid syntax', line: 1, column: 1}] : [],
    assurance, coverage: {
      astNodesVisited: status === 'STRUCTURED' ? 3 : 0, truncated: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', reachability: 'NOT_DECIDED'
    },
    ...extra
  });
  const replies = [guest('STRUCTURED'), guest('FAILED')];
  const adapter = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.command, '/usr/local/bin/python3');
      assert.deepEqual(request.args, ['-I', '-S', '-B', '/testlab/backend/tools/python-bounded-flow.py']);
      assert.equal(request.network, 'none');
      assert.equal(request.noSecrets, true);
      return {exitCode: 0, stdout: JSON.stringify(replies.shift() ?? guest('STRUCTURED')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256: digest('python-flow-sample'), source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const structured = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(structured.status, 'STRUCTURED');
  assert.equal(structured.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(structured.classification.typeChecking, 'NOT_PERFORMED');
  assert.equal(structured.classification.formalVerification, 'NOT_PERFORMED');
  assert.equal(structured.classification.syntaxParsing, 'NOT_A_SYNTAX_CERTIFICATE');
  assert.equal(structured.flowEvidence.dependencies.length, 0);
  assert.equal(structured.runtime.uid, 1000);
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256: bound.revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: structured, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: structured, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.qemuGuest, true);
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_FLOW_V1');
  assert.equal(disagreed.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(disagreed.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  const agreedAdapter = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('FAILED')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const failedBound = sampleDefinition(agreedAdapter, input).bound;
  const failed = agreedAdapter.canonicalize(await agreedAdapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'FAILED');
  assert.equal(failed.flowEvidence, null);
  assert.equal(failed.diagnostics[0].code, 'SYNTAX_ERROR');
  const failedExpected = {...expected, definitionSha256: sampleDefinition(agreedAdapter, input).definitionSha256};
  const failedAttestation = attestSample({
    adapter: agreedAdapter, sample: failedBound, report: failed, expected: failedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreed = await reviewSample({
    adapter: agreedAdapter, sample: failedBound, report: failed, attestation: failedAttestation, expected: failedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => agreedAdapter.observe(failedBound)
  });
  assert.equal(agreed.decision.body.decision, 'ACCEPTED');
  assert.equal(agreed.decision.body.observationStatus, 'FAILED');
  const tampered = structuredClone(failed);
  tampered.diagnostics[0].line = 9;
  assert.equal(verifySampleAttestation({
    attestation: failedAttestation, report: tampered, expected: failedExpected, sample: failedBound, adapter: agreedAdapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const mismatch = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({
      exitCode: 0, stdout: JSON.stringify(guest('STRUCTURED', {analyzer: {...guest('STRUCTURED').analyzer, analyzerSha256: 'd'.repeat(64)}})),
      stderr: '', cleanupVerified: true, timedOut: false, truncated: false
    })
  });
  await assert.rejects(mismatch.observe(sampleDefinition(mismatch, input).bound), /approved toolchain/);
  const guestFailure = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(guestFailure.observe(sampleDefinition(guestFailure, input).bound), /not verified/);
  const dirty = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('STRUCTURED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  });
  await assert.rejects(dirty.observe(sampleDefinition(dirty, input).bound), /cleanup was not verified/);
  const followed = pythonBoundedFlowSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({
      exitCode: 0, stdout: JSON.stringify(guest('STRUCTURED', {dependencies: [{requested: 'math', followed: true}]})),
      stderr: '', cleanupVerified: true, timedOut: false, truncated: false
    })
  });
  assert.equal(followed.canonicalize(await followed.observe(sampleDefinition(followed, input).bound), sampleDefinition(followed, input).bound), null);
});

async function stageScriptComponent(root, textByPath) {
  const intakeRoot = await mkdtemp(join(root, 'intake-'));
  const admission = new SubmissionAdmission(join(intakeRoot, 'admission.sqlite'));
  const files = Object.entries(textByPath).map(([path, text]) => ({path, source: Buffer.from(text)}));
  const entries = files.map(({path, source}) => ({path, type: 'file', sha256: digest(source), bytes: source.length}));
  const tenantId = 'script-fixture';
  try {
    const row = await admitAndStageSubmission({admission, root: intakeRoot, tenantId, entries,
      readChunks: path => [files.find(file => file.path === path).source]});
    return {admission, tenantId, submissionId: row.id, files,
      componentPaths: files.filter(file => file.path.startsWith('src/')).map(file => file.path),
      approvedAdapters: ['javascript-typescript-submitted-types', 'typescript-submitted-types']};
  } catch (error) {
    admission.close();
    throw error;
  }
}

test('script plan selects only approved analyses for immutable admitted component bytes', async t => {
  const root = await mkdtemp(join(tmpdir(), 'script-plan-'));
  const input = await stageScriptComponent(root, {
    'src/main.ts': 'export const x = 1;',
    'storage.sql': 'CREATE TABLE values_fixture (value INTEGER);',
  });
  t.after(async () => { input.admission.close(); await rm(root, {recursive: true, force: true}); });
  const selected = prepareSubmittedScriptCheck(input);
  assert.equal(selected.adapterName, 'typescript-submitted-types');
  assert.deepEqual(JSON.parse(selected.sample.source).files.map(file => file.path), ['src/main.ts']);
  assert.equal(prepareSubmittedScriptCheck({...input, approvedAdapters: []}).status, 'NO_APPROVED_ADAPTER');
  assert.equal(prepareSubmittedScriptCheck({...input, componentPaths: ['storage.sql']}).status, 'UNSUPPORTED_COMPONENT');
  assert.throws(() => prepareSubmittedScriptCheck({...input, tenantId: 'another-tenant'}), /Staged submission/);
  const files = structuredClone(input.files);
  files[0].source[0] ^= 1;
  assert.throws(() => prepareSubmittedScriptCheck({...input, files}), /integrity mismatch/);
});

// This suite serially replays many native compiler/toolchain specimens under
// two isolated OS accounts. Individual role deadlines are unchanged. The
// aggregate bound leaves time for all those independently bounded checks.
test('distinct accounts isolate keys and reproduce registered source observations', {skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1', timeout: 300000}, async t => {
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
  async function runAdapter(adapter, adapterName, options, input, outcome = {}) {
    const started=Date.now();t.diagnostic('Starting isolated adapter '+adapterName);
    const observationStatus = outcome.observationStatus ?? 'PASSED';
    const workerConfig = await config(workerDir, identities.workerUid, {
      ...identities, adapter: adapterName, adapterOptions: options, workerPrivateKey: workerPrivate, workerKeyId
    });
    const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
      ...identities, adapter: adapterName, adapterOptions: options, workerPublicKey: workerPublic,
      reviewerPrivateKey: reviewerPrivate, workerKeyId, reviewerKeyId
    });
    const runtime = await createIsolatedSampleRuntime({
      adapter, sample: input, identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
      workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir, bundleRoot,
      traceTestId: outcome.traceTestId,roleTimeoutMs:outcome.roleTimeoutMs??15000,
    });
    const journal = new DurableExecution(join(root, `${adapter.id}-${observationStatus}-${outcome.blockedTrace?'blocked':'normal'}.sqlite`), {profiles: runtime.profiles});
    try {
      let queued, completed;
      if (outcome.traceTestId) {
        const {trace, definitionSha256} = runtime.profiles[0];
        const componentId = 'script-service';
        const requirementId = 'typed-component-interface';
        const {revisionSha256} = input;
        const plan = createTraceabilityPlan({revisionSha256, requirements: [
          {id: requirementId, title: outcome.requirementTitle??'Submitted module interface type checks'},
        ], tests: [{id: trace.testId, environmentId: trace.environmentId, definitionSha256, requirementIds: [requirementId]}]});
        const report = await runWholeSystemAssurance({catalogSemanticAnalysis: 'NOT_IMPLEMENTED', components: [
          {id: componentId, revisionSha256, semanticAnalysis: 'NOT_IMPLEMENTED',
            proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED'},
        ], propertyManifest: {revisionSha256, properties: [{id: requirementId, componentIds: [componentId], assumptions: []}]}}, {
          plan, bindings: [{...trace, profileId: adapter.id, definitionSha256, componentId}],
          cycleId: 'submitted-types', journal, checkCapacity: () => true,
        });
        const property = report.propertyTrace.properties[0];
        assert.equal(report.wholeSystem,'NOT_ASSURED');
        if(outcome.blockedTrace){assert.equal(property.evidenceStatus,'UNRESOLVED');assert.equal(property.reviewedRuntime.tests[0].evidence,null);return;}
        if(outcome.evidenceKind){assert.equal(property.reviewedRuntime.tests[0].evidence.evidenceKind,outcome.evidenceKind);assert.equal(property.reviewedRuntime.tests[0].evidence.executedCustomerSource,false);}
        assert.equal(property.reviewedRuntime.status, observationStatus,
          runtime.lastRoleError()?.message ?? JSON.stringify(report.execution.events));
        assert.equal(property.evidenceStatus, observationStatus === 'PASSED' ? 'DECLARED_CHECKS_REVIEWED' : 'REVIEWED_FINDING');
        completed = journal.get(property.reviewedRuntime.tests[0].evidence.runId);
        queued = completed;
      } else {
        queued = journal.submit({profileId: adapter.id, revisionSha256: input.revisionSha256});
        completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
      }
      assert.equal(completed.state, 'VERIFIED', runtime.lastRoleError()?.message ?? JSON.stringify(completed));
      const bundle = await runtime.readBundle(queued.runId);
      assert.equal(completed.result.observation.status, observationStatus, JSON.stringify({adapter:adapter.id,reportStatus:bundle.report?.status,reason:bundle.report?.reason}));
      assert.equal(completed.productionReady, false);
      assert.equal(completed.deploymentAuthorized, false);
      assert.equal(bundle.decision.body.decision, 'ACCEPTED');
      assert.equal(bundle.decision.body.identitySeparation, 'OS_ACCOUNT');
      assert.equal(bundle.decision.body.workerUid, identities.workerUid);
      assert.equal(bundle.decision.body.reviewerUid, identities.reviewerUid);
      assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
      assert.equal(bundle.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
      assert.equal(bundle.decision.body.executed, false);
      assert.equal(bundle.decision.body.catalogRunStatus, 'NOT_EXECUTED');
      if (outcome.reportStatus) assert.equal(bundle.decision.body.observationStatus, outcome.reportStatus);
      assert.notEqual(bundle.decision.body.workerKeyId, bundle.decision.body.reviewerKeyId);
      if (outcome.indexGrammar) {
        const sourcePath = join(root, input.path);
        await writeFile(sourcePath, input.source);
        const store = new HcieSourceStore(join(root, 'grammar-source'));
        const entry = {...await store.capture(sourcePath), path: input.path, status: 'INDEXED'};
        const grammar = await createReviewedScriptGrammarEvidence({
          runtime, observation: completed.result.observation, expected: queued,
        });
        const path = join(root, adapter.id + '-chunks.sqlite');
        const chunks = new HcieChunkStore(path, {revisionSha256: input.revisionSha256});
        try {
          const tampered = structuredClone(grammar.parserEvidence);
          tampered.topLevelNodes[0].kind = 'changed';
          await assert.rejects(chunks.index({
            store, entry, ...grammar, parserEvidence: tampered, checkCapacity: async () => true,
          }), /Independent parser evidence review rejected/);
          const indexed = await chunks.index({store, entry, ...grammar, checkCapacity: async () => true});
          assert.ok(indexed.grammarBoundaryChunks >= 1);
        } finally { chunks.close(); }
        const reopened = new HcieChunkStore(path, {revisionSha256: input.revisionSha256});
        try {
          assert.ok(reopened.page({path: entry.path}).entries.some(chunk => chunk.partitionMode === 'AST_BOUNDARY'));
        } finally { reopened.close(); }
      }
      const original = await readFile(join(bundleRoot, queued.runId + '.json'));
      await writeFile(join(bundleRoot, queued.runId + '.json'), original.toString('utf8').replace('ACCEPTED', 'ALTERED'));
      assert.equal(await runtime.verifyStored(completed.result.observation, queued), false);
    } finally { journal.close();t.diagnostic('Finished isolated adapter '+adapterName+' after '+(Date.now()-started)+'ms'); }
  }
  await runAdapter(typeScriptSyntaxSampleAdapter(), 'typescript-syntax', {}, {
    path: 'sample.ts', revisionSha256: digest('typescript-sample'),
    source: Buffer.from('export const answer: number = 1;\n')
  }, {indexGrammar: true});
  await runAdapter(sampleAssuranceAdapter('javascript-syntax'), 'javascript-syntax', {}, {
    path: 'sample.mjs', revisionSha256: digest('javascript-sample'),
    source: Buffer.from('export const answer = 1;\nexport const next = answer + 1;\n')
  }, {indexGrammar: true});
  const intervalOptions={inputs:{x:{min:-2,max:7}},expectedInterval:{min:-2,max:8},expectedToolchainSha256:registeredScriptIntervalToolchainSha256};
  const intervalIntake=await stageScriptComponent(root,{'src/interval.ts':'function probe(x:number):number{let y=x+1;if(y<5){y=y*2;}else{y=y-1;}return y;}', 'other.txt':'irrelevant'});
  try{
    const intervalRequest={...intervalIntake,componentPath:'src/interval.ts',approvedAdapters:['typescript-closed-integer-interval'],adapterOptions:intervalOptions};
    const selected=prepareSubmittedIntegerIntervalCheck(intervalRequest);
    assert.equal(selected.status,'SELECTED');assert.equal(selected.executionAuthorized,false);
    assert.equal(prepareSubmittedIntegerIntervalCheck({...intervalRequest,approvedAdapters:[]}).status,'NO_APPROVED_ADAPTER');
    const changed=structuredClone(intervalIntake.files);changed[0].source[0]^=1;
    assert.throws(()=>prepareSubmittedIntegerIntervalCheck({...intervalRequest,files:changed}),/integrity mismatch/);
    await runAdapter(selected.adapter,selected.adapterName,intervalOptions,selected.sample,{reportStatus:'INTERVAL_BOUND_CONFIRMED',traceTestId:'submitted-interval-review',requirementTitle:'Closed integer interval observation',evidenceKind:'STATIC_REVIEWED_INTEGER_INTERVAL'});
    const unsupportedIntake=await stageScriptComponent(root,{'src/unsupported.ts':'function probe(x:number){return unknown(x);}'});
    try{
      const unsupported=prepareSubmittedIntegerIntervalCheck({...unsupportedIntake,componentPath:'src/unsupported.ts',approvedAdapters:['typescript-closed-integer-interval'],adapterOptions:intervalOptions});
      assert.equal(unsupported.status,'SELECTED');
      await runAdapter(unsupported.adapter,unsupported.adapterName,intervalOptions,unsupported.sample,{traceTestId:'unsupported-interval-review',blockedTrace:true,requirementTitle:'Unsupported interval cannot prove coverage'});
    }finally{unsupportedIntake.admission.close();}
  }finally{intervalIntake.admission.close();}
  if(process.env.TESTLAB_GO_SYNTAX){
    const binary=process.env.TESTLAB_GO_SYNTAX,pin=await registerGoIntervalToolchain({workerPath:binary}),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:pin.toolchainSha256,binary};
    const id='go-closed-integer-interval';
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.go',revisionSha256:digest('go-closed-interval-separated'),source:Buffer.from('package probe\nfunc probe(x int64) int64 { var y int64=x+1; if y<5 { y=y*2 } else { y=y-1 }; return y }')},{reportStatus:'INTERVALS_OBSERVED'});
  }
  if(process.env.TESTLAB_GO_SYNTAX){
    const binary=process.env.TESTLAB_GO_SYNTAX,{registerGoSecurityToolchain}=await import('../src/go-security-intelligence.js'),pin=await registerGoSecurityToolchain({workerPath:binary});
    const id='go-enrolled-security-api-review',options={binary,expectedToolchainSha256:pin.toolchainSha256},source=Buffer.from('package fixture\nimport "os/exec"\nfunc f(x string){exec.Command("sh","-c",x)}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.go',revisionSha256:digest('go-security-api-role'),source},{reportStatus:'OBSERVED'});
  }
  if(process.env.TESTLAB_GO_SYNTAX){
    const binary=process.env.TESTLAB_GO_SYNTAX,{registerGoPrivacyToolchain}=await import('../src/go-privacy-flow.js'),pin=await registerGoPrivacyToolchain({workerPath:binary});
    const id='go-native-privacy-flow',source=Buffer.from('package fixture\nfunc relay(x string) string {return x + "!"}\nfunc publish(x string) {}\nfunc entry(secret,label string) {local := relay(secret);publish(local);publish(label)}');
    for(const authorized of [true,false]){
      const options={binary,expectedToolchainSha256:pin.toolchainSha256,policy:{entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized}]}};
      await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.go',revisionSha256:digest('go-native-privacy-role-'+authorized),source},{reportStatus:authorized?'SCOPED_FLOW_RECORDED':'LEAK_OBSERVED',observationStatus:authorized?'PASSED':'FAILED'});
    }
  }
  if(process.env.TESTLAB_PYTHON_SCALAR_BIN){
    const binary=process.env.TESTLAB_PYTHON_SCALAR_BIN,pin=await registerPythonIntervalToolchain({pythonPath:binary}),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:pin.toolchainSha256,binary};
    const id='python-closed-integer-interval';
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.py',revisionSha256:digest('python-closed-interval-separated'),source:Buffer.from('def probe(x: int) -> int:\n    return x+1\n')},{reportStatus:'INTERVALS_OBSERVED'});
  }
  if(process.env.TESTLAB_PYTHON_SCALAR_BIN){
    const binary=process.env.TESTLAB_PYTHON_SCALAR_BIN,{registerFixedPythonBytecodeToolchain,FIXED_PYTHON_BYTECODE_SOURCE}=await import('../src/fixed-python-bytecode.js'),pin=await registerFixedPythonBytecodeToolchain({pythonPath:binary});
    const id='fixed-python-bytecode-provenance',options={binary,expectedToolchainSha256:pin.toolchainSha256};
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.py',revisionSha256:digest('python-bytecode-provenance-role'),source:Buffer.from(FIXED_PYTHON_BYTECODE_SOURCE)},{reportStatus:'PYTHON_BYTECODE_MATCHED',traceTestId:'reviewed-python-bytecode-provenance',requirementTitle:'Fixed Python artifact provenance',evidenceKind:'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE'});
  }
  if(process.env.TESTLAB_OBJC_CLANG_BIN)for(const language of ['c','cpp']){
    const binary=process.env.TESTLAB_OBJC_CLANG_BIN,pin=await registerNativeCIntervalToolchain({language,compilerPath:binary});
    const options={inputs:{x:{min:-2,max:7}},expectedInterval:{min:-2,max:8},expectedToolchainSha256:pin.toolchainSha256,binary,...(pin.native.library?{library:pin.native.library}:{})};
    const id=language+'-closed-integer-interval',source=Buffer.from('long long f(long long x){long long y=x+1;if(y<5){y=y*2LL;}else{y=y-1;}return y;}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'fixture.'+language,revisionSha256:digest(language+'-closed-interval-separated'),source},{reportStatus:'INTERVAL_BOUND_CONFIRMED'});
  }
  if(process.env.TESTLAB_JAVA_BIN){
    const binary=process.env.TESTLAB_JAVA_BIN,pin=await registerJavaIntervalToolchain({javaPath:binary});
    const options={inputs:{x:{min:-2,max:7}},expectedInterval:{min:-2,max:8},expectedToolchainSha256:pin.toolchainSha256,binary};
    const id='java-closed-integer-interval',source=Buffer.from('class Fixture {static long f(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;}}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.java',revisionSha256:digest('java-closed-interval-separated'),source},{reportStatus:'INTERVAL_BOUND_CONFIRMED'});
  }
  if(process.env.TESTLAB_JAVA_BIN){
    const binary=process.env.TESTLAB_JAVA_BIN,{registerJavaPrivacyToolchain}=await import('../src/java-privacy-flow.js'),pin=await registerJavaPrivacyToolchain({javaPath:binary});
    const id='java-native-privacy-flow',source=Buffer.from('class Fixture {static String relay(String x){return x+"!";} static void publish(String x){} static void entry(String secret,String label){String local=relay(secret);publish(local);publish(label);}}');
    for(const authorized of [true,false]){
      const options={binary,expectedToolchainSha256:pin.toolchainSha256,policy:{entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized}]}};
      await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.java',revisionSha256:digest('java-native-privacy-role-'+authorized),source},{reportStatus:authorized?'SCOPED_FLOW_RECORDED':'LEAK_OBSERVED',observationStatus:authorized?'PASSED':'FAILED'});
    }
  }
  if(process.env.TESTLAB_JAVA_BIN){
    const binary=process.env.TESTLAB_JAVA_BIN,{registerJavaSecurityToolchain}=await import('../src/java-security-intelligence.js'),pin=await registerJavaSecurityToolchain({javaPath:binary});
    const id='java-native-security-api-review',options={binary,expectedToolchainSha256:pin.toolchainSha256},source=Buffer.from('class Fixture {void f(String input)throws Exception{Runtime.getRuntime().exec(input);}}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.java',revisionSha256:digest('java-security-api-role'),source},{reportStatus:'OBSERVED'});
  }
  if(process.env.TESTLAB_JAVA_BIN){
    const binary=process.env.TESTLAB_JAVA_BIN,{registerFixedJavaClassfileToolchain,FIXED_JAVA_CLASSFILE_SOURCE}=await import('../src/fixed-java-classfile.js'),pin=await registerFixedJavaClassfileToolchain({javaPath:binary});
    const id='fixed-java-classfile-provenance',options={binary,expectedToolchainSha256:pin.toolchainSha256};
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.java',revisionSha256:digest('java-classfile-provenance-role'),source:Buffer.from(FIXED_JAVA_CLASSFILE_SOURCE)},{reportStatus:'CLASSFILE_PROVENANCE_MATCHED',traceTestId:'reviewed-java-classfile-provenance',requirementTitle:'Fixed Java artifact provenance',evidenceKind:'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE'});
  }
  if(process.env.TESTLAB_DOTNET_BIN){
    const binary=process.env.TESTLAB_DOTNET_BIN,pin=await registerCSharpIntervalToolchain({dotnetPath:binary});
    const options={inputs:{x:{min:-2,max:7}},expectedInterval:{min:-2,max:8},expectedToolchainSha256:pin.toolchainSha256,binary};
    const id='csharp-closed-integer-interval',source=Buffer.from('static class Fixture {static long F(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;}}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.cs',revisionSha256:digest('csharp-closed-interval-separated'),source},{reportStatus:'INTERVAL_BOUND_CONFIRMED'});
  }
  if(process.env.TESTLAB_DOTNET_BIN){
    const binary=process.env.TESTLAB_DOTNET_BIN,{registerCSharpPrivacyToolchain}=await import('../src/csharp-privacy-flow.js'),pin=await registerCSharpPrivacyToolchain({dotnetPath:binary});
    const id='csharp-native-privacy-flow',source=Buffer.from('static class Fixture {static string Relay(string x){return x+"!";} static void Publish(string x){} static void Entry(string secret,string label){string local=Relay(secret);Publish(local);Publish(label);}}');
    for(const authorized of [true,false]){
      const options={binary,expectedToolchainSha256:pin.toolchainSha256,policy:{entryFunction:'Entry',sensitiveParameters:[0],sinks:[{function:'Publish',authorized}]}};
      await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.cs',revisionSha256:digest('csharp-native-privacy-role-'+authorized),source},{reportStatus:authorized?'SCOPED_FLOW_RECORDED':'LEAK_OBSERVED',observationStatus:authorized?'PASSED':'FAILED'});
    }
  }
  if(process.env.TESTLAB_DOTNET_BIN){
    const binary=process.env.TESTLAB_DOTNET_BIN,{registerCSharpSecurityToolchain}=await import('../src/csharp-security-intelligence.js'),pin=await registerCSharpSecurityToolchain({dotnetPath:binary});
    const id='csharp-native-security-api-review',options={binary,expectedToolchainSha256:pin.toolchainSha256},source=Buffer.from('using System.Diagnostics;class Fixture {void F(string input){Process.Start(input);}}');
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.cs',revisionSha256:digest('csharp-security-api-role'),source},{reportStatus:'OBSERVED'});
  }
  if(process.env.TESTLAB_DOTNET_BIN){
    const binary=process.env.TESTLAB_DOTNET_BIN,{registerFixedCSharpIlToolchain,FIXED_CSHARP_IL_SOURCE}=await import('../src/fixed-csharp-il-provenance.js'),pin=await registerFixedCSharpIlToolchain({dotnetPath:binary});
    const id='fixed-csharp-il-provenance',options={binary,expectedToolchainSha256:pin.toolchainSha256};
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'Fixture.cs',revisionSha256:digest('csharp-il-provenance-role'),source:Buffer.from(FIXED_CSHARP_IL_SOURCE)},{reportStatus:'CSHARP_IL_PROVENANCE_MATCHED',traceTestId:'reviewed-csharp-il-provenance',requirementTitle:'Fixed C# IL and PDB provenance',evidenceKind:'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE',roleTimeoutMs:120000});
  }
  if(process.env.TESTLAB_Z3_LIBRARY){
    const id='closed-integer-pipeline',solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},options={solver,toolchains:{}};
    const revisionSha256=digest('closed-pipeline-separated'),first='function increment(x){return x+1;}',second='function scale(x:number):number{return x*2;}';
    const source=Buffer.from(JSON.stringify({revisionSha256,components:[{id:'first',language:'javascript',path:'first.js',source:first,sourceSha256:digest(first),inputs:{x:{min:0,max:4}}},{id:'second',language:'typescript',path:'second.ts',source:second,sourceSha256:digest(second),inputs:{x:{min:1,max:5}},from:{component:'first',parameter:'x'}}]}));
    await runAdapter(sampleAssuranceAdapter(id,options),id,options,{path:'closed-pipeline.json',revisionSha256,source},{reportStatus:'PIPELINE_MODELS_COMPOSED',traceTestId:'reviewed-pipeline-model',requirementTitle:'Declared integer model interface containment',evidenceKind:'STATIC_REVIEWED_INTEGER_PIPELINE_MODELS'});
    const loopId='typescript-closed-loop-progress',loopOptions={inputs:{x:{min:0,max:2}},maxIterations:5,expectedToolchainSha256:registeredScriptIntervalToolchainSha256,solver};
    const loopIntake=await stageScriptComponent(root,{'src/loop.ts':'function f(x:number):number{while(x<5){x=x+1;}return x;}'});
    try{
      const selected=prepareSubmittedLoopProgressCheck({...loopIntake,componentPath:'src/loop.ts',approvedAdapters:[loopId],adapterOptions:loopOptions});assert.equal(selected.status,'SELECTED');
      await runAdapter(selected.adapter,selected.adapterName,loopOptions,selected.sample,{reportStatus:'LOOP_BOUND_CONFIRMED',traceTestId:'reviewed-loop-ranking',requirementTitle:'Declared monotone integer loop maximum iterations',evidenceKind:'STATIC_REVIEWED_MONOTONE_LOOP_BOUND'});
    }finally{loopIntake.admission.close();}

  }
  if(process.env.TESTLAB_Z3_LIBRARY){
    const {signFiniteSpecificationRole}=await import('../src/finite-specification-coverage.js'),{signBoundSourceSpecificationRole}=await import('../src/finite-source-specification.js');
    const author=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),authority={authorPublicKey:author.publicKey,reviewerPublicKey:reviewer.publicKey};
    const both=(input,signer)=>({authorSignature:signer(input,{role:'author',privateKey:author.privateKey,...authority}),reviewerSignature:signer(input,{role:'reviewer',privateKey:reviewer.privateKey,...authority})});
    const solver={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
    for(const drift of [false,true]){
      const source='function f(x:number):number{return x+'+(drift?3:2)+';}',revisionSha256=digest('reviewed-finite-source-'+drift),path='fixture.ts';
      const specification={revisionSha256,domain:[{name:'x',min:0,max:1}],assumption:{op:'true'},clauses:[{id:'zero',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:0}},expect:2},{id:'one',authority:'independent-contract',guard:{op:'eq',left:{var:'x'},right:{value:1}},expect:3}]};
      const input={language:'typescript',path,source,sourceSha256:digest(source),revisionSha256,expectedToolchainSha256:registeredScriptIntervalToolchainSha256,specification};
      const options={language:'typescript',expectedToolchainSha256:registeredScriptIntervalToolchainSha256,solver,toolchains:{},sourceApproval:both(input,signBoundSourceSpecificationRole),specificationApproval:both(specification,signFiniteSpecificationRole),specification,authorPublicKeyPem:author.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'})};
      const adapterName='closed-finite-source-specification';
      await runAdapter(sampleAssuranceAdapter(adapterName,options),adapterName,options,{path,revisionSha256,source:Buffer.from(source)},{observationStatus:drift?'FAILED':'PASSED',reportStatus:drift?'FINITE_SOURCE_SPEC_MISMATCH':'FINITE_SOURCE_SPEC_MATCHED',traceTestId:'reviewed-finite-source-'+drift,requirementTitle:'Exact finite source return specification',evidenceKind:'STATIC_REVIEWED_FINITE_SOURCE_SPECIFICATION'});
    }
  }
  const typedTypeScript = typeScriptSubmittedTypesSampleAdapter();
  const typeScriptLibrary = 'export function read(value: number): number { return value; }\n';
  await runAdapter(typedTypeScript, 'typescript-submitted-types', {}, submittedTypeScriptSample('isolated-typescript-types-checked', {
    'src/app.ts': 'import { read } from "./lib";\nexport const value: number = read(1);\n',
    'src/lib.ts': typeScriptLibrary
  }), {reportStatus: 'CHECKED'});
  await runAdapter(typedTypeScript, 'typescript-submitted-types', {}, submittedTypeScriptSample('isolated-typescript-types-error', {
    'src/app.ts': 'import { read } from "./lib";\nexport const value: number = read("no");\n',
    'src/lib.ts': typeScriptLibrary
  }), {observationStatus: 'FAILED', reportStatus: 'FAILED'});
  const mixedAdapterId = 'javascript-typescript-submitted-types';
  const javaScriptLibrary = '/** @param {number} value */\nexport function read(value) { return value; }';
  for (const [argument, expected] of [['1', 'CHECKED'], ['"wrong"', 'FAILED']]) {
    const input = await stageScriptComponent(root, {
      'src/app.ts': `import { read } from "./lib.mjs"; export const value = read(${argument});`,
      'src/lib.mjs': javaScriptLibrary,
    });
    try {
      const selected = prepareSubmittedScriptCheck(input);
      assert.equal(selected.adapterName, mixedAdapterId);
      assert.deepEqual(selected.languages.map(result => result.language), ['typescript', 'javascript']);
      await runAdapter(selected.adapter, selected.adapterName, {}, selected.sample, {
        traceTestId: 'submitted-type-check', observationStatus: expected === 'CHECKED' ? 'PASSED' : 'FAILED',
        reportStatus: expected,
      });
    } finally {
      input.admission.close();
    }
  }
  const programId = 'javascript-typescript-submitted-program';
  const mixedProgram = submittedTypeScriptSample('isolated-mixed-program', {
    'src/app.ts': 'import { read } from "./lib.mjs"; const input = 1; export const value = read(input);',
    'src/lib.mjs': javaScriptLibrary,
  });
  await runAdapter(sampleAssuranceAdapter(programId), programId, {}, {
    ...mixedProgram, path: 'submitted-javascript-typescript.json'
  }, {reportStatus: 'BOUNDED'});
  const scriptSecurityId='javascript-typescript-security';
  for(const [text,reportStatus] of [
    ['function inspect(input:string){const local=input+" ";return local;}', 'NO_FINDINGS_OBSERVED'],
    ['function inspect(input:string){eval(input);}', 'FINDINGS_OBSERVED'],
    ['function inspect(input:string){const handle=eval;handle(input);}', 'PARTIAL'],
  ])await runAdapter(sampleAssuranceAdapter(scriptSecurityId),scriptSecurityId,{},{
    path:'fixture.ts',revisionSha256:digest(text),source:Buffer.from(text),
  },{reportStatus,observationStatus:reportStatus==='NO_FINDINGS_OBSERVED'?'PASSED':'FAILED'});
  const asyncId = 'javascript-typescript-async-promises';
  for (const [source, reportStatus] of [
    ['async function load(){return 7;} async function go(){await load();}', 'OBSERVED'],
    ['async function load(){return 7;} async function go(){load();}', 'FLOATING_PROMISE'],
    ['async function load(){return 7;} async function go(){const p=load();}', 'PARTIAL'],
  ]) await runAdapter(sampleAssuranceAdapter(asyncId), asyncId, {}, {
    path: 'fixture.ts', revisionSha256: digest(source), source: Buffer.from(source),
  }, {reportStatus, observationStatus: reportStatus === 'OBSERVED' ? 'PASSED' : 'FAILED'});
  for (const [language, path, positive, fault] of [
    ['yaml', 'fixture.yaml', 'key: &base value\nalias: *base\n', 'key: *unbound\n'],
    ['dockerfile', 'Dockerfile', 'FROM alpine AS base\nFROM base\n',
      'FROM alpine AS base\nCOPY --from=base /a /b\n'],
  ]) {
    const adapterName = language + '-static-configuration';
    for (const [text, reportStatus] of [[positive, 'ANALYZED'], [fault, 'INVALID']]) {
      await runAdapter(sampleAssuranceAdapter(adapterName), adapterName, {}, {
        path, revisionSha256: digest(language + reportStatus), source: Buffer.from(text),
      }, {reportStatus, observationStatus: reportStatus === 'ANALYZED' ? 'PASSED' : 'FAILED'});
    }
  }
  if(process.env.TESTLAB_NATIVE_MEMORY==='1')for(const language of ['c','cpp']){
    const prefix=language==='c'?'extern void *malloc(unsigned long);\nextern void free(void *);\n':'extern "C" void *malloc(unsigned long);\nextern "C" void free(void *);\n';
    const alloc=language==='c'?'malloc(sizeof(int))':'static_cast<int *>(malloc(sizeof(int)))';
    for(const [body,reportStatus] of [
      ['int ok(){int *p='+alloc+';if(!p)return 0;*p=7;int v=*p;free(p);return v;}','NO_FINDINGS_OBSERVED'],
      ['int bad(){int *p='+alloc+';if(!p)return 0;free(p);return *p;}','FINDINGS_OBSERVED'],
    ]){
      const adapterId=language+'-native-memory-analyzer',text=prefix+body;
      await runAdapter(sampleAssuranceAdapter(adapterId),adapterId,{},
        {path:language==='c'?'fixture.c':'fixture.cpp',revisionSha256:digest(text),source:Buffer.from(text)},
        {reportStatus,observationStatus:reportStatus==='NO_FINDINGS_OBSERVED'?'PASSED':'FAILED'});
    }
  }
  const goBinary = process.env.TESTLAB_GO_SYNTAX;
  if (goBinary) {
    await runAdapter(goSyntaxSampleAdapter({binary: goBinary}), 'go-syntax', {binary: goBinary}, sample);
    const dependencyId = 'go-submitted-dependencies';
    const dependencies = sampleAssuranceAdapter(dependencyId, {binary: goBinary});
    for (const [status, library] of [
      ['RECORDED', 'package lib\nfunc Read() int { return 7 }\n'],
      ['CYCLE_OBSERVED', 'package lib\nimport _ "example.com/app"\n'],
    ]) {
      const graphSample = submittedTypeSample(`go-package-graph-${status}`, {
        'main.go': 'package main\nimport _ "example.com/app/lib"\n',
        'lib/lib.go': library,
      });
      await runAdapter(dependencies, dependencyId, {binary: goBinary}, {
        ...graphSample, path: 'submitted-go-dependencies.json'
      }, {reportStatus: status, observationStatus: status === 'RECORDED' ? 'PASSED' : 'FAILED'});
    }
    const channelId='go-typed-channel-concurrency';
    for(const [text,reportStatus] of [
      ['package sample\nfunc worker(c chan<- int){c <- 1}\nfunc f(){c:=make(chan int,1);go worker(c);<-c}', 'OBSERVED'],
      ['package sample\nfunc wrong(c <-chan int){c <- 1}', 'TYPE_ERRORS'],
      ['package sample\nfunc worker(){}; func f(){x:=worker;go x()}', 'PARTIAL'],
    ]) await runAdapter(sampleAssuranceAdapter(channelId,{binary:goBinary}),channelId,{binary:goBinary},{
      path:'channel.go',revisionSha256:digest(text),source:Buffer.from(text),
    },{reportStatus,observationStatus:reportStatus==='OBSERVED'?'PASSED':'FAILED'});
    const flowId = 'go-syntactic-control-flow';
    const flow = sampleAssuranceAdapter(flowId, {binary: goBinary});
    await runAdapter(flow, flowId, {binary: goBinary}, {
      path: 'flow.go', revisionSha256: digest('go-switch-select-range-flow'),
      source: Buffer.from(`package sample
func f(n int, ch chan int, values []int) int {
  switch n { case 1: return 1; case 2: fallthrough; default: break }
  select { case ch <- n: return 2; default: }
  for _, value := range values { if value < 0 { break } }
  return 0
}
`)
    }, {reportStatus: 'RECORDED'});
    await runAdapter(flow, flowId, {binary: goBinary}, {
      path: 'flow.go', revisionSha256: digest('go-deferred-and-concurrent-call-flow'),
      source: Buffer.from('package sample\nfunc f() { defer f(); go f() }\n')
    }, {reportStatus: 'RECORDED'});
    await runAdapter(flow, flowId, {binary: goBinary}, {
      path: 'flow.go', revisionSha256: digest('go-function-literal-defer-flow'),
      source: Buffer.from(`package sample
func f(flag bool) int {
  defer first()
  if flag { defer second() }
  go func() int { defer inner(); return 1 }()
  return 0
}
`)
    }, {reportStatus: 'RECORDED'});
    await runAdapter(flow, flowId, {binary: goBinary}, {
      path: 'flow.go', revisionSha256: digest('go-unmodeled-goto-flow'),
      source: Buffer.from('package sample\nfunc f() { goto End; End: return }\n')
    }, {observationStatus: 'FAILED', reportStatus: 'UNMODELED'});
    await runAdapter(flow, flowId, {binary: goBinary}, {
      path: 'flow.go', revisionSha256: digest('go-unmodeled-literal-goto-flow'),
      source: Buffer.from('package sample\nfunc f() { _ = func() { goto End; End: return } }\n')
    }, {observationStatus: 'FAILED', reportStatus: 'UNMODELED'});
    const bindingId = 'go-submitted-bindings';
    const bindings = sampleAssuranceAdapter(bindingId, {binary: goBinary});
    const bindingSample = submittedTypeSample('go-cross-package-binding', {
      'main.go': 'package main\nimport "example.com/app/lib"\nvar value = lib.Read()\n',
      'lib/lib.go': 'package lib\nfunc Read() int { return 7 }\n',
    });
    await runAdapter(bindings, bindingId, {binary: goBinary}, {
      ...bindingSample, path: 'submitted-go-bindings.json'
    }, {reportStatus: 'RECORDED'});
    const typed = goSubmittedTypesSampleAdapter({binary: goBinary});
    await runAdapter(typed, 'go-submitted-types', {binary: goBinary}, submittedTypeSample('isolated-go-types-checked', {
      'main.go': 'package main\nimport "example.com/app/lib"\nvar result int = lib.Read()\n',
      'lib/lib.go': 'package lib\nfunc Read() int { return 7 }\n'
    }), {reportStatus: 'CHECKED'});
    await runAdapter(typed, 'go-submitted-types', {binary: goBinary}, submittedTypeSample('isolated-go-types-error', {
      'main.go': 'package main\nimport "example.com/app/lib"\nvar result int = lib.Read("incorrect")\n',
      'lib/lib.go': 'package lib\nfunc Read() int { return 7 }\n'
    }), {observationStatus: 'FAILED', reportStatus: 'TYPE_ERRORS'});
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

test('Python guest accounts independently parse one file and agree on a syntax error', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  assert.equal(process.getuid(), 0);
  const kernel = process.env.TESTLAB_PYTHON_KERNEL;
  const initrd = process.env.TESTLAB_PYTHON_INITRD;
  const manifestPath = process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
  await chmod(kernel, 0o444);
  await chmod(initrd, 0o444);
  await chmod(manifestPath, 0o444);
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  const approvalKeys = generateKeyPairSync('ed25519');
  const now = Date.now();
  const approval = signPythonToolchainApproval({
    manifest, privateKey: approvalKeys.privateKey, approvalId: 'python-sample-ci-fixture',
    notBefore: now - 1000, notAfter: now + 30 * 60 * 1000
  });
  const root = await mkdtemp(join(tmpdir(), 'isolated-python-guest-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  await chmod(root, 0o755);
  const workerDir = join(root, 'worker');
  const reviewerDir = join(root, 'reviewer');
  const bundleRoot = join(root, 'bundles');
  await mkdir(workerDir, {mode: 0o700});
  await mkdir(reviewerDir, {mode: 0o700});
  await chown(workerDir, identities.workerUid, identities.workerUid);
  await chown(reviewerDir, identities.reviewerUid, identities.reviewerUid);
  async function owned(directory, name, uid) {
    const path = join(directory, name);
    await mkdir(path, {mode: 0o700});
    await chown(path, uid, uid);
    return path;
  }
  const workerWorkspace = await owned(workerDir, 'workspace', identities.workerUid);
  const workerReports = await owned(workerDir, 'reports', identities.workerUid);
  const reviewerWorkspace = await owned(reviewerDir, 'workspace', identities.reviewerUid);
  const reviewerReports = await owned(reviewerDir, 'reports', identities.reviewerUid);
  async function keyFile(directory, name, key, uid, mode) {
    const path = join(directory, name);
    await writeFile(path, key.export({type: key.type === 'private' ? 'pkcs8' : 'spki', format: 'pem'}), {mode});
    await chown(path, uid, uid);
    return path;
  }
  const workerPrivate = await keyFile(workerDir, 'worker.pem', workerKeys.privateKey, identities.workerUid, 0o600);
  const workerPublic = await keyFile(root, 'worker.pub', workerKeys.publicKey, 0, 0o644);
  const reviewerPrivate = await keyFile(reviewerDir, 'reviewer.pem', reviewerKeys.privateKey, identities.reviewerUid, 0o600);
  const trustPublic = await keyFile(root, 'toolchain.pub', approvalKeys.publicKey, 0, 0o644);
  const approvalPath = join(root, 'approval.json');
  await writeFile(approvalPath, JSON.stringify(approval), {mode: 0o444});
  const denied = spawnSync(process.execPath, ['--input-type=module', '-e', 'import {readFile} from "node:fs/promises"; try { await readFile(process.argv.at(-1)); } catch (error) { process.stdout.write(error.code ?? ""); process.exit(1); }', workerPrivate], {
    uid: identities.reviewerUid, gid: identities.reviewerUid, encoding: 'utf8', env: {PATH: '/usr/bin:/bin'}
  });
  assert.notEqual(denied.status, 0);
  assert.match(denied.stdout, /EACCES/);
  const workerKeyId = digestOfKey(workerKeys.publicKey);
  const reviewerKeyId = digestOfKey(reviewerKeys.publicKey);
  const adapter = pythonAstSampleAdapter({
    approvedToolchain: manifest,
    execute: async () => { throw Error('coordinator must not execute the Python guest'); }
  });
  async function config(directory, uid, body) {
    const path = join(directory, 'config.json');
    await writeFile(path, JSON.stringify(body), {mode: 0o600});
    await chown(path, uid, uid);
    return path;
  }
  async function runGuest(text, revisionLabel, observationStatus, path = 'src/example.py') {
    const input = {path, revisionSha256: digest(revisionLabel), source: Buffer.from(text)};
    const workerConfig = await config(workerDir, identities.workerUid, {
      ...identities, adapter: 'python-ast', workerPrivateKey: workerPrivate, workerKeyId,
      adapterOptions: {
        kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic,
        workspaceRoot: workerWorkspace, reportRoot: workerReports, acceleration: 'tcg'
      }
    });
    const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
      ...identities, adapter: 'python-ast', workerPublicKey: workerPublic, reviewerPrivateKey: reviewerPrivate,
      workerKeyId, reviewerKeyId,
      adapterOptions: {
        kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic,
        workspaceRoot: reviewerWorkspace, reportRoot: reviewerReports, acceleration: 'tcg'
      }
    });
    const runtime = await createIsolatedSampleRuntime({
      adapter, sample: input, identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
      workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir, bundleRoot,
      roleTimeoutMs: 180000
    });
    const journal = new DurableExecution(join(root, observationStatus + '.sqlite'), {profiles: runtime.profiles});
    try {
      const queued = journal.submit({profileId: adapter.id, revisionSha256: input.revisionSha256});
      const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
      assert.equal(completed.state, 'VERIFIED', runtime.lastRoleError()?.message ?? JSON.stringify(completed));
      assert.equal(completed.result.observation.status, observationStatus);
      assert.equal(completed.productionReady, false);
      const bundle = await runtime.readBundle(queued.runId);
      assert.equal(bundle.decision.body.decision, 'ACCEPTED');
      assert.equal(bundle.decision.body.executionEnvironment, 'QEMU_PYTHON_AST_V1');
      assert.equal(bundle.decision.body.qemuGuest, true);
      assert.equal(bundle.decision.body.identitySeparation, 'OS_ACCOUNT');
      assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
      assert.equal(bundle.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
      assert.equal(bundle.decision.body.executed, false);
      assert.equal(bundle.report.runtime.uid, 1000);
      assert.equal(bundle.report.runtime.gid, 1000);
      assert.equal(bundle.report.classification.typeChecking, 'NOT_PERFORMED');
      assert.equal(bundle.report.classification.formalVerification, 'NOT_PERFORMED');
      assert.equal(bundle.report.classification.runtimeVerification, 'NOT_PERFORMED');
      assert.notEqual(bundle.decision.body.workerKeyId, bundle.decision.body.reviewerKeyId);
      assert.notEqual(bundle.decision.body.workerUid, bundle.decision.body.reviewerUid);
      return {bundle, observation: completed.result.observation, runtime, source: input.source};
    } finally { journal.close(); }
  }
  const parsed = await runGuest('import math\nimport pytest\ndef test_square():\n    assert math.sqrt(4) == 2\n',
    'python-guest-parsed', 'PASSED', 'src/test_example.py');
  assert.equal(parsed.bundle.report.status, 'PARSED');
  assert.equal(parsed.bundle.report.dependencies.some(item => item.requested === 'math' && item.status === 'UNRESOLVED'), true);
  assert.equal(parsed.bundle.report.references.every(item => item.resolution === 'UNRESOLVED'), true);
  const broken = await runGuest('def\n', 'python-guest-syntax', 'FAILED');
  assert.equal(broken.bundle.report.status, 'FAILED');
  assert.equal(broken.bundle.report.parserEvidence, null);
  assert.equal(broken.bundle.report.diagnostics[0].code, 'SYNTAX_ERROR');
  const discover = file => discoverReviewedPythonTests({
    files: [file], revisionSha256: file.observation.revisionSha256, checkCapacity: async () => true
  });
  assert.equal((await discover(parsed)).files[0].tests[0].framework, 'pytest');
  assert.equal((await discover(broken)).status, 'INCOMPLETE');
  const runId = parsed.bundle.decision.body.runId;
  const original = await readFile(join(bundleRoot, runId + '.json'));
  await writeFile(join(bundleRoot, runId + '.json'), original.toString('utf8').replace('ACCEPTED', 'ALTERED'));
  assert.equal(await parsed.runtime.verifyStored(parsed.observation, {
    runId, profileId: adapter.id, definitionSha256: parsed.observation.definitionSha256,
    revisionSha256: parsed.observation.revisionSha256
  }), false);
  await assert.rejects(discover(parsed), /Inconsistent Python discovery evidence/);
});

test('Python guest flow accounts independently observe one file and agree on a syntax error', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  assert.equal(process.getuid(), 0);
  const kernel = process.env.TESTLAB_PYTHON_KERNEL;
  const initrd = process.env.TESTLAB_PYTHON_INITRD;
  const manifestPath = process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
  await chmod(kernel, 0o444);
  await chmod(initrd, 0o444);
  await chmod(manifestPath, 0o444);
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.match(manifest.flowAnalyzerSha256 ?? '', /^[a-f0-9]{64}$/);
  const approvalKeys = generateKeyPairSync('ed25519');
  const now = Date.now();
  const approval = signPythonToolchainApproval({
    manifest, privateKey: approvalKeys.privateKey, approvalId: 'python-flow-sample-ci-fixture',
    notBefore: now - 1000, notAfter: now + 30 * 60 * 1000
  });
  const root = await mkdtemp(join(tmpdir(), 'isolated-python-flow-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  await chmod(root, 0o755);
  const workerDir = join(root, 'worker');
  const reviewerDir = join(root, 'reviewer');
  const bundleRoot = join(root, 'bundles');
  await mkdir(workerDir, {mode: 0o700});
  await mkdir(reviewerDir, {mode: 0o700});
  await chown(workerDir, identities.workerUid, identities.workerUid);
  await chown(reviewerDir, identities.reviewerUid, identities.reviewerUid);
  async function owned(directory, name, uid) {
    const path = join(directory, name);
    await mkdir(path, {mode: 0o700});
    await chown(path, uid, uid);
    return path;
  }
  const workerWorkspace = await owned(workerDir, 'workspace', identities.workerUid);
  const workerReports = await owned(workerDir, 'reports', identities.workerUid);
  const reviewerWorkspace = await owned(reviewerDir, 'workspace', identities.reviewerUid);
  const reviewerReports = await owned(reviewerDir, 'reports', identities.reviewerUid);
  async function keyFile(directory, name, key, uid, mode) {
    const path = join(directory, name);
    await writeFile(path, key.export({type: key.type === 'private' ? 'pkcs8' : 'spki', format: 'pem'}), {mode});
    await chown(path, uid, uid);
    return path;
  }
  const workerPrivate = await keyFile(workerDir, 'worker.pem', workerKeys.privateKey, identities.workerUid, 0o600);
  const workerPublic = await keyFile(root, 'worker.pub', workerKeys.publicKey, 0, 0o644);
  const reviewerPrivate = await keyFile(reviewerDir, 'reviewer.pem', reviewerKeys.privateKey, identities.reviewerUid, 0o600);
  const trustPublic = await keyFile(root, 'toolchain.pub', approvalKeys.publicKey, 0, 0o644);
  const approvalPath = join(root, 'approval.json');
  await writeFile(approvalPath, JSON.stringify(approval), {mode: 0o444});
  const adapter = pythonBoundedFlowSampleAdapter({
    approvedToolchain: manifest,
    execute: async () => { throw Error('coordinator must not execute the Python guest'); }
  });
  async function config(directory, uid, body) {
    const path = join(directory, 'config.json');
    await writeFile(path, JSON.stringify(body), {mode: 0o600});
    await chown(path, uid, uid);
    return path;
  }
  const workerKeyId = digestOfKey(workerKeys.publicKey);
  const reviewerKeyId = digestOfKey(reviewerKeys.publicKey);
  async function runGuest(text, revisionLabel, observationStatus) {
    const input = {path: 'src/example.py', revisionSha256: digest(revisionLabel), source: Buffer.from(text)};
    const adapterOptions = {
      kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic, acceleration: 'tcg'
    };
    const workerConfig = await config(workerDir, identities.workerUid, {
      ...identities, adapter: 'python-bounded-flow', workerPrivateKey: workerPrivate, workerKeyId,
      adapterOptions: {...adapterOptions, workspaceRoot: workerWorkspace, reportRoot: workerReports}
    });
    const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
      ...identities, adapter: 'python-bounded-flow', workerPublicKey: workerPublic, reviewerPrivateKey: reviewerPrivate,
      workerKeyId, reviewerKeyId,
      adapterOptions: {...adapterOptions, workspaceRoot: reviewerWorkspace, reportRoot: reviewerReports}
    });
    const runtime = await createIsolatedSampleRuntime({
      adapter, sample: input, identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
      workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir, bundleRoot,
      roleTimeoutMs: 180000
    });
    const journal = new DurableExecution(join(root, 'flow-' + observationStatus + '.sqlite'), {profiles: runtime.profiles});
    try {
      const queued = journal.submit({profileId: adapter.id, revisionSha256: input.revisionSha256});
      const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
      assert.equal(completed.state, 'VERIFIED', runtime.lastRoleError()?.message ?? JSON.stringify(completed));
      assert.equal(completed.result.observation.status, observationStatus);
      const bundle = await runtime.readBundle(queued.runId);
      assert.equal(bundle.decision.body.decision, 'ACCEPTED');
      assert.equal(bundle.decision.body.executionEnvironment, 'QEMU_PYTHON_FLOW_V1');
      assert.equal(bundle.decision.body.qemuGuest, true);
      assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
      assert.equal(bundle.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
      assert.equal(bundle.decision.body.productionReady, false);
      assert.equal(bundle.report.classification.boundedFlow, bundle.report.status);
      assert.equal(bundle.report.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
      assert.equal(bundle.report.classification.formalVerification, 'NOT_PERFORMED');
      assert.equal(bundle.report.runtime.uid, 1000);
      assert.equal(bundle.report.runtime.gid, 1000);
      return bundle;
    } finally { journal.close(); }
  }
  const structured = await runGuest('x = 1\n', 'python-flow-structured', 'PASSED');
  assert.equal(structured.report.status, 'STRUCTURED');
  assert.equal(structured.report.flowEvidence.dependencies.every(item => item.followed === false), true);
  const broken = await runGuest('def\n', 'python-flow-syntax', 'FAILED');
  assert.equal(broken.report.status, 'FAILED');
  assert.equal(broken.report.flowEvidence, null);
  assert.equal(broken.report.diagnostics[0].code, 'SYNTAX_ERROR');
});

test('Python exception guest evidence records syntax without making a catch decision', async () => {
  const toolchain = {
    pythonVersion: '3.12.8', analyzerSha256: 'b'.repeat(64), grammarSha256: 'c'.repeat(64),
    runtimeSha256: 'd'.repeat(64), exceptionAnalyzerSha256: 'e'.repeat(64)
  };
  const text = 'x = 1\n';
  const bytes = Buffer.from(text);
  const sourceSha256 = digest(bytes);
  const revisionSha256 = digest('python-exception');
  const guest = status => ({
    schemaVersion: 1, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    sourcePath: 'src/example.py', sourceSha256, sourceBytes: bytes.length, revisionSha256,
    language: 'python', languageVersion: '3.12.8',
    analyzer: {
      analyzerId: 'testlab-python-exception-flow', analyzerVersion: '0.1.0', analyzerSha256: toolchain.exceptionAnalyzerSha256,
      grammarId: 'cpython-ast', grammarVersion: '3.12.8', runtimeSha256: toolchain.runtimeSha256
    },
    runtime: {
      implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000, runtimeSha256: toolchain.runtimeSha256,
      executableSha256: '1'.repeat(64), librarySha256: '2'.repeat(64)
    },
    tries: [], unhandledRaises: [],
    diagnostics: status === 'FAILED' ? [{code: 'SYNTAX_ERROR', message: 'invalid syntax', line: 1, column: 1}] : [],
    assurance: {
      wholeSystem: 'NOT_ASSURED', proof: 'NOT_A_PROOF', semanticAnalysis: 'NOT_IMPLEMENTED', scope: 'SINGLE_FILE',
      reachability: 'NOT_DECIDED', executed: false, customerRunStatus: 'NOT_EXECUTED'
    },
    coverage: {
      astNodesVisited: 1, truncated: false, exceptions: 'SYNTACTIC_HANDLER_NAMES', reachability: 'NOT_DECIDED',
      nameOverlap: 'NOT_A_CATCH_DECISION', semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED'
    }
  });
  const replies = [guest('STRUCTURED'), guest('FAILED')];
  const adapter = pythonExceptionSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.args[3], '/testlab/backend/tools/python-exception-flow.py');
      assert.equal(request.network, 'none');
      assert.equal(request.noSecrets, true);
      return {exitCode: 0, stdout: JSON.stringify(replies.shift()), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256, source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const structured = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(structured.status, 'STRUCTURED');
  assert.equal(structured.successors.reachability, 'NOT_DECIDED');
  assert.equal(structured.classification.catchDecision, 'NOT_MADE');
  assert.equal(structured.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(structured.coverage.nameOverlap, 'NOT_A_CATCH_DECISION');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: structured, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: structured, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.qemuGuest, true);
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_EXCEPTION_V1');
  assert.equal(disagreed.decision.body.certification, 'NOT_CERTIFICATION');
  const failedAdapter = pythonExceptionSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('FAILED')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const failedBound = sampleDefinition(failedAdapter, input).bound;
  const failed = failedAdapter.canonicalize(await failedAdapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'FAILED');
  assert.equal(failed.successors, null);
  const failedExpected = {...expected, definitionSha256: sampleDefinition(failedAdapter, input).definitionSha256};
  const failedAttestation = attestSample({
    adapter: failedAdapter, sample: failedBound, report: failed, expected: failedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreed = await reviewSample({
    adapter: failedAdapter, sample: failedBound, report: failed, attestation: failedAttestation, expected: failedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => failedAdapter.observe(failedBound)
  });
  assert.equal(agreed.decision.body.decision, 'ACCEPTED');
  assert.equal(agreed.decision.body.observationStatus, 'FAILED');
  const tampered = structuredClone(failed);
  tampered.diagnostics[0].line = 9;
  assert.equal(verifySampleAttestation({
    attestation: failedAttestation, report: tampered, expected: failedExpected, sample: failedBound, adapter: failedAdapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const drifted = guest('STRUCTURED');
  drifted.analyzer = {...drifted.analyzer, analyzerSha256: '9'.repeat(64)};
  const driftedAdapter = pythonExceptionSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(drifted), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(driftedAdapter.observe(sampleDefinition(driftedAdapter, input).bound), /approved toolchain/);
  const guestFailure = pythonExceptionSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(guestFailure.observe(sampleDefinition(guestFailure, input).bound), /not verified/);
  const dirty = pythonExceptionSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('STRUCTURED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  });
  await assert.rejects(dirty.observe(sampleDefinition(dirty, input).bound), /cleanup was not verified/);
});

test('Python same-scope guest evidence does not decide reaching definitions', async () => {
  const toolchain = {
    pythonVersion: '3.12.8', analyzerSha256: 'b'.repeat(64), grammarSha256: 'c'.repeat(64),
    runtimeSha256: 'd'.repeat(64), sameScopeAnalyzerSha256: 'f'.repeat(64)
  };
  const text = 'def shown(parameter):\n    return parameter\n';
  const bytes = Buffer.from(text);
  const sourceSha256 = digest(bytes);
  const revisionSha256 = digest('python-scope');
  const guest = status => ({
    schemaVersion: 1, status, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', reachingDefinitions: 'NOT_DECIDED',
    scope: 'SAME_SCOPE_NAME_LOADS', sourcePath: 'src/example.py', sourceSha256, sourceBytes: bytes.length, revisionSha256,
    languageVersion: '3.12.8', analyzerSha256: toolchain.sameScopeAnalyzerSha256,
    runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000},
    uses: status === 'CLASSIFIED' ? [{name: 'parameter', line: 2, scopeName: 'shown', scopeLine: 1, classification: 'BOUND_TO_PARAMETER'}] : [],
    ...(status === 'UNMODELED_SCOPE' ? {reason: 'LAMBDA_COMPREHENSION_OR_SCOPE_MISMATCH', detail: ''} : {}),
    ...(status === 'FAILED' ? {reason: 'INVALID_PYTHON_SCOPE_OR_SYNTAX'} : {})
  });
  const replies = [guest('CLASSIFIED'), guest('UNMODELED_SCOPE')];
  const adapter = pythonScopeSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.args[3], '/testlab/backend/tools/python-same-scope-loads.py');
      assert.equal(request.network, 'none');
      const payload = JSON.parse(request.input.toString('utf8'));
      assert.deepEqual(Object.keys(payload).sort(), ['path', 'revisionSha256', 'schemaVersion', 'sourceBase64', 'sourceSha256']);
      return {exitCode: 0, stdout: JSON.stringify(replies.shift()), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256, source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const classified = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(classified.status, 'CLASSIFIED');
  assert.equal(classified.uses[0].classification, 'BOUND_TO_PARAMETER');
  assert.equal(classified.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(classified.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: classified, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: classified, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_SCOPE_V1');
  assert.equal(disagreed.decision.body.qemuGuest, true);
  const unsupported = pythonScopeSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('UNMODELED_SCOPE')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const unsupportedBound = sampleDefinition(unsupported, input).bound;
  const unmodeled = unsupported.canonicalize(await unsupported.observe(unsupportedBound), unsupportedBound);
  assert.equal(unmodeled.status, 'UNMODELED_SCOPE');
  assert.deepEqual(unmodeled.uses, []);
  const unsupportedExpected = {...expected, definitionSha256: sampleDefinition(unsupported, input).definitionSha256};
  const unsupportedAttestation = attestSample({
    adapter: unsupported, sample: unsupportedBound, report: unmodeled, expected: unsupportedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreedUnsupported = await reviewSample({
    adapter: unsupported, sample: unsupportedBound, report: unmodeled, attestation: unsupportedAttestation, expected: unsupportedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => unsupported.observe(unsupportedBound)
  });
  assert.equal(agreedUnsupported.decision.body.decision, 'ACCEPTED');
  assert.equal(agreedUnsupported.decision.body.observationStatus, 'UNMODELED_SCOPE');
  const tampered = structuredClone(classified);
  tampered.uses[0].classification = 'OUTSIDE_SCOPE_UNRESOLVED';
  assert.equal(verifySampleAttestation({
    attestation, report: tampered, expected, sample: bound, adapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const promoted = structuredClone(classified);
  promoted.reachingDefinitions = 'DECIDED';
  promoted.classification.reachingDefinitions = 'DECIDED';
  assert.equal(adapter.canonicalize(promoted, bound), null);
  const drifted = guest('CLASSIFIED');
  drifted.analyzerSha256 = '9'.repeat(64);
  const driftedAdapter = pythonScopeSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(drifted), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(driftedAdapter.observe(sampleDefinition(driftedAdapter, input).bound), /approved toolchain/);
  const guestFailure = pythonScopeSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(guestFailure.observe(sampleDefinition(guestFailure, input).bound), /not verified/);
  const dirty = pythonScopeSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('CLASSIFIED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  });
  await assert.rejects(dirty.observe(sampleDefinition(dirty, input).bound), /cleanup was not verified/);
});

test('Python guest exception accounts independently record one handler and agree on a syntax error', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  const result = await runSeparatedPythonGuest(t, {
    adapterId: 'python-exception-syntax', approvalId: 'python-exception-ci-fixture', environment: 'QEMU_PYTHON_EXCEPTION_V1'
  });
  const recorded = await result.run('try:\n    raise ValueError("x")\nexcept ValueError:\n    pass\n', 'python-exception-recorded', 'PASSED');
  assert.equal(recorded.report.status, 'UNRESOLVED_REMAINS');
  assert.equal(recorded.report.classification.catchDecision, 'NOT_MADE');
  assert.equal(recorded.report.successors.reachability, 'NOT_DECIDED');
  assert.equal(recorded.report.coverage.nameOverlap, 'NOT_A_CATCH_DECISION');
  assert.equal(recorded.report.tries[0].bodyRaises[0].nameOverlap, true);
  const broken = await result.run('def\n', 'python-exception-syntax', 'FAILED');
  assert.equal(broken.report.status, 'FAILED');
  assert.equal(broken.report.successors, null);
  assert.equal(broken.report.diagnostics[0].code, 'SYNTAX_ERROR');
});

test('Python guest same-scope accounts independently classify one parameter and agree on unsupported syntax', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  const result = await runSeparatedPythonGuest(t, {
    adapterId: 'python-same-scope', approvalId: 'python-scope-ci-fixture', environment: 'QEMU_PYTHON_SCOPE_V1'
  });
  const classified = await result.run('def shown(parameter):\n    return parameter\n', 'python-scope-parameter', 'PASSED');
  assert.equal(classified.report.status, 'CLASSIFIED');
  assert.equal(classified.report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(classified.report.uses[0].classification, 'BOUND_TO_PARAMETER');
  assert.equal(classified.report.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  const unsupported = await result.run('values = [item for item in items]\n', 'python-scope-unmodeled', 'FAILED');
  assert.equal(unsupported.report.status, 'UNMODELED_SCOPE');
  assert.deepEqual(unsupported.report.uses, []);
  const broken = await result.run('def inner(:\n', 'python-scope-syntax', 'FAILED');
  assert.equal(broken.report.status, 'FAILED');
  assert.equal(broken.report.reason, 'INVALID_PYTHON_SCOPE_OR_SYNTAX');
});

test('Python lexical guest evidence records symbol flags without binding another file', async () => {
  const toolchain = {
    pythonVersion: '3.12.8', analyzerSha256: 'b'.repeat(64), grammarSha256: 'c'.repeat(64),
    runtimeSha256: 'd'.repeat(64), lexicalAnalyzerSha256: 'a'.repeat(64)
  };
  const text = 'import package\n';
  const bytes = Buffer.from(text);
  const sourceSha256 = digest(bytes);
  const revisionSha256 = digest('python-lexical');
  const symbol = (name, flags) => ({
    name, local: false, global: false, declaredGlobal: false, nonlocal: false, free: false,
    parameter: false, imported: false, assigned: false, referenced: false, namespace: false, ...flags
  });
  const guest = status => ({
    schemaVersion: 1, status, executed: false, runtimeDispatch: 'NOT_EVALUATED',
    scope: 'SINGLE_FILE_LEXICAL_SYMBOLS', sourcePath: 'src/example.py', sourceSha256, sourceBytes: bytes.length,
    revisionSha256, languageVersion: '3.12.8', analyzerSha256: toolchain.lexicalAnalyzerSha256,
    runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000},
    scopes: status === 'CLASSIFIED' ? [{
      id: 0, parentId: null, name: 'top', kind: 'module', line: 1, symbols: [symbol('package', {imported: true, referenced: true})]
    }] : [],
    ...(status === 'FAILED' ? {reason: 'INVALID_PYTHON_SCOPE_OR_SYNTAX', line: 1} : {})
  });
  const replies = [guest('CLASSIFIED'), guest('FAILED')];
  const adapter = pythonLexicalSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.args[3], '/testlab/backend/tools/python-lexical-scopes.py');
      assert.equal(request.network, 'none');
      return {exitCode: 0, stdout: JSON.stringify(replies.shift()), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256, source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const classified = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(classified.status, 'CLASSIFIED');
  assert.equal(classified.scopes[0].symbols[0].imported, true);
  assert.equal(classified.runtimeDispatch, 'NOT_EVALUATED');
  assert.equal(classified.classification.crossFileBinding, 'NOT_PERFORMED');
  assert.equal(classified.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: classified, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: classified, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_LEXICAL_V1');
  assert.equal(disagreed.decision.body.qemuGuest, true);
  const failedAdapter = pythonLexicalSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('FAILED')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const failedBound = sampleDefinition(failedAdapter, input).bound;
  const failed = failedAdapter.canonicalize(await failedAdapter.observe(failedBound), failedBound);
  assert.equal(failed.status, 'FAILED');
  assert.deepEqual(failed.scopes, []);
  const failedExpected = {...expected, definitionSha256: sampleDefinition(failedAdapter, input).definitionSha256};
  const failedAttestation = attestSample({
    adapter: failedAdapter, sample: failedBound, report: failed, expected: failedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreed = await reviewSample({
    adapter: failedAdapter, sample: failedBound, report: failed, attestation: failedAttestation, expected: failedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => failedAdapter.observe(failedBound)
  });
  assert.equal(agreed.decision.body.decision, 'ACCEPTED');
  assert.equal(agreed.decision.body.observationStatus, 'FAILED');
  const tampered = structuredClone(classified);
  tampered.scopes[0].symbols[0].free = true;
  assert.equal(verifySampleAttestation({
    attestation, report: tampered, expected, sample: bound, adapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const promoted = structuredClone(classified);
  promoted.semanticAnalysis = 'IMPLEMENTED';
  promoted.classification.semanticAnalysis = 'IMPLEMENTED';
  assert.equal(adapter.canonicalize(promoted, bound), null);
  const drifted = guest('CLASSIFIED');
  drifted.analyzerSha256 = '9'.repeat(64);
  const driftedAdapter = pythonLexicalSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(drifted), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(driftedAdapter.observe(sampleDefinition(driftedAdapter, input).bound), /approved toolchain/);
  const guestFailure = pythonLexicalSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  await assert.rejects(guestFailure.observe(sampleDefinition(guestFailure, input).bound), /not verified/);
  const dirty = pythonLexicalSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('CLASSIFIED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  });
  await assert.rejects(dirty.observe(sampleDefinition(dirty, input).bound), /cleanup was not verified/);
});

test('Python guest lexical accounts independently classify one function and agree on a scope error', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  const result = await runSeparatedPythonGuest(t, {
    adapterId: 'python-lexical-scopes', approvalId: 'python-lexical-ci-fixture', environment: 'QEMU_PYTHON_LEXICAL_V1'
  });
  const source = 'import package\nraise AssertionError("must not execute")\ndef outer(parameter):\n    captured = parameter\n    def inner():\n        global module_value\n        nonlocal captured\n        captured = package.value\n        module_value = captured\n    return inner\n';
  const classified = await result.run(source, 'python-lexical-flags', 'PASSED');
  assert.equal(classified.report.status, 'CLASSIFIED');
  assert.equal(classified.report.executed, false);
  assert.equal(classified.report.runtimeDispatch, 'NOT_EVALUATED');
  assert.equal(classified.report.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(classified.report.classification.crossFileBinding, 'NOT_PERFORMED');
  const symbols = scope => Object.fromEntries(scope.symbols.map(item => [item.name, item]));
  const [moduleScope, outer, inner] = classified.report.scopes;
  assert.equal(moduleScope.parentId, null);
  assert.equal(outer.parentId, 0);
  assert.equal(inner.parentId, 1);
  assert.equal(symbols(moduleScope).package.imported, true);
  assert.equal(symbols(outer).parameter.parameter, true);
  assert.equal(symbols(inner).captured.free, true);
  assert.equal(symbols(inner).captured.nonlocal, true);
  assert.equal(symbols(inner).module_value.declaredGlobal, true);
  const broken = await result.run('def inner():\n    nonlocal missing\n', 'python-lexical-syntax', 'FAILED');
  assert.equal(broken.report.status, 'FAILED');
  assert.equal(broken.report.reason, 'INVALID_PYTHON_SCOPE_OR_SYNTAX');
  assert.deepEqual(broken.report.scopes, []);
});

test('Python straight-line guest evidence records one assignment and not a full reaching analysis', async () => {
  const toolchain = {
    pythonVersion: '3.12.8', analyzerSha256: 'b'.repeat(64), grammarSha256: 'c'.repeat(64),
    runtimeSha256: 'd'.repeat(64), straightLineAnalyzerSha256: 'e'.repeat(64)
  };
  const text = 'def f(x):\n    return x\n';
  const bytes = Buffer.from(text);
  const sourceSha256 = digest(bytes);
  const revisionSha256 = digest('python-straight');
  const guest = status => ({
    schemaVersion: 1, status, executed: false, implementationLinked: false, proof: 'NOT_A_PROOF',
    semanticAnalysis: 'NOT_IMPLEMENTED', scope: 'STRAIGHT_LINE_LOCAL_DEFINITIONS',
    reachingDefinitions: status === 'CLASSIFIED' ? 'BOUNDED_STRAIGHT_LINE_ONLY' : 'NOT_DECIDED',
    sourcePath: 'src/example.py', sourceSha256, sourceBytes: bytes.length, revisionSha256, languageVersion: '3.12.8',
    analyzerSha256: toolchain.straightLineAnalyzerSha256,
    runtime: {implementation: 'CPython', version: '3.12.8', uid: 1000, gid: 1000},
    uses: status === 'CLASSIFIED' ? [{
      name: 'x', line: 2, column: 11, scopeName: 'f', scopeLine: 1,
      classification: 'UNIQUE_REACHING_DEFINITION', definition: {kind: 'PARAMETER', line: 1, column: 6}
    }] : [],
    ...(status === 'UNMODELED_SCOPE' ? {reason: 'OUTSIDE_STRAIGHT_LINE_SUBSET', detail: 'unsupported statement'} : {})
  });
  const replies = [guest('CLASSIFIED'), guest('UNMODELED_SCOPE')];
  const adapter = pythonStraightSampleAdapter({
    approvedToolchain: toolchain,
    async execute(request) {
      assert.equal(request.args[3], '/testlab/backend/tools/python-straight-line-definitions.py');
      assert.equal(request.network, 'none');
      return {exitCode: 0, stdout: JSON.stringify(replies.shift()), stderr: '', cleanupVerified: true, timedOut: false, truncated: false};
    }
  });
  const input = {path: 'src/example.py', revisionSha256, source: bytes};
  const {bound, definitionSha256} = sampleDefinition(adapter, input);
  const classified = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(classified.status, 'CLASSIFIED');
  assert.equal(classified.reachingDefinitions, 'BOUNDED_STRAIGHT_LINE_ONLY');
  assert.equal(classified.uses[0].definition.kind, 'PARAMETER');
  assert.equal(classified.classification.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(classified.proof, 'NOT_A_PROOF');
  const expected = {runId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', profileId: adapter.id, definitionSha256, revisionSha256};
  const attestation = attestSample({
    adapter, sample: bound, report: classified, expected, workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const disagreed = await reviewSample({
    adapter, sample: bound, report: classified, attestation, expected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => adapter.observe(bound)
  });
  assert.equal(disagreed.decision.body.decision, 'BLOCKED');
  assert.equal(disagreed.decision.body.observationStatus, 'INCONSISTENT');
  assert.equal(disagreed.decision.body.executionEnvironment, 'QEMU_PYTHON_STRAIGHT_V1');
  const unsupported = pythonStraightSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('UNMODELED_SCOPE')), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  });
  const unsupportedBound = sampleDefinition(unsupported, input).bound;
  const unmodeled = unsupported.canonicalize(await unsupported.observe(unsupportedBound), unsupportedBound);
  assert.equal(unmodeled.reachingDefinitions, 'NOT_DECIDED');
  assert.deepEqual(unmodeled.uses, []);
  const unsupportedExpected = {...expected, definitionSha256: sampleDefinition(unsupported, input).definitionSha256};
  const unsupportedAttestation = attestSample({
    adapter: unsupported, sample: unsupportedBound, report: unmodeled, expected: unsupportedExpected,
    workerPrivateKey: workerKeys.privateKey, workerUid: identities.workerUid
  });
  const agreed = await reviewSample({
    adapter: unsupported, sample: unsupportedBound, report: unmodeled, attestation: unsupportedAttestation, expected: unsupportedExpected,
    workerPublicKey: workerKeys.publicKey, reviewerPrivateKey: reviewerKeys.privateKey, identities,
    rerun: () => unsupported.observe(unsupportedBound)
  });
  assert.equal(agreed.decision.body.decision, 'ACCEPTED');
  assert.equal(agreed.decision.body.observationStatus, 'UNMODELED_SCOPE');
  const promoted = structuredClone(classified);
  promoted.reachingDefinitions = 'DECIDED';
  promoted.classification.reachingDefinitions = 'DECIDED';
  assert.equal(adapter.canonicalize(promoted, bound), null);
  const tampered = structuredClone(classified);
  tampered.uses[0].definition.kind = 'ASSIGNMENT';
  assert.equal(verifySampleAttestation({
    attestation, report: tampered, expected, sample: bound, adapter,
    workerPublicKey: workerKeys.publicKey, workerUid: identities.workerUid
  }), false);
  const drifted = guest('CLASSIFIED');
  drifted.analyzerSha256 = '9'.repeat(64);
  await assert.rejects(pythonStraightSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(drifted), stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  }).observe(bound), /approved toolchain/);
  await assert.rejects(pythonStraightSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: null, error: 'SPAWN_FAILED', stdout: '', stderr: '', cleanupVerified: true, timedOut: false, truncated: false})
  }).observe(bound), /not verified/);
  await assert.rejects(pythonStraightSampleAdapter({
    approvedToolchain: toolchain,
    execute: async () => ({exitCode: 0, stdout: JSON.stringify(guest('CLASSIFIED')), stderr: '', cleanupVerified: false, timedOut: false, truncated: false})
  }).observe(bound), /cleanup was not verified/);
});

test('Python guest straight-line accounts independently record one assignment and agree on an unsupported branch', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  const result = await runSeparatedPythonGuest(t, {
    adapterId: 'python-straight-line', approvalId: 'python-straight-ci-fixture', environment: 'QEMU_PYTHON_STRAIGHT_V1'
  });
  const recorded = await result.run('def f(x):\n    y = x\n    x = y\n    return x\n', 'python-straight-assignment', 'PASSED');
  assert.equal(recorded.report.status, 'CLASSIFIED');
  assert.equal(recorded.report.reachingDefinitions, 'BOUNDED_STRAIGHT_LINE_ONLY');
  assert.equal(recorded.report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(recorded.report.proof, 'NOT_A_PROOF');
  assert.equal(recorded.report.implementationLinked, false);
  assert.deepEqual(recorded.report.uses.map(item => [item.name, item.definition.kind, item.definition.line]), [
    ['x', 'PARAMETER', 1], ['y', 'ASSIGNMENT', 2], ['x', 'ASSIGNMENT', 3]
  ]);
  const unsupported = await result.run('def f(x):\n    y = x\n    if x:\n        x = 1\n', 'python-straight-branch', 'FAILED');
  assert.equal(unsupported.report.status, 'UNMODELED_SCOPE');
  assert.equal(unsupported.report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(unsupported.report.reason, 'OUTSIDE_STRAIGHT_LINE_SUBSET');
  assert.deepEqual(unsupported.report.uses, []);
  const broken = await result.run('def f(:\n', 'python-straight-syntax', 'FAILED');
  assert.equal(broken.report.status, 'FAILED');
  assert.equal(broken.report.reason, 'INVALID_PYTHON_SCOPE_OR_SYNTAX');
});

test('Python guest straight analyzer independently reviews schema 2 syntactic control flow', {
  skip: process.env.TESTLAB_SEPARATED_SAMPLE_E2E !== '1' || !process.env.TESTLAB_PYTHON_KERNEL ||
    !process.env.TESTLAB_PYTHON_INITRD || !process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST,
  timeout: 600000
}, async t => {
  const result = await runSeparatedPythonGuest(t, {
    adapterId: 'python-syntactic-control-flow', approvalId: 'python-structured-ci-fixture', environment: 'QEMU_PYTHON_STRAIGHT_V1'
  });
  const source = 'def f(flag, items):\n    if flag:\n        y = 1\n    else:\n        y = 2\n    for x in items:\n        z = x\n    return y\n';
  const recorded = await result.run(source, 'python-structured-branches', 'PASSED');
  assert.equal(recorded.report.schemaVersion, 2);
  assert.equal(recorded.report.scope, 'STRUCTURED_LOCAL_DEFINITIONS');
  assert.equal(recorded.report.reachingDefinitions, 'BOUNDED_SYNTACTIC_CONTROL_FLOW');
  assert.equal(recorded.report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(recorded.report.proof, 'NOT_A_PROOF');
  assert.equal(recorded.report.implementationLinked, false);
  const loop = recorded.report.uses.find(use => use.name === 'x');
  assert.equal(loop.classification, 'UNIQUE_REACHING_DEFINITION');
  assert.deepEqual(loop.definitions, [{kind: 'LOOP_TARGET', line: 6, column: 8}]);
  const joined = recorded.report.uses.find(use => use.name === 'y');
  assert.equal(joined.classification, 'MULTIPLE_REACHING_DEFINITIONS');
  assert.equal(joined.mayBeUnbound, false);
  assert.deepEqual(joined.definitions.map(definition => definition.line), [3, 5]);
  const unsupported = await result.run('def f(x):\n    y = x\n    y = call()\n', 'python-structured-call', 'FAILED');
  assert.equal(unsupported.report.status, 'UNMODELED_SCOPE');
  assert.equal(unsupported.report.reason, 'OUTSIDE_STRUCTURED_SUBSET');
  assert.equal(unsupported.report.reachingDefinitions, 'NOT_DECIDED');
  assert.deepEqual(unsupported.report.uses, []);
});

async function runSeparatedPythonGuest(t, {adapterId, approvalId, environment}) {
  assert.equal(process.getuid(), 0);
  const kernel = process.env.TESTLAB_PYTHON_KERNEL;
  const initrd = process.env.TESTLAB_PYTHON_INITRD;
  const manifestPath = process.env.TESTLAB_PYTHON_TOOLCHAIN_MANIFEST;
  await chmod(kernel, 0o444);
  await chmod(initrd, 0o444);
  await chmod(manifestPath, 0o444);
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  const approvalKeys = generateKeyPairSync('ed25519');
  const now = Date.now();
  const approval = signPythonToolchainApproval({
    manifest, privateKey: approvalKeys.privateKey, approvalId,
    notBefore: now - 1000, notAfter: now + 30 * 60 * 1000
  });
  const root = await mkdtemp(join(tmpdir(), 'isolated-python-guest-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  await chmod(root, 0o755);
  const workerDir = join(root, 'worker');
  const reviewerDir = join(root, 'reviewer');
  const bundleRoot = join(root, 'bundles');
  await mkdir(workerDir, {mode: 0o700});
  await mkdir(reviewerDir, {mode: 0o700});
  await chown(workerDir, identities.workerUid, identities.workerUid);
  await chown(reviewerDir, identities.reviewerUid, identities.reviewerUid);
  async function owned(directory, name, uid) {
    const path = join(directory, name);
    await mkdir(path, {mode: 0o700});
    await chown(path, uid, uid);
    return path;
  }
  const workerWorkspace = await owned(workerDir, 'workspace', identities.workerUid);
  const workerReports = await owned(workerDir, 'reports', identities.workerUid);
  const reviewerWorkspace = await owned(reviewerDir, 'workspace', identities.reviewerUid);
  const reviewerReports = await owned(reviewerDir, 'reports', identities.reviewerUid);
  async function keyFile(directory, name, key, uid, mode) {
    const path = join(directory, name);
    await writeFile(path, key.export({type: key.type === 'private' ? 'pkcs8' : 'spki', format: 'pem'}), {mode});
    await chown(path, uid, uid);
    return path;
  }
  const workerPrivate = await keyFile(workerDir, 'worker.pem', workerKeys.privateKey, identities.workerUid, 0o600);
  const workerPublic = await keyFile(root, 'worker.pub', workerKeys.publicKey, 0, 0o644);
  const reviewerPrivate = await keyFile(reviewerDir, 'reviewer.pem', reviewerKeys.privateKey, identities.reviewerUid, 0o600);
  const trustPublic = await keyFile(root, 'toolchain.pub', approvalKeys.publicKey, 0, 0o644);
  const approvalPath = join(root, 'approval.json');
  await writeFile(approvalPath, JSON.stringify(approval), {mode: 0o444});
  const adapter = sampleAssuranceAdapter(adapterId, {
    kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic,
    workspaceRoot: workerWorkspace, reportRoot: workerReports, acceleration: 'tcg'
  });
  const coordinators = {
    'python-exception-syntax': pythonExceptionSampleAdapter,
    'python-same-scope': pythonScopeSampleAdapter,
    'python-lexical-scopes': pythonLexicalSampleAdapter,
    'python-straight-line': pythonStraightSampleAdapter,
    'python-syntactic-control-flow': options => pythonStraightSampleAdapter({...options, schemaVersion: 2})
  };
  const coordinator = coordinators[adapterId]({approvedToolchain: manifest, execute: async () => { throw Error('coordinator must not execute the Python guest'); }});
  async function config(directory, uid, body) {
    const path = join(directory, 'config.json');
    await writeFile(path, JSON.stringify(body), {mode: 0o600});
    await chown(path, uid, uid);
    return path;
  }
  const workerKeyId = digestOfKey(workerKeys.publicKey);
  const reviewerKeyId = digestOfKey(reviewerKeys.publicKey);
  return {
    async run(text, revisionLabel, observationStatus) {
      const input = {path: 'src/example.py', revisionSha256: digest(revisionLabel), source: Buffer.from(text)};
      const workerConfig = await config(workerDir, identities.workerUid, {
        ...identities, adapter: adapterId, workerPrivateKey: workerPrivate, workerKeyId,
        adapterOptions: {
          kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic,
          workspaceRoot: workerWorkspace, reportRoot: workerReports, acceleration: 'tcg'
        }
      });
      const reviewerConfig = await config(reviewerDir, identities.reviewerUid, {
        ...identities, adapter: adapterId, workerPublicKey: workerPublic, reviewerPrivateKey: reviewerPrivate,
        workerKeyId, reviewerKeyId,
        adapterOptions: {
          kernel, initrd, manifestPath, approvalPath, trustPublicKeyPath: trustPublic,
          workspaceRoot: reviewerWorkspace, reportRoot: reviewerReports, acceleration: 'tcg'
        }
      });
      const runtime = await createIsolatedSampleRuntime({
        adapter: coordinator, sample: input, identities, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey,
        workerConfig, reviewerConfig, workerDirectory: workerDir, reviewerDirectory: reviewerDir, bundleRoot,
        roleTimeoutMs: 180000
      });
      const journal = new DurableExecution(join(root, revisionLabel + '.sqlite'), {profiles: runtime.profiles});
      try {
        const queued = journal.submit({profileId: coordinator.id, revisionSha256: input.revisionSha256});
        const completed = await journal.runNext({expectedRunId: queued.runId, checkCapacity: async () => true});
        assert.equal(completed.state, 'VERIFIED', runtime.lastRoleError()?.message ?? JSON.stringify(completed));
        assert.equal(completed.result.observation.status, observationStatus);
        const bundle = await runtime.readBundle(queued.runId);
        assert.equal(bundle.decision.body.decision, 'ACCEPTED');
        assert.equal(bundle.decision.body.executionEnvironment, environment);
        assert.equal(bundle.decision.body.qemuGuest, true);
        assert.equal(bundle.decision.body.certification, 'NOT_CERTIFICATION');
        assert.equal(bundle.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
        assert.equal(bundle.decision.body.productionReady, false);
        assert.equal(bundle.report.runtime.uid, 1000);
        assert.equal(bundle.report.runtime.gid, 1000);
        assert.equal(bundle.report.executed, false);
        return bundle;
      } finally { journal.close(); }
    }
  };
}

