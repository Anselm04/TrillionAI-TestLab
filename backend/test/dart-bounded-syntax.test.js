import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, sampleDefinition, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {analyzeDartSource, canonicalDartReport, dartSampleObservation} from '../src/dart-bounded-syntax.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const source = 'int add(int left, int right) {\n  int sum = left + right;\n  if (sum > 0) {\n    return sum;\n  } else {\n    return 0;\n  }\n}\n';

test('bounded Dart records declarations, UTF-8 ranges and syntactic successors without executing', () => {
  const report = dartSampleObservation(source, 'lib/add.dart');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-dart-subset-1');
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
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.deepEqual(report.completedCapabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
  const name = report.symbols.find(symbol => symbol.kind === 'FUNCTION');
  assert.equal(Buffer.from(source).subarray(name.startByte, name.endByte).toString('utf8'), 'add');
  const utf8 = 'String greet() {\n  return "café";\n}\n';
  const ranged = dartSampleObservation(utf8, 'greet.dart');
  assert.equal(ranged.status, 'PARSED');
  const bytes = Buffer.from(utf8);
  const literal = bytes.indexOf(Buffer.from('"café"'));
  assert.equal(bytes.subarray(ranged.functions[0].startByte, ranged.functions[0].endByte).toString('utf8'), utf8.trimEnd());
  assert.ok(literal > ranged.functions[0].startByte && literal < ranged.functions[0].endByte);
  assert.equal(canonicalDartReport(ranged)?.status, 'PARSED');
  assert.equal(canonicalDartReport(analyzeDartSource(utf8, 'greet.dart')), null);
  assert.equal(JSON.stringify(dartSampleObservation(source, 'lib/add.dart')), JSON.stringify(report));
});

test('Dart imports, classes, calls and broken syntax stay outside semantic analysis', () => {
  const imported = analyzeDartSource("import 'package:flutter/material.dart';\n", 'main.dart');
  assert.equal(imported.status, 'REJECTED');
  assert.equal(imported.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(imported.executed, false);
  const typed = analyzeDartSource('class Counter {}\n', 'counter.dart');
  assert.equal(typed.status, 'UNSUPPORTED');
  const called = analyzeDartSource('int run() {\n  return other();\n}\n', 'run.dart');
  assert.equal(called.status, 'SYNTAX_ERROR');
  assert.equal(called.executed, false);
  const broken = analyzeDartSource('int broken( {\n  return 1;\n}\n', 'broken.dart');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  const duplicate = analyzeDartSource('int f() { return 1; }\nint f() { return 2; }\n', 'dup.dart');
  assert.equal(duplicate.status, 'SYNTAX_ERROR');
  const unbound = dartSampleObservation('int f(int n) {\n  return missing;\n}\n', 'f.dart');
  assert.equal(unbound.status, 'PARSED');
  assert.equal(unbound.dataFlow.status, 'NOT_DECIDED');
  assert.equal(unbound.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.throws(() => analyzeDartSource('int f() { return 1; }\n', '../f.dart'));
  assert.equal(analyzeDartSource('int f() { return 1; }\n', 'f.js').status, 'UNSUPPORTED');
});

test('catalog records the partial Dart adapter and the partial Zig subset', () => {
  const dart = catalogLanguageCapabilities().languages.find(language => language.id === 'dart').coverage;
  assert.equal(dart.qualification, 'PARTIAL');
  assert.equal(dart.runStatus, 'NOT_EXECUTED');
  assert.deepEqual(dart.executionProfiles, []);
  assert.equal(dart.parsing.qualification, 'PARTIAL');
  assert.deepEqual(dart.parsing.capabilities, ['DECLARATIONS', 'DECLARATION_RANGES']);
  assert.equal(dart.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
  assert.equal(dart.syntacticControlFlow.qualification, 'PARTIAL');
  assert.equal(dart.syntacticDataFlow.qualification, 'PARTIAL');
  assert.equal(dart.submittedDependencies.qualification, 'PARTIAL');
  const zig = catalogLanguageCapabilities().languages.find(language => language.id === 'zig').coverage;
  assert.equal(zig.qualification, 'PARTIAL');
  assert.equal(zig.parsing.qualification, 'PARTIAL');
  assert.equal(zig.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().productionReady, false);
});

test('independent sample review reproduces the Dart report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('dart-bounded-syntax');
  const sample = {path: 'lib/add.dart', revisionSha256: digest('dart-sample'), source: Buffer.from(source)};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '33333333-3333-4333-8333-333333333333',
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
