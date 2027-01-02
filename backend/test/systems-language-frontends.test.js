import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {attestSample, reviewSample, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {observeNativeSyntax} from '../src/systems-language-compiler.js';
import * as nativeCompiler from '../src/systems-language-compiler.js';
import {signBuildObservation, verifyReproducibleBuild} from '../src/reproducible-build-evidence.js';
import {analyzeSystemsSource, executeRegisteredModel, systemsSampleObservation} from '../src/systems-language-frontends.js';

const digest = value => createHash('sha256').update(value).digest('hex');

function edges(report, edge) {
  return report.controlFlow.successors.filter(item => item.edge === edge);
}

test('bounded C records symbols, branches and may-reaching reads without executing native code', () => {
  const source = 'int pick(int n) {\n  if (n > 0) {\n    return 1;\n  } else {\n    return 0;\n  }\n}\n';
  const report = systemsSampleObservation('c', source, 'pick.c');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.symbols.find(symbol => symbol.kind === 'FUNCTION').name, 'pick');
  assert.equal(report.symbols.find(symbol => symbol.kind === 'PARAMETER').name, 'n');
  assert.equal(edges(report, 'THEN').length, 1);
  assert.equal(edges(report, 'ELSE').length, 1);
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(report.dataFlow.reads[0].unique, true);
  assert.equal(JSON.stringify(systemsSampleObservation('c', source, 'pick.c')), JSON.stringify(report));
});

test('preprocessor, includes and hostile paths are rejected before any compiler or dependency follow', () => {
  const include = analyzeSystemsSource('c', '#include "/etc/passwd"\nint f(void) { return 1; }\n', 'bad.c');
  assert.equal(include.status, 'REJECTED');
  assert.equal(include.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(include.executed, false);
  assert.throws(() => analyzeSystemsSource('c', 'int f(void) { return 1; }\n', '../bad.c'));
  const rust = analyzeSystemsSource('rust', 'use std::fs;\nfn main() {}\n', 'main.rs');
  assert.equal(rust.status, 'REJECTED');
  assert.equal(rust.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  const java = analyzeSystemsSource('java', 'import java.io.File;\npublic class Sample {\n  public static int add(int left, int right) { return left; }\n}\n', 'Sample.java');
  assert.equal(java.status, 'REJECTED');
  const shell = analyzeSystemsSource('shell', 'echo hi\n', 'run.sh');
  assert.equal(shell.status, 'UNSUPPORTED');
  assert.equal(shell.executed, false);
  const substitution = analyzeSystemsSource('shell', 'name=$(rm -rf /)\n', 'run.sh');
  assert.equal(substitution.status, 'REJECTED');
  assert.equal(substitution.nativeExecution, 'NOT_PERFORMED');
});

test('C++ Rust Java and shell adapters stay language-specific and reproduce registered models', () => {
  const cpp = systemsSampleObservation('cpp', 'bool flag(int n) {\n  if (n > 0) {\n    return true;\n  } else {\n    return false;\n  }\n}\n', 'flag.cpp');
  assert.equal(cpp.status, 'PARSED');
  assert.equal(cpp.dialect, 'bounded-cpp-subset-1');
  assert.equal(systemsSampleObservation('c', cpp.sourceBytes ? 'bool flag(int n) { return true; }\n' : '', 'flag.c').status, 'SYNTAX_ERROR');
  const rust = systemsSampleObservation('rust', 'fn add(left: i32, right: i32) -> i32 {\n  let sum = left + right;\n  sum\n}\n', 'add.rs');
  assert.equal(rust.status, 'PARSED');
  assert.equal(rust.functions[0].parameters.map(item => item.name).join(','), 'left,right');
  assert.ok(edges(rust, 'ENTER').length >= 1);
  const java = systemsSampleObservation('java', 'public class Sample {\n  public static int add(int left, int right) {\n    return left + right;\n  }\n}\n', 'Sample.java');
  assert.equal(java.status, 'PARSED');
  assert.equal(java.className, 'Sample');
  assert.equal(java.semanticAnalysis, 'NOT_IMPLEMENTED');
  for (const id of ['c-pick', 'c-countdown', 'cpp-bool', 'rust-let', 'java-add', 'shell-count']) {
    const observed = executeRegisteredModel(id);
    assert.equal(observed.status, 'OBSERVED', id);
    assert.equal(observed.matched, true, id);
    assert.equal(observed.nativeExecution, 'NOT_PERFORMED', id);
    assert.equal(observed.executedCustomerSource, false, id);
    assert.equal(observed.semanticAnalysis, 'NOT_IMPLEMENTED', id);
  }
  assert.equal(executeRegisteredModel('c-overflow').status, 'BLOCKED');
  assert.equal(executeRegisteredModel('c-overflow').reason, 'OVERFLOW_NOT_MODELED');
  assert.equal(executeRegisteredModel('c-spin').reason, 'STEP_BUDGET');
  assert.throws(() => executeRegisteredModel('customer-script'));
});

test('break outside a loop clears the control-flow graph and syntax errors stay bounded', () => {
  const cleared = analyzeSystemsSource('c', 'int f(int n) {\n  break;\n  return n;\n}\n', 'jump.c');
  assert.equal(cleared.status, 'PARSED');
  assert.equal(cleared.controlFlow.status, 'CLEARED');
  assert.deepEqual(cleared.controlFlow.successors, []);
  const syntax = analyzeSystemsSource('c', 'int f(int n) {\n  return ;\n', 'open.c');
  assert.equal(syntax.status, 'SYNTAX_ERROR');
  assert.equal(syntax.executed, false);
  const duplicate = analyzeSystemsSource('java', 'public class Sample {\n  public static int add(int left, int right) { return left; }\n  public static int add(int left, int right) { return right; }\n}\n', 'Sample.java');
  assert.equal(duplicate.status, 'SYNTAX_ERROR');
});

test('bounded Rust reports exact signature ranges without shifting existing function and parameter ranges', () => {
  const source = Buffer.from('// first function\nfn add(left: i32, right: i32) -> i32 { left + right }\nfn empty() { }\n');
  const report = systemsSampleObservation('rust', source.toString(), 'add.rs');
  assert.equal(report.status, 'PARSED');
  const [add, empty] = report.functions;
  const text = (start, end) => source.subarray(start, end).toString();
  assert.equal(text(add.signatureStartByte, add.signatureEndByte), 'fn add(left: i32, right: i32) -> i32');
  assert.equal(text(empty.signatureStartByte, empty.signatureEndByte), 'fn empty()');
  assert.equal(add.startByte, source.indexOf('add'));
  assert.equal(report.symbols.find(symbol => symbol.name === 'add').startByte, add.startByte);
  assert.equal(text(add.parameters[0].startByte, add.parameters[0].endByte), 'left: i32');
  const unsupported = systemsSampleObservation('rust', 'fn good() {}\nfn generic<T>() {}', 'add.rs');
  assert.equal(unsupported.status, 'SYNTAX_ERROR');
  assert.deepEqual(unsupported.functions, []);
  const c = systemsSampleObservation('c', 'int one() { return 1; }', 'one.c');
  assert.equal(c.status, 'PARSED');
  assert.equal(Object.hasOwn(c.functions[0], 'signatureStartByte'), false);
});

test('catalog records partial systems adapters without claiming execution or fixture qualification', () => {
  for (const id of ['c', 'cpp', 'rust', 'java', 'shell']) {
    const coverage = catalogLanguageCapabilities().languages.find(language => language.id === id).coverage;
    assert.equal(coverage.qualification, 'PARTIAL', id);
    assert.equal(coverage.runStatus, 'NOT_EXECUTED', id);
    assert.deepEqual(coverage.executionProfiles, [], id);
    assert.equal(coverage.parsing.qualification, 'PARTIAL', id);
    assert.equal(coverage.parsing.runStatus, 'NOT_EXECUTED', id);
    assert.equal(coverage.syntacticControlFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.syntacticDataFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.submittedDependencies.qualification, 'PARTIAL', id);
    assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED', id);
    assert.equal(coverage.semanticAnalysis, undefined, id);
  }
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().productionReady, false);
});

test('independent sample review reproduces the bounded report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('c-bounded-syntax');
  const source = Buffer.from('int pick(int n) {\n  if (n > 0) { return 1; } else { return 0; }\n}\n');
  const sample = {
    path: 'pick.c',
    revisionSha256: digest('systems-c-sample'),
    source,
  };
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '11111111-1111-4111-8111-111111111111',
    profileId: adapter.id,
    definitionSha256: (await import('../src/isolated-sample-assurance.js')).sampleDefinition(adapter, sample).definitionSha256,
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
  assert.equal(accepted.decision.body.productionReady, false);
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

test('host compilers see only an eligible bounded file and do not execute it', {skip: process.env.TESTLAB_SYSTEMS_COMPILERS !== '1'}, async () => {
  const source = 'int add(int left, int right) {\n  return left + right;\n}\n';
  const observed = await observeNativeSyntax('c', source, 'add.c');
  assert.equal(observed.invoked, true);
  assert.equal(observed.agreement, 'PARSER_AND_COMPILER_ACCEPTED');
  assert.equal(observed.nativeExecution, 'NOT_PERFORMED');
  assert.match(observed.binary, /gcc/);
  const refused = await observeNativeSyntax('c', '#include "/etc/passwd"\nint f(void) { return 1; }\n', 'bad.c');
  assert.equal(refused.invoked, false);
  assert.equal(refused.reason, 'SOURCE_NOT_ELIGIBLE');
  const shell = await observeNativeSyntax('shell', 'count=1\n', 'count.sh');
  assert.equal(shell.invoked, false);
  assert.equal(shell.reason, 'COMPILER_NOT_USED');
  const java = await observeNativeSyntax('java', 'public class Sample {\n  public static int add(int left, int right) {\n    return left + right;\n  }\n}\n', 'Sample.java');
  assert.equal(java.agreement, 'PARSER_AND_COMPILER_ACCEPTED');
  const rust = await observeNativeSyntax('rust', 'fn add(left: i32, right: i32) -> i32 {\n  left + right\n}\n', 'add.rs', {binary: process.env.TESTLAB_RUSTC});
  if (rust.reason === 'COMPILER_NOT_PRESENT') {
    assert.equal(rust.invoked, false);
    assert.equal(rust.nativeExecution, 'NOT_PERFORMED');
  } else {
    assert.equal(rust.invoked, true);
    assert.equal(rust.agreement, 'PARSER_AND_COMPILER_ACCEPTED');
    assert.equal(rust.nativeExecution, 'NOT_PERFORMED');
  }
  const cpp = await observeNativeSyntax('cpp', 'bool flag(int n) {\n  if (n > 0) { return true; } else { return false; }\n}\n', 'flag.cpp');
  assert.equal(cpp.agreement, 'PARSER_AND_COMPILER_ACCEPTED');
});

const nativeFixtureMatrix = [
  ['c', 'missing.c', 'int f(void) {\n return missing;\n}\n', 2, 'missing'],
  ['cpp', 'missing.cpp', 'bool flag() {\n return missing;\n}\n', 2, 'missing'],
  ['rust', 'wrong.rs', 'fn f() -> i32 {\n true\n}\n', 2, 'true'],
  ['java', 'X.java', 'public class X {\n public static int f() { return true; }\n}\n', 2, 'true'],
];

for (const [language, path, source, line, token] of nativeFixtureMatrix) {
  const included = process.env.TESTLAB_SYSTEMS_COMPILERS === '1' ||
    (process.env.TESTLAB_SYSTEMS_DIAGNOSTIC_LANGUAGES ?? '').split(',').includes(language);
  test(`${language} compiler reports a source-bound semantic rejection without running the fixture`, {skip: !included}, async () => {
    const options = {binary: language === 'rust' ? process.env.TESTLAB_RUSTC : undefined};
    const valid = await observeNativeSyntax(language, source.replace(token, '1'), path, options);
    assert.equal(valid.reason, 'COMPILER_ACCEPTED', JSON.stringify(valid));
    const observed = await observeNativeSyntax(language, source, path, options);
    assert.equal(observed.parserStatus, 'PARSED');
    assert.equal(observed.reason, 'COMPILER_REJECTED', JSON.stringify(observed));
    assert.equal(observed.executed, false);
    assert.match(observed.compilerSha256, /^[a-f0-9]{64}$/);
    const diagnostic = observed.nativeDiagnostics.find(item => item.severity === 'error');
    assert.equal(diagnostic.line, line);
    assert.equal(source.slice(diagnostic.startByte, diagnostic.endByte ?? diagnostic.startByte + token.length), token);
  });
}

test('cancelled native command cannot become a source defect', {
  skip: process.env.TESTLAB_SYSTEMS_COMPILERS !== '1' &&
    !(process.env.TESTLAB_SYSTEMS_DIAGNOSTIC_LANGUAGES ?? '').split(',').includes('c'),
}, async () => {
  const signal = AbortSignal.abort();
  const report = await observeNativeSyntax('c', 'int f(void) { return 1; }', 'fixture.c', {signal});
  assert.equal(report.compilerStatus, 'CANCELLED');
  assert.equal(report.reason, 'COMPILER_OBSERVATION_UNCONFIRMED');
  assert.deepEqual(report.nativeDiagnostics, []);
});


test('native object build accepts only enrolled fixture IDs and pinned toolchains, never submitted source', async () => {
  assert.equal(typeof nativeCompiler.observeRegisteredNativeBuild, 'function');
  for (const input of [
    {language: 'rust', fixtureId: 'increment'},
    {language: 'c', fixtureId: 'unregistered'},
    {language: 'c', fixtureId: 'increment', source: 'int main(void) { return 0; }'},
    {language: 'c', fixtureId: 'increment', binary: '/tmp/untrusted'},
  ]) {
    const result = await nativeCompiler.observeRegisteredNativeBuild({
      ...input, revisionSha256: digest('revision'), expectedToolchainSha256: digest('wrong'),
    });
    assert.equal(result.status, 'BLOCKED');
    assert.equal(result.compilerInvoked, false);
    assert.equal(result.executed, false);
    assert.equal(result.artifact, undefined);
  }
});

for (const language of ['c', 'cpp']) {
  const enabled = process.env.TESTLAB_SYSTEMS_COMPILERS === '1' ||
    process.env.TESTLAB_NATIVE_REPRO === '1';
  test(`native object replay for ${language} binds exact compiler, source, object and signed reproduction`, {skip: !enabled}, async () => {
    assert.equal(typeof nativeCompiler.registerNativeObjectToolchain, 'function');
    const enrollment = await nativeCompiler.registerNativeObjectToolchain(language);
    assert.match(enrollment.toolchainSha256, /^[a-f0-9]{64}$/);
    assert.equal(enrollment.components.length, 3);
    const base = {language, fixtureId: 'increment', revisionSha256: digest('revision'),
      expectedToolchainSha256: enrollment.toolchainSha256};
    const wrong = await nativeCompiler.observeRegisteredNativeBuild({...base, expectedToolchainSha256: digest('wrong')});
    assert.equal(wrong.status, 'BLOCKED');
    assert.equal(wrong.reason, 'TOOLCHAIN_MISMATCH');
    assert.equal(wrong.compilerInvoked, false);
    const cancelled = await nativeCompiler.observeRegisteredNativeBuild({...base, signal: AbortSignal.abort()});
    assert.equal(cancelled.status, 'BLOCKED');
    assert.equal(cancelled.compilerInvoked, false);
    const one = await nativeCompiler.observeRegisteredNativeBuild(base);
    const two = await nativeCompiler.observeRegisteredNativeBuild(base);
    assert.equal(one.status, 'OBJECT_OBSERVED', JSON.stringify({...one, artifact: undefined}));
    assert.equal(two.status, 'OBJECT_OBSERVED');
    assert.equal(one.executed, false);
    assert.equal(one.productionReady, false);
    assert.equal(one.elf.fileType, 1);
    assert.equal(one.elf.executed, false);
    assert.equal(one.elf.artifactSha256, digest(one.artifact));
    const inspectionRoot = await mkdtemp(join(tmpdir(), 'testlab-object-inspection-'));
    try {
      const object = join(inspectionRoot, 'observed.o');
      await writeFile(object, one.artifact, {mode: 0o600, flag: 'wx'});
      const header = execFileSync('/usr/bin/readelf', ['--file-header', '--wide', object], {
        encoding: 'utf8', env: {PATH: '/usr/bin:/bin', LC_ALL: 'C'}, timeout: 5000, maxBuffer: 16000,
      });
      assert.match(header, /Type:\s+REL/);
      assert.equal(one.elf.bits, Number(header.match(/Class:\s+ELF(32|64)/)[1]));
      assert.equal(one.elf.sectionHeaderCount, Number(header.match(/Number of section headers:\s+(\d+)/)[1]));
    } finally { await rm(inspectionRoot, {recursive: true, force: true}); }
    assert.deepEqual(one.scope, two.scope);
    assert.notEqual(one.observationId, two.observationId);
    assert.deepEqual(one.artifact, two.artifact);
    const primary = generateKeyPairSync('ed25519');
    const reviewer = generateKeyPairSync('ed25519');
    const primaryOb = signBuildObservation({scope: one.scope, artifactSha256: digest(one.artifact), builderId: 'primary', privateKey: primary.privateKey});
    const independentOb = signBuildObservation({scope: two.scope, artifactSha256: digest(two.artifact), builderId: 'reviewer', privateKey: reviewer.privateKey});
    const signed = {scope: one.scope, artifact: one.artifact, primary: primaryOb, independent: independentOb,
      primaryTrust: {builderId: 'primary', publicKey: primary.publicKey}, independentTrust: {builderId: 'reviewer', publicKey: reviewer.publicKey}};
    assert.equal(verifyReproducibleBuild(signed).status, 'REPRODUCIBLE_BYTES_OBSERVED');
    const drift = await nativeCompiler.observeRegisteredNativeBuild({...base, fixtureId: 'increment-drift'});
    assert.equal(drift.status, 'OBJECT_OBSERVED');
    assert.notEqual(drift.scope.inputsSha256, one.scope.inputsSha256);
    assert.notEqual(digest(drift.artifact), digest(one.artifact));
    assert.equal(verifyReproducibleBuild({...signed, artifact: drift.artifact}).status, 'PRIMARY_ARTIFACT_SUBSTITUTED');
    assert.equal(verifyReproducibleBuild({...signed, scope: drift.scope}).status, 'INCOMPLETE_SIGNED_EVIDENCE');
    const invalid = await nativeCompiler.observeRegisteredNativeBuild({...base, fixtureId: 'invalid-syntax'});
    assert.equal(invalid.status, 'BLOCKED');
    assert.equal(invalid.reason, 'COMPILER_REJECTED_OR_UNCONFIRMED');
    assert.equal(invalid.artifact, undefined);
  });
}
