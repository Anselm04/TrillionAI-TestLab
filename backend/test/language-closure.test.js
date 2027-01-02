import assert from 'node:assert/strict';
import {test} from 'node:test';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {
  assessClosedWholeSystem, invalidateEvidence, reviewLanguageOnboarding, selectRegisteredToolchain,
} from '../src/language-closure.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';

const record = (revision, finding) => ({
  revisionSha256: revision, specificationSha256: 'spec', dependencySha256: 'deps', compiler: 'pinned',
  runtime: 'pinned', os: 'pinned', hardware: 'none', assumptionSha256: 'assumptions', findings: [finding],
});

test('every registered language selects its pinned toolchain and does not run it', () => {
  const catalog = catalogLanguageCapabilities();
  for (const language of catalog.languages) {
    const selected = selectRegisteredToolchain(language);
    assert.equal(selected.executed, false, language.id);
    assert.equal(selected.downloaded, false, language.id);
    assert.equal(selected.status, 'SELECTED', language.id);
    assert.equal(typeof selected.toolchain, 'string', language.id);
  }
});

test('language onboarding rejects an incomplete proposal and does not qualify an accepted one', () => {
  assert.equal(reviewLanguageOnboarding({id: 'newlang', kind: 'programming', extensions: ['.newlang'], grammarId: 'grammar'}).reason, 'LICENCE_REQUIRED');
  assert.equal(reviewLanguageOnboarding({id: 'python', kind: 'programming', extensions: ['.newlang'], licence: 'MIT', grammarId: 'grammar'}).reason, 'ALREADY_REGISTERED');
  assert.equal(reviewLanguageOnboarding({id: 'newlang', kind: 'programming', extensions: ['.py'], licence: 'MIT', grammarId: 'grammar'}).reason, 'EXTENSION_CONFLICT');
  const accepted = reviewLanguageOnboarding({id: 'newlang', kind: 'programming', extensions: ['.newlang'], licence: 'MIT', grammarId: 'grammar'});
  assert.equal(accepted.status, 'ACCEPTED_UNQUALIFIED');
  assert.equal(accepted.qualification, 'UNSUPPORTED');
  assert.equal(accepted.executed, false);
  assert.equal(accepted.semanticAnalysis, 'NOT_IMPLEMENTED');
});

test('evidence changes invalidate retained findings and do not authorize reuse', () => {
  const finding = {id: 'finding-1', status: 'OPEN'};
  const unchanged = invalidateEvidence(record('a', finding), record('a', finding));
  assert.equal(unchanged.status, 'UNCHANGED');
  assert.equal(unchanged.reuseAuthorized, false);
  assert.equal(unchanged.recheck, 'NOT_REQUIRED');
  const blocked = invalidateEvidence(record('a', finding), record('b', finding));
  assert.equal(blocked.status, 'BLOCKED');
  assert.equal(blocked.reason, 'RECHECK_RUNNER_REQUIRED');
  assert.deepEqual(blocked.retained, [finding]);
  const invalidated = invalidateEvidence(record('a', finding), record('b', finding), () => ({executed: false, status: 'RECHECK_RECORDED'}));
  assert.equal(invalidated.status, 'INVALIDATED');
  assert.equal(invalidated.reuseAuthorized, false);
  assert.equal(invalidated.executed, false);
  assert.deepEqual(invalidated.retained, [finding]);
  finding.status = 'CHANGED';
  assert.equal(invalidated.retained[0].status, 'OPEN');
});

test('whole-system assessment stays not assured for every registered language', () => {
  const report = assessClosedWholeSystem('python');
  assert.equal(report.wholeSystem, 'NOT_ASSURED');
  assert.equal(report.coverage.aggregation, 'REFUSED');
  assert.equal(report.productionReady, false);
  assert.equal(report.executed, false);
  const matrix = languageRequirementTrace();
  assert.equal(matrix.counts?.UNASSESSED, undefined);
  assert.ok(matrix.summary.counts.UNASSESSED > 0);
  assert.equal(matrix.summary.counts.EXTERNALLY_BLOCKED, 0);
  assert.equal(matrix.summary.counts.NOT_APPLICABLE, 0);
  assert.equal(matrix.summary.counts.FULLY_IMPLEMENTED_VERIFIED, 0);
  assert.equal(matrix.productionReady, false);
  for (const language of matrix.languages) {
    for (const id of ['LANG-18', 'LANG-41', 'LANG-48', 'LANG-50']) {
      const row = language.requirements.find(item => item.id === id);
      assert.equal(row.status, 'PARTIALLY_IMPLEMENTED', language.id + ' ' + id);
      assert.equal(row.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
    }
  }
});


test('missing enrolled engineering remains actionable, while unreconciled scope is not waived', () => {
  const matrix = languageRequirementTrace();
  const row = (language, id) => matrix.languages.find(item => item.id === language)
    .requirements.find(item => item.id === id);
  assert.equal(row('python','LANG-20').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('python','LANG-20').evidence.some(e=>e.profileId==='governed-fixed-semantic-review'));
  assert.equal(row('protobuf','LANG-07').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('protobuf','LANG-07').evidence.some(e=>e.profileId==='registered-protobuf-fixed-wire-dataflow'));
  assert.equal(matrix.summary.counts.NOT_IMPLEMENTED,0);
  assert.equal(row('html','LANG-42').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('html','LANG-42').evidence.some(e=>e.profileId==='registered-static-semantic-calibration'&&e.qualification==='PARTIAL'));
  assert.equal(row('javascript','LANG-35').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('javascript','LANG-35').evidence.some(e=>e.profileId==='registered-fixed-durable-progress'&&e.qualification==='PARTIAL'));
  assert.equal(row('python','LANG-35').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('python','LANG-35').evidence.some(e=>e.profileId==='registered-closed-monotone-loop-progress'&&e.qualification==='PARTIAL'));
  for (const [language, id] of [['sql', 'LANG-10'], ['yaml', 'LANG-37'], ['html', 'LANG-35']]) {
    assert.equal(row(language, id).status, 'UNASSESSED');
    assert.deepEqual(row(language, id).evidence, []);
    assert.match(row(language, id).scope, /reconcile|reconciliation/i);
  }
  assert.equal(row('terraform','LANG-06').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('terraform','LANG-06').evidence.some(e=>e.profileId==='submitted-terraform-provider-free-dependencies'&&e.qualification==='PARTIAL'));
  assert.equal(row('systemverilog','LANG-05').status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row('systemverilog','LANG-05').evidence.some(e=>e.profileId==='submitted-hdl-native-netlist'&&e.qualification==='PARTIAL'));
  assert.equal(row('dart','LANG-04').status,'PARTIALLY_IMPLEMENTED');
  assert.equal(matrix.summary.applicable, 2350);
  assert.equal(matrix.summary.verified.numerator, 0);
});
