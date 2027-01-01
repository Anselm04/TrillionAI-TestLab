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
  assert.equal(matrix.summary.counts.UNASSESSED, 0);
  assert.equal(matrix.summary.counts.FULLY_IMPLEMENTED_VERIFIED, 0);
  assert.equal(matrix.productionReady, false);
  for (const language of matrix.languages) {
    for (const id of ['LANG-18', 'LANG-41', 'LANG-48', 'LANG-50']) {
      const row = language.requirements.find(item => item.id === id);
      assert.equal(row.status, 'IMPLEMENTED_UNVERIFIED', language.id + ' ' + id);
      assert.equal(row.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
    }
  }
});
