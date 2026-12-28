import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {assessComponentContract} from '../src/component-contract-accounting.js';
import {executeComponentContractControls} from '../src/component-contract-execution.js';
import {executeComplianceEvidenceControls} from '../src/compliance-evidence-execution.js';
import {createTechnologyIntelligenceProfile} from '../src/technology-intelligence-profile.js';

const hash = value => createHash('sha256').update(value).digest('hex');

test('local component files produce every contract outcome and do not test a product', async () => {
  const result = await executeComponentContractControls();
  assert.equal(result.componentControlsPassed, true);
  assert.equal(result.integratedProduct, 'NOT_TESTED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
  const changed = result.observations.find(item => item.id === 'changed');
  const changedEvidence = result.fixtureEvidence.find(item => item.id === 'changed');
  assert.notEqual(changed.baseline.behaviorDigest, changed.candidate.behaviorDigest);
  assert.equal(changedEvidence.candidate.rollbackDigest, changed.baseline.behaviorDigest);
  assert.equal(changed.candidate.rollbackAvailable, true);
  const budget = result.fixtureEvidence.find(item => item.id === 'resource-not-compared');
  assert.ok(budget.candidate.componentBytes > budget.candidate.byteBudget);
  const baselineWithCoercedVersion = {...changed.baseline, version: [changed.baseline.version]};
  assert.throws(() => assessComponentContract(changed.contract, baselineWithCoercedVersion, changed.candidate), /Invalid component/);
  assert.deepEqual(result.reports.map(report => [report.id, report.category]), [
    ['recorded', 'recorded'],
    ['substituted', 'substituted'],
    ['missing-provenance', 'missingProvenance'],
    ['baseline-mismatch', 'baselineMismatch'],
    ['changed', 'changed'],
    ['not-composed', 'notComposed'],
    ['rollback-missing', 'rollbackMissing'],
    ['resource-not-compared', 'resourceNotCompared'],
  ]);
});

test('local compliance files keep a document distinct from a tested control', async () => {
  const result = await executeComplianceEvidenceControls();
  assert.equal(result.evidenceControlsPassed, true);
  assert.equal(result.documentsAreNotControls, true);
  assert.equal(result.effectivenessClaim, false);
  assert.equal(result.productionReady, false);
  const category = id => result.assessment.results.find(item => item.id === id).category;
  assert.equal(category('recorded'), 'recorded');
  assert.equal(category('document-only'), 'documentOnly');
  assert.equal(category('missing'), 'missing');
  assert.equal(category('integrity'), 'integrityFailure');
  const tampered = result.observations.find(item => item.id === 'integrity');
  assert.equal(tampered.intact, false);
  assert.equal(tampered.exportVerified, false);
  const recorded = result.observations.find(item => item.id === 'recorded');
  assert.equal(recorded.exportVerified, true);
  assert.equal(category('stale'), 'incomplete');
  assert.equal(category('export-missing'), 'incomplete');
  assert.equal(category('incomplete-record'), 'incomplete');
});

test('reviewed TI-11 and TI-12 profiles replay local evidence and reject disagreement', async (t) => {
  const components = await executeComponentContractControls();
  const compliance = await executeComplianceEvidenceControls();
  const root = await mkdtemp(join(tmpdir(), 'testlab-ti11-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  let defect = false;
  const componentRunner = role => async scope => {
    const again = await executeComponentContractControls();
    const observations = again.observations.map(item => item.id === 'recorded' && defect && role === 'collect'
      ? {...item, candidate: {...item.candidate, behaviorDigest: 'd'.repeat(64)}}
      : item);
    return {...scope, evidenceId: hash(role + scope.runId), observations};
  };
  const complianceRunner = role => async scope => {
    const again = await executeComplianceEvidenceControls();
    return {...scope, evidenceId: hash('c' + role + scope.runId), observations: again.observations};
  };
  const componentProfile = createTechnologyIntelligenceProfile({
    requirementId: 'TI-11', profileId: 'TI-11', testId: 'TI-11', environmentId: 'local-component',
    revisionSha256: hash('component'), fixtureSha256: hash('component-fixture'),
    fixtures: components.cases, collectorId: 'collector', reviewerId: 'reviewer',
    collect: componentRunner('collect'), reproduce: componentRunner('review'),
  });
  const complianceProfile = createTechnologyIntelligenceProfile({
    requirementId: 'TI-12', profileId: 'TI-12', testId: 'TI-12', environmentId: 'local-compliance',
    revisionSha256: hash('compliance'), fixtureSha256: hash('compliance-fixture'),
    fixtures: compliance.cases, collectorId: 'collector', reviewerId: 'reviewer',
    collect: complianceRunner('collect'), reproduce: complianceRunner('review'),
  });
  const componentContext = {
    runId: 'component-run', profileId: 'TI-11', definitionSha256: componentProfile.definitionSha256,
    revisionSha256: hash('component'),
  };
  const observation = await componentProfile.execute(componentContext);
  assert.equal(observation.status, 'PASSED');
  assert.equal(observation.report.integratedProduct, 'NOT_TESTED');
  assert.equal(await componentProfile.verify(observation, componentContext), true);
  defect = true;
  const finding = await componentProfile.execute({...componentContext, runId: 'component-defect'});
  assert.equal(finding.status, 'FAILED');
  assert.equal(finding.report.status, 'COMPONENT_MISMATCH');
  const complianceContext = {
    runId: 'compliance-run', profileId: 'TI-12', definitionSha256: complianceProfile.definitionSha256,
    revisionSha256: hash('compliance'),
  };
  const evidence = await complianceProfile.execute(complianceContext);
  assert.equal(evidence.status, 'PASSED');
  assert.equal(evidence.report.effectivenessClaim, false);
  assert.equal(evidence.report.documentsAreNotControls, true);
  assert.equal(await complianceProfile.verify(evidence, complianceContext), true);
});
