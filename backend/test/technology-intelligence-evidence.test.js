import test from 'node:test';
import assert from 'node:assert/strict';
import {bindTechnologyIntelligenceEvidence as bind, technologyIntelligenceRequirements} from '../src/technology-intelligence-evidence.js';

const digestAt = value => value.toString(16).padStart(2, '0').repeat(32);
const hex = character => character.repeat(64);
const statuses = {
  'TI-01': 'DIFFERENTIAL_PASSED',
  'TI-02': 'MUTATION_ACCOUNTED',
  'TI-03': 'CALIBRATION_PASSED',
  'TI-04': 'PROVEN_WITHIN_STATED_ASSUMPTIONS',
  'TI-05': 'REJECTED',
  'TI-06': 'CONTAINED',
  'TI-07': 'RETAINED',
  'TI-08': 'ROUTE_COMPARISON_RECORDED',
  'TI-09': 'SECURITY_ASSURANCE_RECORDED',
  'TI-10': 'WORKSPACE_CONTAINED',
  'TI-11': 'COMPONENT_RECORDED',
  'TI-12': 'EVIDENCE_RECORDED',
};

function records(mutate = () => {}) {
  return technologyIntelligenceRequirements.map((id, index) => {
    const record = {
      id,
      classifierStatus: statuses[id],
      fixtureDigest: digestAt(index + 1),
      observationDigest: digestAt(index + 21),
      reproductionDigest: digestAt(index + 41),
      provenance: 'INDEPENDENT',
      labelsWithheld: true,
      collectorId: `collector-${id}`,
      reviewerId: `reviewer-${id}`,
    };
    mutate(record);
    return record;
  });
}

test('twelve bound observations stay unqualified', () => {
  const result = bind({revision: hex('e'), records: records()});
  assert.equal(result.qualification, 'NOT_INDEPENDENTLY_QUALIFIED');
  assert.equal(result.independentQualification, 'NOT_PERFORMED');
  assert.equal(result.implementationLinked, false);
  assert.equal(result.githubRunObserved, false);
  assert.equal(result.counts.bound, 12);
  assert.equal(result.counts.unbound, 0);
  assert.equal(result.counts.complete, 12);
  assert.equal(result.records[4].id, 'TI-05');
  assert.equal(result.records[4].classifierStatus, 'REJECTED');
  assert.equal(result.records[4].bound, true);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
  assert.ok(result.records.every(record => record.implementationLinked === false));
});

test('copied provenance, revealed labels and a shared reviewer stay unbound', () => {
  const copied = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-01') record.provenance = 'COPIED_FROM_CANDIDATE';
  })});
  assert.equal(copied.records.find(record => record.id === 'TI-01').unboundReason, 'PROVENANCE');
  assert.equal(copied.qualification, 'NOT_INDEPENDENTLY_QUALIFIED');
  assert.equal(copied.counts.bound, 11);

  const revealed = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-03') record.labelsWithheld = false;
  })});
  assert.equal(revealed.records.find(record => record.id === 'TI-03').unboundReason, 'CONTAMINATED');

  const shared = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-07') record.reviewerId = record.collectorId;
  })});
  assert.equal(shared.records.find(record => record.id === 'TI-07').unboundReason, 'NOT_INDEPENDENT');
});

test('an oracle reused as execution, a repeated digest and an incomplete status are visible', () => {
  const reused = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-02') record.observationDigest = record.fixtureDigest;
  })});
  assert.equal(reused.records.find(record => record.id === 'TI-02').unboundReason, 'ORACLE_EQUALS_EXECUTION');

  const repeated = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-08') record.reproductionDigest = record.observationDigest;
  })});
  assert.equal(repeated.records.find(record => record.id === 'TI-08').unboundReason, 'NOT_REPRODUCED');

  const incomplete = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-09') record.classifierStatus = 'SECURITY_ASSURANCE_INCOMPLETE';
  })});
  const row = incomplete.records.find(record => record.id === 'TI-09');
  assert.equal(row.bound, true);
  assert.equal(row.observationComplete, false);
  assert.equal(incomplete.qualification, 'NOT_INDEPENDENTLY_QUALIFIED');
  assert.equal(incomplete.counts.complete, 11);
});

test('a formal model status is not implementation linkage or qualification', () => {
  const result = bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-04') record.classifierStatus = 'DISPROVEN_WITH_COUNTEREXAMPLE';
  })});
  const row = result.records.find(record => record.id === 'TI-04');
  assert.equal(row.bound, true);
  assert.equal(row.classifierStatus, 'DISPROVEN_WITH_COUNTEREXAMPLE');
  assert.equal(row.implementationLinked, false);
  assert.equal(result.qualification, 'NOT_INDEPENDENTLY_QUALIFIED');
  assert.equal(result.githubRunObserved, false);
});

test('rejects a missing requirement, an invented qualification and a duplicate', () => {
  assert.throws(() => bind({revision: hex('e'), records: records().slice(1)}));
  assert.throws(() => bind({revision: hex('e'), records: records(record => {
    if (record.id === 'TI-12') record.classifierStatus = 'QUALIFIED';
  })}));
  assert.throws(() => bind({revision: 'e'.repeat(63), records: records()}));
  const duplicated = records();
  duplicated[11] = {...duplicated[0]};
  assert.throws(() => bind({revision: hex('e'), records: duplicated}));
});
