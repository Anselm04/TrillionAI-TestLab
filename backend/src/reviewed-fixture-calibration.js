import {createHash} from 'node:crypto';
import {coordinateJournalTests} from './journal-coordinator.js';
import {assessMutationOutcomes} from './mutation-outcome-accounting.js';
import {createTraceabilityPlan} from './requirement-traceability.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const eligibleOutcomes = new Set(['PASSED', 'FAILED']);

// Operator-owned disposable fixtures only. Expected labels go to the final
// accounting step. The collector, reviewer and coverage check see ordinary
// journal observations and requirement plans.
export async function calibrateReviewedFixtures({
  calibrationId, fixtures, repetitions = 2, journal, checkCapacity, verifyObservation, signal
} = {}) {
  if (!valid(calibrationId, id) || !Array.isArray(fixtures) || fixtures.length < 2 || fixtures.length > 8 ||
      !Number.isSafeInteger(repetitions) || repetitions < 2 || repetitions > 3 ||
      typeof checkCapacity !== 'function' || typeof verifyObservation !== 'function' ||
      !['submit', 'get', 'runNext', 'findPlanRun'].every(method => typeof journal?.[method] === 'function')) {
    throw Error('Invalid reviewed fixture calibration');
  }
  const ids = new Set();
  const revisions = new Set();
  const registered = Array.from(fixtures, fixture => {
    const {id: fixtureId, profileId, testId, environmentId, definitionSha256, revisionSha256, expectation} = fixture ?? {};
    if (![fixtureId, profileId, testId, environmentId].every(value => valid(value, id)) ||
        ![definitionSha256, revisionSha256].every(value => valid(value, sha)) ||
        !['DETECTABLE', 'EQUIVALENT'].includes(expectation) ||
        ids.has(fixtureId) || revisions.has(revisionSha256)) throw Error('Invalid reviewed calibration fixture');
    ids.add(fixtureId);
    revisions.add(revisionSha256);
    return {fixtureId, profileId, testId, environmentId, definitionSha256, revisionSha256, expectation};
  });
  const mutants = registered.map(({fixtureId, expectation}) => ({id: fixtureId, expectation}));
  // Validate that both controls are enrolled before any execution.
  assessMutationOutcomes(mutants, []);

  const observations = [];
  const trials = [];
  const unstable = [];
  for (const fixture of registered) {
    const {fixtureId, profileId, testId, environmentId, definitionSha256, revisionSha256} = fixture;
    const plan = createTraceabilityPlan({revisionSha256,
      requirements: [{id: 'fixture-check', title: 'Registered fixture check'}],
      tests: [{id: testId, environmentId, definitionSha256, requirementIds: ['fixture-check']}]
    });
    const bindings = [{profileId, testId, environmentId, definitionSha256}];
    const results = [];
    for (let trial = 1; trial <= repetitions; trial++) {
      if (signal?.aborted) break;
      const cycleId = hash({calibrationId, fixtureId, trial});
      const report = await coordinateJournalTests({
        cycleId, plan, bindings, journal, checkCapacity, verifyObservation, signal, maxTests: 1
      });
      const {status, evidenceId} = report.coverage.tests[0];
      results.push({trial, status, evidenceId});
    }
    trials.push({fixtureId, results});
    const verdicts = new Set(results.map(result => result.status).filter(status => eligibleOutcomes.has(status)));
    if (verdicts.size > 1) {
      unstable.push(fixtureId);
    } else if (results.length === repetitions && results.every(result => eligibleOutcomes.has(result.status)) &&
               new Set(results.map(result => result.evidenceId)).size === repetitions) {
      observations.push({id: fixtureId, outcome: results[0].status});
    }
  }
  const accounting = assessMutationOutcomes(mutants, observations);
  const complete = !signal?.aborted && accounting.status === 'MUTATION_ACCOUNTED';
  return {schemaVersion: 1, status: complete ? 'FIXTURE_CALIBRATION_OBSERVED' : 'INCOMPLETE',
    trials, unstable, accounting, productionReady: false, deploymentAuthorized: false};
}
