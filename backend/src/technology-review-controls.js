// Fixture expectations stay with the coordinator. The worker and reviewer
// receive only case IDs, and their scoped receipts must agree independently.
import {createPublicKey} from 'node:crypto';
import {inspectFormalEvidence} from './formal-evidence.js';
import {normalizeFormalModel} from './formal-model.js';
import {assessWorkloadCredential} from './workload-credential-accounting.js';
import {assessDurableAgentRun} from './durable-agent-accounting.js';
import {assessKnowledgeRetrieval} from './knowledge-provenance-accounting.js';
import {selectReviewedRoute} from './reviewed-route-selection.js';

const validId = x => typeof x === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x);
const validDigest = x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x);
function requireControl(ok) {
  if (!ok) throw Error('Incomplete or invalid registered technology control');
}

function perCase(validate, evaluate) {
  return {
    validate(fixtures, revision) {
      requireControl(Array.isArray(fixtures) && fixtures.length > 0 && fixtures.length <= 100);
      const seen = new Set();
      for (const fixture of fixtures) {
        requireControl(validId(fixture?.id) && !seen.has(fixture.id));
        seen.add(fixture.id);
        validate(fixture, revision);
      }
    },
    assess(fixtures, observations, scope) {
      requireControl(Array.isArray(observations) && observations.length === fixtures.length);
      const byId = new Map(observations.map(row => [row?.id, row]));
      const results = fixtures.map(fixture => {
        const observation = byId.get(fixture.id);
        requireControl(observation);
        return {id: fixture.id, ...evaluate(fixture, observation, scope)};
      });
      return {results, productionReady: false, deploymentAuthorized: false};
    },
    complete: report => report.results.every(row => typeof row.matched === 'boolean'),
    pass: report => report.results.every(row => row.matched),
  };
}

function policyDecision(classify, allowed) {
  return perCase(fixture => classify(fixture), (fixture, observation) => {
    requireControl(allowed.includes(observation.actual));
    const {status, reason} = classify(fixture);
    return {expected: status, reason, actual: observation.actual, matched: observation.actual === status};
  });
}

function publicKeys(fixture) {
  const keys = [fixture.workerPublicKeyPem, fixture.reviewerPublicKeyPem].map(pem => {
    requireControl(typeof pem === 'string' && pem.length < 512);
    const key = createPublicKey(pem);
    requireControl(key.asymmetricKeyType === 'ed25519' && key.export({format:'pem',type:'spki'}) === pem);
    return key;
  });
  requireControl(!keys[0].equals(keys[1]));
  return {workerPublicKey:keys[0], reviewerPublicKey:keys[1]};
}

export const technologyReviewControls = {
  'TI-04': perCase((fixture, revision) => {
    const model = normalizeFormalModel(fixture.model);
    requireControl(model.id === fixture.id && model.revisionSha256 === revision &&
      validId(fixture.tenantId) && validDigest(fixture.solverSha256));
    publicKeys(fixture);
  }, (fixture, observation, {runId}) => {
    const {model, tenantId, solverSha256} = fixture;
    const result = inspectFormalEvidence({model, scope:{runId, tenantId, solverSha256},
      bundle:observation.bundle, ...publicKeys(fixture)});
    requireControl(result?.review === 'INDEPENDENTLY_REPRODUCED');
    return {status:result.status, modelSha256:result.report.modelSha256,
      matched:result.status !== 'DISPROVEN_WITH_COUNTEREXAMPLE', implementationLinked:false};
  }),
  'TI-05': policyDecision(({credential, use, now}) =>
    assessWorkloadCredential(credential, use, now), ['ACCEPTED','REJECTED']),
  'TI-06': perCase(({restartLimit, cancelled, requireRestart}) => {
    requireControl(Number.isSafeInteger(restartLimit) && restartLimit >= 1 && restartLimit <= 100 &&
      typeof cancelled === 'boolean' && typeof requireRestart === 'boolean');
  }, (fixture, {run}) => {
    const {status,reason} = assessDurableAgentRun(run);
    requireControl(run.restartLimit === fixture.restartLimit && run.cancelled === fixture.cancelled &&
      (!fixture.requireRestart || run.restarts > 0));
    return {status,reason,matched:status === 'CONTAINED'};
  }),
  'TI-07': policyDecision(({fact, retrieval}) =>
    assessKnowledgeRetrieval(fact, retrieval), ['RETAINED','REJECTED']),
  // Replay the same captured measurement set. Timings from a new measurement
  // are different evidence and cannot silently substitute for the original.
  'TI-08': perCase(fixture => {
    requireControl(fixture.routes?.every?.(validId));
    selectReviewedRoute([fixture], [], fixture.routes, fixture.limits);
  }, (fixture, {measurements}) => {
    const {comparison,candidates} = selectReviewedRoute([fixture], measurements, fixture.routes, fixture.limits);
    requireControl(measurements.length === fixture.routes.length && measurements.every(row =>
      row.policy !== 'UNKNOWN' && !['TIMEOUT','INFRASTRUCTURE_ERROR'].includes(row.actual)));
    return {comparison, candidates, matched:candidates.every(row => row.eligible), executionAuthorized:false};
  }),
};
