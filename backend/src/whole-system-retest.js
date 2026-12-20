import {compareReviewedAccessibilityRevisions, compareReviewedTransactionRevisions} from './assessment-execution-profiles.js';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {compareReviewedHttpRevisions} from './http-contract-profile.js';
import {compareReviewedPropertyRevisions} from './property-execution-profile.js';
import {compareReviewedRecoveryRevisions, compareReviewedSupplyChainRevisions} from './recovery-supply-profiles.js';
import {compareReviewedSqliteRevisions} from './sqlite-reference-profile.js';

const comparators = Object.freeze({
  http: compareReviewedHttpRevisions,
  sqlite: compareReviewedSqliteRevisions,
  property: compareReviewedPropertyRevisions,
  recovery: compareReviewedRecoveryRevisions,
  accessibility: compareReviewedAccessibilityRevisions,
  transaction: compareReviewedTransactionRevisions,
  'supply-chain': compareReviewedSupplyChainRevisions,
});
const digest = observation => createHash('sha256').update(JSON.stringify(observation)).digest('hex');
const scopeOf = property => ({
  assumptions: property.assumptions,
  componentIds: property.components.map(component => component.id).sort(),
});

function loadEvidence(check, revisionSha256, journal, profile) {
  if (!check?.evidence || !['PASSED', 'FAILED'].includes(check.status)) return null;
  const record = journal.get(check.evidence.runId);
  const observation = record?.result?.observation;
  if (!observation || record?.state !== 'VERIFIED' || record.integrity !== true || record.revisionSha256 !== revisionSha256 ||
      record.profileId !== profile.id || record.definitionSha256 !== profile.definitionSha256 ||
      observation.runId !== check.evidence.runId || observation.testId !== check.testId ||
      observation.status !== check.status || observation.evidenceId !== check.evidenceId ||
      observation.evidenceId !== check.evidence.evidenceId ||
      digest(observation) !== check.evidence.evidenceSha256) return null;
  return {profile, record};
}

// The report supplies references only. Project-scoped journals and registered
// profiles come from the operator, and each adapter repeats its own review.
export async function compareWholeSystemRetest({before, after, bindings, checkCapacity, signal} = {}) {
  const revisions = [before, after].map(entry => structuredClone(entry?.report?.propertyTrace));
  const [baseline, candidate] = revisions;
  if (revisions.some(trace => !/^[a-f0-9]{64}$/.test(trace?.revisionSha256 ?? '') ||
      !Array.isArray(trace.properties) || trace.properties.length > 100) ||
      typeof before?.journal?.get !== 'function' || typeof after?.journal?.get !== 'function' ||
      typeof checkCapacity !== 'function' || !Array.isArray(bindings) || bindings.length > 100) {
    throw Error('Registered revision reports and journals required');
  }
  if (baseline.revisionSha256 === candidate.revisionSha256) throw Error('Distinct revisions required');
  const registered = new Map();
  for (const binding of bindings) {
    if (!Object.hasOwn(comparators, binding?.kind) || typeof binding.testId !== 'string' ||
        !binding.beforeProfile || !binding.afterProfile || registered.has(binding.testId)) {
      throw Error('Invalid retest profile binding');
    }
    registered.set(binding.testId, {...binding});
  }
  const properties = [];
  const comparisons = new Map();
  const priorProperties = new Map(baseline.properties.map(property => [property.id, property]));
  for (const property of candidate.properties) {
    const prior = priorProperties.get(property.id);
    priorProperties.delete(property.id);
    const checks = [];
    const coveredComponents = new Set();
    const scopeMatches = prior && isDeepStrictEqual(scopeOf(prior), scopeOf(property));
    if (scopeMatches) {
      const priorChecks = new Map((prior.reviewedRuntime?.tests ?? []).map(check => [check.testId, check]));
      for (const check of property.reviewedRuntime?.tests ?? []) {
        const priorCheck = priorChecks.get(check.testId);
        priorChecks.delete(check.testId);
        const binding = registered.get(check.testId);
        let comparison = {status: 'NOT_COMPARABLE', checks: []};
        if (binding && priorCheck && priorCheck.componentId === check.componentId && check.componentId !== null) {
          const original = loadEvidence(priorCheck, baseline.revisionSha256, before.journal, binding.beforeProfile);
          const retest = loadEvidence(check, candidate.revisionSha256, after.journal, binding.afterProfile);
          if (!original || !retest) comparison.status = 'UNVERIFIED_EVIDENCE';
          else {
            const key = JSON.stringify([check.testId, original.record.runId, retest.record.runId]);
            if (!comparisons.has(key)) {
              if (comparisons.size >= 100) {
                comparison = {status: 'COMPARISON_BUDGET', checks: []};
              } else {
                comparison = signal?.aborted || await checkCapacity() !== true || signal?.aborted
                  ? {status: 'CAPACITY_OR_CANCELLATION', checks: []}
                  : await comparators[binding.kind]({before: original, after: retest, signal});
                comparisons.set(key, comparison);
              }
            } else {
              comparison = comparisons.get(key);
            }
          }
        }
        if (comparison.status === 'REVIEWED_COMPARISON') coveredComponents.add(check.componentId);
        checks.push({testId: check.testId, ...comparison});
      }
      for (const testId of priorChecks.keys()) checks.push({testId, status: 'NOT_COMPARABLE', checks: []});
    }
    const status = scopeMatches && checks.length && checks.every(check => check.status === 'REVIEWED_COMPARISON') &&
      property.components.every(component => coveredComponents.has(component.id))
      ? 'REVIEWED_COMPARISON' : 'UNRESOLVED';
    properties.push({id: property.id, status, checks});
  }
  for (const id of priorProperties.keys()) properties.push({id, status: 'UNRESOLVED', checks: []});
  return {
    schemaVersion: 1, beforeRevisionSha256: baseline.revisionSha256, afterRevisionSha256: candidate.revisionSha256,
    properties, productionReady: false, deploymentAuthorized: false,
  };
}
