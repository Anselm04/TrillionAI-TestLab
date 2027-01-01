import {technologyReviewControls} from './technology-review-controls.js';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {assessSpecificationDifferential} from './specification-differential.js';
import {assessMutationOutcomes} from './mutation-outcome-accounting.js';
import {assessVerifierCalibration} from './verifier-calibration-accounting.js';
import {assessSecurityAssurance} from './security-assurance-accounting.js';
import {assessWorkspaceExecutions} from './remote-workspace-execution.js';
import {assessComponentExecutions} from './component-contract-execution.js';
import {assessComplianceExecutions} from './compliance-evidence-execution.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);

const classifiers = {
  ...technologyReviewControls,
  'TI-01': {
    assess: (fixtures, observations) => assessSpecificationDifferential(fixtures, observations.baseline, observations.candidate),
    validate: fixtures => assessSpecificationDifferential(fixtures, {}, {}),
    complete: report => report.results.some(item => item.required) &&
      report.results.every(item => !item.required || item.category !== 'unsupported'),
    pass: report => report.status === 'DIFFERENTIAL_PASSED',
  },
  'TI-02': {
    assess: assessMutationOutcomes,
    validate: fixtures => assessMutationOutcomes(fixtures, []),
    complete: report => report.counts.timeout + report.counts.infrastructureError + report.counts.missing === 0,
    pass: report => report.status === 'MUTATION_ACCOUNTED',
  },
  'TI-03': {
    assess: assessVerifierCalibration,
    validate: fixtures => assessVerifierCalibration(fixtures, []),
    complete: report => report.status !== 'CALIBRATION_INCOMPLETE',
    pass: report => report.status === 'CALIBRATION_PASSED',
  },
  'TI-09-SIGNATURE': {
    assess: assessSecurityAssurance,
    validate(fixtures) {
      assessSecurityAssurance(fixtures, []);
      if (fixtures.some(fixture => fixture.domain !== 'SIGNATURE')) {
        throw Error('Signature profile requires signature controls');
      }
    },
    complete: ({counts}) =>
      counts.missing + counts.notExecuted + counts.inconclusive + counts.timeout + counts.infrastructureError === 0,
    pass: report => report.counts.falseAccept + report.counts.falseReject === 0,
  },
  'TI-09-DEFENSIVE': {
    assess: assessSecurityAssurance,
    validate(fixtures) {
      assessSecurityAssurance(fixtures, []);
      const domains = new Set(fixtures.map(fixture => fixture.domain));
      for (const domain of ['ROTATION', 'SIGNATURE', 'SUPPLY_CHAIN', 'MEMORY_SAFETY', 'ISOLATED_SCENARIO']) {
        if (!domains.has(domain)) throw Error('Defensive profile requires every security domain');
      }
    },
    complete: report => report.missingDomains.length === 0 &&
      report.counts.missing + report.counts.notExecuted + report.counts.inconclusive +
      report.counts.timeout + report.counts.infrastructureError === 0,
    pass: report => report.status === 'SECURITY_ASSURANCE_RECORDED' &&
      report.counts.falseAccept + report.counts.falseReject === 0,
  },
  'TI-10': {
    assess: assessWorkspaceExecutions,
    validate: fixtures => assessWorkspaceExecutions(fixtures, []),
    complete: report => report.status !== 'WORKSPACE_INCOMPLETE',
    pass: report => report.status === 'WORKSPACE_RECORDED' && report.remoteSessionOpened === false,
  },
  'TI-11': {
    assess: assessComponentExecutions,
    validate: fixtures => assessComponentExecutions(fixtures, []),
    complete: report => report.status !== 'COMPONENT_INCOMPLETE',
    pass: report => report.status === 'COMPONENT_RECORDED' && report.integratedProduct === 'NOT_TESTED',
  },
  'TI-12': {
    assess: assessComplianceExecutions,
    validate: fixtures => assessComplianceExecutions(fixtures, []),
    complete: report => report.status !== 'EVIDENCE_INCOMPLETE',
    pass: report => report.status === 'EVIDENCE_RECORDED' && report.effectivenessClaim === false && report.documentsAreNotControls === true,
  },
};

// Register trusted execution callbacks backed by separate isolation boundaries.
// Only opaque case IDs are dispatched. Expected results stay in the operator's
// profile, and the review receipt must be scoped to the same journal run.
export function createTechnologyIntelligenceProfile({
  requirementId, profileId, testId, environmentId, revisionSha256, fixtureSha256,
  baselineSha256, fixtures, collectorId, reviewerId, collect, reproduce,
} = {}) {
  if (!Object.hasOwn(classifiers, requirementId) ||
      ![profileId, testId, environmentId, collectorId, reviewerId].every(value => valid(value, id)) ||
      ![revisionSha256, fixtureSha256].every(value => valid(value, sha)) ||
      (requirementId === 'TI-01'
        ? !valid(baselineSha256, sha) || baselineSha256 === revisionSha256
        : baselineSha256 !== undefined) ||
      collectorId === reviewerId || collect === reproduce ||
      typeof collect !== 'function' || typeof reproduce !== 'function') {
    throw Error('Invalid technology intelligence registration');
  }
  const classifier = classifiers[requirementId];
  classifier.validate(fixtures, revisionSha256);
  const enrolled = structuredClone(fixtures);
  const caseIds = enrolled.map(fixture => fixture.id);
  const baseline = baselineSha256 === undefined ? {} : {baselineSha256};
  const definitionSha256 = digest({
    version: 1, requirementId, testId, environmentId, fixtureSha256, ...baseline, enrolled, collectorId, reviewerId,
  });
  const bound = context => context?.profileId === profileId && context.revisionSha256 === revisionSha256 &&
    context.definitionSha256 === definitionSha256 && valid(context.runId, id);

  async function observe(execute, actorId, context, signal) {
    const {runId} = context;
    const scope = {runId, requirementId, testId, environmentId, revisionSha256, fixtureSha256, ...baseline, actorId};
    signal?.throwIfAborted();
    const receipt = await execute({...scope, caseIds: [...caseIds]}, signal);
    signal?.throwIfAborted();
    if (!Object.entries(scope).every(([key, value]) => receipt?.[key] === value) ||
        !valid(receipt.evidenceId, id)) throw Error('Technology intelligence receipt scope mismatch');
    const encoded = JSON.stringify(receipt.observations);
    if (typeof encoded !== 'string' || Buffer.byteLength(encoded) > 2 * 1024 * 1024) {
      throw Error('Technology intelligence observation budget exceeded');
    }
    const observations = JSON.parse(encoded);
    const report = classifier.assess(enrolled, observations, scope);
    if (!classifier.complete(report)) throw Error('Incomplete technology intelligence observations');
    return {
      ...scope, status: classifier.pass(report) ? 'PASSED' : 'FAILED',
      evidenceId: receipt.evidenceId, report, observations,
    };
  }

  return Object.freeze({
    id: profileId, definitionSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Technology intelligence context mismatch');
      const result = await observe(collect, collectorId, context, signal);
      const {observations, evidenceId: collectorEvidenceId, ...finding} = result;
      const observationsSha256 = digest(observations);
      return {
        ...context, ...finding, collectorEvidenceId, observationsSha256,
        evidenceId: digest({finding, collectorEvidenceId, observationsSha256}),
      };
    },
    async verify(observation, context, signal) {
      if (!bound(context) || !bound(observation) || observation.runId !== context.runId ||
          observation.actorId !== collectorId || observation.testId !== testId ||
          observation.environmentId !== environmentId || observation.fixtureSha256 !== fixtureSha256 ||
          observation.requirementId !== requirementId || observation.baselineSha256 !== baselineSha256 || !valid(observation.collectorEvidenceId, id)) return false;
      const reviewed = await observe(reproduce, reviewerId, context, signal);
      const {observations, evidenceId: reviewerEvidenceId, ...finding} = reviewed;
      const collectorEvidenceId = observation.collectorEvidenceId;
      const observationsSha256 = digest(observations);
      finding.actorId = collectorId;
      return reviewerEvidenceId !== collectorEvidenceId &&
        observation.observationsSha256 === observationsSha256 &&
        observation.status === finding.status && isDeepStrictEqual(observation.report, finding.report) &&
        observation.evidenceId === digest({finding, collectorEvidenceId, observationsSha256});
    },
  });
}
