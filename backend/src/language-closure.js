import {listLanguageCatalog} from './language-intelligence.js';
import {assessWholeSystem} from './whole-system-assurance.js';

const fixture = 'backend/test/language-closure.test.js';
const kinds = new Set(['programming', 'markup', 'stylesheet', 'binary', 'query', 'configuration', 'schema', 'hardware-description']);
const extension = /^\.[A-Za-z0-9]{1,16}$/;
const factors = ['revisionSha256', 'specificationSha256', 'dependencySha256', 'compiler', 'runtime', 'os', 'hardware', 'assumptionSha256'];

// Absence from the reviewed capability catalog is an actionable engineering
// gap for these specific profile requirements. For other requirements, lack
// of a mapped profile is not a complete source audit. Never infer an external
// blocker or a language-wide exemption merely from a missing registration.
const missingRegisteredProfiles = new Set([
  'LANG-03', 'LANG-04', 'LANG-05', 'LANG-06', 'LANG-07', 'LANG-08',
  'LANG-16', 'LANG-19', 'LANG-20',
]);

const gapReasons = new Map([
  ['LANG-03', 'No exact syntax-tree range profile is registered for this language.'],
  ['LANG-04', 'No native compiler or interpreter guest is enrolled for this language.'],
  ['LANG-05', 'No type checker is enrolled for this language.'],
  ['LANG-06', 'No symbol or scope resolver is enrolled for this language.'],
  ['LANG-07', 'No control-flow or data-flow profile is registered for this language.'],
  ['LANG-08', 'No dependency graph profile is registered for this language.'],
  ['LANG-09', 'No cross-language fixture is enrolled for this language.'],
  ['LANG-10', 'No memory or ownership tool is enrolled for this language.'],
  ['LANG-11', 'No concurrency or async model is enrolled for this language.'],
  ['LANG-12', 'No versioned framework corpus is enrolled for this language.'],
  ['LANG-13', 'No qualified language vulnerability rules are enrolled.'],
  ['LANG-14', 'No specification-grounded language agent is enrolled.'],
  ['LANG-15', 'No versioned language specification corpus is enrolled.'],
  ['LANG-16', 'No execution or test adapter is enrolled for this language.'],
  ['LANG-17', 'No implementation-linked proof tool is enrolled for this language. The seL4 adapter stays NOT_IMPLEMENTED.'],
  ['LANG-19', 'No sample adapter is registered for this language.'],
  ['LANG-20', 'No separate semantic reviewer is enrolled for this language.'],
  ['LANG-21', 'No structured semantic evidence profile is enrolled for this language.'],
  ['LANG-22', 'No revision invalidation profile is enrolled for this language.'],
  ['LANG-23', 'Macro expansion and generated source are not run under containment for this language.'],
  ['LANG-24', 'No cross-target compiler or runtime comparison is enrolled for this language.'],
  ['LANG-25', 'No multi-language execution fixture is enrolled.'],
  ['LANG-26', 'No binary, bytecode or object artifact is enrolled for this language.'],
  ['LANG-27', 'No source-to-binary provenance is enrolled for this language.'],
  ['LANG-28', 'No isolated rebuild is enrolled for this language.'],
  ['LANG-29', 'No specification corpus is enrolled for this language. Supplied differential checks do not close the requirement.'],
  ['LANG-30', 'No independent oracle corpus is enrolled for this language.'],
  ['LANG-31', 'No second implementation is enrolled for differential testing of this language.'],
  ['LANG-32', 'No bounded fuzz harness is enrolled for this language.'],
  ['LANG-33', 'No abstract interpreter is enrolled for this language.'],
  ['LANG-34', 'No proof-composition obligations are enrolled for this language.'],
  ['LANG-35', 'No liveness model is enrolled for this language.'],
  ['LANG-36', 'No numerical tolerance corpus is enrolled for this language.'],
  ['LANG-37', 'No requirement-specific timed simulation or target evidence is enrolled for this language.'],
  ['LANG-38', 'No compiler trust pin is enrolled for this language.'],
  ['LANG-39', 'No runtime monitor is enrolled for this language.'],
  ['LANG-40', 'No environment simulator is enrolled for this language.'],
  ['LANG-42', 'No independent language benchmark corpus is enrolled.'],
  ['LANG-43', 'Signed adapter custody, revocation and rollback are not enrolled.'],
  ['LANG-44', 'No verification-strategy selector is enrolled for this language.'],
  ['LANG-45', 'No translation-validation tool is enrolled for this language.'],
  ['LANG-46', 'No program information-flow trace is enrolled. Supplied flow labels are not that trace.'],
  ['LANG-47', 'No independent mutation corpus is enrolled for this language.'],
  ['LANG-49', 'No ABI or foreign-function fixture is enrolled for this language.'],
]);

function partial(id, profileId, scope, implementation = 'backend/src/language-closure.js') {
  return {
    id,
    status: 'PARTIALLY_IMPLEMENTED',
    scope,
    evidence: [{
      profileId,
      implementation,
      qualification: 'PARTIAL',
      evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: [fixture]},
    }],
  };
}

const partialRows = new Map([
  ['LANG-18', partial('LANG-18', 'registered-toolchain-selection',
    'Selects the toolchain already pinned for the registered parser. It does not download, install or execute that toolchain.')],
  ['LANG-41', partial('LANG-41', 'language-onboarding-gate',
    'A proposed language is rejected without a licence or grammar id, or when its id or extension collides. An accepted language stays unqualified and is not executed.')],
  ['LANG-48', partial('LANG-48', 'evidence-invalidation',
    'A changed source, specification, dependency, compiler, runtime, operating system, hardware or assumption value invalidates prior findings and retains them. Recheck does not run without a supplied runner. Unchanged inputs do not authorize reuse.')],
  ['LANG-50', partial('LANG-50', 'whole-system-not-assured',
    'A bounded whole-system reporting guard refuses to treat partial evidence as a pass. Full component, dependency, property and runtime assessment remains open.',
    'backend/src/whole-system-assurance.js')],
]);

export function selectRegisteredToolchain(language) {
  if (!language?.id || !language.coverage?.parsing) throw new TypeError('Registered language coverage required');
  const profile = language.coverage.parsing.profiles.find(item => Array.isArray(item.toolchains) && item.toolchains.length > 0);
  if (!profile || language.coverage.parsing.qualification === 'UNSUPPORTED') {
    return {status: 'BLOCKED', reason: 'NO_PINNED_TOOLCHAIN', languageId: language.id, executed: false, downloaded: false};
  }
  return {
    status: 'SELECTED', languageId: language.id, toolchain: profile.toolchains[0], profileId: profile.id,
    source: 'REGISTERED_CATALOG', executed: false, downloaded: false,
  };
}

function rejected(reason) {
  return {status: 'REJECTED', reason, qualification: 'UNSUPPORTED', executed: false, semanticAnalysis: 'NOT_IMPLEMENTED'};
}

export function reviewLanguageOnboarding(proposal, catalog = listLanguageCatalog()) {
  const {id, kind, extensions, licence, grammarId} = proposal ?? {};
  if (typeof id !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(id)) return rejected('INVALID_ID');
  if (!kinds.has(kind)) return rejected('INVALID_KIND');
  if (!Array.isArray(extensions) || extensions.length < 1 || extensions.length > 16 ||
      extensions.some(item => typeof item !== 'string' || !extension.test(item))) return rejected('INVALID_EXTENSIONS');
  if (typeof licence !== 'string' || licence.length < 3 || licence.length > 128) return rejected('LICENCE_REQUIRED');
  if (typeof grammarId !== 'string' || grammarId.length < 3 || grammarId.length > 128) return rejected('GRAMMAR_REQUIRED');
  if (catalog.some(item => item.id === id)) return rejected('ALREADY_REGISTERED');
  const known = new Set(catalog.flatMap(item => item.extensions.map(value => value.toLowerCase())));
  if (extensions.some(item => known.has(item.toLowerCase()))) return rejected('EXTENSION_CONFLICT');
  return {
    status: 'ACCEPTED_UNQUALIFIED', id, kind, licence, grammarId,
    qualification: 'UNSUPPORTED', executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
  };
}

function factorValue(record, factor) {
  const value = record?.[factor];
  if (typeof value !== 'string' || value.length < 1 || value.length > 256) throw new TypeError('Invalid evidence factor ' + factor);
  return value;
}

export function invalidateEvidence(previous, next, recheck) {
  if (!previous || !next || !Array.isArray(previous.findings)) throw new TypeError('Evidence lifecycle record required');
  for (const record of [previous, next]) for (const factor of factors) factorValue(record, factor);
  const changed = factors.filter(factor => previous[factor] !== next[factor]);
  const retained = previous.findings.map(item => structuredClone(item));
  if (!changed.length) {
    return {schemaVersion: 1, status: 'UNCHANGED', changed, retained, reuseAuthorized: false, recheck: 'NOT_REQUIRED', executed: false};
  }
  if (typeof recheck !== 'function') {
    return {schemaVersion: 1, status: 'BLOCKED', reason: 'RECHECK_RUNNER_REQUIRED', changed, retained, reuseAuthorized: false, recheck: 'NOT_RUN', executed: false};
  }
  const recheckResult = recheck({changed, retained});
  if (!recheckResult || recheckResult.executed !== false) throw new TypeError('Recheck must return a non-executing result');
  return {schemaVersion: 1, status: 'INVALIDATED', changed, retained, reuseAuthorized: false, recheck: 'REQUIRED', recheckResult, executed: false};
}

export function assessClosedWholeSystem(languageId) {
  if (!listLanguageCatalog().some(item => item.id === languageId)) throw new TypeError('Registered language required');
  const report = assessWholeSystem({
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    components: [{
      id: languageId, language: languageId, executed: false, semanticAnalysis: 'NOT_IMPLEMENTED',
      proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED', status: 'RECORDED',
    }],
  });
  if (report.wholeSystem !== 'NOT_ASSURED' || report.coverage.aggregation !== 'REFUSED' || report.productionReady !== false) {
    throw new Error('Whole-system assessment returned a pass');
  }
  return report;
}

export function dispositionForUnassessed(language, id) {
  if (partialRows.has(id)) return structuredClone(partialRows.get(id));
  const reason = gapReasons.get(id);
  if (!reason) throw new Error('No closure disposition for ' + id);
  if (missingRegisteredProfiles.has(id)) {
    return {id, status: 'NOT_IMPLEMENTED', scope: reason +
      ' Requirement-specific registered capability is missing; this is an engineering gap, not proof of an external dependency.', evidence: []};
  }
  // A generic reason does not establish that no existing shared collector or
  // implementation can satisfy this cell. Keep the outstanding requirement in
  // the applicable denominator until source and scope are reconciled. Physical
  // acceptance gates are recorded separately in the deferred register.
  return {id, status: 'UNASSESSED', scope: reason +
    ' Reconcile actual source, applicable scope and fixture evidence before assigning a disposition.', evidence: []};
}
