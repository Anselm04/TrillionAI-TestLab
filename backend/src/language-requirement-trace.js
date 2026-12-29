import {catalogLanguageCapabilities} from './language-capabilities.js';
import auditInventory from '../../docs/source-audit-inventory.json' with {type: 'json'};

const requirementId = /^LANG-(?:0[1-9]|[1-4]\d|50)$/;
const inventory = auditInventory.requirements.filter(({id}) => requirementId.test(id));
const ids = Array.from({length: 50}, (_, index) => 'LANG-' + String(index + 1).padStart(2, '0'));
const definitions = new Map(inventory.map(({id, requirement, source}) => [id, {id, requirement, source}]));
if (inventory.length !== ids.length || ids.some(id => !definitions.has(id))) {
  throw Error('Language requirement inventory must contain LANG-01 through LANG-50 exactly once');
}

const rules = {
  'LANG-03': {
    profiles: ['parsing'],
    eligible: profile => profile.capabilities.some(capability => ['AST', 'AST_RANGES', 'CST_RANGES', 'DECLARATION_RANGES'].includes(capability)),
    limit: 'Ranges apply to an adapter AST or to the declared source subset. A declaration span is not a full syntax tree, semantic analysis, or a proof.',
  },
  'LANG-05': {profiles: ['submittedTypeCheck'], limit: 'Submitted-set checks are scoped to the enrolled type environments.'},
  'LANG-06': {
    profiles: ['intraFileBindings', 'lexicalScopes', 'sameScopeLoads', 'submittedSymbols', 'submittedCalls', 'submittedMethodCalls'],
    limit: 'Bindings and symbol observations cover the stated analysis profile.',
  },
  'LANG-07': {
    profiles: ['syntacticControlFlow', 'syntacticReachability', 'syntacticDataFlow', 'boundedFlow', 'exceptionFlow'],
    limit: 'Structural flow evidence covers each declared abstraction.',
  },
  'LANG-08': {
    profiles: ['submittedDependencies', 'submittedPythonImports'],
    limit: 'Declared analysis dependencies do not establish runtime load closure.',
  },
  'LANG-16': {profiles: ['executionProfiles'], limit: 'Fixture execution covers the enrolled profiles.'},
};

const pythonRuntime = {
  source: 'docs/ENGINEERING_COMPLETION_REGISTER.md',
  revision: '5e02c45fb061b3112be44e599a2c35e77ab10295',
  runId: '50887674871',
  workflow: '.github/workflows/vm-qualification.yml',
  job: 'isolated-python-ast-execution',
  fixtures: ['backend/test/python-runtime-vm-e2e.mjs'],
};
const explicitRows = new Map([
  ['python:LANG-04', {
    scope: 'The pinned CPython guest executed one immutable operator-approved runtime fixture.',
    evidence: [{profileId: 'python-runtime-fixture', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-16', {
    scope: 'One immutable operator-approved CPython runtime fixture.',
    evidence: [{profileId: 'python-runtime-fixture', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-39', {
    scope: 'Bounded VM fixture observation of stdout, stderr and exit status. Separate independent runtime replay remains open.',
    evidence: [{profileId: 'python-runtime-fixture', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-47', {
    scope: 'Operator-declared exact output expectation and incorrect-output negative control.',
    evidence: [{profileId: 'python-runtime-fixture', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['sql:LANG-05', {
    scope: 'Single-table declared SQL name binding. SQLite independently checked the registered positive and missing-name fixtures.',
    evidence: [{
      profileId: 'sql-declared-single-table', qualification: 'FIXTURE_QUALIFIED',
      evidence: {
        source: 'docs/ENGINEERING_COMPLETION_REGISTER.md',
        revision: '3c7e1eda204fe4c43de35a4a6e50bf85b63b0bc5',
        runId: '50888756292', workflow: '.github/workflows/ci.yml', job: 'backend-tests',
        fixtures: ['backend/test/query-schema-validation.test.js'],
      },
    }],
  }],
  ['graphql:LANG-05', {
    scope: 'GraphQL.js validates the bounded query subset against declared SDL. Independent engine or reviewer reproduction remains open.',
    evidence: [{
      profileId: 'graphql-declared-sdl', qualification: 'PARTIAL', evidence: {
        source: 'docs/ENGINEERING_COMPLETION_REGISTER.md', fixtures: ['backend/test/query-schema-validation.test.js'],
      },
    }],
  }],
]);

function evidenceFrom(coverage, rule) {
  return rule.profiles.flatMap(key => {
    const entry = coverage[key];
    if (!entry || (rule.eligible && !rule.eligible(entry))) return [];
    return (Array.isArray(entry) ? entry : entry.profiles)
      .filter(profile => profile.qualification !== 'UNSUPPORTED')
      .map(({id, qualification, evidence}) => ({profileId: id, qualification, evidence}));
  });
}

function requirementRow(language, id) {
  if (id === 'LANG-01') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'Registered extension, interpreter or binary identification. Version, dialect and framework coverage remain open.',
    evidence: [{implementation: 'backend/src/language-intelligence.js', fixture: 'backend/test/language-intelligence.test.js'}],
  };
  if (id === 'LANG-02') {
    const profiles = evidenceFrom(language.coverage, {profiles: ['parsing']});
    return profiles.length ? {
      id, status: 'PARTIALLY_IMPLEMENTED', scope: 'Catalogued parser profiles and their declared limits.', evidence: profiles,
    } : {id, status: 'NOT_IMPLEMENTED', scope: 'A grammar parser is not registered in the language capability catalog.', evidence: []};
  }
  const explicit = explicitRows.get(language.id + ':' + id);
  if (explicit) return {id, status: 'PARTIALLY_IMPLEMENTED', ...explicit};
  if (id === 'LANG-04' && language.id === 'javascript') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'The enrolled Docker and QEMU fixtures execute Node.js on bounded, operator-approved inputs.',
    evidence: evidenceFrom(language.coverage, {profiles: ['executionProfiles']}),
  };
  if (id === 'LANG-26' && language.id === 'webassembly') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'Single-module binary validation, version identification and import/export inspection. Modules are not instantiated or executed.',
    evidence: evidenceFrom(language.coverage, {profiles: ['parsing']}),
  };
  const rule = rules[id];
  const evidence = rule ? evidenceFrom(language.coverage, rule) : [];
  if (evidence.length) return {id, status: 'PARTIALLY_IMPLEMENTED', scope: rule.limit, evidence};
  return {id, status: 'UNASSESSED', scope: 'Requirement-specific evidence has not been reconciled for this language.', evidence: []};
}

function summarizeRequirements(languages) {
  const counts = Object.fromEntries([
    'FULLY_IMPLEMENTED_VERIFIED', 'PARTIALLY_IMPLEMENTED', 'NOT_IMPLEMENTED',
    'IMPLEMENTED_UNVERIFIED', 'UNASSESSED', 'NOT_APPLICABLE', 'EXTERNALLY_BLOCKED',
  ].map(status => [status, 0]));
  let total = 0;
  for (const language of languages) {
    for (const row of language.requirements) {
      if (!Object.hasOwn(counts, row.status)) throw new Error('Unknown requirement status: ' + row.status);
      counts[row.status]++;
      total++;
    }
  }
  const applicable = total - counts.NOT_APPLICABLE;
  return {
    total, applicable, counts,
    assessed: {numerator: total - counts.UNASSESSED, denominator: total},
    implemented: {numerator: counts.FULLY_IMPLEMENTED_VERIFIED + counts.IMPLEMENTED_UNVERIFIED, denominator: applicable},
    verified: {numerator: counts.FULLY_IMPLEMENTED_VERIFIED, denominator: applicable},
  };
}

export function languageRequirementTrace({languageId} = {}) {
  const catalog = catalogLanguageCapabilities();
  const selected = languageId === undefined ? catalog.languages : catalog.languages.filter(language => language.id === languageId);
  if (!selected.length) throw new TypeError('Unregistered language');
  const languages = selected.map(language => ({
    id: language.id, family: language.kind, customerRunStatus: 'NOT_EXECUTED',
    requirements: ids.map(id => requirementRow(language, id)),
  }));
  return structuredClone({
    schemaVersion: 1, scope: 'REGISTERED_LANGUAGE_REQUIREMENT_TRACE',
    requirements: ids.map(id => definitions.get(id)),
    languages, summary: summarizeRequirements(languages),
    productionReady: false,
  });
}
