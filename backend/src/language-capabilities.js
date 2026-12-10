import { IMPLEMENTED_CHECKS } from './capability-registry.js';
import { listLanguageCatalog } from './language-intelligence.js';

const nodeCheck = IMPLEMENTED_CHECKS.find(check => check.id === 'node.builtin-test');
const observedRevision = '2d7ee8f39f59feb975c1465fdbe2ee6345ae3873';
const pythonParserRevision = 'bbb2688f0fc462fadd0eea339bdd3d3fa62e4301';

const executionProfiles = new Map([
  ['javascript', [
    {
      id: nodeCheck.id,
      qualification: 'FIXTURE_QUALIFIED',
      platform: nodeCheck.supportedPlatform,
      toolchains: ['Docker Engine', 'Node.js 22 container image'],
      prerequisites: nodeCheck.prerequisites,
      limitations: [
        'Trusted, operator-approved projects only',
        nodeCheck.limitation,
      ],
      evidence: {
        revision: observedRevision,
        runId: '48461488100',
        workflow: '.github/workflows/ci.yml',
        job: 'docker-end-to-end',
        fixtures: ['backend/test/e2e.mjs', 'backend/test/api-identity-integration.test.js'],
      },
    },
    {
      id: 'qemu-node',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'linux-x64',
      toolchains: ['QEMU', 'genisoimage', 'Node.js 22 in the Linux guest'],
      guestBuildToolchains: ['Docker Engine', 'cpio'],
      prerequisites: ['operator-approved immutable revision', 'SHA-256-pinned kernel and initramfs'],
      limitations: [
        'Runs the registered Node.js test command in a bounded guest',
        'Qualification applies to the recorded CI environment and fixtures',
        'Intended production host and public hostile workloads remain unqualified',
      ],
      evidence: {
        revision: observedRevision,
        runId: '48461487940',
        workflow: '.github/workflows/vm-qualification.yml',
        job: 'isolated-node-execution',
        fixtures: ['backend/test/vm-node-e2e.mjs', 'backend/test/submission-vm-e2e.mjs', 'backend/test/api-identity-integration.test.js'],
      },
    },
  ]],
]);

// Grammar-backed parsing is not program execution and not semantic analysis.
const comprehensionProfiles = new Map([
  ['python', [
    {
      id: 'cpython-peg-ast-3.12.8',
      qualification: 'FIXTURE_QUALIFIED',
      kind: 'GRAMMAR_BACKED_PARSE',
      platform: 'linux-x64',
      toolchains: ['CPython 3.12.8', 'CPython PEG grammar 3.12.8', 'QEMU'],
      prerequisites: [
        'operator-approved immutable guest',
        'pinned grammar, analyzer and runtime digests',
        'unprivileged guest uid 1000',
      ],
      limitations: [
        'Submitted source is parsed as data and is not executed',
        'Symbols, imports and ranges are syntactic observations, not semantic understanding',
        'Type, control-flow, data-flow and concurrency analysis are not implemented',
        'Fixture qualification is the recorded CI guest, not a customer repository or production host',
      ],
      evidence: {
        revision: pythonParserRevision,
        runId: '48524887727',
        workflow: '.github/workflows/vm-qualification.yml',
        job: 'isolated-python-ast-execution',
        fixtures: [
          'backend/test/python-ast-vm-e2e.mjs',
          'backend/test/python_ast_worker_test.py',
          'backend/grammars/python/3.12.8/python.gram',
        ],
      },
    },
  ]],
]);

function publishedProfiles(profiles) {
  for (const profile of profiles) {
    if (profile.qualification !== 'FIXTURE_QUALIFIED') {
      throw new Error('Unsupported capability cannot be reported as tested');
    }
  }
  return structuredClone(profiles);
}

export function catalogLanguageCapabilities() {
  return {
    schemaVersion: 1,
    scope: 'DECLARED_IDENTIFICATION_CATALOG',
    identification: 'DETERMINISTIC_EXTENSION_SHEBANG_AND_BINARY_MAGIC',
    parsing: 'PARTIAL',
    parsingScope: 'PYTHON_CPYTHON_3_12_8_GRAMMAR_FIXTURE_ONLY',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    productionReady: false,
    coverageSchemaVersion: 1,
    unlistedLanguage: {
      qualification: 'UNSUPPORTED',
      runStatus: 'NOT_EXECUTED',
    },
    languages: listLanguageCatalog().map(language => {
      const execution = publishedProfiles(executionProfiles.get(language.id) ?? []);
      const comprehension = publishedProfiles(comprehensionProfiles.get(language.id) ?? []);
      return {
        ...language,
        coverage: {
          qualification: execution.length || comprehension.length ? 'PARTIAL' : 'UNSUPPORTED',
          runStatus: 'NOT_EXECUTED',
          executionProfiles: execution,
          comprehensionProfiles: comprehension,
        },
      };
    }),
  };
}
