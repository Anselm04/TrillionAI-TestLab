import { IMPLEMENTED_CHECKS } from './capability-registry.js';
import { listLanguageCatalog } from './language-intelligence.js';

const nodeCheck = IMPLEMENTED_CHECKS.find(check => check.id === 'node.builtin-test');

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
      prerequisites: ['operator-approved immutable revision', 'SHA-256-pinned kernel and initramfs'],
      limitations: [
        'Runs the registered Node.js test command in a bounded guest',
        'Qualification applies to the recorded CI environment and fixtures',
        'Intended production host and public hostile workloads remain unqualified',
      ],
      evidence: {
        workflow: '.github/workflows/vm-qualification.yml',
        job: 'isolated-node-execution',
        fixtures: ['backend/test/vm-node-e2e.mjs', 'backend/test/submission-vm-e2e.mjs', 'backend/test/api-identity-integration.test.js'],
      },
    },
  ]],
]);

export function catalogLanguageCapabilities() {
  return {
    schemaVersion: 1,
    scope: 'DECLARED_IDENTIFICATION_CATALOG',
    identification: 'DETERMINISTIC_EXTENSION_SHEBANG_AND_BINARY_MAGIC',
    parsing: 'NOT_IMPLEMENTED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    productionReady: false,
    coverageSchemaVersion: 1,
    unlistedLanguage: {
      qualification: 'UNSUPPORTED',
      runStatus: 'NOT_EXECUTED',
    },
    languages: listLanguageCatalog().map(language => {
      const profiles = executionProfiles.get(language.id) ?? [];
      return {
        ...language,
        coverage: {
          qualification: profiles.length ? 'PARTIAL' : 'UNSUPPORTED',
          runStatus: 'NOT_EXECUTED',
          executionProfiles: structuredClone(profiles),
        },
      };
    }),
  };
}
