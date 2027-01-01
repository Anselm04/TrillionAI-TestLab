import { IMPLEMENTED_CHECKS } from './capability-registry.js';
import { listLanguageCatalog } from './language-intelligence.js';
import { systemsLanguageCatalogProfiles } from './systems-language-frontends.js';
import { scriptingLanguageCatalogProfiles } from './scripting-language-frontends.js';
import { configurationLanguageCatalogProfiles } from './configuration-frontends.js';
import { webLanguageCatalogProfiles } from './web-static-dependencies.js';
import { wasmLanguageCatalogProfile } from './wasm-module-validation.js';
import { protobufLanguageCatalogProfile } from './protobuf-schema-analysis.js';
import { queryLanguageCatalogProfiles } from './query-language-frontends.js';
import { dartLanguageCatalogProfiles } from './dart-bounded-syntax.js';
import { zigLanguageCatalogProfiles } from './zig-bounded-syntax.js';
import { adaLanguageCatalogProfiles } from './ada-bounded-syntax.js';
import { assemblyLanguageCatalogProfiles } from './assembly-bounded-syntax.js';
import { kotlinLanguageCatalogProfiles } from './kotlin-bounded-syntax.js';
import { csharpLanguageCatalogProfiles } from './csharp-bounded-syntax.js';
import { grammarSyntaxCatalogProfiles } from './grammar-syntax.js';
import { grammarBoundedFlowProfiles, grammarBoundedLanguageIds, grammarBoundedSyntaxProfile } from './grammar-bounded-subset.js';
import { staticStructureCatalog } from './static-structure-flow.js';
import { scalaFlowCatalogProfiles, scalaLanguageCatalogProfile, scalaSubmittedCatalogProfile } from './scala-bounded-syntax.js';

const nodeCheck = IMPLEMENTED_CHECKS.find(check => check.id === 'node.builtin-test');
const observedRevision = '2d7ee8f39f59feb975c1465fdbe2ee6345ae3873';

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

const typescriptRevision = '9940cd962e9e7f2e4d6e2cea19179f79fe9d9ef0';
const javascriptSyntaxRevision = 'a32f80038a541f2d4bbf58f75539922f3be060c3';
const javascriptGrammarRevision = '73e28959617c3fbb7fdc92f81a20356d8145c2a5';
const typescriptSyntaxRevision = '38dd39f17933abf738cb8f414da27295c4a6ee29';
const typescriptTypecheckRevision = '3c134b88f7b73c27935a7bdf60536e30736eebd9';
const typescriptBindingRevision = 'da005f0e28d484b8e8f54080cd61195dc5785f90';
const typescriptControlFlowRevision = '30b39c59d1510bd77930596ca1dea1c6d52987d4';
const typescriptFinallyRevision = '53012e8c906e459978c3d489184669bde4041afe';
const typescriptReachabilityRevision = '68aa4a7943ed4fe1a313bb434ec955dd8f624271';
const typescriptDataFlowRevision = '53012e8c906e459978c3d489184669bde4041afe';
const typescriptDependencyRevision = '9cb50ac5521f26115515baa2facdb1db2e34dde9';
const typescriptReexportRevision = '75d41f5cbcafac24db7930d799513cbea644dd53';
const typescriptLiteralRevision = 'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23';
const typescriptSubmittedAnalysisRevision = '18a2d4c35747a3b36687ed8bcb086dd78d6bcbe1';
const typescriptArgumentRevision = 'e96030e2732695ce8324de353c42e51aa5eb9102';
const typescriptReturnRevision = '46378c940f24210bf3042a252524b67ac32c0014';
const typescriptNumericLiteralRevision = '61eaa9a5d1e8208b49782ddda6bacf4e13a0fe81';
const typescriptFieldRevision = '46eb966df7ca5fdc14ed8db45523db0b0475e481';
const pythonRevision = 'bbb2688f0fc462fadd0eea339bdd3d3fa62e4301';
const goSyntaxRevision = '821c33cdc6f53b6dbe664437da9dc102ed90bbdf';

const bindingProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Value bindings inside one TypeScript file only',
      'Import specifiers are not resolved',
      'Not control-flow, data-flow, or whole-program semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-intra-file-bindings',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        evidence: {
          revision: typescriptBindingRevision,
          runId: '48548907331',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-bindings.test.js'],
        },
      },
    ],
  }],
]);

const controlFlowProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Structural branch summary and syntactic successor edges as of revision 30b39c59d1510bd77930596ca1dea1c6d52987d4',
      'That successor evidence does not include syntactic finally propagation',
      'Syntactic finally propagation is a separate profile and does not duplicate or execute finally bodies',
      'Not reachability, data flow, or semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-structural-control-flow',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        evidence: {
          revision: typescriptControlFlowRevision,
          runId: '48552900780',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-control-flow.test.js'],
        },
      },
      {
        id: 'typescript-6.0.3-syntactic-successors',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Recorded before syntactic finally propagation',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptControlFlowRevision,
          runId: '48552900780',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-control-successors.test.js'],
        },
      },
      {
        id: 'typescript-6.0.3-syntactic-finally',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Enclosing finally blocks are recorded in order and are not cloned',
          'Not reachability, data flow, semantic analysis, or a QEMU guest run',
        ],
        evidence: {
          revision: typescriptFinallyRevision,
          runId: '48653118111',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-control-successors.test.js'],
        },
      },
    ],
  }],
]);

const reachabilityProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Walks syntactic successor edges from each region entry',
      'Constant conditions, infinite loops and declaration hoisting are not decided',
      'A finally normal continuation is used only for a non-abrupt entry',
      'Not data flow and not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-syntactic-reachability',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Recorded before the data-flow export was added',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptReachabilityRevision,
          runId: '48652330444',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-syntactic-reachability.test.js'],
        },
      },
    ],
  }],
]);

const dataFlowProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'May-reaching definitions along syntactic successors in one file',
      'Aliases, fields, calls, captures, compound assignments and intra-statement order are not modeled',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-syntactic-reaching-definitions',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Same backend run as the finally fixture, different test file',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptDataFlowRevision,
          runId: '48653118111',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-syntactic-dataflow.test.js'],
        },
      },
    ],
  }],
]);

const dependencyProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Relative specifiers only, inside the caller-supplied files',
      'The host filesystem is not read',
      'Run 48658398687 did not follow re-exports',
      'Bounded re-exports, aliases, namespace fields and caller-bound bare specifiers are fixture-qualified only for run 48663071043',
      'Bare specifiers stay unresolved unless the caller binds them to a submitted path',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-relative-dependencies',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Not a QEMU guest run',
          'Recorded before re-exports were followed',
        ],
        evidence: {
          revision: typescriptDependencyRevision,
          runId: '48658398687',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-dependencies.test.js'],
        },
      },
      {
        id: 'typescript-6.0.3-submitted-reexports',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Named re-exports and export-star inside the submitted set, at most eight hops',
          'Import aliases, syntactic namespace fields and caller-bound bare specifiers',
          'The host filesystem is not read',
          'Not catalog semantic analysis and not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptReexportRevision,
          runId: '48663071043',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-dependencies.test.js'],
        },
      },
    ],
  }],
]);

const literalConditionProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Boolean literals and logical not on those literals only',
      'Identifiers, calls, numbers and strings stay undecided',
      'Does not change syntactic reachability, which stays NOT_DECIDED',
      'Break, return and throw are not decided',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-literal-boolean-conditions',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Same backend run as the submitted-set type check, different test file',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptLiteralRevision,
          runId: '48664957541',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-literal-conditions.test.js'],
        },
      },
    ],
  }],
]);

const numericLiteralConditionProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Finite numeric literals and bigint literals only, including a leading sign',
      'Logical not folds only when its operand is one of those literals',
      'Boolean literals, identifiers, calls and strings stay undecided',
      'Does not change the pinned boolean-condition walk',
      'Does not change syntactic reachability, which stays NOT_DECIDED',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-numeric-literal-conditions',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Not a QEMU guest run and not catalog semantic analysis',
          'Syntactic reachability stays NOT_DECIDED',
        ],
        evidence: {
          revision: typescriptNumericLiteralRevision,
          runId: '48677058038',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-numeric-literal-conditions.test.js'],
        },
      },
    ],
  }],
]);

const submittedTypeCheckProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'In-memory host for the caller-supplied files only',
      'noLib; global library types are omitted',
      'Bare specifiers stay unresolved unless the caller binds them to a submitted path',
      'The host filesystem is not read and source is not executed',
      'Not catalog semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-set-no-lib',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Same backend run as the literal-condition fixture, different test file',
          'Not a QEMU guest run and not catalog semantic analysis',
        ],
        evidence: {
          revision: typescriptLiteralRevision,
          runId: '48664957541',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-typecheck.test.js'],
        },
      },
    ],
  }],
  ['go', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Submitted module files only',
      'Imports outside the submitted module stay unresolved',
      'Build selection stays NOT_EVALUATED',
      'Source is not executed',
      'Not catalog semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Backend job only; not a QEMU guest run',
    ],
    profiles: [
      {
        id: 'go-1.27.5-submitted-types',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Go 1.27.5'],
        limitations: [
          'Positive and negative cross-package fixtures only',
          'Not a QEMU guest run and not catalog semantic analysis',
        ],
        evidence: {
          revision: goSyntaxRevision,
          runId: '50224154888',
          workflow: '.github/workflows/ci.yml',
          job: 'go-syntax-parser',
          fixtures: [
            'backend/tools/go-syntax/submitted_types_test.go',
            'backend/test/go-parser-imports-e2e.mjs',
          ],
        },
      },
    ],
  }],
]);

const literalIntegrationProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'Applies literal boolean decisions to a copy of the syntactic edges',
      'Pinned syntactic reachability stays NOT_DECIDED and is not mutated',
      'Identifiers, calls, breaks and throws stay undecided',
      'Backend job only; not a QEMU guest run',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-literal-boolean-integration',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Does not change the pinned NOT_DECIDED reachability result',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptSubmittedAnalysisRevision,
          runId: '48670810384',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-literal-integration.test.js'],
        },
      },
    ],
  }],
]);

const submittedSymbolProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Joins intra-file reads with import bindings in the submitted set',
      'Direct identifier aliases of imports are followed up to eight copies',
      'Object fields, calls and the host filesystem are not modeled',
      'Backend job only; not a QEMU guest run',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-symbols',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Import bindings and direct aliases only',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptSubmittedAnalysisRevision,
          runId: '48670810384',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-symbols.test.js'],
        },
      },
    ],
  }],
]);

const submittedCallProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Direct identifier calls only, inside the submitted set',
      'Expansion stops at eight hops or a cycle',
      'Methods, callbacks and nested functions are not targets',
      'Source is not executed',
      'Backend job only; not a QEMU guest run',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-direct-calls',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Direct identifier calls only',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: typescriptSubmittedAnalysisRevision,
          runId: '48670810384',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-calls.test.js'],
        },
      },
    ],
  }],
]);

const submittedProgramProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Composes submitted dependencies, symbols, direct calls, literal edges and noLib type checking',
      'The host filesystem is not read and lib types are omitted',
      'Backend job only; not a QEMU guest run',
      'Not catalog semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-program-composition',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Composition of the submitted-set analyses, not a proof',
          'Not a QEMU guest run and not catalog semantic analysis',
        ],
        evidence: {
          revision: typescriptSubmittedAnalysisRevision,
          runId: '48670810384',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-program.test.js'],
        },
      },
    ],
  }],
]);

const submittedArgumentProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Identifier arguments of a resolved direct call bind to callee parameters',
      'Literals, expressions and arity mismatches are not modeled',
      'Backend job only; not a QEMU guest run',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-argument-binding',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Not a QEMU guest run and not catalog semantic analysis',
        ],
        evidence: {
          revision: typescriptArgumentRevision,
          runId: '48672555612',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-arguments.test.js'],
        },
      },
    ],
  }],
]);

const submittedReturnProfiles = new Map([
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'A resolved direct call can record a parameter return or identical literal returns',
      'Local identifiers, calls in return position, and differing returns are not modeled',
      'Reachability stays NOT_DECIDED',
      'Backend job only; not a QEMU guest run',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'JSX and .tsx are unsupported',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-submitted-return-classification',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Not a QEMU guest run and not catalog semantic analysis',
          'Reachability stays NOT_DECIDED',
        ],
        evidence: {
          revision: typescriptReturnRevision,
          runId: '48674906952',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: ['backend/test/typescript-submitted-returns.test.js'],
        },
      },
    ],
  }],
]);

const unsupportedParsing = {
  qualification: 'UNSUPPORTED',
  runStatus: 'NOT_EXECUTED',
  capabilities: [],
  profiles: [],
};

const parsingProfiles = new Map([
  ['javascript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    capabilities: ['DECLARATIONS', 'IMPORTS', 'DECLARATION_RANGES'],
    limitations: [
      'Bounded declaration scan, not an ECMAScript grammar',
      'The bounded scan rejects destructuring, TypeScript and JSX',
      'TypeScript 6.0.3 ScriptKind.JS parsing is not the ECMA-262 specification text',
      'JSX remains unsupported',
      'Syntactic extraction is not name resolution or semantic analysis',
      'Submitted source is parsed as data and is not executed',
      'Recorded evidence is the runner unit test, not a QEMU guest run',
    ],
    profiles: [
      {
        id: 'javascript-bounded-declaration-scan',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22'],
        evidence: {
          revision: javascriptSyntaxRevision,
          runId: '48533085600',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: [
            'backend/test/javascript-syntax.test.js',
            'backend/test/javascript-syntax-adapter.test.js',
          ],
        },
      },
      {
        id: 'typescript-6.0.3-javascript-syntax',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'Not the official ECMA-262 grammar',
          'JSX is unsupported',
          'Not a QEMU guest run',
        ],
        evidence: {
          revision: javascriptGrammarRevision,
          runId: '48540748491',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: [
            'backend/test/javascript-grammar.test.js',
          ],
        },
      },
    ],
  }],
  ['typescript', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    capabilities: ['DECLARATIONS', 'IMPORTS', 'TYPE_SYNTAX', 'DECLARATION_RANGES'],
    limitations: [
      'TypeScript 6.0.3 createSourceFile does not type-check',
      'Syntactic extraction is not name resolution, type checking or semantic analysis',
      'The single-file check uses noLib and noResolve, omits global library diagnostics, and is not semantic analysis',
      'JSX and .tsx are unsupported',
      'Submitted source is parsed as data and is not executed',
      'Recorded evidence is the runner unit test, not a QEMU guest run',
      'Implementation digest 569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39',
    ],
    profiles: [
      {
        id: 'typescript-6.0.3-parse-only',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        evidence: {
          revision: typescriptSyntaxRevision,
          runId: '48536226365',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: [
            'backend/test/typescript-syntax.test.js',
            'backend/test/typescript-syntax-adapter.test.js',
          ],
        },
      },
      {
        id: 'typescript-6.0.3-parse-only-main',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        evidence: {
          revision: typescriptRevision,
          runId: '48536905488',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: [
            'backend/test/typescript-syntax.test.js',
            'backend/test/typescript-syntax-adapter.test.js',
          ],
        },
      },
      {
        id: 'typescript-6.0.3-single-file-no-lib',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Node.js 22', 'typescript@6.0.3'],
        limitations: [
          'noLib and noResolve',
          'Global library diagnostic 2318 is omitted rather than checked',
          'Not semantic analysis and not a QEMU guest run',
          'JSX and .tsx are unsupported',
        ],
        evidence: {
          revision: typescriptTypecheckRevision,
          runId: '48541765034',
          workflow: '.github/workflows/ci.yml',
          job: 'backend-tests',
          fixtures: [
            'backend/test/typescript-typecheck.test.js',
          ],
        },
      },
    ],
  }],
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    capabilities: ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS'],
    limitations: [
      'CPython 3.12.8 PEG grammar only',
      'Syntactic extraction is not name resolution, type checking or semantic analysis',
      'Unresolved bindings and imports stay unresolved',
      'Submitted source is parsed as data and is not executed',
      'QEMU evidence is the recorded CI guest, not a production host',
      'Toolchain manifest signing and an independent production reviewer are not enrolled',
    ],
    profiles: [
      {
        id: 'cpython-3.12.8-ast',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['CPython 3.12.8', 'vendored CPython PEG grammar'],
        evidence: {
          revision: pythonRevision,
          runId: '48524886699',
          workflow: '.github/workflows/ci.yml',
          job: 'python-ast-parser',
          fixtures: [
            'backend/test/python_ast_worker_test.py',
            'backend/test/python-ast-adapter.test.js',
          ],
        },
      },
      {
        id: 'cpython-3.12.8-qemu',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'linux-x64',
        toolchains: ['QEMU', 'CPython 3.12.8 guest', 'genisoimage'],
        prerequisites: ['unprivileged Linux x64 host', 'SHA-256-pinned kernel, initrd and base image'],
        limitations: [
          'No virtual network device',
          'Parser process is the guest UID 1000',
          'Root on the host is refused',
        ],
        evidence: {
          revision: pythonRevision,
          runId: '48524887727',
          workflow: '.github/workflows/vm-qualification.yml',
          job: 'isolated-python-ast-execution',
          fixtures: [
            'backend/test/python-ast-vm-e2e.mjs',
            'backend/test/vm-python-ast-runner.test.js',
          ],
        },
      },
    ],
  }],
  ['go', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    capabilities: ['DECLARATIONS', 'IMPORTS', 'DECLARATION_RANGES'],
    limitations: [
      'Go 1.27.5 standard-library parser, single-file syntax only',
      'Submitted source is parsed as data and is not executed',
      'This profile is not name resolution, type checking or semantic analysis',
      'Submitted type checking is a separate profile',
      'Recorded evidence is the CI job, not a QEMU guest run',
    ],
    profiles: [
      {
        id: 'go-1.27.5-standard-parser',
        qualification: 'FIXTURE_QUALIFIED',
        platform: 'ubuntu-24.04',
        toolchains: ['Go 1.27.5'],
        limitations: [
          'Physical source positions only; line directives are not trusted',
          'Not a QEMU guest run and not catalog semantic analysis',
        ],
        evidence: {
          revision: goSyntaxRevision,
          runId: '50224154888',
          workflow: '.github/workflows/ci.yml',
          job: 'go-syntax-parser',
          fixtures: [
            'backend/tools/go-syntax/main_test.go',
            'backend/test/go-parser-imports-e2e.mjs',
          ],
        },
      },
    ],
  }],
]);

const openInterproceduralProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'Bounded composition of the submitted-set call, field and numeric-edge analyses',
    'Not a proof',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-interprocedural', 'backend/test/typescript-submitted-interprocedural.test.js')],
]);

function partialCoverage(scope, limitations, id, fixture) {
  return {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope,
    limitations: limitations.filter(item => item !== 'Not fixture-qualified'),
    profiles: [{
      id,
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['Node.js 22', 'typescript@6.0.3'],
      limitations: ['Not a QEMU guest run and not catalog semantic analysis'],
      evidence: {
        revision: typescriptFieldRevision,
        runId: '48682088951',
        workflow: '.github/workflows/ci.yml',
        job: 'backend-tests',
        fixtures: [fixture],
      },
    }],
  };
}

const submittedObjectFieldProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'Top-level const object literals, one property level',
    'Function-local objects, computed properties and spreads are not modeled',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-object-fields', 'backend/test/typescript-submitted-object-fields.test.js')],
]);

const submittedNestedCallProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'Direct calls to a function declared inside another function',
    'Top-level calls stay with the pinned direct-call summary',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-nested-calls', 'backend/test/typescript-submitted-nested-calls.test.js')],
]);

const submittedMethodCallProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'object.method() only when the object is a stable const and the field is a function',
    'Parameter receivers are not followed',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-method-calls', 'backend/test/typescript-submitted-method-calls.test.js')],
]);

const submittedLocalReturnProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'A resolved direct call may return a const copy of a parameter or a literal',
    'let bindings are not modeled and reachability stays NOT_DECIDED',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-local-returns', 'backend/test/typescript-submitted-local-returns.test.js')],
]);

const submittedReturnCallProfiles = new Map([
  ['typescript', partialCoverage('SUBMITTED_SET', [
    'A direct call that returns another direct call is followed at most eight hops',
    'Locals and indirect calls are not followed',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-submitted-return-calls', 'backend/test/typescript-submitted-return-calls.test.js')],
]);

const numericLiteralIntegrationProfiles = new Map([
  ['typescript', partialCoverage('SINGLE_FILE', [
    'Numeric literal decisions are applied to a copy of the syntactic edges',
    'Boolean literals stay undecided and pinned reachability stays NOT_DECIDED',
    'Not fixture-qualified',
    'Not semantic analysis',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
    'Backend implementation only; not a QEMU guest run',
    'JSX and .tsx are unsupported',
  ], 'typescript-6.0.3-numeric-literal-integration', 'backend/test/typescript-numeric-literal-integration.test.js')],
]);

const pythonBoundedFlowProfiles = new Map([
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'CPython 3.12.8 ast.parse observations; source is not executed',
      'Dynamic attributes, indirect calls and mutable stores stay unresolved unless one unconditional binding precedes the use',
      'Recursion is detected and is not unfolded',
      'Imports, exceptions and concurrency are not followed',
      'Not a proof and not whole-system assurance',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest and not the pinned parser run 48524886699',
    ],
    profiles: [{
      id: 'cpython-3.12.8-bounded-flow',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['CPython 3.12.8'],
      limitations: [
        'Not a QEMU guest run and not catalog semantic analysis',
        'Not the pinned parser run 48524886699',
      ],
      evidence: {
        revision: 'f161acdbda2106837c5be87aab848819711fc6b6',
        runId: '48713122832',
        workflow: '.github/workflows/ci.yml',
        job: 'python-bounded-flow',
        fixtures: [
          'backend/test/python_bounded_flow_test.py',
        ],
      },
    }],
  }],
]);

const pythonExceptionFlowProfiles = new Map([
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'CPython 3.12.8 syntactic try, except, else, finally and raise names',
      'A shared name is not a decision that the handler runs',
      'Reachability stays NOT_DECIDED',
      'Not a proof and not whole-system assurance',
      'Not semantic analysis',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest and not the bounded-flow run 48713122832',
      'A later guest sample does not promote this fixture into a catch decision or catalog semantic analysis',
    ],
    profiles: [{
      id: 'cpython-3.12.8-exception-syntax',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['CPython 3.12.8'],
      limitations: ['Not a catch decision, not a QEMU guest, and not catalog semantic analysis'],
      evidence: {
        revision: 'f47819cbe9eca1bc7820cb8b920b4c6764c0ce12',
        runId: '48714954909',
        workflow: '.github/workflows/ci.yml',
        job: 'python-exception-flow',
        fixtures: [
          'backend/test/python_exception_flow_test.py',
        ],
      },
    }],
  }],
]);

const pythonLexicalScopeProfiles = new Map([
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'CPython 3.12.8 symtable classification of one submitted file',
      'Compiler flags can overlap and are not read-to-definition edges',
      'Free, global and nonlocal names are not bound to another file',
      'Source is not executed',
      'Not semantic analysis and not LANG-06 closure',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest and not the parser run 48524886699',
      'A later guest sample does not promote this fixture into cross-file binding or catalog semantic analysis',
      'Run 48946041420 checked out c348419ccfd91930f580daa5f272af3bde2a9254, which does not change this worker',
    ],
    profiles: [{
      id: 'cpython-3.12.8-lexical-scopes',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['CPython 3.12.8'],
      limitations: ['Symbol-table classification only; not a QEMU guest and not catalog semantic analysis'],
      evidence: {
        revision: '16231095bbaeb63344ff1f58f07332a0bbb63b75',
        runId: '48946041420',
        workflow: '.github/workflows/ci.yml',
        job: 'python-ast-parser',
        fixtures: [
          'backend/test/python_lexical_scopes_test.py',
        ],
      },
    }],
  }],
]);

const pythonSubmittedImportProfiles = new Map([
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SUBMITTED_SET',
    limitations: [
      'Regular packages under a caller-supplied root only',
      'Ambiguous, namespace, incomplete and absent modules stay unresolved',
      'Imported members and runtime import hooks stay NOT_EVALUATED',
      'The host filesystem and installed environment are not read',
      'Not semantic analysis and not LANG-08 closure',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest and not the parser run 48524886699',
      'Run 48946041420 checked out c348419ccfd91930f580daa5f272af3bde2a9254, which does not change this resolver',
    ],
    profiles: [{
      id: 'cpython-3.12.8-submitted-module-paths',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['Node.js 22'],
      limitations: ['Module paths only; not a QEMU guest and not catalog semantic analysis'],
      evidence: {
        revision: 'b19c4ef7f878a17044b88f6bd10f3e1edb506c79',
        runId: '48946041420',
        workflow: '.github/workflows/ci.yml',
        job: 'backend-tests',
        fixtures: [
          'backend/test/python-submitted-imports.test.js',
        ],
      },
    }],
  }],
]);

const pythonSameScopeLoadProfiles = new Map([
  ['python', {
    qualification: 'FIXTURE_QUALIFIED',
    runStatus: 'NOT_EXECUTED',
    scope: 'SINGLE_FILE',
    limitations: [
      'CPython 3.12.8 Name loads only',
      'An unassigned parameter is bound to its function',
      'A local assignment leaves the reaching definition NOT_DECIDED',
      'Free, global and nonlocal names stay unresolved',
      'Lambdas and comprehensions make the file UNMODELED_SCOPE',
      'Source is not executed',
      'Not semantic analysis and not LANG-06 closure',
      'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
      'Not a QEMU guest and not the symbol-table run 48946041420',
      'A later guest sample does not promote this fixture into reaching-definition analysis',
    ],
    profiles: [{
      id: 'cpython-3.12.8-same-scope-loads',
      qualification: 'FIXTURE_QUALIFIED',
      platform: 'ubuntu-24.04',
      toolchains: ['CPython 3.12.8'],
      limitations: ['Parameter binding only; reaching definitions stay NOT_DECIDED; not a QEMU guest'],
      evidence: {
        revision: 'c11c5be92644c6c028676dc7fa6e9e1a73ecddb3',
        runId: '48948986593',
        workflow: '.github/workflows/ci.yml',
        job: 'python-same-scope-loads',
        fixtures: [
          'backend/test/python_same_scope_loads_test.py',
        ],
      },
    }],
  }],
]);

const allowedQualification = new Set(['UNSUPPORTED', 'PARTIAL', 'FIXTURE_QUALIFIED']);

const systemsProfiles = systemsLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(systemsProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
  bindingProfiles.set(language, profile.bindings);
}

const scriptingProfiles = scriptingLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(scriptingProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
  bindingProfiles.set(language, profile.bindings);
}

const queryProfiles = queryLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(queryProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const dartProfiles = dartLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(dartProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const zigProfiles = zigLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(zigProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const adaProfiles = adaLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(adaProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const assemblyProfiles = assemblyLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(assemblyProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const kotlinProfiles = kotlinLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(kotlinProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const csharpProfiles = csharpLanguageCatalogProfiles();
for (const [language, profile] of Object.entries(csharpProfiles)) {
  parsingProfiles.set(language, profile.parsing);
  controlFlowProfiles.set(language, profile.controlFlow);
  dataFlowProfiles.set(language, profile.dataFlow);
  dependencyProfiles.set(language, profile.dependencies);
}

const staticProfiles = {...configurationLanguageCatalogProfiles(), ...webLanguageCatalogProfiles()};
for (const [language, parsing] of Object.entries(staticProfiles)) {
  parsingProfiles.set(language, parsing);
}
parsingProfiles.set('webassembly', wasmLanguageCatalogProfile);
parsingProfiles.set('protobuf', protobufLanguageCatalogProfile);
parsingProfiles.set('scala', scalaLanguageCatalogProfile());
const scalaFlow = scalaFlowCatalogProfiles();
controlFlowProfiles.set('scala', scalaFlow.controlFlow);
dataFlowProfiles.set('scala', scalaFlow.dataFlow);
dependencyProfiles.set('scala', scalaFlow.dependencies);
for (const [language, profile] of Object.entries(grammarSyntaxCatalogProfiles())) parsingProfiles.set(language, profile);
for (const language of grammarBoundedLanguageIds) {
  parsingProfiles.get(language).profiles.push(grammarBoundedSyntaxProfile(language));
  const bounded = grammarBoundedFlowProfiles(language);
  if (!controlFlowProfiles.has(language)) controlFlowProfiles.set(language, bounded.controlFlow);
  if (!dataFlowProfiles.has(language)) dataFlowProfiles.set(language, bounded.dataFlow);
  if (!dependencyProfiles.has(language)) dependencyProfiles.set(language, bounded.dependencies);
}
for (const [language, groups] of Object.entries(staticStructureCatalog())) {
  if (!controlFlowProfiles.has(language)) controlFlowProfiles.set(language, groups.controlFlow);
  if (groups.dataFlow && !dataFlowProfiles.has(language)) dataFlowProfiles.set(language, groups.dataFlow);
  if (groups.dependencies && !dependencyProfiles.has(language)) dependencyProfiles.set(language, groups.dependencies);
}
dependencyProfiles.set('webassembly', {
  qualification: 'PARTIAL', scope: 'SUBMITTED_SET', runStatus: 'NOT_EXECUTED',
  limitations: [
    'Submitted module names and import kinds only',
    'Signatures, instantiation and execution are not checked',
    'Catalog semanticAnalysis stays NOT_IMPLEMENTED',
  ],
  profiles: [{
    id: 'webassembly-submitted-interfaces', qualification: 'PARTIAL', platform: 'engineering',
    toolchains: ['wabt@1.0.39', 'Node.js V8 WebAssembly'],
    limitations: ['A missing provider stays external and is not loaded.'],
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: ['backend/test/wasm-module-validation.test.js']},
  }],
});
const vyperLimits = [
  'Requires a verified Vyper AST bundle for a function-only module',
  'Statement successors for assignments, pass, if, return and raise only',
  'No expression flow, loop handling, execution or reachability decision',
];
controlFlowProfiles.set('vyper', {
  qualification: 'PARTIAL', scope: 'SINGLE_FILE', runStatus: 'NOT_EXECUTED', limitations: vyperLimits,
  profiles: [{
    id: 'vyper-reviewed-statement-flow', platform: 'linux-x64', qualification: 'PARTIAL',
    toolchains: ['Vyper 0.4.3 unannotated AST'], limitations: vyperLimits,
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: [
      'backend/test/reviewed-vyper-flow.test.js', 'backend/test/grammar-syntax-qualification.mjs',
    ]},
  }],
});
submittedTypeCheckProfiles.set('scala', scalaSubmittedCatalogProfile('scala-bounded-submitted-types'));
submittedSymbolProfiles.set('scala', scalaSubmittedCatalogProfile('scala-bounded-submitted-bindings'));
submittedCallProfiles.set('scala', scalaSubmittedCatalogProfile('scala-bounded-submitted-calls'));

function assertClosed(value, label) {
  if (value?.runStatus !== undefined && value.runStatus !== 'NOT_EXECUTED') {
    throw Error(`${label} cannot be reported as executed`);
  }
  if (value?.qualification !== undefined && !allowedQualification.has(value.qualification)) {
    throw Error(`${label} has an unsupported qualification`);
  }
  if (value?.productionReady === true) throw Error(`${label} cannot be reported production ready`);
}

export function catalogLanguageCapabilities() {
  const languages = listLanguageCatalog().map(language => {
    const profiles = executionProfiles.get(language.id) ?? [];
    const parsing = parsingProfiles.get(language.id) ?? unsupportedParsing;
    for (const profile of profiles) assertClosed(profile, profile.id);
    assertClosed(parsing, `${language.id} parsing`);
    for (const profile of parsing.profiles) assertClosed(profile, profile.id);
    const bindings = bindingProfiles.get(language.id);
    if (bindings) {
      assertClosed(bindings, `${language.id} bindings`);
      for (const profile of bindings.profiles) assertClosed(profile, profile.id);
    }
    const controlFlow = controlFlowProfiles.get(language.id);
    if (controlFlow) {
      assertClosed(controlFlow, `${language.id} control flow`);
      for (const profile of controlFlow.profiles) assertClosed(profile, profile.id);
    }
    const reachability = reachabilityProfiles.get(language.id);
    if (reachability) {
      assertClosed(reachability, `${language.id} reachability`);
      for (const profile of reachability.profiles) assertClosed(profile, profile.id);
    }
    const dataFlow = dataFlowProfiles.get(language.id);
    if (dataFlow) {
      assertClosed(dataFlow, `${language.id} data flow`);
      for (const profile of dataFlow.profiles) assertClosed(profile, profile.id);
    }
    const dependencies = dependencyProfiles.get(language.id);
    if (dependencies) {
      assertClosed(dependencies, `${language.id} dependencies`);
      for (const profile of dependencies.profiles) assertClosed(profile, profile.id);
    }
    const literals = literalConditionProfiles.get(language.id);
    if (literals) {
      assertClosed(literals, `${language.id} literal conditions`);
      for (const profile of literals.profiles) assertClosed(profile, profile.id);
    }
    const numericLiterals = numericLiteralConditionProfiles.get(language.id);
    if (numericLiterals) {
      assertClosed(numericLiterals, `${language.id} numeric literal conditions`);
      for (const profile of numericLiterals.profiles) assertClosed(profile, profile.id);
    }
    const submittedTypeCheck = submittedTypeCheckProfiles.get(language.id);
    if (submittedTypeCheck) {
      assertClosed(submittedTypeCheck, `${language.id} submitted type check`);
      for (const profile of submittedTypeCheck.profiles) assertClosed(profile, profile.id);
    }
    const literalIntegration = literalIntegrationProfiles.get(language.id);
    if (literalIntegration) {
      assertClosed(literalIntegration, `${language.id} literal integration`);
      for (const profile of literalIntegration.profiles) assertClosed(profile, profile.id);
    }
    const submittedSymbols = submittedSymbolProfiles.get(language.id);
    if (submittedSymbols) {
      assertClosed(submittedSymbols, `${language.id} submitted symbols`);
      for (const profile of submittedSymbols.profiles) assertClosed(profile, profile.id);
    }
    const submittedCalls = submittedCallProfiles.get(language.id);
    if (submittedCalls) {
      assertClosed(submittedCalls, `${language.id} submitted calls`);
      for (const profile of submittedCalls.profiles) assertClosed(profile, profile.id);
    }
    const submittedProgram = submittedProgramProfiles.get(language.id);
    if (submittedProgram) {
      assertClosed(submittedProgram, `${language.id} submitted program`);
      for (const profile of submittedProgram.profiles) assertClosed(profile, profile.id);
    }
    const submittedArguments = submittedArgumentProfiles.get(language.id);
    if (submittedArguments) {
      assertClosed(submittedArguments, `${language.id} submitted arguments`);
      for (const profile of submittedArguments.profiles) assertClosed(profile, profile.id);
    }
    const submittedReturns = submittedReturnProfiles.get(language.id);
    if (submittedReturns) {
      assertClosed(submittedReturns, `${language.id} submitted returns`);
      for (const profile of submittedReturns.profiles) assertClosed(profile, profile.id);
    }
    const submittedObjectFields = submittedObjectFieldProfiles.get(language.id);
    if (submittedObjectFields) {
      assertClosed(submittedObjectFields, `${language.id} submitted object fields`);
      for (const profile of submittedObjectFields.profiles) assertClosed(profile, profile.id);
    }
    const submittedNestedCalls = submittedNestedCallProfiles.get(language.id);
    if (submittedNestedCalls) {
      assertClosed(submittedNestedCalls, `${language.id} submitted nested calls`);
      for (const profile of submittedNestedCalls.profiles) assertClosed(profile, profile.id);
    }
    const submittedMethodCalls = submittedMethodCallProfiles.get(language.id);
    if (submittedMethodCalls) {
      assertClosed(submittedMethodCalls, `${language.id} submitted method calls`);
      for (const profile of submittedMethodCalls.profiles) assertClosed(profile, profile.id);
    }
    const submittedLocalReturns = submittedLocalReturnProfiles.get(language.id);
    if (submittedLocalReturns) {
      assertClosed(submittedLocalReturns, `${language.id} submitted local returns`);
      for (const profile of submittedLocalReturns.profiles) assertClosed(profile, profile.id);
    }
    const submittedReturnCalls = submittedReturnCallProfiles.get(language.id);
    if (submittedReturnCalls) {
      assertClosed(submittedReturnCalls, `${language.id} submitted return calls`);
      for (const profile of submittedReturnCalls.profiles) assertClosed(profile, profile.id);
    }
    const numericLiteralIntegration = numericLiteralIntegrationProfiles.get(language.id);
    if (numericLiteralIntegration) {
      assertClosed(numericLiteralIntegration, `${language.id} numeric literal integration`);
      for (const profile of numericLiteralIntegration.profiles) assertClosed(profile, profile.id);
    }
    const submittedInterprocedural = openInterproceduralProfiles.get(language.id);
    if (submittedInterprocedural) {
      assertClosed(submittedInterprocedural, `${language.id} submitted interprocedural`);
      for (const profile of submittedInterprocedural.profiles) assertClosed(profile, profile.id);
    }
    const boundedFlow = pythonBoundedFlowProfiles.get(language.id);
    if (boundedFlow) {
      assertClosed(boundedFlow, `${language.id} bounded flow`);
      for (const profile of boundedFlow.profiles) assertClosed(profile, profile.id);
    }
    const exceptionFlow = pythonExceptionFlowProfiles.get(language.id);
    if (exceptionFlow) {
      assertClosed(exceptionFlow, `${language.id} exception flow`);
      for (const profile of exceptionFlow.profiles) assertClosed(profile, profile.id);
    }
    const lexicalScopes = pythonLexicalScopeProfiles.get(language.id);
    if (lexicalScopes) {
      assertClosed(lexicalScopes, `${language.id} lexical scopes`);
      for (const profile of lexicalScopes.profiles) assertClosed(profile, profile.id);
    }
    const submittedPythonImports = pythonSubmittedImportProfiles.get(language.id);
    if (submittedPythonImports) {
      assertClosed(submittedPythonImports, `${language.id} submitted imports`);
      for (const profile of submittedPythonImports.profiles) assertClosed(profile, profile.id);
    }
    const sameScopeLoads = pythonSameScopeLoadProfiles.get(language.id);
    if (sameScopeLoads) {
      assertClosed(sameScopeLoads, `${language.id} same-scope loads`);
      for (const profile of sameScopeLoads.profiles) assertClosed(profile, profile.id);
    }
    const qualified = profiles.length > 0 || parsing.qualification === 'FIXTURE_QUALIFIED' || parsing.qualification === 'PARTIAL';
    return {
      ...language,
      coverage: {
        qualification: qualified ? 'PARTIAL' : 'UNSUPPORTED',
        runStatus: 'NOT_EXECUTED',
        executionProfiles: structuredClone(profiles),
        parsing: structuredClone(parsing),
        ...(bindings ? {intraFileBindings: structuredClone(bindings)} : {}),
        ...(controlFlow ? {syntacticControlFlow: structuredClone(controlFlow)} : {}),
        ...(reachability ? {syntacticReachability: structuredClone(reachability)} : {}),
        ...(dataFlow ? {syntacticDataFlow: structuredClone(dataFlow)} : {}),
        ...(dependencies ? {submittedDependencies: structuredClone(dependencies)} : {}),
        ...(literals ? {literalConditions: structuredClone(literals)} : {}),
        ...(numericLiterals ? {numericLiteralConditions: structuredClone(numericLiterals)} : {}),
        ...(submittedTypeCheck ? {submittedTypeCheck: structuredClone(submittedTypeCheck)} : {}),
        ...(literalIntegration ? {literalIntegration: structuredClone(literalIntegration)} : {}),
        ...(submittedSymbols ? {submittedSymbols: structuredClone(submittedSymbols)} : {}),
        ...(submittedCalls ? {submittedCalls: structuredClone(submittedCalls)} : {}),
        ...(submittedProgram ? {submittedProgram: structuredClone(submittedProgram)} : {}),
        ...(submittedArguments ? {submittedArguments: structuredClone(submittedArguments)} : {}),
        ...(submittedReturns ? {submittedReturns: structuredClone(submittedReturns)} : {}),
        ...(submittedObjectFields ? {submittedObjectFields: structuredClone(submittedObjectFields)} : {}),
        ...(submittedNestedCalls ? {submittedNestedCalls: structuredClone(submittedNestedCalls)} : {}),
        ...(submittedMethodCalls ? {submittedMethodCalls: structuredClone(submittedMethodCalls)} : {}),
        ...(submittedLocalReturns ? {submittedLocalReturns: structuredClone(submittedLocalReturns)} : {}),
        ...(submittedReturnCalls ? {submittedReturnCalls: structuredClone(submittedReturnCalls)} : {}),
        ...(numericLiteralIntegration ? {numericLiteralIntegration: structuredClone(numericLiteralIntegration)} : {}),
        ...(submittedInterprocedural ? {submittedInterprocedural: structuredClone(submittedInterprocedural)} : {}),
        ...(boundedFlow ? {boundedFlow: structuredClone(boundedFlow)} : {}),
        ...(exceptionFlow ? {exceptionFlow: structuredClone(exceptionFlow)} : {}),
        ...(lexicalScopes ? {lexicalScopes: structuredClone(lexicalScopes)} : {}),
        ...(submittedPythonImports ? {submittedPythonImports: structuredClone(submittedPythonImports)} : {}),
        ...(sameScopeLoads ? {sameScopeLoads: structuredClone(sameScopeLoads)} : {}),
      },
    };
  });
  return {
    schemaVersion: 1,
    scope: 'DECLARED_IDENTIFICATION_CATALOG',
    identification: 'DETERMINISTIC_EXTENSION_SHEBANG_AND_BINARY_MAGIC',
    parsing: languages.some(language => language.coverage.parsing.qualification === 'FIXTURE_QUALIFIED')
      ? 'PARTIAL' : 'NOT_IMPLEMENTED',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    productionReady: false,
    coverageSchemaVersion: 2,
    unlistedLanguage: {
      qualification: 'UNSUPPORTED',
      runStatus: 'NOT_EXECUTED',
    },
    languages,
  };
}
