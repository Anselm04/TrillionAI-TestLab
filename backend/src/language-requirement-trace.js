import {integerModelLanguages} from './integer-model-language-registry.js';
import {nativeTranslationLanguages} from './fixed-native-translation-validation.js';
import {nativeNumericalLanguages} from './fixed-native-numerical-contract.js';
import {fixedDependencySimulationLanguages} from './fixed-dependency-simulation.js';
import {frameworkManifestLanguageIds} from './framework-manifest-inventory.js';
import {languageReferenceCorpusIds} from './language-reference-corpus.js';
import {fixedSemanticFixtureIds,fixedSemanticFixture,fixedNegativeSemanticFixtureIds,fixedNegativeSemanticFixture} from './fixed-semantic-fixtures.js';
import {configRuntimeLanguages,configTypeLanguages} from './registered-config-runtime.js';
import {specializedRuntimeLanguages,specializedTypeLanguages} from './registered-specialized-runtime.js';
import {managedRuntimeLanguages,managedRuntimeTypeLanguages} from './registered-managed-runtime.js';
import {additionalNativeLanguages,additionalNativeTypeLanguages} from './registered-additional-runtime.js';
import {catalogLanguageCapabilities} from './language-capabilities.js';
import {dispositionForUnassessed} from './language-closure.js';
import {structuredSyntaxLanguageIds} from './structured-syntax-evidence.js';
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
    evidence: [{profileId: 'python-runtime-fixture', implementation: 'backend/src/vm-python-ast-runner.js', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-16', {
    scope: 'One immutable operator-approved CPython runtime fixture.',
    evidence: [{profileId: 'python-runtime-fixture', implementation: 'backend/src/vm-python-ast-runner.js', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-39', {
    scope: 'Bounded VM fixture observation of stdout, stderr and exit status. Separate independent runtime replay remains open.',
    evidence: [{profileId: 'python-runtime-fixture', implementation: 'backend/src/vm-python-ast-runner.js', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['python:LANG-47', {
    scope: 'Operator-declared exact output expectation and incorrect-output negative control.',
    evidence: [{profileId: 'python-runtime-fixture', implementation: 'backend/src/vm-python-ast-runner.js', qualification: 'FIXTURE_QUALIFIED', evidence: pythonRuntime}],
  }],
  ['sql:LANG-05', {
    scope: 'Single-table declared SQL name binding. SQLite independently checked the registered positive and missing-name fixtures.',
    evidence: [{
      profileId: 'sql-declared-single-table', implementation: 'backend/src/query-schema-validation.js', qualification: 'FIXTURE_QUALIFIED',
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
      profileId: 'graphql-declared-sdl', implementation: 'backend/src/query-schema-validation.js', qualification: 'PARTIAL', evidence: {
        source: 'docs/ENGINEERING_COMPLETION_REGISTER.md', fixtures: ['backend/test/query-schema-validation.test.js'],
      },
    }],
  }],
]);

// Shared adapters are enrolled by their own profiles. Keep their evidence
// scoped to the specific observations and fixtures, including negative cases.
const profileSources = new Map(Object.entries({
  'node.builtin-test': 'src/core.js',
  'qemu-node': 'src/vm-node-runner.js',
  'javascript-bounded-declaration-scan': 'src/javascript-syntax.js',
  'typescript-6.0.3-javascript-syntax': 'src/javascript-grammar.js',
  'typescript-6.0.3-parse-only': 'src/typescript-syntax.js',
  'typescript-6.0.3-parse-only-main': 'src/typescript-syntax.js',
  'typescript-6.0.3-single-file-no-lib': 'src/typescript-syntax.js',
  'typescript-6.0.3-submitted-set-no-lib': 'src/typescript-submitted-typecheck.js',
  'typescript-6.0.3-intra-file-bindings': 'src/typescript-bindings.js',
  'typescript-6.0.3-submitted-symbols': 'src/typescript-submitted-symbols.js',
  'typescript-6.0.3-submitted-direct-calls': 'src/typescript-submitted-calls.js',
  'typescript-6.0.3-submitted-method-calls': 'src/typescript-submitted-method-calls.js',
  'typescript-6.0.3-structural-control-flow': 'src/typescript-control-flow.js',
  'typescript-6.0.3-syntactic-successors': 'src/typescript-control-successors.js',
  'typescript-6.0.3-syntactic-finally': 'src/typescript-control-successors.js',
  'typescript-6.0.3-syntactic-reachability': 'src/typescript-syntactic-reachability.js',
  'typescript-6.0.3-syntactic-reaching-definitions': 'src/typescript-syntactic-dataflow.js',
  'typescript-6.0.3-submitted-relative-dependencies': 'src/typescript-submitted-dependencies.js',
  'typescript-6.0.3-submitted-reexports': 'src/typescript-submitted-dependencies.js',
  'cpython-3.12.8-ast': 'tools/python-ast-worker.py',
  'cpython-3.12.8-qemu': 'src/vm-python-ast-runner.js',
  'cpython-3.12.8-lexical-scopes': 'tools/python-lexical-scopes.py',
  'cpython-3.12.8-same-scope-loads': 'tools/python-same-scope-loads.py',
  'cpython-3.12.8-bounded-flow': 'tools/python-bounded-flow.py',
  'cpython-3.12.8-exception-syntax': 'tools/python-exception-flow.py',
  'cpython-3.12.8-submitted-module-paths': 'src/python-submitted-imports.js',
  'go-1.27.5-standard-parser': 'tools/go-syntax/main.go',
  'go-1.27.5-submitted-types': 'tools/go-syntax/submitted_types.go',
  'vyper-reviewed-statement-flow': 'src/reviewed-native-grammar-evidence.js',
  'html-static-resource-declarations': 'src/web-static-dependencies.js',
  'css-static-resource-declarations': 'src/web-static-dependencies.js',
  'yaml-1.2-core': 'src/configuration-frontends.js',
  'dockerfile-static-stages': 'src/configuration-frontends.js',
  'webassembly-core-module-validation': 'src/wasm-module-validation.js',
  'protobuf-proto3-static-declarations': 'src/protobuf-schema-analysis.js',
  'scala-bounded-submitted-types': 'src/scala-bounded-syntax.js',
  'scala-bounded-submitted-bindings': 'src/scala-bounded-syntax.js',
  'scala-bounded-submitted-calls': 'src/scala-bounded-syntax.js',
  'html-structural-containment': 'src/static-structure-flow.js',
  'css-structural-containment': 'src/static-structure-flow.js',
  'yaml-structural-containment': 'src/static-structure-flow.js',
  'yaml-anchor-edges': 'src/static-structure-flow.js',
  'yaml-no-external-load': 'src/static-structure-flow.js',
  'dockerfile-instruction-successors': 'src/static-structure-flow.js',
  'dockerfile-stage-dependencies': 'src/static-structure-flow.js',
  'webassembly-submitted-interfaces': 'src/wasm-module-validation.js',
}));

function profileImplementation(language, profile) {
  if (profileSources.has(profile)) return 'backend/' + profileSources.get(profile);
  if (profile === 'grammar-syntax:' + language) return 'backend/src/grammar-syntax.js';
  const bounded = ['syntax', 'control-flow', 'syntactic-data-flow', 'dependencies', 'intra-file-bindings'];
  if (bounded.some(suffix => profile === language + '-bounded-subset-' + suffix)) {
    if (['assembly', 'zig', 'ada', 'dart', 'kotlin', 'csharp', 'scala'].includes(language)) {
      return 'backend/src/' + language + '-bounded-syntax.js';
    }
    if (['c', 'cpp', 'rust', 'java', 'shell'].includes(language)) return 'backend/src/systems-language-frontends.js';
    if (['php', 'ruby', 'lua'].includes(language)) return 'backend/src/scripting-language-frontends.js';
    if (['graphql', 'sql'].includes(language)) return 'backend/src/query-language-frontends.js';
    if (['julia', 'r', 'matlab', 'powershell', 'swift', 'objective-c', 'haskell', 'elixir', 'erlang', 'ocaml',
      'fsharp', 'clojure', 'terraform', 'solidity', 'vyper', 'fortran', 'cobol', 'verilog', 'vhdl', 'systemverilog'].includes(language)) {
      return 'backend/src/grammar-bounded-subset.js';
    }
  }
  throw Error('Missing implementation for language profile ' + profile);
}

// Preserve the earlier qualified guest observation; the newly implemented
// signed runtime replay qualified the bounded hosted fixture; intended hosts remain open.
for (const id of ['LANG-04','LANG-16','LANG-39','LANG-47']) {
  const row=explicitRows.get('python:'+id);
  if (!row) throw Error('Missing Python runtime evidence');
  if(id==='LANG-39')row.scope='Bounded VM fixture observation of stdout, stderr and exit status.';
  row.scope+=' Separate disposable guest observations bind exact output hashes, source, oracle and distinct role signatures. Intended separate-host/key custody and general runtime coverage remain open.';
  row.evidence.push({profileId:'python-reviewed-runtime-fixture',implementation:'backend/src/python-runtime-reviewed-profile.js',qualification:'FIXTURE_QUALIFIED',evidence:{revision:'fe5beadb3b5ab90fe8bf95bd5173efcb83707127',runId:'53249742614',workflow:'.github/workflows/vm-qualification.yml',job:'isolated-python-ast-execution',fixtures:['backend/test/python-runtime-reviewed-profile.test.js','backend/test/python-runtime-vm-e2e.mjs'],independentQualification:'NOT_QUALIFIED'}});
}

for (const id of ['LANG-04','LANG-16','LANG-39','LANG-47']) {
  const row=explicitRows.get('python:'+id);
  row.scope+=' An approved bounded multi-file project has a declared unittest module and expected count, staged read-only with an exact inventory; independent signed guest observations compare its actual test summary. General projects, dependencies, public admission and broader test adequacy remain open.';
  row.evidence.push({profileId:'python-reviewed-project-fixture',implementation:'backend/src/python-runtime-reviewed-profile.js',qualification:'FIXTURE_QUALIFIED',evidence:{revision:'b8dc35dcbb14bde21d91b6dc584cbd111b1dd543',runId:'53252706500',workflow:'.github/workflows/vm-qualification.yml',job:'isolated-python-ast-execution',fixtures:['backend/test/python-project-runtime.test.js','backend/test/python_guest_supervisor_test.py','backend/test/python-project-vm-e2e.mjs','backend/test/python-runtime-role-vm-e2e.mjs'],independentQualification:'NOT_QUALIFIED'}});
}

function traceShared(languages, profileId, implementation, fixtures, scopes) {
  for (const language of languages) {
    for (const [id, scope] of Object.entries(scopes)) {
      const key = language + ':' + id;
      if (!definitions.has(id) || explicitRows.has(key)) {
        throw Error('Invalid shared language evidence row ' + key);
      }
      explicitRows.set(key, {
        scope,
        evidence: [{profileId, implementation, qualification: 'PARTIAL',
          evidence: {fixtures, independentQualification: 'NOT_QUALIFIED'}}],
      });
    }
  }
}

traceShared(['protobuf'], 'submitted-proto3', 'backend/src/protobuf-schema-analysis.js',
  ['backend/test/protobuf-schema-analysis.test.js'], {
    'LANG-05': 'Proto3 field, map and RPC target kinds within a bounded submitted set.',
    'LANG-06': 'Lexical lookup, absolute names and import visibility for modeled declaration references.',
    'LANG-08': 'Direct, public and weak imports, missing providers and cycles in submitted schemas.',
    'LANG-21': 'Revision-scoped member and declaration spans for validated Proto3 references.',
    'LANG-31': 'Pinned Buf descriptor and diagnostic comparison for the approved fixtures only.',
    'LANG-49': 'Field, enum and RPC contract changes require review. Wire compatibility stays undetermined.',
  });
traceShared(['javascript'], 'mixed-script-check', 'backend/src/typescript-submitted-typecheck.js',
  ['backend/test/typescript-submitted-typecheck.test.js', 'backend/test/typescript-submitted-program.test.js'], {
    'LANG-05': 'TypeScript checkJs and JSDoc checks on bounded submitted modules.',
    'LANG-06': 'Single-declaration value references and direct call signatures under the submitted checker.',
  });
traceShared(['javascript'], 'mixed-script-flow', 'backend/src/typescript-syntactic-dataflow.js',
  ['backend/test/typescript-submitted-program.test.js'], {
    'LANG-07': 'Syntactic intra-file reaching definitions and shadowed lexical bindings.',
  });
traceShared(['javascript'], 'mixed-script-imports', 'backend/src/typescript-submitted-dependencies.js',
  ['backend/test/submitted-dependency-impact.test.js', 'backend/test/typescript-submitted-program.test.js'], {
    'LANG-08': 'Submitted script imports and re-exports. Dynamic loaders remain outside scope.',
  });
traceShared(['javascript', 'typescript'], 'submitted-mixed-program', 'backend/src/typescript-submitted-program.js',
  ['backend/test/typescript-submitted-program.test.js', 'backend/test/typescript-submitted-typecheck.test.js'], {
    'LANG-09': 'Static cross-module JavaScript and TypeScript argument bindings and call checks. Runtime dispatch is undecided.',
    'LANG-21': 'Structured dependency, identifier, call and flow records for the submitted mixed-script profile.',
  });
traceShared(['javascript','typescript'], 'submitted-imported-test-calls', 'backend/src/typescript-test-discovery.js',
  ['backend/test/typescript-test-discovery.test.js'], {
    'LANG-12': 'Direct bound ESM test and suite references for five recognized module names. Package identity, execution and coverage are unverified.',
  });
traceShared(['python'], 'python-semantic-replay', 'backend/src/python-semantic-replay.js',
  ['backend/test/python-semantic-replay.test.js', 'backend/test/semantic-source-review.test.js',
    'backend/test/python-ast-vm-e2e.mjs', 'backend/test/python-semantic-source-e2e.mjs'], {
    'LANG-21': 'Single-file CPython semantic index replay against preserved bytes and source locations. Unresolved names and unqualified semantic conclusions remain explicit.',
  });

traceShared(['python'], 'python-static-test-declarations', 'backend/src/python-test-discovery.js',
  ['backend/test/python-test-discovery.test.js', 'backend/test/python_ast_worker_test.py',
    'backend/test/isolated-sample-assurance.test.js'], {
    'LANG-12': 'Syntactic pytest function and unittest TestCase method candidates from bounded CPython AST evidence. Imports, runtime collection and coverage remain unverified.',
  });
traceShared(['go'], 'go-reviewed-semantic-index', 'backend/src/go-semantic-evidence.js',
  ['backend/test/go-parser-imports-e2e.mjs'], {
    'LANG-21': 'One-file signed Go syntax replay and preserved physical ranges for named functions and methods. Grouped declarations retain ranges only. Imports remain unresolved.',
  });

traceShared(['go'], 'go-static-test-declarations', 'backend/tools/go-syntax/test_discovery.go',
  ['backend/tools/go-syntax/test_discovery_test.go', 'backend/tools/go-syntax/testdata/discovery/suite_test.go',
    'backend/test/go-parser-imports-e2e.mjs'], {
    'LANG-12': 'Explicit testing import and static test, benchmark, fuzz and TestMain declarations. Build selection, package identity, execution and coverage are unverified.',
  });
traceShared(['go'], 'go-syntactic-flow', 'backend/tools/go-syntax/control_flow.go',
  ['backend/tools/go-syntax/control_flow_test.go'], {
    'LANG-07': 'Bounded syntactic Go successors in the optional flow mode. Runtime reachability stays open.',
  });
traceShared(['go'], 'submitted-go-imports', 'backend/src/go-submitted-imports.js',
  ['backend/test/go-submitted-imports.test.js', 'backend/test/go-parser-imports-e2e.mjs'], {
    'LANG-08': 'In-module import paths for submitted Go packages. External modules are not followed.',
  });
traceShared(['html', 'css'], 'submitted-web-references', 'backend/src/web-static-dependencies.js',
  ['backend/test/web-static-dependencies.test.js'], {
    'LANG-08': 'Static submitted resources and stylesheet imports. Dynamic loads remain unobserved.',
  });
traceShared(['javascript', 'typescript', 'go', 'python', 'protobuf'], 'submitted-dependency-impact',
  'backend/src/submitted-dependency-impact.js', ['backend/test/submitted-dependency-impact.test.js'], {
    'LANG-22': 'Reverse dependency candidates across both revisions. Proof invalidation and cache authorization remain open.',
  });
traceShared(['html', 'css'], 'submitted-dependency-impact',
  'backend/src/submitted-dependency-impact.js', ['backend/test/web-static-dependencies.test.js'], {
    'LANG-22': 'Advisory stylesheet and owner rechecks across revisions. The resource graph stays partial.',
  });
traceShared(['c', 'cpp', 'java', 'rust'], 'native-compiler-observation',
  'backend/src/systems-language-compiler.js', ['backend/test/systems-language-frontends.test.js'], {
    'LANG-04': 'Compiler diagnostics on eligible bounded source only. No native execution.',
    'LANG-31': 'Parser and host compiler observations include agreement and source-bound rejection cases.',
  });
traceShared(['c', 'cpp'], 'registered-native-compiler-bindings',
  'backend/src/native-object-replay.js', ['backend/test/native-compiler-binding-evidence.test.js'], {
    'LANG-05': 'Fixed scalar compiler tree records identify parameter, local and return types and reject invalid call arity. No general type analysis.',
  });
traceShared(['c', 'cpp'], 'registered-native-object-replay',
  'backend/src/native-object-replay.js', ['backend/test/systems-language-frontends.test.js', 'backend/test/reproducible-build-evidence.test.js'], {
    'LANG-26': 'Inspect compiled relocatable ELF objects for fixed C and C++ fixtures. No native artifact execution or arbitrary binary understanding.',
    'LANG-27': 'Bind the fixed fixture source, compile arguments, dependencies, observed toolchain and object bytes to independently signed local build receipts; reject substituted object and changed input scope. General correspondence remains open.',
    'LANG-28': 'Two compiler invocations in separate disposable directories reproduce bytes for one fixed fixture per language; distinct fixture signatures do not qualify separate hosts.',
    'LANG-38': 'Pin and recheck observed compiler driver, frontend and assembler digests and target for fixed fixture builds. Dynamic libraries, full compiler trust and independent host custody remain open.',
  });
traceShared(['go'], 'registered-go-build-replay', 'backend/src/reproducible-build-evidence.js',
  ['backend/test/reproducible-build-evidence.test.js'], {
    'LANG-27': 'Existing pinned Go fixture binds source/module, arguments, target, compiler/linker and reproduced ELF bytes to signed build receipts. No arbitrary source correspondence.',
    'LANG-28': 'Existing Go 1.27.5 fixture compares two clean local builds with separate fixture keys. Intended-host independent reproduction remains open.',
    'LANG-38': 'Existing Go fixture records driver, compile and link digests, module version and target. Full trusted toolchain and dependency custody remain open.',
  });
traceShared(['c', 'cpp'], 'registered-native-interface-link',
  'backend/src/native-object-replay.js', ['backend/test/native-interface-link.test.js'], {
    'LANG-09': 'Fixed shared C declaration and C++ caller are compiled and linked with observed toolchain pins; mismatched declaration, missing export and C++ mangling are independently rejected. Runtime interoperability remains untested.',
    'LANG-49': 'One fixed C/C++ header, object and linked-symbol contract, with independent signed artifact reproduction. Runtime ABI, layout and general interface correctness remain open.',
  });
traceShared(['php', 'ruby', 'lua'], 'script-interpreter-observation',
  'backend/src/scripting-language-interpreters.js', ['backend/test/scripting-language-frontends.test.js'], {
    'LANG-04': 'Interpreter syntax checks on the approved bounded subset. No script execution.',
  });
traceShared(['scala'], 'scala-compiler-comparison',
  'backend/src/scala-bounded-syntax.js', ['backend/test/scala-compiler-qualification.mjs'], {
    'LANG-31': 'Bounded Scala fixtures compared with the Scala 3.3.8 compiler. Other profiles remain unassessed.',
  });
traceShared(structuredSyntaxLanguageIds, 'bounded-structured-syntax',
  'backend/src/structured-syntax-evidence.js', ['backend/test/structured-syntax-evidence.test.js'], {
    'LANG-21': 'Structured declaration spans, syntactic successors or alias reads from the existing bounded parser. Semantic analysis, name resolution and execution stay unimplemented.',
  });

function evidenceFrom(language, rule) {
  return rule.profiles.flatMap(key => {
    const entry = language.coverage[key];
    if (!entry || (rule.eligible && !rule.eligible(entry))) return [];
    return (Array.isArray(entry) ? entry : entry.profiles)
      .filter(profile => profile.qualification !== 'UNSUPPORTED')
      .map(({id, qualification, evidence}) => ({profileId: id, implementation: profileImplementation(language.id, id), qualification, evidence}));
  });
}

function requirementRow(language, id) {
  if (id === 'LANG-01') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'Registered extension, interpreter or binary identification. Version, dialect and framework coverage remain open.',
    evidence: [{profileId:'registered-language-identification',qualification:'PARTIAL',implementation: 'backend/src/language-intelligence.js', fixture: 'backend/test/language-intelligence.test.js'}],
  };
  if (id === 'LANG-02') {
    const profiles = evidenceFrom(language, {profiles: ['parsing']});
    return profiles.length ? {
      id, status: 'PARTIALLY_IMPLEMENTED', scope: 'Catalogued parser profiles and their declared limits.', evidence: profiles,
    } : {id, status: 'NOT_IMPLEMENTED', scope: 'A grammar parser is not registered in the language capability catalog.', evidence: []};
  }
  if (id === 'LANG-19') {
    const native = language.coverage.parsing.profiles.find(profile => profile.id === 'grammar-syntax:' + language.id);
    if (native) return {
      id, status: 'PARTIALLY_IMPLEMENTED',
      scope: 'Registered sample adapter with bounded immutable input, pinned toolchain and canonical syntax output. No semantic qualification.',
      evidence: [{profileId: native.id, implementation: profileImplementation(language.id, native.id),
        qualification: 'PARTIAL', evidence: native.evidence}],
    };
  }
  const explicit = explicitRows.get(language.id + ':' + id);
  if (explicit) return {id, status: 'PARTIALLY_IMPLEMENTED', ...explicit};
  if (id === 'LANG-04' && language.id === 'javascript') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'The enrolled Docker and QEMU fixtures execute Node.js on bounded, operator-approved inputs.',
    evidence: evidenceFrom(language, {profiles: ['executionProfiles']}),
  };
  if (id === 'LANG-26' && language.id === 'webassembly') return {
    id, status: 'PARTIALLY_IMPLEMENTED',
    scope: 'Single-module binary validation, version identification and import/export inspection. Modules are not instantiated or executed.',
    evidence: evidenceFrom(language, {profiles: ['parsing']}),
  };
  const rule = rules[id];
  const evidence = rule ? evidenceFrom(language, rule) : [];
  if (evidence.length) return {id, status: 'PARTIALLY_IMPLEMENTED', scope: rule.limit, evidence};
  return dispositionForUnassessed(language, id);
}

// A supporting reviewer adds evidence to an existing profile. It must
// never displace the original catalog entries or promote an unassessed cell.
const pythonReviewScope = new Map([
  ['LANG-06', 'Direct top-level function and class candidates for explicit submitted from-imports. No runtime name resolution.'],
  ['LANG-08', 'Static package and member candidates from one replayed Python inventory. External loaders are outside scope.'],
  ['LANG-21', 'Occurrence ranges, aliases, revision and toolchain are bound to preserved source and distinct replay reports.'],
]);

function withReviewEvidence(language, row) {

  if(specializedRuntimeLanguages.includes(language.id)&&(['LANG-04','LANG-16','LANG-47'].includes(row.id)||row.id==='LANG-05'&&specializedTypeLanguages.includes(language.id))){
    const scope='Fixed trusted scalar compiler/runtime fixture with alternate result, incorrect oracle and invalid source'+(language.id==='matlab'?' in GNU Octave MATLAB-compatible numerical subset only, not proprietary MATLAB qualification':'; selected static type-error negative controls')+'. No customer host execution, arbitrary dependency, independent production host or universal semantic qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-specialized-runtime',implementation:'backend/src/registered-specialized-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-specialized-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(managedRuntimeLanguages.includes(language.id)&&(['LANG-04','LANG-16','LANG-47'].includes(row.id)||row.id==='LANG-05'&&managedRuntimeTypeLanguages.includes(language.id))){
    const scope='Fixed trusted SDK/managed runtime scalar fixture checks actual compiler/interpreter results, alternate and incorrect oracle, malformed source and selected static type-error controls on registered tools. No arbitrary source, customer execution or independent production host qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-managed-runtime',implementation:'backend/src/registered-managed-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-managed-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(additionalNativeLanguages.includes(language.id)&&(['LANG-04','LANG-16','LANG-47'].includes(row.id)||row.id==='LANG-05'&&additionalNativeTypeLanguages.includes(language.id))){
    const scope='Fixed trusted scalar fixture uses registered native system compiler/interpreter or HDL simulator, alternate result, independent incorrect oracle, malformed source and selected static type-error controls. No arbitrary source, customer execution, hardware synthesis or independent production host qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-additional-runtime',implementation:'backend/src/registered-additional-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-additional-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  const configurationEvidence=language.id==='yaml'&&['LANG-05','LANG-06'].includes(row.id)
    ?{scope:'Closed declared YAML 1.2 configuration schema validates scalar, mapping and sequence types with exact UTF-8 field spans, rejecting unknown fields and unsafe alias expansion. No configuration application.',profileId:'yaml-declared-schema',implementation:'backend/src/yaml-declared-schema.js'}
    :language.id==='dockerfile'&&['LANG-06','LANG-08'].includes(row.id)
    ?{scope:'Declared exact local COPY source inventory binds canonical paths and digest with source ranges; flags, glob, directory, ADD and stage outputs remain unassessed. No Docker build or context inspection.',profileId:'dockerfile-declared-context',implementation:'backend/src/dockerfile-declared-context.js'}
    :language.id==='protobuf'&&['LANG-04','LANG-16','LANG-47'].includes(row.id)
    ?{scope:'Fixed actual protobufjs wire encode/decode compares independently specified field bytes, alternate defaults, incorrect oracle, invalid value and malformed wire. No general compatibility or service execution.',profileId:'protobuf-wire-fixture',implementation:'backend/src/protobuf-wire-fixture.js'}:null;
  if(configurationEvidence){
    const {scope,profileId,implementation}=configurationEvidence;
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId,implementation,qualification:'PARTIAL',evidence:{fixtures:['backend/test/schema-native-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(['html','css'].includes(language.id)&&['LANG-04','LANG-16','LANG-47'].includes(row.id)){
    const scope='Existing sandboxed Chromium registered fixture independently checks computed HTML declarations, CSS support and keyboard focus with known passing/failing fixtures. No arbitrary site, general browser or production qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-chromium-web-fixture',implementation:'backend/src/browser-accessibility-profile.js',qualification:'FIXTURE_QUALIFIED',evidence:{revision:'3d8f53b9bdbf579fb62c98507a7e59087b610ce7',runId:'53256429410',workflow:'.github/workflows/ci.yml',job:'backend-tests',jobId:'164925276201',fixtures:['backend/test/browser-accessibility-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }
  if(language.id==='go'&&row.id==='LANG-06'){
    const scope='Existing Go types worker resolves physical cross-package declaration and use spans for explicitly submitted files, rejects changed or type-invalid input, no general dynamic dispatch or build selection.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'go-1.27.5-submitted-bindings',implementation:'backend/tools/go-syntax/submitted_types.go',qualification:'FIXTURE_QUALIFIED',evidence:{revision:'3d8f53b9bdbf579fb62c98507a7e59087b610ce7',runId:'53256429410',workflow:'.github/workflows/ci.yml',job:'go-syntax-parser',jobId:'164925276242',fixtures:['backend/tools/go-syntax/submitted_types_test.go'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(['typescript','webassembly','sql','graphql'].includes(language.id)&&['LANG-04','LANG-16','LANG-47'].includes(row.id)){
    const scope='Registered engine executes fixed trusted fixtures with actual type validation/transpilation, import-free Wasm runtime, disposable SQLite query or local GraphQL resolver as applicable; alternate result, wrong oracle and invalid source controls. No arbitrary source, remote database/resolver or independent host qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-engine-runtime',implementation:'backend/src/registered-engine-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-engine-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(['c','cpp','assembly','rust','java','shell'].includes(language.id)&&['LANG-04','LANG-16','LANG-47'].includes(row.id)){
    const scope='Fixed trusted scalar runtime fixture checks actual compiler/interpreter output status, both branch outcomes and incorrect oracle, with pinned observed toolchain and clean local replay. No arbitrary source, sandbox, complete dependency custody or independent host qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-compiled-runtime',implementation:'backend/src/registered-compiled-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-compiled-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }
  if(language.id==='go'&&['LANG-04','LANG-16'].includes(row.id)){
    const scope='Existing pinned Go worker qualification executes its fixed repository discovery tests, benchmark and fuzz seed in go test, compares actual JSON events with static candidates, and rejects drift; not arbitrary project execution.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-go-discovery-runtime',implementation:'backend/tools/go-syntax/testdata/discovery/suite_test.go',qualification:'FIXTURE_QUALIFIED',evidence:{revision:'3d8f53b9bdbf579fb62c98507a7e59087b610ce7',runId:'53256429410',workflow:'.github/workflows/ci.yml',job:'go-syntax-parser',jobId:'164925276242',fixtures:['backend/test/go-parser-imports-e2e.mjs'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if (['php','ruby','lua'].includes(language.id) && ['LANG-04','LANG-16','LANG-39','LANG-47'].includes(row.id)) {
    const scope = 'Fixed trusted native scalar fixtures execute on a locally hash-pinned runtime, including language-specific integer-zero truthiness and a deliberately incorrect result oracle. Customer execution, full runtime telemetry, toolchain dependency custody and independent-host qualification remain open.';
    return {...row, status:'PARTIALLY_IMPLEMENTED', scope:row.evidence.length ? row.scope+' '+scope : scope,
      evidence:[...row.evidence,{profileId:'registered-script-native-runtime',implementation:'backend/src/script-native-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/script-native-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }
  if(language.id==='java'&&['LANG-05','LANG-06'].includes(row.id)){
    const scope='JavacTask attribution for fixed static scalar Java methods records parameter, local, return and overload call types with declaration and invocation spans. Invalid type rejection and clean local replay; no general Java type coverage or independent host qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'registered-java-compiler-bindings',implementation:'backend/src/java-compiler-bindings.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/java-compiler-bindings.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(language.id==='graphql'&&['LANG-05','LANG-06'].includes(row.id)){
    const scope='Opt-in read-only local GraphQL document binds declared variable and input types, field types, fragments and conditional directives against SDL; rejects incompatible references and excessive expansion. No runtime values, resolver calls, external schema or authorization qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'graphql-declared-read-only-document',implementation:'backend/src/query-schema-validation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/graphql-document-schema.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if(language.id==='sql'&&['LANG-05','LANG-06'].includes(row.id)){
    const scope='Opt-in bounded inner and left join declared relation and column binding, projection lineage, alias visibility and ambiguous/missing name rejection. No query execution, broader SQL type system, or production database qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,
      evidence:[...row.evidence,{profileId:'sql-declared-joined-select',implementation:'backend/src/query-schema-validation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/query-joined-schema.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  if (['c','cpp'].includes(language.id) && row.id==='LANG-06') {
    if(row.status!=='PARTIALLY_IMPLEMENTED'||!row.evidence.length)throw Error('Missing existing C/C++ binding evidence');
    return {...row,scope:row.scope+' Compiler-resolved direct calls bind to source line and signature, including distinct C++ overloads; clean local replay is bounded to registered fixtures. General symbol resolution, indirect calls and independent host qualification remain open.',
      evidence:[...row.evidence,{profileId:'registered-native-compiler-bindings',implementation:'backend/src/native-object-replay.js',qualification:'PARTIAL',
        evidence:{fixtures:['backend/test/native-compiler-binding-evidence.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }
  if (language.id !== 'python' || !pythonReviewScope.has(row.id)) return row;
  const profileId = 'python-reviewed-imports';
  if (row.status !== 'PARTIALLY_IMPLEMENTED' || !row.evidence.length ||
      row.evidence.some(profile => profile.profileId === profileId)) throw Error('Invalid Python review evidence');
  return {...row, scope: row.scope + ' ' + pythonReviewScope.get(row.id), evidence: [...row.evidence, {
    profileId, implementation: 'backend/src/python-import-review.js', qualification: 'PARTIAL',
    evidence: {independentQualification: 'NOT_QUALIFIED', fixtures: [
      'backend/test/python-import-review.test.js', 'backend/test/python-semantic-source-e2e.mjs',
      'backend/test/python-ast-vm-e2e.mjs',
    ]},
  }]};
}

function withConfigRuntimeEvidence(language,row){
  if(configRuntimeLanguages.includes(language.id)&&(['LANG-04','LANG-16','LANG-47'].includes(row.id)||row.id==='LANG-05'&&configTypeLanguages.includes(language.id))){
    const scope='Fixed trusted configuration interpretation (closed YAML schema, provider-free Terraform plan without apply, scratch Dockerfile COPY without container start) or in-memory EVM Solidity/Vyper fixture, with actual alternate result and incorrect oracle. No customer source, real blockchain, infrastructure or general language qualification.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-config-runtime',implementation:'backend/src/registered-config-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/registered-config-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }

  return row;
}

function withWasmFunctionEvidence(language,row){
  if(language.id!=='webassembly'||!['LANG-05','LANG-06','LANG-20'].includes(row.id))return row;
  const scope='Numeric core WebAssembly function signature and import/export binding comparison of engine-validated submitted module bytes, including ordered parameters/results, reexports, mismatch, unsupported types and independent fixed fixture link controls. No submitted module instantiation, arbitrary proposal, or general semantic qualification.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'wasm-numeric-function-signatures',implementation:'backend/src/wasm-module-validation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/wasm-module-validation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withPythonScalarTypeEvidence(language,row){
  if(language.id!=='python'||row.id!=='LANG-05')return row;
  const scope='Pinned CPython AST classifies closed scalar annotated assignments and terminal returns from literal/name expressions and bounded scalar arithmetic. Reports exact UTF-8 value spans and explicit mismatches, refuses unknown syntax, shadowing and broader type systems. No annotation evaluation, imports, calls or customer execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'python-closed-scalar-annotations',implementation:'backend/tools/python-scalar-types.py',qualification:'PARTIAL',evidence:{fixtures:['backend/test/python_scalar_types_test.py'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withRustMirEvidence(language,row){
  if(language.id!=='rust'||!['LANG-05','LANG-06'].includes(row.id))return row;
  const scope='Registered rustc MIR artifact reports ordered numeric parameter/return types and an actual direct-call terminator; changed i32/i64 fixtures and compiler E0308 negative. No customer source, general Rust compiler semantics or execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'rust-registered-mir-types',implementation:'backend/src/rust-mir-type-observation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/rust-mir-type-observation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withSolidityAstEvidence(language,row){
  if(language.id==='vyper'&&['LANG-05','LANG-06'].includes(row.id)){
    const scope='Actual pinned Vyper compiler annotated AST binds scalar parameter/local/return declaration references and internal calls, types and exact source spans; incompatible bool argument rejected. No customer source or real chain.';
    return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-vyper-annotated-ast-types',implementation:'backend/src/vyper-ast-type-observation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/vyper-ast-type-observation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
  }
  if(language.id!=='solidity'||!['LANG-05','LANG-06'].includes(row.id))return row;
  const scope='Pinned Solidity compiler AST attributes fixed scalar overload selection, declaration identifiers, parameter/local/return references, types and exact source spans; wrong-type compiler and altered AST controls. No submitted source or real chain.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-solidity-ast-types',implementation:'backend/src/solidity-ast-type-observation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/solidity-ast-type-observation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withCSharpClosedEvidence(language,row){
  if(language.id!=='csharp'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Pinned SDK Roslyn SemanticModel attributes bounded closed submitted ASCII multi-file C# static scalar declarations, local and parameter references, overload and conversion, compiler diagnostics, exact spans and cross-file direct call dependencies. No arbitrary project build, emit, assembly load, execution or external package resolution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-csharp-roslyn-closed-semantic',implementation:'backend/src/csharp-closed-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/csharp-closed-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withVerificationStrategyEvidence(language,row){
  if(row.id!=='LANG-44')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Deterministic goal-specific strategy selection uses each registered language’s actual requirement trace; candidates, historical fixture evidence and uncovered stages are distinct. No tool execution, installation, proof, customer authorization or cache reuse.',evidence:[...row.evidence,{profileId:'registered-verification-strategy',implementation:'backend/src/language-verification-strategy.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/language-verification-strategy.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withDartClosedEvidence(language,row){
  if(language.id!=='dart'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual native Dart analysis-server navigation/hover/errors attributes closed submitted scalar relative-import multi-file declarations, types, variable references, direct calls, exact source ranges and import/call dependency edges. No external package resolution, customer build or execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-dart-native-closed-semantics',implementation:'backend/src/dart-closed-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/dart-closed-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withRustOwnershipEvidence(language,row){
  if(language.id!=='rust'||row.id!=='LANG-10')return row;
  const scope='Actual pinned Rust compiler metadata-mode checks a bounded closed submitted no_std ownership subset, native borrow checker emits source-bound move/borrow/lifetime errors, distinguishes other compiler errors and accepts a valid nonlexical borrow. No arbitrary build, macro, customer execution, universal resource or memory safety proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-rust-closed-ownership',implementation:'backend/src/rust-closed-ownership.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/rust-closed-ownership.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withAdapterGovernanceEvidence(language,row){
  if(row.id!=='LANG-43')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Protected dual-signed versioned adapter manifest custody for enrolled language profiles, declared toolchain/dependency pins, bounded scope, strict generation and revocation/rollback fencing on durable storage; verified for all registered languages. No direct tool or customer execution authorization, physical isolation or complete dependency trust.',evidence:[...row.evidence,{profileId:'signed-language-adapter-governance',implementation:'backend/src/language-adapter-governance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/language-adapter-governance.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withRustCAbiEvidence(language,row){
  if(!['c','rust'].includes(language.id)||!['LANG-09','LANG-49'].includes(row.id))return row;
  const scope='Actual GCC and rustc ELF metadata compare C/Rust repr(C) aggregate size, alignment, field offsets and widths; fixed bidirectional aggregate-by-value native calls and wrong layout/symbol/oracle controls. No arbitrary customer FFI or universal ABI guarantee.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-rust-c-aggregate-abi',implementation:'backend/src/rust-c-abi-layout.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/rust-c-abi-layout.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}






function withIndependentSemanticReviewCoverage(language,row){
 if(language.id==='java'&&row.id==='LANG-13'){
 const scope='Actual pinned JDK21 compiler resolves typed native security API references, exact source ranges and shadowing with no annotation processing, external classpath, user source emission or execution. Scoped dynamic process/shell, SQL and file-path review; weak/dynamic digest and cipher settings, deserialization and outbound connection review. No taint completeness or vulnerability-free claim.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-java-native-security-api-review',implementation:'backend/src/java-security-intelligence.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/java-security-intelligence.test.js','backend/tools/JavaSecurityProbe.java'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(language.id==='go'&&row.id==='LANG-13'){
 const scope='Actual Go parser and type checker resolve explicitly enrolled restricted standard API signature identities, import aliases and shadowing without host dependency loading. Scoped review findings for dynamic executable/shell arguments, SQL text, outbound URL, file path, weak digest API and unresolved indirect function references. Exact source byte ranges and signed replay, no executed source, taint completeness or vulnerability-free claim.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-go-native-security-api-review',implementation:'backend/src/go-security-intelligence.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/go-security-intelligence.test.js','backend/tools/go-syntax/security_test.go'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(integerModelLanguages.includes(language.id)&&row.id==='LANG-38'){
 const scope='Versioned dual-role finite-source approval binds the exact native source toolchain plus solver version and library digest; cloned solver configuration and each singleton proof must match the independent reviewed solver identity. Changed or downgraded authority is refused. This is scoped enrolled toolchain/solver provenance, not general compiler correctness or intended hardware trust.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-finite-source-solver-authority',implementation:'backend/src/finite-source-specification.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/finite-source-specification.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(integerModelLanguages.includes(language.id)&&['LANG-29','LANG-30'].includes(row.id)){
 const scope='Actual source-bound independently authorized finite return specifications, Z3 checks declared exhaustive coverage, contradictions, vacuity and every admitted singleton native integer model. Exact source revision, path, toolchain and signed requirement binding; every feasible assignment is compared against the independently approved expected integer. Scoped finite model evidence only, no general source or specification completeness claim.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-bound-finite-source-specification',implementation:'backend/src/finite-source-specification.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/finite-source-specification.test.js','backend/test/finite-specification-coverage.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(['php','ruby','lua'].includes(language.id)&&['LANG-16','LANG-25','LANG-34','LANG-49'].includes(row.id)){
 const scope='Actual pinned PHP, Ruby and Lua interpreter processes transfer exact canonical integer values on a fixed synthetic chain; independent Z3 model and deliberate final-stage mutant, signed runtime review and revocation. No arbitrary customer execution or general runtime compatibility.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-script-integer-pipeline',implementation:'backend/src/fixed-script-integer-pipeline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-script-integer-pipeline.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp','java','rust'].includes(language.id)&&['LANG-16','LANG-25','LANG-34','LANG-49'].includes(row.id)){
 const scope='Actual fixed GNU C/C++ executables, javac21 bytecode and rustc native executable transport exact canonical signed integers across four completed processes, with independent arithmetic oracle, scoped Z3 models and four actual final Rust-mutant mismatches. Independent signed exact artifact replay. No arbitrary runtime, customer execution or ABI qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-systems-pipeline',implementation:'backend/src/fixed-native-systems-pipeline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-systems-pipeline.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(['javascript','typescript','python','go'].includes(language.id)&&['LANG-16','LANG-25','LANG-34','LANG-49'].includes(row.id)){
 const scope='Actual fixed Node JavaScript, pinned TypeScript emit, CPython and compiled Go process-to-process canonical JSON integer transfers over four native input cases, exact stage observations and independent finite oracle, independently replayed and signed. Scoped Z3 closed model composition and deliberately mutated final native executable detect mismatch; no arbitrary cross-language runtime or foreign ABI claim.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-integer-pipeline-runtime',implementation:'backend/src/fixed-integer-pipeline-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-integer-pipeline-runtime.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(['javascript','typescript','python','c','cpp','go','java'].includes(language.id)&&['LANG-31','LANG-32','LANG-47'].includes(row.id)){
 const scope='Two deterministic native coverage-guided mutation campaigns on fixed bounded data parser, V8 precise block-derived JavaScript and emitted TypeScript artifact positions, CPython native line tracing actual GCC gcov line/branch counts, native Go covdata block counts or controlled JVM explicit instrumented branch hits, coverage-based seed retention, independent declarative oracle for all generated positive and rejection controls, independently signed exact replay. No submitted source execution, general fuzzing or full coverage claim.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-coverage-fuzz',implementation:'backend/src/fixed-native-coverage-fuzz.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-coverage-fuzz.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(language.id==='go'&&['LANG-24','LANG-26','LANG-27'].includes(row.id)){
 const scope='Actual pinned pure Go cross compilation of x64 and ARM64 Windows PE32+ and Darwin Mach-O executable images; bounded file and virtual entry mapping including x86-64 thread-state entry, independent exact artifact reproduction, no target execution, signing or physical target qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-cross-platform-image',implementation:'backend/src/fixed-go-cross-image.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-go-cross-image.test.js','backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }

 if(['c','cpp'].includes(language.id)&&['LANG-24','LANG-26','LANG-27'].includes(row.id)){
 const scope='Actual pinned Clang cross-target x64 and ARM64 Windows COFF and Apple Mach-O relocatable objects, bounded structural/symbol/relocation parsing, source-defined native functions and expected external call relocation, explicit Windows reproducible timestamp control and exact independent signed artifact replay. No PE executable, linked runtime, physical architecture or general source-to-binary correctness proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-cross-platform-object',implementation:'backend/src/fixed-cross-platform-object.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-cross-platform-object.test.js','backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(integerModelLanguages.includes(language.id)&&row.id==='LANG-17'){
 const scope='Independent pinned Z3 exact mathematical integer compilation of admitted submitted loop-free native/normalized AST or Dart analyzer-bound or Rust MIR-confirmed restricted grammar or native Swift straight-line AST or exact Kotlin Long IR and Scala typed-tree straight-line statements or exact Zig LLVM, Fortran kind-8 and Lua/PHP single integer native opcode models and Ruby native primitive-integer AST, path-guarded safe intermediate bounds and interval postcondition; narrower false bound gives satisfiable violation. Declared safe-integer inputs only; loops, external calls and unknown solver outcomes remain unresolved; no general source proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-closed-interval-symbolic',implementation:language.id==='ruby'?'backend/src/ruby-interval-analysis.js':language.id==='php'?'backend/src/php-interval-analysis.js':language.id==='lua'?'backend/src/lua-interval-analysis.js':['zig','fortran'].includes(language.id)?'backend/src/native-single-integer-interval.js':language.id==='scala'?'backend/src/scala-interval-analysis.js':language.id==='kotlin'?'backend/src/kotlin-interval-analysis.js':language.id==='swift'?'backend/src/swift-interval-analysis.js':language.id==='rust'?'backend/src/rust-interval-analysis.js':language.id==='dart'?'backend/src/dart-interval-analysis.js':language.id==='csharp'?'backend/src/csharp-interval-analysis.js':language.id==='java'?'backend/src/java-interval-analysis.js':['c','cpp'].includes(language.id)?'backend/src/native-c-interval-analysis.js':language.id==='go'?'backend/src/go-interval-analysis.js':language.id==='python'?'backend/src/python-interval-analysis.js':'backend/src/closed-interval-symbolic.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/closed-interval-symbolic.test.js','backend/test/go-interval-analysis.test.js','backend/test/closed-integer-pipeline.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(integerModelLanguages.includes(language.id)&&row.id==='LANG-33'){
 const scope='Actual pinned native TypeScript/JS AST, CPython AST or Go parser/type-checked int64 Clang signed long long javac or Roslyn signed long or analyzer-bound Dart int and Rust MIR-confirmed i64 grammar or native Swift straight-line AST or exact Kotlin Long immutable IR and Scala Long typed-tree or Zig signed LLVM/Fortran kind-8 and Lua/PHP integer native opcode and Ruby native primitive-integer AST single-operation statements normalized closed submitted integer source, declared safe-integer input intervals, arithmetic transfer, branch refinement, joins, bounded loop postfixed point and widening, exact original attribution and conservative overflow/unsupported refusal. Fixed concrete differential oracles, no input execution, universal program semantics or termination proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-closed-integer-interval-analysis',implementation:language.id==='ruby'?'backend/src/ruby-interval-analysis.js':language.id==='php'?'backend/src/php-interval-analysis.js':language.id==='lua'?'backend/src/lua-interval-analysis.js':['zig','fortran'].includes(language.id)?'backend/src/native-single-integer-interval.js':language.id==='scala'?'backend/src/scala-interval-analysis.js':language.id==='kotlin'?'backend/src/kotlin-interval-analysis.js':language.id==='swift'?'backend/src/swift-interval-analysis.js':language.id==='rust'?'backend/src/rust-interval-analysis.js':language.id==='dart'?'backend/src/dart-interval-analysis.js':language.id==='csharp'?'backend/src/csharp-interval-analysis.js':language.id==='java'?'backend/src/java-interval-analysis.js':['c','cpp'].includes(language.id)?'backend/src/native-c-interval-analysis.js':language.id==='go'?'backend/src/go-interval-analysis.js':language.id==='python'?'backend/src/python-interval-analysis.js':'backend/src/closed-interval-analysis.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/closed-interval-analysis.test.js','backend/test/python-interval-analysis.test.js','backend/test/go-interval-analysis.test.js','backend/test/native-c-interval-analysis.test.js','backend/test/java-interval-analysis.test.js','backend/test/csharp-interval-analysis.test.js','backend/test/dart-interval-analysis.test.js','backend/test/rust-interval-analysis.test.js','backend/test/swift-interval-analysis.test.js','backend/test/kotlin-interval-analysis.test.js','backend/test/scala-interval-analysis.test.js','backend/test/native-single-integer-interval.test.js','backend/test/lua-interval-analysis.test.js','backend/test/php-interval-analysis.test.js','backend/test/ruby-interval-analysis.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp','python','go','java','javascript','typescript','dart','csharp'].includes(language.id)&&row.id==='LANG-17'){
 const scope='Actual host-executed C/C++, CPython, Go, JVM, Node, Dart AOT and managed .NET virtual deadline baseline and delayed control underpin the finite completed-outcome model; independently checked Z3/TLC invariants and three counterexamples. For C/C++ AArch64 object compiled but not executed; no hard real-time or hardware proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-deadline-model',implementation:'backend/src/formal-fixed-native-deadline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-fixed-native-deadline.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp','python','go','java','javascript','typescript','dart','csharp'].includes(language.id)&&['LANG-16','LANG-37'].includes(row.id)){
 const scope=['dart','csharp'].includes(language.id)?'Actual pinned Dart AOT ELF or directly compiled Roslyn managed executable runs the exact fixed virtual deadline controls and independently reviewed finite tick oracle. No physical timing or hard real-time guarantee.':['javascript','typescript'].includes(language.id)?'Actual pinned Node executes exact JavaScript or closed type-checked TypeScript CommonJS emission; fixed virtual deadline trace compared against independent tick oracle and separately checked finite Z3/TLC model. No physical timing or hard real-time guarantee.':['python','go','java'].includes(language.id)?'Actual pinned CPython checked-hash bytecode, Go native executable or JVM classfile runs the exact fixed virtual deadline state machine across ten ticks and two arrivals; delayed control misses both deadlines, compared to independent oracle and signed replay. No physical timing, embedded execution or hard real-time claim.':'Actual fixed freestanding C/C++ deadline state machine compiled for native host execution and separately for AArch64 ELF object evidence. Ten virtual ticks, two arrivals and two deadline violations in a delayed control compared with an independent arithmetic oracle and signed exact artifact replay. No ARM execution, physical hardware or hard real-time guarantee.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-deadline',implementation:'backend/src/fixed-native-deadline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-deadline.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp','go','java','javascript','typescript','dart','csharp'].includes(language.id)&&['LANG-10','LANG-16','LANG-39'].includes(row.id)){
 const scope='Actual fixed native C/C++, Go, Java, Node, Dart and .NET resource lifecycle executes private file open/read/close with native descriptor-release checks. Independently checked temporal operation/result traces distinguish refused illegal operations, valid cancellation and a deliberately omitted release event; signed exact runtime artifact replay. No arbitrary runtime monitoring or production proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-runtime-protocol',implementation:'backend/src/fixed-native-runtime-protocol.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-runtime-protocol.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&row.id==='LANG-17'){
 const scope='Actual fixed C/C++ POSIX atomic and deterministic lost-update thread outcomes match a complete finite completed-outcome projection; independent pinned Z3 and TLC invariant checks and three deliberate mutation counterexamples. No scheduler, memory-model or general concurrency proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-concurrency-model',implementation:'backend/src/formal-fixed-native-concurrency.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-fixed-native-concurrency.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='go'&&['LANG-11','LANG-16'].includes(row.id)){
 const scope='Actual pinned Go race-instrumented native binary executes the fixed atomic control and deliberate concurrent unsynchronized writes; requires native race warning, source-bound diagnostics and expected exit status, with separate signed exact artifact replay. Fixed runtime evidence, not general Go race freedom or workload isolation.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-go-race-detector',implementation:'backend/src/fixed-go-race-detector.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-go-race-detector.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['javascript','python','java','go','c','cpp'].includes(language.id)&&['LANG-11','LANG-16'].includes(row.id)){
 const scope='Actual fixed Node worker threads, CPython threads, Java threads, Go goroutines and C/C++ POSIX threads independently replay the same two-worker guarded increment and deterministic read-modify-write lost update. Separate signed native result and exact artifact evidence, not a general scheduler or native data-race detector result.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-concurrency',implementation:'backend/src/fixed-native-concurrency.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-concurrency.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(fixedNegativeSemanticFixtureIds.includes(language.id)&&[fixedNegativeSemanticFixture(language.id).criterion,'LANG-42'].includes(row.id)){
 const scope='Separate signed native negative compiler fixture independently reproduces the expected type, binding, syntax, ownership error or unresolved declaration for an immutable source, without execution. Positive and negative IDs and manifests remain distinct. Scope limited to the explicitly registered control.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-native-negative-control',implementation:'backend/src/governed-semantic-fixture-profile.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['verilog','systemverilog','vhdl'].includes(language.id)&&['LANG-16','LANG-37'].includes(row.id)){
 const scope='Actual pinned Icarus/GHDL compile/elaboration and simulation of the same ten-cycle fixed request/completion behavior, independent arrival/completion arithmetic and a deliberately delayed implementation that misses both deadlines. Exact artifact digest within each run and independently signed source-bound cycle trace reproduction with separately recorded artifact digest lists; byte equivalence not claimed. Simulation only, no physical hardware, firmware, external device or timing closure.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-hdl-cycle-deadline',implementation:'backend/src/fixed-hdl-deadline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-hdl-deadline.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&row.id==='LANG-38'){
 const scope='Actual pinned compiler driver/frontend/assembler dynamic-loader dependency inventory, resolved library digests and repeated admission before/after fixed target-layout builds. Kernel VDSO is explicitly outside file pins; not complete compiler, OS, vendor, trust-chain or runtime qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-native-compiler-loaded-closure',implementation:'backend/src/native-compiler-loaded-closure.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-compiler-loaded-closure.test.js','backend/test/fixed-native-target-layout.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&['LANG-21','LANG-24'].includes(row.id)){
 const scope='Actual pinned GNU C/C++ freestanding SysV x86 -m32 and -m64 compiler artifacts expose different pointer, long, long double, struct size/alignment and field offsets in an exact bounded ELF section; independent fresh compiler runs match bytes. Neither object is linked or executed and no physical target or cross-architecture runtime is qualified.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-target-layout',implementation:'backend/src/fixed-native-target-layout.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-target-layout.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['javascript','typescript','python','go','c','cpp','java','csharp','dart','rust'].includes(language.id)&&row.id==='LANG-35'){
 const scope='Actual closed submitted single monotone integer loop, constant unconditional update and guarded safe domain; pinned Z3 checks a bounded natural ranking decreases each iteration, reports maximum iterations and distinguishes unreachable guard. Native AST-normalized Python/Go/C/C++/Java/C# and Dart analyzer-bound and Rust MIR-confirmed grammar original spans. No general termination, fairness, deadlock or arbitrary source proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-closed-monotone-loop-progress',implementation:'backend/src/closed-integer-loop-progress.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/closed-integer-loop-progress.test.js','backend/test/native-c-interval-analysis.test.js','backend/test/java-interval-analysis.test.js','backend/test/csharp-interval-analysis.test.js','backend/test/dart-interval-analysis.test.js','backend/test/rust-interval-analysis.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='javascript'&&row.id==='LANG-35'){
 const scope='Pinned TLC checks eventual completion of the fixed two-job durable execution model under explicit weak fairness, with independent finite monotonic graph lasso checking and 12 actual Node/SQLite admission, pause, completion and disabled transition witnesses. Counterexamples without fairness or when a job is disabled. No general scheduler liveness guarantee.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-durable-progress',implementation:'backend/src/formal-durable-progress.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-durable-progress.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(integerModelLanguages.includes(language.id)&&row.id==='LANG-34'){
 const scope='Pinned Z3 independently verifies each admitted closed loop-free integer component model and safe intermediate arithmetic, composes declared linear single-value interfaces only when the producer abstract interval is wholly contained in the consumer declared input domain; immutable source and query digests and signed sample replay. No actual interface runtime or general source proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-closed-integer-pipeline',implementation:'backend/src/closed-integer-pipeline.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/closed-integer-pipeline.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='javascript'&&row.id==='LANG-34'){
 const scope='Composed declared finite Boolean API mode models require exact independently signed component evidence and optionally a separately signed target integration witness; actual Node/SQLite interleavings, Z3/TLC fixed points, declared dependency roots and current source links, scope and revocation checks. No completeness of external dependencies, universal source proof or cache reuse.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-integrated-formal-composition',implementation:'backend/src/formal-proof-composition.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-proof-composition.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&['LANG-16','LANG-23'].includes(row.id)){
 const scope='Actual native GNU C/C++ preprocessor expansion of closed token-paste and nested function-like macros, exact invocation-line attribution, compiled preprocessed artifact and eight fixed inputs, including changed macro definition. Independently signed replay; no general macro expansion support or token-to-definition proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-macro-origin',implementation:'backend/src/fixed-native-macro-origin.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-macro-origin.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='typescript'&&['LANG-16','LANG-23','LANG-24','LANG-45'].includes(row.id)||language.id==='javascript'&&row.id==='LANG-23'){
 const scope='Actual pinned TypeScript ES2017 and ES2022 emit with exact decoded source-map anchors, explicit unmapped generated helper, separate syntax check and native Node observation of the fixed nullish/optional-access controls. Exact two-target artifacts and source map digests independently signed; no general generated-code or architecture qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-generated-typescript',implementation:'backend/src/fixed-generated-typescript.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-generated-typescript.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='javascript'&&['LANG-16','LANG-24','LANG-45'].includes(row.id)){
 const scope='Actual pinned V8 jitless and native confirmed TurboFan optimization of the same fixed JavaScript arithmetic function, complete 256-input independent oracle and one deliberate changed-source mismatch, separately signed exact runtime result. No optimizer machine-code extraction, arbitrary JIT or architecture qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-v8-jit-translation',implementation:'backend/src/fixed-v8-jit-translation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-v8-jit-translation.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='java'&&['LANG-16','LANG-24','LANG-45'].includes(row.id)){
 const scope='Actual pinned JDK21 identical baseline classfile executed in interpreter-only and confirmed JVM level-4 compiled modes, exhaustive 256-input independent integer oracle and deliberately changed source control with one mismatch. Exact classfile and observed optimizer mode signed; no native machine-code inspection, general JIT correctness or architecture qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-java-jit-translation',implementation:'backend/src/fixed-java-jit-translation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-java-jit-translation.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','python','java','javascript'].includes(language.id)&&row.id==='LANG-17'){
 const scope='Pinned native Z3 QF_BV solver proves equivalence of the declared unsigned recurrence and independent closed form for the fixed finite input domain; actual C, CPython, JVM or V8 artifacts exhaustively reproduce the same 256 outputs and known mutation. This is a fixed model, not general source or compiler correctness.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-translation-model',implementation:'backend/src/formal-fixed-native-translation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-translation-validation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(nativeTranslationLanguages.includes(language.id)&&(['LANG-16','LANG-45'].includes(row.id)||language.id==='python'&&row.id==='LANG-24')){
 const scope=(language.id==='python'?'Actual pinned CPython checked-hash bytecode at optimization levels 0 and 2, not machine-code or arbitrary interpreter semantics. ':'')+'Actual baseline and optimized native compiler artifacts evaluated over all 256 inputs of the fixed finite two-parameter integer domain; independent closed-form exact arithmetic and one deliberately changed source output test sensitivity. Separate signed replay pins the artifact digests, not a general compiler correctness proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-translation-validation',implementation:'backend/src/fixed-native-translation-validation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-translation-validation.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='csharp'&&row.id==='LANG-13'){
 const scope='Actual pinned Roslyn C# 12 semantic binding to enrolled .NET framework metadata for process, file, digest, HTTP, deserialization and assembly load API review, exact source spans and independent signed replay. Dynamic and indirect sites are review observations, not a vulnerability-free finding or generalized taint/security proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-csharp-native-security-api-review',implementation:'backend/src/csharp-security-intelligence.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/csharp-security-intelligence.test.js','backend/tools/CSharpSecurityProbe.cs'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['kotlin','scala'].includes(language.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual pinned fixed Kotlin or Scala JVM17 compilation, bounded classfile and native javap method/opcode/branch/source-line agreement, independent clean-directory classfile and compiler metadata byte reproduction, signed reviewer. Kotlin module and Scala TASTy metadata are opaque digests only; no arbitrary classfile correctness, interpretation, loading or execution.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-jvm-language-artifact',implementation:'backend/src/fixed-jvm-language-artifact.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-jvm-language-artifact.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='csharp'&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual pinned Roslyn deterministic PE32/CLR and portable PDB builds with native metadata/IL instruction, branch, exception and sequence-point projection, independent raw PE RVA and IL digest verification, exact paired artifact reproduction and signed independent replay. No CLR type verification, arbitrary source equivalence, loading or execution.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-csharp-il-provenance',implementation:'backend/src/fixed-csharp-il-provenance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-csharp-il-provenance.test.js','backend/tools/CSharpFixedIlProbe.cs'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='dart'&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual pinned Dart fixed virtual-root kernel and Linux x64 AOT snapshot compilation, bounded kernel header and ELF dynamic symbol ranges, independently compared native readelf projection, two clean reproducible kernel and snapshot artifacts and signed independent replay. No arbitrary kernel interpretation, linked runtime execution, source equivalence or intended-host qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-dart-aot-provenance',implementation:'backend/src/fixed-dart-aot-provenance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-dart-aot-provenance.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['zig','fortran'].includes(language.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual fixed Zig or Fortran Linux x64 relocatable ELF compilation, bounded native function symbol and executable-section byte range decoding, independent readelf symbol projection, clean-directory byte reproduction and signed independent replay. No debug line mapping, arbitrary instruction semantics, linking, execution or intended-host qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-systems-object-provenance',implementation:'backend/src/fixed-systems-object-provenance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-systems-object-provenance.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='rust'&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual fixed Rust no-std Linux x64 relocatable ELF with bounded symbol/table and direct call relocation decoding, independent native readelf symbol/relocation and debug source line projection, paired reproducible builds and signed independent rerun. No arbitrary machine code equivalence, linking, execution or intended-host qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-rust-object-provenance',implementation:'backend/src/fixed-rust-object-provenance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-rust-object-provenance.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='java'&&row.id==='LANG-22'){
 const scope='Actual pinned javac closed multi-file method and reference attribution independently repeated for both source revisions; exact per-file semantic and source identities and reverse old/new native call graphs identify conservative rechecks including changed overload resolution and removed dependencies. Independent signed replay, no arbitrary Java dependency closure or proof/cache authorization.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-java-native-dependency-impact',implementation:'backend/src/java-dependency-review.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/java-dependency-review.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&row.id==='LANG-22'){
 const scope='Actual pinned native Clang dependency-only processing of bounded submitted quoted include manifests, independently compared with direct declared edges and repeated transitive closure across clean directories. Reverse both exact revision graphs for advisory invalidation candidates, including removed paths and edges. Signed replay binds manifest and closure, not a semantic proof or cache authorization; macros, system headers, conditional directives and cycles are refused.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-native-c-include-closure',implementation:'backend/src/native-c-dependency-review.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-c-dependency-review.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&row.id==='LANG-46'){
 const scope='Submitted closed C11/C++17 signed scalar source analyzed with actual pinned Clang declaration, parameter, local and direct function bindings; conservative sensitive origin propagation through immutable local declarations, direct nonrecursive helper calls and integer operations to operator-declared authorized/public sinks. Independent signed replay preserves a leak as a finding, not passing evidence. Unsupported paths, pointer/alias operations, unknown calls and control-flow are refused; no arbitrary source or privacy proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-native-c-privacy-flow',implementation:'backend/src/native-c-privacy-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-c-privacy-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['c','cpp'].includes(language.id)&&row.id==='LANG-46'){
 const scope='Actual pinned native Clang C11/C++17 AST declaration and direct scalar reference bindings for one exact synthetic private/public value flow, explicit authorized and unauthorized sink controls and a mutation that substitutes the public source. Signed independent replay, no arbitrary pointer/alias or privacy proof, native compilation syntax-only and no execution.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-c-privacy',implementation:'backend/src/fixed-native-c-privacy.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-c-privacy.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['javascript','typescript'].includes(language.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Pinned Node/V8 compiles fixed JavaScript or exact TypeScript emit to opaque native script-cache bytes; two clean predictable-mode runs reproduce exact cache digests. Independent native cache acceptance and wrong-length rejection plus independent source/cache digest controls reject same-length substitution or changed bytes without ingestion; separately signed replay. No bytecode decoding, arbitrary cache reuse, generated source execution or production proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-v8-cache-provenance',implementation:'backend/src/fixed-v8-cache-provenance.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-v8-cache-provenance.test.js','backend/tools/v8-fixed-cache-worker.mjs'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='java'&&row.id==='LANG-23'){
 const scope='Actual pinned JDK compiler Trees attribute a fixed original literal, generated direct helper call and synthetic method declaration source ranges, including exact method binding and return type. Native javac compiled classfile and javap invocation provenance reproduce independently; shifted origin control is rejected, generated source is not executed. No arbitrary annotation processor, generator or source proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-java-generated-origin',implementation:'backend/src/fixed-java-generated-origin.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-java-generated-origin.test.js','backend/tools/JavaFixedGeneratedOrigin.java'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='go'&&row.id==='LANG-23'){
 const scope='Actual pinned Go parser and go/types validate a fixed source transformation, exact original literal and generated direct call and synthetic helper source ranges, with shifted origin negative control. Two clean native generator and generated Go object compilations reproduce exact bytes; independent signed replay. Generated source is not executed; no arbitrary go:generate directive, macro or generated-code proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-go-generated-origin',implementation:'backend/src/fixed-go-generated-origin.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-go-generated-origin.test.js','backend/tools/go-fixed-generated-origin.go'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='python'&&row.id==='LANG-23'){
 const scope='Actual pinned CPython AST generation from one exact repository-owned expression, native generated-call bytecode positions compared with the original constant and independently parsed emitted source, explicit synthetic helper location and deliberate shifted-origin mutation. Compile only; no arbitrary generated code, source mapping or execution guarantee.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-python-generated-ast',implementation:'backend/src/fixed-python-generated-ast.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-python-generated-ast.test.js','backend/tools/python-fixed-generated-ast.py'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='python'&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Actual fixed CPython 3.12.8 checked-hash bytecode, independently compiled in-memory projection, native disassembly of bytecode, jump/exception and source line ranges, exact two-directory artifact reproduction and signed independent rerun. No untrusted marshal ingestion, arbitrary bytecode/source equivalence, execution or intended-host qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-python-bytecode-provenance',implementation:'backend/src/fixed-python-bytecode.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-python-bytecode.test.js','backend/tools/python-bytecode-provenance.py'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='java'&&['LANG-26','LANG-27','LANG-28'].includes(row.id)){
 const scope='Bounded Java classfile structure decoding and actual pinned JDK21 fixed compilation with independent native javap projection, exact source/toolchain/artifact digests and two clean-directory reproductions. Independent signed local replay; no JVM type verification, arbitrary source correspondence, deployment or separate intended-host qualification.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-java-classfile-provenance',implementation:'backend/src/fixed-java-classfile.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-java-classfile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(nativeNumericalLanguages.includes(language.id)&&['LANG-16','LANG-30','LANG-31','LANG-36'].includes(row.id)){
 const scope='Actual fixed native numerical operations compare independently specified binary64 bit patterns, exact integer values, expected rounding, cancellation, overflow/underflow, signed zero and language-specific exception or NaN outcomes. Separate signed replay of the immutable suite, no arbitrary execution or general numerical correctness proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-native-numerical-contract',implementation:'backend/src/fixed-native-numerical-contract.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-native-numerical-contract.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='csharp'&&['LANG-13','LANG-46'].includes(row.id)){
 const scope='Pinned Roslyn native semantic and method/parameter symbol identity traces declared sensitive string parameters through new local bindings, closed direct static calls and string concatenation into declared authorized/unauthorized sinks. Exact source spans, independent signed replay; mutation, recursion, branches and dynamic/indirect/external calls remain refused.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-csharp-native-privacy-flow',implementation:'backend/src/csharp-privacy-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/csharp-privacy-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='java'&&['LANG-13','LANG-46'].includes(row.id)){
 const scope='Pinned JDK21 compiler Trees and native executable-element identities trace declared sensitive String parameters through closed direct static calls, local bindings and string concatenation to authorized and unauthorized declared sinks, with exact native source positions and signed replay. Mutations, branching, recursion, indirect and external calls refused; no source execution or general privacy proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-java-native-privacy-flow',implementation:'backend/src/java-privacy-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/java-privacy-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='go'&&['LANG-13','LANG-46'].includes(row.id)){
 const scope='Pinned Go parser and go/types native symbol identities trace declared sensitive string parameters through direct local calls, new immutable bindings and string concatenation into explicitly declared sinks; exact source ranges and signed replay. Control flow, mutation, recursion, external calls and indirect call targets are refused; sink implementation or external authorization is not certified.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-go-native-privacy-flow',implementation:'backend/src/go-privacy-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/go-privacy-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['javascript','typescript','python'].includes(language.id)&&['LANG-13','LANG-46'].includes(row.id)){
 const python=language.id==='python',scope='Actual pinned native '+(python?'CPython AST and symbol table':'TypeScript compiler symbol attribution')+' traces a declared sensitive entry parameter through closed direct calls/local bindings to authorized and unauthorized declared sinks, with exact source spans and unresolved branches/mutations. No arbitrary code execution or general privacy proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-typed-information-flow',implementation:python?'backend/tools/python-information-flow.py':'backend/src/typed-information-flow.js',qualification:'PARTIAL',evidence:{fixtures:[python?'backend/test/python_information_flow_test.py':'backend/test/typed-information-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['go','python'].includes(language.id)&&['LANG-17','LANG-46'].includes(row.id)){
 const scope='Finite disclosure policy over all four sensitive/public and allowed/denied combinations checks actual compiled Go to CPython witness classifications, with independent native solver and deliberate hide-leak, ignore-authorization and public-as-leak mutations. Only the fixed boundary model, not universal source or privacy proof.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-formal-go-python-privacy-boundary',implementation:'backend/src/formal-fixed-go-python-privacy.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-fixed-go-python-privacy.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['go','python'].includes(language.id)&&['LANG-09','LANG-16','LANG-25','LANG-46'].includes(row.id)){
 const scope='Fixed actual compiled Go to CPython JSON transport uses pinned native type-attributed sender flow, exact artifact and packet digests, pinned Python AST sink classification, public and authorized/unauthorized sensitive cases. Independent signed replay; no general privacy guarantee or external services.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-go-python-privacy-boundary',implementation:'backend/src/fixed-go-python-privacy-boundary.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-go-python-privacy-boundary.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['javascript','python'].includes(language.id)&&['LANG-16','LANG-25','LANG-46'].includes(row.id)){
 const scope='Fixed actual native JavaScript to CPython local JSON packet transfer links declared sender parameter sensitivity, observed byte digest and receiver parameter/sink classification with independent signed replay. No general submitted cross-language proof or whole-system guarantee.';
 row={...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-cross-language-information-flow',implementation:'backend/src/fixed-cross-language-information-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fixed-cross-language-information-flow.test.js','backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id==='LANG-17'&&fixedDependencySimulationLanguages.includes(language.id)){
 const scope='Finite implementation-linked local response contract in nine actual native clients; 40 reachable witness transitions for each fixed response policy, Z3/TLC and deliberate stale acceptance, retry, redirect and oversize faults. Only fixed stateless local scenario space, not universal network or source proof.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-formal-local-dependency-policy',implementation:'backend/src/formal-fixed-dependency-simulation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-fixed-dependency-simulation.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['LANG-16','LANG-40'].includes(row.id)&&fixedDependencySimulationLanguages.includes(language.id)){
 const scope='Actual fixed native client simulated local loopback HTTP dependency with accepted, malformed, wrong type, stale, unavailable, redirect, body limit and deadline controls; separately signed replay with exact toolchain and project. No external provider, arbitrary client or universal service fidelity.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-fixed-dependency-simulation',implementation:'backend/src/fixed-dependency-simulation.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-native-runtime-fixture.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(['LANG-01','LANG-12'].includes(row.id)&&frameworkManifestLanguageIds.includes(language.id)){
 const scope='Bounded exact-digest manifest library/framework declarations and version constraints across 14 ecosystems; direct native JS/TS AST imports and closed C/C++ literal header candidates bind to nearest unambiguous manifest and flag undeclared or unresolved references. No resolved package versions, installation, framework runtime or full framework conformance.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-framework-manifest-inventory',implementation:'backend/src/framework-manifest-inventory.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/framework-manifest-inventory.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id==='LANG-14'&&languageReferenceCorpusIds.includes(language.id)){
 const scope='Language-specific deterministic advisory specialist uses registered verification goals and versioned official reference cards; optional operator-supplied adviser can reorder only known requirements subject to bounded timeout and fallback, with gaps explicitly retained. No trained or connected generative model, arbitrary execution or universal engineering qualification.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope,evidence:[...row.evidence,{profileId:'registered-language-specialist-advisor',implementation:'backend/src/language-specialist-advisor.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/language-specialist-advisor.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id==='LANG-15'&&languageReferenceCorpusIds.includes(language.id)){
 const scope='Versioned curated rule cards cite identified official specification or implementation reference, exact edition and card/corpus digests; bounded verification planning lookup and optional exact current signed native language fixture review. Not archived upstream specification text, comprehensive knowledge or source proof.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope,evidence:[...row.evidence,{profileId:'registered-versioned-reference-cards',implementation:'backend/src/language-reference-corpus.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/language-reference-corpus.test.js','backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(!fixedSemanticFixtureIds.includes(language.id))return row;
 const entry=fixedSemanticFixture(language.id);
 if(row.id==='LANG-42'){
  const scope=entry.module==='independent-static-corpus'?'Versioned fixed positive, negative and unresolved control labels compared with exact independently signed native static corpus receipts; counts by control class, explicit absent language scope, fresh verification at aggregation boundary and revocation refusal. Fixed benchmark only, not general semantic accuracy.':'Exact independently signed, versioned positive native fixture with explicit missing negative and unresolved control classes, fresh verification at aggregation boundary and revocation refusal. Not a multi-control corpus or general semantic accuracy.';

  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-static-semantic-calibration',implementation:'backend/src/static-semantic-calibration.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id==='LANG-05'&&entry.module==='independent-static-corpus'){
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.scope+' Fixed independent native static corpus verifies exact typed reference observations and known faulty source without execution.',evidence:[...row.evidence,{profileId:entry.adapterId,implementation:'backend/src/independent-static-corpus.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-semantic-fixture-profile.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id==='LANG-19'){
  const scope='Versioned fixed adapter/reviewer registry accepts all 47 registered identities via one immutable fixture interface, exact toolchain and source closure, dual-signed protected enrollment, durable reviewer receipt and revocation fence. No arbitrary plugin or unrestricted language onboarding.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'governed-fixed-adapter-registration',implementation:'backend/src/governed-semantic-fixture-profile.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-semantic-fixture-profile.test.js'],nativeImplementation:'backend/src/'+entry.module+'.js',independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(row.id!=='LANG-20')return row;
 const scope='Fixed native static semantic observation bound to exact source, toolchain and project; separately launched reviewer process with distinct enrolled Ed25519 key independently reproduces the report, durable receipt rejects altered identity. Same-host fixed evidence only; broader submitted semantics, separate physical reviewer and tool conformance are not qualified.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'governed-fixed-semantic-review',implementation:'backend/src/governed-semantic-fixture-profile.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/governed-semantic-fixture-profile.test.js'],nativeImplementation:'backend/src/'+entry.module+'.js',independentQualification:'FIXED_SEPARATE_PROCESS_ONLY'}}]};
}

function withWasmHostContractEvidence(language,row){
 if(!['webassembly','javascript'].includes(language.id)||!['LANG-09','LANG-10','LANG-16','LANG-21','LANG-49'].includes(row.id))return row;
 const scope='Actual WABT assembled fixed WebAssembly module called from native V8 JavaScript host, typed i32/i64 callbacks, shared memory readback, bounded growth, out-of-range trap, missing/wrong import and propagated host exception controls. No arbitrary submitted execution or general isolation guarantee.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-wasm-js-host-contract',implementation:'backend/src/wasm-host-contract.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/wasm-host-contract.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withProtobufCrossRuntimeEvidence(language,row){
 if(language.id==='protobuf'&&['LANG-31','LANG-32'].includes(row.id)){
 const scope='Actual isolated-process V8 precise block coverage steers bounded deterministic synthetic fixed Account wire mutation corpus; independent protobufjs reference compares every admitted scalar and repeated value and range. Reference acceptance outside the deliberately closed profile stays separate from mismatches. No arbitrary input, exhaustive wire grammar or coverage guarantee.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope,evidence:[...row.evidence,{profileId:'registered-fixed-protobuf-coverage-fuzz',implementation:'backend/src/protobuf-coverage-fuzz.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/protobuf-coverage-fuzz.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='protobuf'&&row.id==='LANG-17'){
 const scope='Real implementation-linked fixed Account wire model, native Z3 and TLC checks 24 reachable actual field decoder transitions and deliberately faulty duplicate/truncation/oracle policies. Finite declared fixture assumptions only; no arbitrary schema correctness or universal proof.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope,evidence:[...row.evidence,{profileId:'registered-protobuf-formal-field-flow',implementation:'backend/src/formal-protobuf-field-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/formal-protobuf-field-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(language.id==='protobuf'&&row.id==='LANG-07'){
 const scope='Fixed Account schema data-flow traces actual scalar and repeated field tags, length and payload byte spans across native protoc Java/Python and protobufjs producers, independently checks raw values and exact field-flow oracle; rejects duplicate, malformed and unknown wire fields. Declarative data-flow only, no general executable control-flow or full wire grammar.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope,evidence:[...row.evidence,{profileId:'registered-protobuf-fixed-wire-dataflow',implementation:'backend/src/protobuf-wire-dataflow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/protobuf-wire-dataflow.test.js','backend/test/protobuf-cross-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(!['protobuf','javascript','python','java'].includes(language.id)||!(['LANG-09','LANG-49'].includes(row.id)||(language.id==='protobuf'&&row.id==='LANG-16')))return row;
 const scope='Actual protoc-generated Python and Java implementations cross-encode/decode fixed proto3 wire with protobufjs, exact independent byte/value oracle, signed-int versus zigzag schema drift, wrong oracle and malformed bytes. No arbitrary services, all schema evolution or production protocol guarantee.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-protobuf-cross-runtime',implementation:'backend/src/protobuf-cross-runtime.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/protobuf-cross-runtime.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withNativeResourceLifecycleEvidence(language,row){
 if(!['c','python','dart','csharp','java'].includes(language.id)||!['LANG-10','LANG-16','LANG-21'].includes(row.id))return row;
 const java=language.id==='java', scope='Actual fixed native C handle counter exercised through '+(java?'Java JNI':language.id==='c'?'Python, Dart, C# and Java JNI':language.id)+' with normal and exceptional cleanup, deliberately leaked lease counter, stale handle and duplicate release rejection, and wrong oracle. No real OS resource leak, arbitrary customer execution or general memory/lifetime proof.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:java?'registered-native-jni-resource':'registered-cross-runtime-native-resource',implementation:java?'backend/src/native-jni-abi.js':'backend/src/native-cross-runtime-abi.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-cross-runtime-resource.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withNativeCrossRuntimeAbiEvidence(language,row){
 if(!['LANG-09','LANG-16','LANG-49'].includes(row.id))return row;
 const profiles=[];
 if(['c','python','dart','csharp'].includes(language.id))profiles.push({profileId:'registered-cross-runtime-c-aggregate-abi',implementation:'backend/src/native-cross-runtime-abi.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-cross-runtime-abi.test.js'],independentQualification:'NOT_QUALIFIED'}});
 if(['c','java'].includes(language.id))profiles.push({profileId:'registered-native-jni-abi',implementation:'backend/src/native-jni-abi.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-jni-abi.test.js'],independentQualification:'NOT_QUALIFIED'}});
 if(!profiles.length)return row;
 const scope=language.id==='java'?'Actual javac JNI descriptor/generated header, native C signature/linker export and JVM primitive invocation; mismatched signature/export/oracle rejected. No arbitrary JNI or universal ABI guarantee.':language.id==='c'?'Actual fixed C aggregate interoperability with Python ctypes, Dart FFI, C# marshaling and Java JNI primitive descriptor, native field readback and by-value checks with layout/signature/export/oracle rejection. No arbitrary customer FFI.':'Actual fixed C aggregate interoperability: native shared object, observed consumer layout/field readback, safe by-value call and layout/export/oracle negative controls; Dart confirms size/field widths and real readback, not separate offsets/alignment. No arbitrary customer FFI.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,...profiles]};
}

function withShellDockerStaticEvidence(language,row){
 if(language.id==='matlab'&&['LANG-05','LANG-21'].includes(row.id)){
  const scope='Actual GNU Octave fixed trusted scalar and vector class/dimension observations distinguish double, int32, single, logical and character, with a deliberately wrong oracle rejected. Runtime observations of immutable fixture only; no inferred submitted source types or proprietary MATLAB qualification.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'registered-octave-native-types',implementation:'backend/src/dynamic-native-static.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/dynamic-native-static.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
 }
 if(!['shell','dockerfile'].includes(language.id)||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
 const shell=language.id==='shell';
 const scope=shell?'Actual pinned Bash syntax check and ShellCheck static array-to-scalar assignment, unindexed array expansion and unresolved-reference diagnostics link closed declaration/reference domains to exact source coordinates. No shell execution or general type system.':'Actual pinned Dockerfile AST source operands and closed static declared string, port/protocol, numeric user/group, absolute volume/workdir path and stop-signal domain validation; no daemon, build or image execution.';
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:shell?'submitted-shell-native-static-types':'submitted-dockerfile-static-types',implementation:shell?'backend/src/shell-closed-static-types.js':'backend/src/dockerfile-static-types.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/config-shell-static-types.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withDynamicNativeStaticEvidence(language,row){
 const scope={
  php:'Actual pinned PHP OPcache compile-only native CV parameter/local registers, scalar integer/float operands and return-type verification opcodes linked to closed declared functions. No function invocation or general dynamic type inference.',
  ruby:'Actual RubyVM native parse AST lexical local assignment/reference offsets, literal Integer/Float/String/Boolean node observations and scope inventory. No function invocation or general dynamic type inference.',
  lua:'Actual luac compile-only integer/boolean load instructions, native float/string constant table kinds and lexical register ranges bound to closed scalar source assignments. No Lua execution or general dynamic typing.',
  matlab:'Actual GNU Octave native parse and function-handle source identity and input/output arity for a closed function, with native syntax rejection. No invocation, inferred variable type, proprietary MATLAB, or general binding claim.'
 }[language.id];
 if(!scope||!(language.id==='matlab'?['LANG-06','LANG-21']:['LANG-05','LANG-06','LANG-21']).includes(row.id))return row;
 return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-dynamic-native-static',implementation:'backend/src/dynamic-native-static.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/dynamic-native-static.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withSwiftClosedEvidence(language,row){
  if(language.id!=='swift'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled Swift native typechecked AST function interfaces, integer parameter/local types, scoped native declaration-reference target positions, direct calls and arithmetic operator references. Native incorrect operand and unresolved name diagnostics; external imports/recursion refused. No executable output or universal semantics claim.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-swift-native-ast',implementation:'backend/src/swift-closed-ast.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/swift-closed-ast.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withWasmClosedFlowEvidence(language,row){
  if(language.id!=='webassembly'||!['LANG-07','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned WABT assembled and V8 engine-validated core binary structured block/loop/if control frames, branch depth targets, conditional and fallthrough edges at actual byte offsets mapped to exact admitted WAT instructions, with native branch-depth and stack-validation rejection. No instantiation, execution or dynamic reachability proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-wasm-native-control-flow',implementation:'backend/src/wasm-closed-control-flow.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/wasm-closed-control-flow.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withWebSemanticEvidence(language,row){
  if(!['html','css'].includes(language.id)||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled parse5 DOM source spans plus typed closed HTML attribute/IDRef domains, CSS-tree positive property grammar type traces and scoped compound/child/descendant selector binding to explicit HTML elements. Invalid enum/integer/IDRef/value and unmatched selector diagnostics. Static only; no browser computed style, cascade, scripts or external resources.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-web-static-semantic-bindings',implementation:'backend/src/web-closed-semantic-bindings.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/web-closed-semantic-bindings.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withJuliaClosedEvidence(language,row){
  if(language.id!=='julia'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned JuliaSyntax native token source coordinates and native unoptimized typed IR establish scoped local slots, inferred integer parameter/local/return types, direct call and arithmetic identities, and actual unresolved global evidence. Closed function definitions compiled/inferred without invocation, no foreign packages or universal type guarantee.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-julia-native-typed-ir',implementation:'backend/src/julia-closed-ir.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/julia-closed-ir.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withAssemblyClosedEvidence(language,row){
  if(language.id!=='assembly'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled GNU assembler/readelf/objdump native x86-64 relocatable object typed symbol sizes, decoded register operand widths, source-bound PC-relative relocation target and physical source listing. Native incompatible register width diagnostics and foreign symbol/syscall refusal. No linking, execution or general assembly proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-assembly-native-relocations',implementation:'backend/src/assembly-closed-relocations.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/assembly-closed-relocations.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withClojureClosedEvidence(language,row){
  if(language.id!=='clojure'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled JVM Clojure tools.reader and native analyzer AST bind distinct shadowed primitive-long parameters and local variables using compiler identities, native long arithmetic resolution and inferred return type, with exact reader source ranges and actual unresolved var diagnostics. No user function invocation, arbitrary macros/interop, or general dynamic type proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-clojure-native-analyzer',implementation:'backend/src/clojure-closed-analyzer.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/clojure-closed-analyzer.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withPowerShellClosedEvidence(language,row){
  if(language.id!=='powershell'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual native PowerShell parser AST, compiler VariableAnalysis scope slots, static typed parameter/local annotations and AST type inference with RuntimePermissions.None confirm closed integer references/expressions and static named call candidates at physical source ranges. Native parser and unresolved variable diagnostics, no customer script execution or general dynamic dispatch/type proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-powershell-native-analysis',implementation:'backend/src/powershell-closed-analysis.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/powershell-closed-analysis.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withRClosedEvidence(language,row){
  if(language.id!=='r'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual native R parser symbol token ranges, codetools lexical global/free-variable observations and native compiled bytecode GETVAR/SETVAR/GETFUN symbol operations establish bounded function-local bindings and calls without invoking function bodies. Native parsed integer, double, logical and character literal kinds match exact token spans, with native free-variable diagnostics; no arbitrary evaluation, inferred dynamic variable type proof or general execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-r-native-bytecode',implementation:'backend/src/r-closed-bytecode.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/r-closed-bytecode.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withElixirClosedEvidence(language,row){
  if(language.id!=='elixir'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled Elixir quoted parser and compiler backend abstract AST bind closed local function parameters, variables and direct calls with scoped backend stamps and native parser source ranges. Legacy backend lines matched to native parser columns; actual undefined variable diagnostics and macro/import refusal. Native quoted and BEAM abstract AST agree on integer, float and boolean literals, matched to exact admitted source spans and actual parsed scalar declaration specs. No general inferred type checking, arbitrary imports/macros or customer function invocation.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-elixir-native-compiler',implementation:'backend/src/elixir-closed-compiler.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/elixir-closed-compiler.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withErlangClosedEvidence(language,row){
  if(language.id!=='erlang'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual Erlang scanner/parser, lint and native Core compiler establish closed clause variable bindings and source-bound local calls, native parsed scalar spec types, integer/float/boolean-atom source literals and native Core constant kinds, with native unbound variable diagnostics. No general inferred type checking, arbitrary parse transforms, foreign modules, BEAM execution or universal proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-erlang-native-core',implementation:'backend/src/erlang-closed-compiler.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/erlang-closed-compiler.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withObjectiveCClosedEvidence(language,row){
  if(language.id!=='objective-c'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled native Clang Objective-C semantic AST class interface and implementation linkage, typed same-named distinct scoped parameter identities, and native static class receiver/selector with unique admitted declaration and argument types; physical source ranges and native wrong scalar return diagnostics. No dynamic dispatch guarantee, arbitrary imports, runtime or universal proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-objective-c-native-ast',implementation:'backend/src/objective-c-closed-ast.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/objective-c-closed-ast.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withHaskellClosedEvidence(language,row){
  if(language.id!=='haskell'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled GHC renamer AST native stamped declaration/reference names and actual typechecker integer function signatures bind same-named scoped parameters, locals, direct calls, signature names and operators to exact physical source ranges. Native incompatible scalar diagnostics; unknown, imported and recursive mechanisms refused. No arbitrary build, execution or general semantic proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-haskell-native-renamer',implementation:'backend/src/haskell-closed-renamer.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/haskell-closed-renamer.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withOcamlClosedEvidence(language,row){
  if(language.id!=='ocaml'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled OCaml compiler typedtree native stamped declaration/reference identities bind scoped integer parameters, locals, direct calls and native inferred integer function signatures with exact source ranges; incompatible native operand diagnostics and unknown/external/recursive admission controls. No arbitrary modules, runtime or universal semantic guarantee.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-ocaml-native-typedtree',implementation:'backend/src/ocaml-closed-typedtree.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/ocaml-closed-typedtree.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withTerraformClosedEvidence(language,row){
  if(language.id!=='terraform'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned Terraform provider-free native plan DAG verifies variable/local/output declarations and source-bound direct reference edges, with native planned numeric output types/values and incompatible variable default diagnostics. Explicit no resources, provider, apply, external source or deployment. No general Terraform or infrastructure proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-terraform-provider-free-dependencies',implementation:'backend/src/terraform-closed-dependencies.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/terraform-closed-dependencies.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withHdlClosedEvidence(language,row){
  if(!['verilog','systemverilog'].includes(language.id)||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual Icarus compile-only elaborated native named packed-vector widths, signedness, directions and scoped direct combinational ADD/BUFFER links; exact source token ranges matched to native named connectivity. Native SystemVerilog unresolved multiple-driver diagnostics and outside mechanism refusal. No simulation, synthesis, arbitrary hardware or universal execution proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-hdl-native-netlist',implementation:'backend/src/hdl-closed-netlist.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/hdl-closed-netlist.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withVhdlClosedEvidence(language,row){
  if(language.id!=='vhdl'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled GHDL semantic XML binds closed generic scalar entity ports, function parameters, types and native declaration/reference/call identities to exact source spans; native incompatible argument diagnostics retained and external mechanisms refused. No simulation, synthesis, arbitrary execution or whole hardware proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-vhdl-ghdl-semantics',implementation:'backend/src/vhdl-closed-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/vhdl-closed-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withCobolNativeEvidence(language,row){
  if(language.id!=='cobol'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual native GnuCOBOL closed syntax-only compiler listing typed numeric/alphanumeric storage category, picture, size, program labels and explicit data read/write native line cross-references matched to source token ranges; nonnumeric compute diagnostics and unknown/external source denied. No general COBOL or runtime proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-cobol-native-symbols',implementation:'backend/src/cobol-native-symbols.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/cobol-native-symbols.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withAdaClosedEvidence(language,row){
  if(language.id!=='ada'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual enrolled GNAT semantic-check ALI cross-reference artifact binds closed scalar nested function, parameter and local declarations/types, actual direct call and scoped variable references with exact ASCII UTF-8 source spans. Native type errors and external/unknown calls rejected; no code execution or general Ada proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-ada-native-gnat-xref',implementation:'backend/src/ada-closed-xref.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/ada-closed-xref.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withFortranClosedEvidence(language,row){
  if(language.id!=='fortran'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual native gfortran frontend namespace dump on closed submitted scalar module, actual integer/real result/parameter/local symbols, scoped references and direct procedure calls, incompatible argument diagnostic source coordinates. No invented source spans, external modules, linking or execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-fortran-native-symbols',implementation:'backend/src/fortran-closed-symbols.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fortran-closed-symbols.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withZigClosedIrEvidence(language,row){
  if(language.id!=='zig'||!['LANG-05','LANG-06','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned Zig compiler LLVM IR closed scalar submitted functions and debug local types, direct function target and argument/return signatures, actual compiler declaration and call coordinates, incompatible native type errors. Closed grammar excludes arbitrary imports and compile-time mechanisms; optimized-away evidence partial, no customer execution or complete language proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-zig-native-closed-ir',implementation:'backend/src/zig-closed-ir.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/zig-closed-ir.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withFSharpClosedEvidence(language,row){
  if(language.id!=='fsharp'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned FSharp Compiler Service ordered submitted multi-file ParseAndCheckProject symbol uses, scalar function signatures and inferred local types, physical source/declaration ranges, cross-file function reference dependency edges, native type/order errors and outside symbol refusal. No submitted FSI execution, arbitrary packages or runtime call proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-fsharp-native-closed-semantics',implementation:'backend/src/fsharp-closed-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/fsharp-closed-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withPythonSecurityEvidence(language,row){
  if(language.id!=='python'||row.id!=='LANG-13')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Native pinned CPython compiler and symbol-table attribution of closed standard-library shell invocation and actual builtin eval/exec with direct parameter/local string origin, exact UTF-8 source spans, imported aliases and negative shadow/branch/no-shell controls. No external module or customer execution; no vulnerability absence proof.',evidence:[...row.evidence,{profileId:'submitted-python-native-security-intelligence',implementation:'backend/tools/python-security-intelligence.py',qualification:'PARTIAL',evidence:{fixtures:['backend/test/python_security_intelligence_test.py'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withScriptSecurityEvidence(language,row){
  if(!['javascript','typescript'].includes(language.id)||row.id!=='LANG-13')return row;
  const scope='Actual pinned TypeScript/JavaScript compiler binds native eval and Function constructor symbols against the pinned library; bounded straight-line parameter/const string provenance, exact source spans and negative shadow/alias/branch controls. Registered independent sample evidence, no execution or vulnerability absence proof.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-js-ts-native-dynamic-code-security',implementation:'backend/src/typescript-security-intelligence.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/typescript-security-intelligence.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withNativeMemoryAnalyzerEvidence(language,row){
  if(!['c','cpp'].includes(language.id)||!['LANG-10','LANG-13'].includes(row.id))return row;
  const scope='Actual native GCC C/C++ analyzer of closed malloc/free submitted functions records source-bound use-after-free, double free, allocation leak and null dereference diagnostic event paths; registered independent sample review; clean fixtures only no findings, compiler rejection/complexity separate. No execution, universal memory safety or vulnerability absence claim.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-native-gcc-memory-analyzer',implementation:'backend/src/native-memory-analyzer.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/native-memory-analyzer.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withKotlinClosedIrEvidence(language,row){
  if(language.id!=='kotlin'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual pinned Kotlin compiler pre-lowering attributed IR for closed submitted multi-file scalar functions: inferred locals, nullable types, resolved overload signatures, scoped value references and call dependency edges; native nullability and missing declaration diagnostics. No exact AST source spans, customer execution or full Kotlin semantics.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-kotlin-native-ir-semantics',implementation:'backend/src/kotlin-closed-ir.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/kotlin-closed-ir.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withJavaClosedEvidence(language,row){
  if(language.id!=='java'||!['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id))return row;
  const scope='Actual native javac compiler attribution for bounded closed submitted multi-file static scalar methods: overload targets, local/parameter symbols and inferred types, argument widening, declaration/reference ranges and cross-file call dependency edges. No arbitrary packages, annotation processors, source generation or execution.';
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:row.evidence.length?row.scope+' '+scope:scope,evidence:[...row.evidence,{profileId:'submitted-java-native-closed-semantics',implementation:'backend/src/java-closed-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/java-closed-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withDartFutureEvidence(language,row){
  if(language.id!=='dart'||row.id!=='LANG-11')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Actual Dart analyzer Future<T> direct call type/navigation attribution, exact source and target ranges, native unawaited_futures and discarded_futures findings with fixed lint configuration and pinned SDK async library. No-lint observations are not safety proofs; suppression/external calls refused.',evidence:[...row.evidence,{profileId:'submitted-dart-future-lints',implementation:'backend/tools/dart-closed-analysis.mjs',qualification:'PARTIAL',evidence:{fixtures:['backend/test/dart-future-intelligence.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withCSharpAsyncEvidence(language,row){
  if(language.id!=='csharp'||row.id!=='LANG-11')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Actual pinned Roslyn Task and Task<T> type binding for closed static direct calls, exact source and declaration ranges, awaited/forwarded/floating/straight-line local consumption; compiler diagnostics and unresolved/external consumer boundaries. No runtime schedule, race or general task proof.',evidence:[...row.evidence,{profileId:'submitted-csharp-roslyn-task-semantics',implementation:'backend/tools/CSharpClosedSemantics.cs',qualification:'PARTIAL',evidence:{fixtures:['backend/test/csharp-async-intelligence.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withGoConcurrencyEvidence(language,row){
  if(language.id!=='go'||row.id!=='LANG-11')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Actual Go types compiler checks physical source ranges, typed channel direction/element, make/send/receive/close, select arms and direct goroutine declaration; invalid operations rejected, unresolved calls partial. No scheduling, race/deadlock or general runtime proof.',evidence:[...row.evidence,{profileId:'submitted-go-typed-channel-concurrency',implementation:'backend/tools/go-syntax/concurrency.go',qualification:'PARTIAL',evidence:{fixtures:['backend/tools/go-syntax/concurrency_test.go','backend/test/go-channel-intelligence.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withPythonAsyncEvidence(language,row){
  if(language.id!=='python'||row.id!=='LANG-11')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Actual CPython compiler and symbol-table observations for closed direct coroutine calls; awaited, discarded, returned-unawaited, and immediate stored consumption. Fixed positional arity and exact UTF-8 ranges; unresolved scopes/consumers remain partial, not runtime scheduling or race proof.',evidence:[...row.evidence,{profileId:'submitted-python-coroutine-semantics',implementation:'backend/tools/python-async-intelligence.py',qualification:'PARTIAL',evidence:{fixtures:['backend/test/python_async_intelligence_test.py'],independentQualification:'NOT_QUALIFIED'}}]};
}

function withAsyncPromiseEvidence(language,row){
  if(!['javascript','typescript'].includes(language.id)||row.id!=='LANG-11')return row;
  return {...row,status:'PARTIALLY_IMPLEMENTED',scope:'Actual pinned TypeScript compiler semantic attribution of closed JS/TS promise-returning submitted calls, awaited/floating/returned/const-stored and unshadowed Promise.all joining, exact UTF-8 source ranges with compiler type checks. Unresolved consumers explicit; no runtime scheduling, rejection analysis or concurrency proof.',evidence:[...row.evidence,{profileId:'submitted-ts-js-async-promise-semantics',implementation:'backend/src/typescript-async-semantics.js',qualification:'PARTIAL',evidence:{fixtures:['backend/test/typescript-async-semantics.test.js'],independentQualification:'NOT_QUALIFIED'}}]};
}

// These are exact successful fixture jobs, not independent production or
// language-wide qualification. Retain the original evidence and row status.
const hostedFixtureRuns = new Map([
  ['submitted-csharp-roslyn-closed-semantic',{revision:'fbd1759549b323f116ea53baf22c9f42183a534a',runId:'53265671637',job:'managed-dotnet-runtime',jobId:'164954434713'}],
  ...['registered-solidity-ast-types','registered-vyper-annotated-ast-types'].map(id=>[id,{revision:'253b86d599fe3377fff61129552963a6704e7840',runId:'53265121768',job:'config-in-memory-evm',jobId:'164952807266'}]),
  ['submitted-dart-native-closed-semantics',{revision:'1f28379cb546f48d20abf4c6c26c71fe2081c3e8',runId:'53266418186',job:'managed-dart-runtime',jobId:'164956851862'}],
  ['registered-verification-strategy',{revision:'1f28379cb546f48d20abf4c6c26c71fe2081c3e8',runId:'53266418186',job:'backend-tests',jobId:'164956851424'}],
  ['wasm-numeric-function-signatures',{revision:'e95c4dd39529ab4c0fefeefc1c3ad2de20babb75',runId:'53262740336',job:'backend-tests',jobId:'164945234096'}],
  ['python-closed-scalar-annotations',{revision:'3752d61f0fd281f9ff070791c5db509f5eb6a678',runId:'53263706413',job:'python-same-scope-loads',jobId:'164948242276'}],
  ['rust-registered-mir-types',{revision:'729b1078e6b3583e2759dc674c41512570731b81',runId:'53263740286',job:'systems-language-frontends',jobId:'164948432796'}],
  ['registered-script-native-runtime',{revision:'7bbc710dd4597c9a36f18290e329cb29ef69e3fb',runId:'53258013775',job:'scripting-language-frontends',jobId:'164930277574'}],
  ['registered-compiled-runtime',{revision:'924ab287f0ee38ce7a4437fa4dc258dc18037a2d',runId:'53259020491',job:'systems-language-frontends',jobId:'164933511428'}],
  ['registered-engine-runtime',{revision:'924ab287f0ee38ce7a4437fa4dc258dc18037a2d',runId:'53259020491',job:'backend-tests',jobId:'164933511694'}],
  ...['yaml-declared-schema','dockerfile-declared-context','protobuf-wire-fixture'].map(id=>[id,{revision:'17db6a818c7091395ec5759a0e6b04cf1229dea7',runId:'53259642436',job:'backend-tests',jobId:'164935466377'}]),

  ['registered-native-compiler-bindings', {revision:'991e1fdb29789aadf85875bb7d2f50b562c55d16',runId:'53254594621',job:'systems-language-frontends',jobId:'164919439592'}],
  ['sql-declared-joined-select', {revision:'782bebb72cedcb047feddd9ae0b2dc27777020f0',runId:'53255176700',job:'backend-tests',jobId:'164921284200'}],
  ['graphql-declared-read-only-document', {revision:'0e0e3555bf7ec6b3035eda4338a40a763b10dbd1',runId:'53255967704',job:'backend-tests',jobId:'164923804331'}],
  ['registered-java-compiler-bindings', {revision:'3d8f53b9bdbf579fb62c98507a7e59087b610ce7',runId:'53256429410',job:'systems-language-frontends',jobId:'164925276058'}],
]);
function withHostedFixtureEvidence(row,languageId) {
  const configGroup=languageId==='terraform'?['config-terraform-plan','164943851991']:languageId==='yaml'?['backend-tests','164943852033']:languageId==='dockerfile'?['docker-end-to-end','164943852336']:['solidity','vyper'].includes(languageId)?['config-in-memory-evm','164943851962']:null;
  const specializedGroup=['zig','kotlin'].includes(languageId)?['specialized-zig-kotlin','164941298108']:['swift','objective-c'].includes(languageId)?['specialized-native-apple-languages','164941298149']:languageId==='julia'?['specialized-julia','164941298178']:languageId==='matlab'?['specialized-octave','164941298195']:null;
  const managedGroup=languageId==='scala'?['systems-language-frontends','164940984916']:languageId==='dart'?['managed-dart-runtime','164940984758']:['csharp','fsharp'].includes(languageId)?['managed-dotnet-runtime','164940984699']:['powershell','clojure'].includes(languageId)?['managed-script-runtimes','164940984486']:null;
  const group=['fortran','ada','cobol'].includes(languageId)?['compiled','164937353406']:
    ['haskell','ocaml','r','elixir','erlang'].includes(languageId)?['functional','164937353358']:
    ['verilog','systemverilog','vhdl'].includes(languageId)?['hardware','164937353451']:null;
  return {...row, evidence:row.evidence.map(profile=>{
    const run=profile.profileId==='registered-config-runtime'&&configGroup?
      {revision:'72b8ea57444bf30b95f7c576ab6eece116198386',runId:'53262293275',job:configGroup[0],jobId:configGroup[1]}:
      profile.profileId==='registered-specialized-runtime'&&specializedGroup?
      {revision:'7496341d5a1534ae4641def55a889a922d4eca06',runId:'53261482194',job:specializedGroup[0],jobId:specializedGroup[1]}:
      profile.profileId==='registered-managed-runtime'&&managedGroup?
      {revision:'8d0041e86b515103a816ce98070cc4436c13e590',runId:'53261377930',job:managedGroup[0],jobId:managedGroup[1]}:
      profile.profileId==='registered-additional-runtime'&&group?
      {revision:'1184c680797678fcc1ff0e6be8441f7cdbbf73a5',runId:'53260229739',job:'additional-language-runtimes ('+group[0]+')',jobId:group[1]}:
      hostedFixtureRuns.get(profile.profileId);
    return run ? {...profile,qualification:'FIXTURE_QUALIFIED',evidence:{...profile.evidence,workflow:'.github/workflows/ci.yml',...run}} : profile;
  })};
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
    requirements: ids.map(id => withIndependentSemanticReviewCoverage(language,withWasmHostContractEvidence(language,withProtobufCrossRuntimeEvidence(language,withNativeResourceLifecycleEvidence(language,withNativeCrossRuntimeAbiEvidence(language,withShellDockerStaticEvidence(language,withDynamicNativeStaticEvidence(language,withHostedFixtureEvidence(withSwiftClosedEvidence(language,withWasmClosedFlowEvidence(language,withWebSemanticEvidence(language,withJuliaClosedEvidence(language,withAssemblyClosedEvidence(language,withClojureClosedEvidence(language,withPowerShellClosedEvidence(language,withRClosedEvidence(language,withElixirClosedEvidence(language,withErlangClosedEvidence(language,withObjectiveCClosedEvidence(language,withHaskellClosedEvidence(language,withOcamlClosedEvidence(language,withTerraformClosedEvidence(language,withHdlClosedEvidence(language,withVhdlClosedEvidence(language,withCobolNativeEvidence(language,withAdaClosedEvidence(language,withFortranClosedEvidence(language,withZigClosedIrEvidence(language,withFSharpClosedEvidence(language,withPythonSecurityEvidence(language,withScriptSecurityEvidence(language,withNativeMemoryAnalyzerEvidence(language,withKotlinClosedIrEvidence(language,withJavaClosedEvidence(language,withDartFutureEvidence(language,withCSharpAsyncEvidence(language,withGoConcurrencyEvidence(language,withPythonAsyncEvidence(language,withAsyncPromiseEvidence(language,withRustCAbiEvidence(language,withAdapterGovernanceEvidence(language,withRustOwnershipEvidence(language,withDartClosedEvidence(language,withVerificationStrategyEvidence(language,withCSharpClosedEvidence(language,withSolidityAstEvidence(language,withRustMirEvidence(language,withPythonScalarTypeEvidence(language,withWasmFunctionEvidence(language,withConfigRuntimeEvidence(language,withReviewEvidence(language, requirementRow(language, id)))))))))))))))))))))))))))))))))))))))))))),language.id))))))))),
  }));
  return structuredClone({
    schemaVersion: 1, scope: 'REGISTERED_LANGUAGE_REQUIREMENT_TRACE',
    requirements: ids.map(id => definitions.get(id)),
    languages, summary: summarizeRequirements(languages),
    ...(languageId===undefined?{crossCutting:[{
      requirementId:'LANG-41',status:'PARTIALLY_IMPLEMENTED',scope:'Separate custom declarative dialect onboarding; not a promotion of any existing language matrix cell. Protected dual-signed versioned grammar/specification/license/custody, bounded static records, monotonic versions, revocation and exact source observations. No arbitrary grammars, external code, executable adapters or full proprietary language coverage.',
      implementation:'backend/src/declarative-dsl-onboarding.js',operatorCommand:'scripts/testlab-declarative-dsl.mjs',fixtures:['backend/test/declarative-dsl-onboarding.test.js'],independentQualification:'NOT_QUALIFIED'
    }]}:{}),
    productionReady: false,
  });
}
