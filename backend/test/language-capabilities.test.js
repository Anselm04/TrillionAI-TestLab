import assert from 'node:assert/strict';
import { access } from 'node:fs/promises';
import { test } from 'node:test';
import { catalogLanguageCapabilities } from '../src/language-capabilities.js';
import { listLanguageCatalog } from '../src/language-intelligence.js';

test('language execution coverage is separate from source identification and run results', () => {
  const registry = catalogLanguageCapabilities();
  assert.equal(registry.coverageSchemaVersion, 2);
  assert.equal(registry.productionReady, false);
  assert.equal(registry.parsing, 'PARTIAL');
  assert.equal(registry.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.deepEqual(registry.unlistedLanguage, {
    qualification: 'UNSUPPORTED',
    runStatus: 'NOT_EXECUTED',
  });
  assert.deepEqual(
    registry.languages.map(({ coverage, ...language }) => language),
    listLanguageCatalog(),
  );

  for (const { id, coverage } of registry.languages) {
    assert.equal(coverage.runStatus, 'NOT_EXECUTED', id);
    assert.equal(coverage.parsing.runStatus, 'NOT_EXECUTED', id);
    assert.notEqual(coverage.qualification, 'PASSED', id);
    if (id === 'javascript') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.deepEqual(coverage.executionProfiles.map(profile => profile.id), [
        'node.builtin-test', 'qemu-node',
      ]);
      assert.equal(coverage.parsing.qualification, 'FIXTURE_QUALIFIED');
      assert.deepEqual(coverage.parsing.capabilities, ['DECLARATIONS', 'IMPORTS']);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.id), [
        'javascript-bounded-declaration-scan', 'typescript-6.0.3-javascript-syntax',
      ]);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.evidence.runId), [
        '48533085600', '48540748491',
      ]);
      assert.equal(coverage.parsing.profiles[1].evidence.revision, '73e28959617c3fbb7fdc92f81a20356d8145c2a5');
      assert.ok(coverage.parsing.limitations.some(limit => /not an ECMAScript grammar/i.test(limit)));
    } else if (id === 'python') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'FIXTURE_QUALIFIED');
      assert.deepEqual(coverage.parsing.capabilities, ['AST', 'SYMBOLS', 'REFERENCES', 'IMPORTS']);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.id), [
        'cpython-3.12.8-ast', 'cpython-3.12.8-qemu',
      ]);
      assert.ok(coverage.parsing.limitations.some(limit => /not name resolution/i.test(limit)));
      assert.equal(coverage.boundedFlow.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.boundedFlow.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.boundedFlow.scope, 'SINGLE_FILE');
      assert.equal(coverage.boundedFlow.profiles[0].id, 'cpython-3.12.8-bounded-flow');
      assert.equal(coverage.boundedFlow.profiles[0].evidence.runId, '48713122832');
      assert.equal(coverage.boundedFlow.profiles[0].evidence.revision, 'f161acdbda2106837c5be87aab848819711fc6b6');
      assert.equal(coverage.boundedFlow.profiles[0].evidence.job, 'python-bounded-flow');
      assert.deepEqual(coverage.boundedFlow.profiles[0].evidence.fixtures, [
        'backend/test/python_bounded_flow_test.py',
      ]);
      assert.ok(coverage.boundedFlow.limitations.some(limit => /not semantic analysis/i.test(limit)));
      assert.ok(coverage.boundedFlow.limitations.some(limit => /not whole-system assurance/i.test(limit)));
      assert.ok(coverage.boundedFlow.limitations.some(limit => /48524886699/i.test(limit)));
      assert.equal(coverage.exceptionFlow.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.exceptionFlow.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.exceptionFlow.profiles[0].id, 'cpython-3.12.8-exception-syntax');
      assert.equal(coverage.exceptionFlow.profiles[0].evidence.runId, '48714954909');
      assert.equal(coverage.exceptionFlow.profiles[0].evidence.revision, 'f47819cbe9eca1bc7820cb8b920b4c6764c0ce12');
      assert.equal(coverage.exceptionFlow.profiles[0].evidence.job, 'python-exception-flow');
      assert.ok(coverage.exceptionFlow.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      assert.ok(coverage.exceptionFlow.limitations.some(limit => /48713122832/i.test(limit)));
      assert.equal(coverage.lexicalScopes.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.lexicalScopes.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.lexicalScopes.scope, 'SINGLE_FILE');
      assert.equal(coverage.lexicalScopes.profiles[0].id, 'cpython-3.12.8-lexical-scopes');
      assert.equal(coverage.lexicalScopes.profiles[0].evidence.runId, '48946041420');
      assert.equal(coverage.lexicalScopes.profiles[0].evidence.revision, '16231095bbaeb63344ff1f58f07332a0bbb63b75');
      assert.equal(coverage.lexicalScopes.profiles[0].evidence.job, 'python-ast-parser');
      assert.deepEqual(coverage.lexicalScopes.profiles[0].evidence.fixtures, [
        'backend/test/python_lexical_scopes_test.py',
      ]);
      assert.ok(coverage.lexicalScopes.limitations.some(limit => /not semantic analysis/i.test(limit)));
      assert.ok(coverage.lexicalScopes.limitations.some(limit => /not read-to-definition/i.test(limit)));
      assert.ok(coverage.lexicalScopes.limitations.some(limit => /not a QEMU guest/i.test(limit)));
      assert.equal(coverage.submittedPythonImports.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedPythonImports.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedPythonImports.scope, 'SUBMITTED_SET');
      assert.equal(coverage.submittedPythonImports.profiles[0].id, 'cpython-3.12.8-submitted-module-paths');
      assert.equal(coverage.submittedPythonImports.profiles[0].evidence.runId, '48946041420');
      assert.equal(coverage.submittedPythonImports.profiles[0].evidence.revision, 'b19c4ef7f878a17044b88f6bd10f3e1edb506c79');
      assert.equal(coverage.submittedPythonImports.profiles[0].evidence.job, 'backend-tests');
      assert.equal(coverage.submittedPythonImports.runtimeResolution, undefined);
      assert.ok(coverage.submittedPythonImports.limitations.some(limit => /NOT_EVALUATED/i.test(limit)));
      assert.ok(coverage.submittedPythonImports.limitations.some(limit => /not semantic analysis/i.test(limit)));
      assert.equal(coverage.sameScopeLoads.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.sameScopeLoads.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.sameScopeLoads.scope, 'SINGLE_FILE');
      assert.equal(coverage.sameScopeLoads.profiles[0].id, 'cpython-3.12.8-same-scope-loads');
      assert.equal(coverage.sameScopeLoads.profiles[0].evidence.runId, '48948986593');
      assert.equal(coverage.sameScopeLoads.profiles[0].evidence.revision, 'c11c5be92644c6c028676dc7fa6e9e1a73ecddb3');
      assert.equal(coverage.sameScopeLoads.profiles[0].evidence.job, 'python-same-scope-loads');
      assert.ok(coverage.sameScopeLoads.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      assert.ok(coverage.sameScopeLoads.limitations.some(limit => /not semantic analysis/i.test(limit)));
      assert.ok(coverage.sameScopeLoads.limitations.some(limit => /not a QEMU guest/i.test(limit)));
    } else if (id === 'typescript') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.parsing.capabilities, ['DECLARATIONS', 'IMPORTS', 'TYPE_SYNTAX']);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.id), [
        'typescript-6.0.3-parse-only', 'typescript-6.0.3-parse-only-main', 'typescript-6.0.3-single-file-no-lib',
      ]);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.evidence.runId), [
        '48536226365', '48536905488', '48541765034',
      ]);
      assert.ok(coverage.parsing.limitations.some(limit => /not name resolution, type checking/i.test(limit)));
      assert.equal(coverage.intraFileBindings.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.intraFileBindings.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.intraFileBindings.scope, 'SINGLE_FILE');
      assert.equal(coverage.intraFileBindings.profiles[0].id, 'typescript-6.0.3-intra-file-bindings');
      assert.equal(coverage.intraFileBindings.profiles[0].evidence.runId, '48548907331');
      assert.equal(coverage.intraFileBindings.profiles[0].evidence.revision, 'da005f0e28d484b8e8f54080cd61195dc5785f90');
      assert.ok(coverage.intraFileBindings.limitations.some(limit => /not resolved/i.test(limit)));
      assert.ok(coverage.intraFileBindings.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.syntacticControlFlow.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.syntacticControlFlow.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.syntacticControlFlow.profiles.map(profile => profile.id), [
        'typescript-6.0.3-structural-control-flow', 'typescript-6.0.3-syntactic-successors', 'typescript-6.0.3-syntactic-finally',
      ]);
      assert.ok(coverage.syntacticControlFlow.profiles.slice(0, 2).every(profile => profile.evidence.runId === '48552900780' && profile.evidence.revision === '30b39c59d1510bd77930596ca1dea1c6d52987d4'));
      assert.equal(coverage.syntacticControlFlow.profiles[2].evidence.runId, '48653118111');
      assert.equal(coverage.syntacticControlFlow.profiles[2].evidence.revision, '53012e8c906e459978c3d489184669bde4041afe');
      assert.ok(coverage.syntacticControlFlow.limitations.some(limit => /finally propagation/i.test(limit)));
      assert.ok(coverage.syntacticControlFlow.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.syntacticReachability.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.syntacticReachability.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.syntacticReachability.profiles[0].id, 'typescript-6.0.3-syntactic-reachability');
      assert.equal(coverage.syntacticReachability.profiles[0].evidence.runId, '48652330444');
      assert.equal(coverage.syntacticReachability.profiles[0].evidence.revision, '68aa4a7943ed4fe1a313bb434ec955dd8f624271');
      assert.ok(coverage.syntacticReachability.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.syntacticDataFlow.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.syntacticDataFlow.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.syntacticDataFlow.profiles[0].id, 'typescript-6.0.3-syntactic-reaching-definitions');
      assert.equal(coverage.syntacticDataFlow.profiles[0].evidence.runId, '48653118111');
      assert.equal(coverage.syntacticDataFlow.profiles[0].evidence.revision, '53012e8c906e459978c3d489184669bde4041afe');
      assert.ok(coverage.syntacticDataFlow.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.submittedDependencies.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedDependencies.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedDependencies.profiles[0].id, 'typescript-6.0.3-submitted-relative-dependencies');
      assert.equal(coverage.submittedDependencies.profiles[0].evidence.runId, '48658398687');
      assert.equal(coverage.submittedDependencies.profiles[0].evidence.revision, '9cb50ac5521f26115515baa2facdb1db2e34dde9');
      assert.equal(coverage.submittedDependencies.profiles[1].id, 'typescript-6.0.3-submitted-reexports');
      assert.equal(coverage.submittedDependencies.profiles[1].evidence.runId, '48663071043');
      assert.equal(coverage.submittedDependencies.profiles[1].evidence.revision, '75d41f5cbcafac24db7930d799513cbea644dd53');
      assert.ok(coverage.submittedDependencies.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.literalConditions.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.literalConditions.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.literalConditions.profiles[0].id, 'typescript-6.0.3-literal-boolean-conditions');
      assert.equal(coverage.literalConditions.profiles[0].evidence.runId, '48664957541');
      assert.equal(coverage.literalConditions.profiles[0].evidence.revision, 'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23');
      assert.ok(coverage.literalConditions.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      assert.ok(coverage.literalConditions.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.numericLiteralConditions.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.numericLiteralConditions.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.numericLiteralConditions.profiles[0].id, 'typescript-6.0.3-numeric-literal-conditions');
      assert.equal(coverage.numericLiteralConditions.profiles[0].evidence.runId, '48677058038');
      assert.equal(coverage.numericLiteralConditions.profiles[0].evidence.revision, '61eaa9a5d1e8208b49782ddda6bacf4e13a0fe81');
      assert.ok(coverage.numericLiteralConditions.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      assert.ok(coverage.numericLiteralConditions.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.submittedTypeCheck.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedTypeCheck.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedTypeCheck.profiles[0].id, 'typescript-6.0.3-submitted-set-no-lib');
      assert.equal(coverage.submittedTypeCheck.profiles[0].evidence.runId, '48664957541');
      assert.equal(coverage.submittedTypeCheck.profiles[0].evidence.revision, 'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23');
      assert.ok(coverage.submittedTypeCheck.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.literalIntegration.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.literalIntegration.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.literalIntegration.profiles[0].id, 'typescript-6.0.3-literal-boolean-integration');
      assert.equal(coverage.literalIntegration.profiles[0].evidence.runId, '48670810384');
      assert.equal(coverage.literalIntegration.profiles[0].evidence.revision, '18a2d4c35747a3b36687ed8bcb086dd78d6bcbe1');
      assert.ok(coverage.literalIntegration.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      assert.equal(coverage.submittedSymbols.profiles[0].id, 'typescript-6.0.3-submitted-symbols');
      assert.equal(coverage.submittedCalls.profiles[0].id, 'typescript-6.0.3-submitted-direct-calls');
      assert.equal(coverage.submittedProgram.profiles[0].id, 'typescript-6.0.3-submitted-program-composition');
      assert.equal(coverage.submittedArguments.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedArguments.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedArguments.profiles[0].id, 'typescript-6.0.3-submitted-argument-binding');
      assert.equal(coverage.submittedArguments.profiles[0].evidence.runId, '48672555612');
      assert.equal(coverage.submittedArguments.profiles[0].evidence.revision, 'e96030e2732695ce8324de353c42e51aa5eb9102');
      assert.ok(coverage.submittedArguments.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.equal(coverage.submittedReturns.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedReturns.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedReturns.profiles[0].id, 'typescript-6.0.3-submitted-return-classification');
      assert.equal(coverage.submittedReturns.profiles[0].evidence.runId, '48674906952');
      assert.equal(coverage.submittedReturns.profiles[0].evidence.revision, '46378c940f24210bf3042a252524b67ac32c0014');
      assert.ok(coverage.submittedReturns.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.ok(coverage.submittedReturns.limitations.some(limit => /NOT_DECIDED/i.test(limit)));
      for (const group of ['submittedObjectFields', 'submittedNestedCalls', 'submittedMethodCalls', 'submittedLocalReturns', 'submittedReturnCalls', 'numericLiteralIntegration', 'submittedInterprocedural']) {
        assert.equal(coverage[group].qualification, 'FIXTURE_QUALIFIED', group);
        assert.equal(coverage[group].runStatus, 'NOT_EXECUTED', group);
        assert.equal(coverage[group].profiles[0].evidence.runId, '48682088951', group);
        assert.equal(coverage[group].profiles[0].evidence.revision, '46eb966df7ca5fdc14ed8db45523db0b0475e481', group);
        assert.ok(coverage[group].limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)), group);
      }
      for (const group of ['submittedSymbols', 'submittedCalls', 'submittedProgram']) {
        assert.equal(coverage[group].qualification, 'FIXTURE_QUALIFIED', group);
        assert.equal(coverage[group].runStatus, 'NOT_EXECUTED', group);
        assert.equal(coverage[group].profiles[0].evidence.runId, '48670810384', group);
        assert.equal(coverage[group].profiles[0].evidence.revision, '18a2d4c35747a3b36687ed8bcb086dd78d6bcbe1', group);
        assert.ok(coverage[group].limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)), group);
      }
    } else if (id === 'go') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.parsing.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.parsing.capabilities, ['DECLARATIONS', 'IMPORTS']);
      assert.deepEqual(coverage.parsing.profiles.map(profile => profile.id), [
        'go-1.27.5-standard-parser',
      ]);
      assert.equal(coverage.parsing.profiles[0].evidence.runId, '50224154888');
      assert.equal(coverage.parsing.profiles[0].evidence.revision, '821c33cdc6f53b6dbe664437da9dc102ed90bbdf');
      assert.equal(coverage.parsing.profiles[0].evidence.job, 'go-syntax-parser');
      assert.ok(coverage.parsing.limitations.some(limit => /not name resolution, type checking/i.test(limit)));
      assert.equal(coverage.submittedTypeCheck.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(coverage.submittedTypeCheck.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedTypeCheck.scope, 'SUBMITTED_SET');
      assert.equal(coverage.submittedTypeCheck.profiles[0].id, 'go-1.27.5-submitted-types');
      assert.equal(coverage.submittedTypeCheck.profiles[0].evidence.runId, '50224154888');
      assert.equal(coverage.submittedTypeCheck.profiles[0].evidence.job, 'go-syntax-parser');
      assert.ok(coverage.submittedTypeCheck.limitations.some(limit => /NOT_IMPLEMENTED/i.test(limit)));
      assert.ok(coverage.submittedTypeCheck.limitations.some(limit => /unresolved/i.test(limit)));
      assert.equal(coverage.semanticAnalysis, undefined);
    } else if ([
      'julia', 'r', 'matlab', 'powershell', 'swift', 'objective-c', 'haskell', 'elixir', 'erlang', 'ocaml',
      'fsharp', 'clojure', 'terraform', 'solidity', 'vyper', 'fortran', 'cobol', 'verilog', 'vhdl', 'systemverilog',
    ].includes(id)) {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'PARTIAL');
      assert.equal(coverage.parsing.profiles[0].id, 'grammar-syntax:' + id);
      assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      assert.deepEqual(coverage.parsing.capabilities, [id === 'vyper' ? 'AST_RANGES' : 'CST_RANGES']);
      assert.equal(coverage.submittedTypeCheck, undefined);
      if (id === 'solidity') {
        assert.equal(coverage.syntacticControlFlow.qualification, 'PARTIAL');
        assert.equal(coverage.syntacticControlFlow.scope, 'SINGLE_FILE');
        assert.equal(coverage.syntacticControlFlow.runStatus, 'NOT_EXECUTED');
        assert.equal(coverage.syntacticControlFlow.profiles[0].id, 'solidity-reviewed-statement-flow');
        assert.equal(coverage.syntacticControlFlow.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      } else if (id === 'vyper') {
        assert.equal(coverage.syntacticControlFlow.profiles[0].id, 'vyper-reviewed-statement-flow');
      } else {
        assert.equal(coverage.syntacticControlFlow, undefined);
      }
    } else if (id === 'scala') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'PARTIAL');
      assert.ok(coverage.parsing.capabilities.includes('DECLARATION_RANGES'));
      assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      for (const key of ['submittedTypeCheck', 'submittedSymbols', 'submittedCalls']) {
        assert.equal(coverage[key].qualification, 'PARTIAL');
        assert.equal(coverage[key].scope, 'SUBMITTED_SET');
        assert.equal(coverage[key].runStatus, 'NOT_EXECUTED');
      }
      for (const key of ['syntacticControlFlow', 'syntacticDataFlow', 'submittedDependencies']) {
        assert.equal(coverage[key].qualification, 'PARTIAL');
        assert.equal(coverage[key].scope, 'SINGLE_FILE');
        assert.equal(coverage[key].runStatus, 'NOT_EXECUTED');
        assert.equal(coverage[key].profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      }
      assert.equal(coverage.syntacticControlFlow.profiles[0].id, 'scala-bounded-subset-control-flow');
      assert.equal(coverage.syntacticDataFlow.profiles[0].id, 'scala-bounded-subset-syntactic-data-flow');
      assert.equal(coverage.submittedDependencies.profiles[0].id, 'scala-bounded-subset-dependencies');
    } else if (['c', 'cpp', 'rust', 'java', 'shell', 'php', 'ruby', 'lua', 'sql', 'graphql', 'dart', 'zig', 'ada', 'assembly', 'kotlin', 'csharp'].includes(id)) {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.qualification, 'PARTIAL');
      assert.equal(coverage.parsing.profiles[0].qualification, 'PARTIAL');
      assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      assert.equal(coverage.syntacticControlFlow.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.syntacticDataFlow.runStatus, 'NOT_EXECUTED');
      assert.equal(coverage.submittedDependencies.runStatus, 'NOT_EXECUTED');
      if (['dart', 'zig', 'ada', 'assembly', 'kotlin', 'csharp'].includes(id)) assert.ok(coverage.parsing.capabilities.includes('DECLARATION_RANGES'));
    } else if (['yaml', 'dockerfile', 'html', 'css'].includes(id)) {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED');
      assert.ok(coverage.parsing.capabilities.includes('AST_RANGES'));
    } else if (id === 'webassembly') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.ok(coverage.parsing.capabilities.includes('BINARY_VERSION'));
    } else if (id === 'protobuf') {
      assert.equal(coverage.qualification, 'PARTIAL');
      assert.equal(coverage.runStatus, 'NOT_EXECUTED');
      assert.deepEqual(coverage.executionProfiles, []);
      assert.ok(coverage.parsing.capabilities.includes('IMPORTS'));
      assert.ok(coverage.parsing.capabilities.includes('PUBLIC_REEXPORTS'));
      assert.ok(coverage.parsing.capabilities.includes('DECLARATION_RANGES'));
      assert.ok(coverage.parsing.limitations.some(limit => /semanticAnalysis stays NOT_IMPLEMENTED/.test(limit)));
    } else {
      assert.deepEqual(coverage, {
        qualification: 'UNSUPPORTED',
        runStatus: 'NOT_EXECUTED',
        executionProfiles: [],
        parsing: {
          qualification: 'UNSUPPORTED',
          runStatus: 'NOT_EXECUTED',
          capabilities: [],
          profiles: [],
        },
      }, id);
    }
  }
});

test('qualified profile declarations have traceable fixtures and isolated response copies', async () => {
  const snapshot = () => catalogLanguageCapabilities().languages
    .find(language => language.id === 'javascript').coverage.executionProfiles;
  const profiles = snapshot();
  for (const profile of profiles) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.ok(profile.platform);
    assert.ok(profile.toolchains.length);
    assert.ok(profile.prerequisites.length);
    assert.ok(profile.limitations.length);
    assert.match(profile.evidence.revision, /^[0-9a-f]{40}$/);
    assert.match(profile.evidence.runId, /^[0-9]+$/);
    assert.ok(profile.evidence.job);
    assert.ok(profile.evidence.fixtures.length);
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }

  profiles[0].toolchains.length = 0;
  profiles[1].evidence.fixtures.length = 0;
  const fresh = snapshot();
  assert.ok(fresh[0].toolchains.length);
  assert.ok(fresh[1].evidence.fixtures.length);

  const javascriptParsing = catalogLanguageCapabilities().languages
    .find(language => language.id === 'javascript').coverage.parsing.profiles;
  for (const profile of javascriptParsing) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }

  const python = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.parsing.profiles;
  for (const profile of python) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.match(profile.evidence.revision, /^[0-9a-f]{40}$/);
    assert.match(profile.evidence.runId, /^[0-9]+$/);
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  python[0].evidence.fixtures.length = 0;
  const go = catalogLanguageCapabilities().languages
    .find(language => language.id === 'go');
  for (const profile of [...go.coverage.parsing.profiles, ...go.coverage.submittedTypeCheck.profiles]) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '50224154888');
    assert.equal(profile.evidence.revision, '821c33cdc6f53b6dbe664437da9dc102ed90bbdf');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const typescript = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.parsing.profiles;
  for (const profile of typescript) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.ok(['48536226365', '48536905488', '48541765034'].includes(profile.evidence.runId));
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const bindings = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.intraFileBindings.profiles;
  for (const profile of bindings) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48548907331');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const controlFlow = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.syntacticControlFlow.profiles;
  for (const profile of controlFlow) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.ok(['48552900780', '48653118111'].includes(profile.evidence.runId));
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const reachability = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.syntacticReachability.profiles;
  for (const profile of reachability) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48652330444');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const dataFlow = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.syntacticDataFlow.profiles;
  for (const profile of dataFlow) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48653118111');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const dependencies = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.submittedDependencies.profiles;
  for (const profile of dependencies) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.ok(['48658398687', '48663071043'].includes(profile.evidence.runId));
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  for (const group of ['literalConditions', 'submittedTypeCheck']) {
    const profiles = catalogLanguageCapabilities().languages
      .find(language => language.id === 'typescript').coverage[group].profiles;
    for (const profile of profiles) {
      assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(profile.evidence.runId, '48664957541');
      assert.equal(profile.evidence.revision, 'c98fb693048d3c3c1507b5e4267e9b4a27ebdf23');
      for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
        await access(new URL(`../../${path}`, import.meta.url));
      }
    }
  }
  for (const group of ['literalIntegration', 'submittedSymbols', 'submittedCalls', 'submittedProgram']) {
    const profiles = catalogLanguageCapabilities().languages
      .find(language => language.id === 'typescript').coverage[group].profiles;
    assert.equal(profiles.length, 1, group);
    for (const profile of profiles) {
      assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(profile.evidence.runId, '48670810384');
      assert.equal(profile.evidence.revision, '18a2d4c35747a3b36687ed8bcb086dd78d6bcbe1');
      for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
        await access(new URL(`../../${path}`, import.meta.url));
      }
    }
  }
  const argumentProfiles = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.submittedArguments.profiles;
  for (const profile of argumentProfiles) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48672555612');
    assert.equal(profile.evidence.revision, 'e96030e2732695ce8324de353c42e51aa5eb9102');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const returnProfiles = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.submittedReturns.profiles;
  for (const profile of returnProfiles) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48674906952');
    assert.equal(profile.evidence.revision, '46378c940f24210bf3042a252524b67ac32c0014');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  const numericProfiles = catalogLanguageCapabilities().languages
    .find(language => language.id === 'typescript').coverage.numericLiteralConditions.profiles;
  for (const profile of numericProfiles) {
    assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
    assert.equal(profile.evidence.runId, '48677058038');
    assert.equal(profile.evidence.revision, '61eaa9a5d1e8208b49782ddda6bacf4e13a0fe81');
    for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
      await access(new URL(`../../${path}`, import.meta.url));
    }
  }
  for (const group of ['submittedObjectFields', 'submittedNestedCalls', 'submittedMethodCalls', 'submittedLocalReturns', 'submittedReturnCalls', 'numericLiteralIntegration', 'submittedInterprocedural']) {
    const profiles = catalogLanguageCapabilities().languages
      .find(language => language.id === 'typescript').coverage[group].profiles;
    assert.equal(profiles.length, 1, group);
    for (const profile of profiles) {
      assert.equal(profile.qualification, 'FIXTURE_QUALIFIED');
      assert.equal(profile.evidence.runId, '48682088951');
      assert.equal(profile.evidence.revision, '46eb966df7ca5fdc14ed8db45523db0b0475e481');
      for (const path of [profile.evidence.workflow, ...profile.evidence.fixtures]) {
        await access(new URL(`../../${path}`, import.meta.url));
      }
    }
  }
  const freshPython = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.parsing.profiles;
  assert.ok(freshPython[0].evidence.fixtures.length);
  const boundedFlow = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.boundedFlow.profiles;
  assert.equal(boundedFlow.length, 1);
  assert.equal(boundedFlow[0].qualification, 'FIXTURE_QUALIFIED');
  assert.equal(boundedFlow[0].evidence.runId, '48713122832');
  assert.equal(boundedFlow[0].evidence.revision, 'f161acdbda2106837c5be87aab848819711fc6b6');
  for (const path of [boundedFlow[0].evidence.workflow, ...boundedFlow[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
  const exceptionFlow = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.exceptionFlow.profiles;
  assert.equal(exceptionFlow.length, 1);
  assert.equal(exceptionFlow[0].evidence.runId, '48714954909');
  assert.equal(exceptionFlow[0].evidence.revision, 'f47819cbe9eca1bc7820cb8b920b4c6764c0ce12');
  for (const path of [exceptionFlow[0].evidence.workflow, ...exceptionFlow[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
  const lexicalScopes = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.lexicalScopes.profiles;
  assert.equal(lexicalScopes.length, 1);
  assert.equal(lexicalScopes[0].evidence.runId, '48946041420');
  assert.equal(lexicalScopes[0].evidence.revision, '16231095bbaeb63344ff1f58f07332a0bbb63b75');
  for (const path of [lexicalScopes[0].evidence.workflow, ...lexicalScopes[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
  const submittedPythonImports = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.submittedPythonImports.profiles;
  assert.equal(submittedPythonImports.length, 1);
  assert.equal(submittedPythonImports[0].evidence.job, 'backend-tests');
  assert.equal(submittedPythonImports[0].evidence.revision, 'b19c4ef7f878a17044b88f6bd10f3e1edb506c79');
  for (const path of [submittedPythonImports[0].evidence.workflow, ...submittedPythonImports[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
  const sameScopeLoads = catalogLanguageCapabilities().languages
    .find(language => language.id === 'python').coverage.sameScopeLoads.profiles;
  assert.equal(sameScopeLoads.length, 1);
  assert.equal(sameScopeLoads[0].evidence.runId, '48948986593');
  assert.equal(sameScopeLoads[0].evidence.revision, 'c11c5be92644c6c028676dc7fa6e9e1a73ecddb3');
  for (const path of [sameScopeLoads[0].evidence.workflow, ...sameScopeLoads[0].evidence.fixtures]) {
    await access(new URL(`../../${path}`, import.meta.url));
  }
});
