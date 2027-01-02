import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {test} from 'node:test';
import {attestSample, reviewSample, verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {catalogLanguageCapabilities} from '../src/language-capabilities.js';
import {observeScriptSyntax, scriptSyntaxAccepted} from '../src/scripting-language-interpreters.js';
import {analyzeScriptSource, canonicalScriptReport, executeRegisteredScriptModel, scriptingSampleObservation} from '../src/scripting-language-frontends.js';

const digest = value => createHash('sha256').update(value).digest('hex');

function edges(report, edge) {
  return report.controlFlow.successors.filter(item => item.edge === edge);
}

test('bounded PHP records variables, branches and function-wide reads without executing', () => {
  const source = '<?php\nfunction add($left, $right) {\n  return $left + $right;\n}\n';
  const report = scriptingSampleObservation('php', source, 'add.php');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.dialect, 'bounded-php-subset-1');
  assert.equal(report.languageVersion, 'NOT_DETERMINED');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
  assert.equal(report.nativeExecution, 'NOT_PERFORMED');
  assert.equal(report.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.proof, 'NOT_A_PROOF');
  assert.equal(report.symbols.find(symbol => symbol.kind === 'FUNCTION').name, 'add');
  assert.deepEqual(report.functions[0].parameters.map(item => item.name), ['$left', '$right']);
  assert.equal(edges(report, 'ENTER').length, 1);
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(report.dataFlow.reads.every(read => read.unique), true);
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.equal(canonicalScriptReport(report)?.status, 'PARSED');
  assert.equal(canonicalScriptReport(analyzeScriptSource('php', source, 'add.php')), null);
  assert.equal(JSON.stringify(scriptingSampleObservation('php', source, 'add.php')), JSON.stringify(report));
});

test('PHP, Ruby and Lua dependencies and foreign syntax are refused before an interpreter starts', () => {
  const required = analyzeScriptSource('php', '<?php\nrequire "x.php";\n', 'bad.php');
  assert.equal(required.status, 'REJECTED');
  assert.equal(required.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  assert.equal(required.executed, false);
  const namespaced = analyzeScriptSource('php', '<?php\nnamespace App;\nfunction add($left, $right) { return $left; }\n', 'bad.php');
  assert.equal(namespaced.status, 'REJECTED');
  const ruby = analyzeScriptSource('ruby', 'require "x"\n', 'bad.rb');
  assert.equal(ruby.status, 'REJECTED');
  assert.equal(ruby.nativeExecution, 'NOT_PERFORMED');
  const lua = analyzeScriptSource('lua', 'require "x"\n', 'bad.lua');
  assert.equal(lua.status, 'REJECTED');
  assert.equal(lua.dependencies.status, 'REJECTED_NOT_FOLLOWED');
  const command = analyzeScriptSource('ruby', 'def run()\n  `rm -rf /`\nend\n', 'bad.rb');
  assert.equal(command.status, 'REJECTED');
  const klass = analyzeScriptSource('php', '<?php\nclass Sample {}\n', 'bad.php');
  assert.equal(klass.status, 'UNSUPPORTED');
  const field = analyzeScriptSource('lua', 'function f(n)\n  return math.floor(n)\nend\n', 'bad.lua');
  assert.equal(field.status, 'REJECTED');
  assert.throws(() => analyzeScriptSource('php', '<?php\nfunction add($n) { return $n; }\n', '../bad.php'));
  assert.equal(analyzeScriptSource('php', 'def add(n)\n  return n\nend\n', 'add.php').status, 'SYNTAX_ERROR');
  assert.equal(analyzeScriptSource('ruby', '<?php\nfunction add($n) { return $n; }\n', 'add.rb').status, 'REJECTED');
});

test('Ruby and Lua adapters keep their own syntax and reproduce registered models', () => {
  const ruby = scriptingSampleObservation('ruby', 'def pick(n)\n  if n > 0\n    return 1\n  elsif n == 0\n    return 2\n  else\n    return 0\n  end\nend\n', 'pick.rb');
  assert.equal(ruby.status, 'PARSED');
  assert.equal(ruby.dialect, 'bounded-ruby-subset-1');
  assert.equal(edges(ruby, 'THEN').length, 2);
  assert.equal(edges(ruby, 'ELSE').length, 2);
  assert.equal(ruby.symbols.find(symbol => symbol.kind === 'PARAMETER').name, 'n');
  const lua = scriptingSampleObservation('lua', 'local function add(left, right)\n  local sum = left + right\n  return sum\nend\n', 'add.lua');
  assert.equal(lua.status, 'PARSED');
  assert.equal(lua.symbols.find(symbol => symbol.kind === 'LOCAL').name, 'sum');
  assert.equal(lua.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(lua.semanticAnalysis, 'NOT_IMPLEMENTED');
  const unbound = scriptingSampleObservation('php', '<?php\nfunction f($n) {\n  return $missing;\n}\n', 'f.php');
  assert.equal(unbound.status, 'PARSED');
  assert.equal(unbound.dataFlow.status, 'NOT_DECIDED');
  assert.equal(unbound.executed, false);
  for (const id of ['php-add', 'php-down', 'ruby-pick', 'lua-add']) {
    const observed = executeRegisteredScriptModel(id);
    assert.equal(observed.status, 'OBSERVED', id);
    assert.equal(observed.matched, true, id);
    assert.equal(observed.nativeExecution, 'NOT_PERFORMED', id);
    assert.equal(observed.executedCustomerSource, false, id);
    assert.equal(observed.semanticAnalysis, 'NOT_IMPLEMENTED', id);
  }
  assert.equal(executeRegisteredScriptModel('php-overflow').status, 'BLOCKED');
  assert.equal(executeRegisteredScriptModel('php-overflow').reason, 'OVERFLOW_NOT_MODELED');
  assert.equal(executeRegisteredScriptModel('php-spin').reason, 'STEP_BUDGET');
  assert.throws(() => executeRegisteredScriptModel('customer-script'));
});

test('jumps outside a loop clear the graph and Lua keeps return at the end of a block', () => {
  const cleared = analyzeScriptSource('php', '<?php\nfunction f($n) {\n  break;\n  return $n;\n}\n', 'jump.php');
  assert.equal(cleared.status, 'PARSED');
  assert.equal(cleared.controlFlow.status, 'CLEARED');
  assert.deepEqual(cleared.controlFlow.successors, []);
  const ruby = analyzeScriptSource('ruby', 'def f(n)\n  next\n  return n\nend\n', 'jump.rb');
  assert.equal(ruby.controlFlow.status, 'CLEARED');
  const lua = analyzeScriptSource('lua', 'function f(n)\n  break\n  return n\nend\n', 'jump.lua');
  assert.equal(lua.status, 'SYNTAX_ERROR');
  assert.equal(lua.executed, false);
  const duplicate = analyzeScriptSource('lua', 'function add(left, right)\n  return left\nend\nfunction add(left, right)\n  return right\nend\n', 'add.lua');
  assert.equal(duplicate.status, 'SYNTAX_ERROR');
});

test('catalog records partial scripting adapters without claiming execution or fixture qualification', () => {
  for (const id of ['php', 'ruby', 'lua']) {
    const coverage = catalogLanguageCapabilities().languages.find(language => language.id === id).coverage;
    assert.equal(coverage.qualification, 'PARTIAL', id);
    assert.equal(coverage.runStatus, 'NOT_EXECUTED', id);
    assert.deepEqual(coverage.executionProfiles, [], id);
    assert.equal(coverage.parsing.qualification, 'PARTIAL', id);
    assert.equal(coverage.parsing.runStatus, 'NOT_EXECUTED', id);
    assert.equal(coverage.syntacticControlFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.syntacticDataFlow.qualification, 'PARTIAL', id);
    assert.equal(coverage.submittedDependencies.qualification, 'PARTIAL', id);
    assert.equal(coverage.parsing.profiles[0].evidence.independentQualification, 'NOT_QUALIFIED', id);
    assert.equal(coverage.semanticAnalysis, undefined, id);
  }
  assert.equal(catalogLanguageCapabilities().semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(catalogLanguageCapabilities().productionReady, false);
});

test('independent sample review reproduces the PHP report and rejects a changed rerun', async () => {
  const adapter = sampleAssuranceAdapter('php-bounded-syntax');
  const source = Buffer.from('<?php\nfunction add($left, $right) {\n  return $left + $right;\n}\n');
  const sample = {path: 'add.php', revisionSha256: digest('script-php-sample'), source};
  const bound = adapter.bind(sample);
  const report = adapter.canonicalize(await adapter.observe(bound), bound);
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  const identities = {controllerUid: 1001, workerUid: 1002, reviewerUid: 1003};
  const expected = {
    runId: '22222222-2222-4222-8222-222222222222',
    profileId: adapter.id,
    definitionSha256: (await import('../src/isolated-sample-assurance.js')).sampleDefinition(adapter, sample).definitionSha256,
    revisionSha256: bound.revisionSha256,
  };
  const attestation = attestSample({
    adapter, sample: bound, report, expected, workerPrivateKey: worker.privateKey, workerUid: identities.workerUid,
  });
  const accepted = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => adapter.observe(bound),
  });
  assert.equal(accepted.decision.body.decision, 'ACCEPTED');
  assert.equal(accepted.decision.body.certification, 'NOT_CERTIFICATION');
  assert.equal(accepted.decision.body.productionReady, false);
  assert.equal(accepted.decision.body.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(accepted.decision.body.executed, false);
  assert.equal(verifySampleDecision({
    decision: accepted.decision, independentReport: accepted.independentReport, attestation, report, expected,
    sample: bound, adapter, workerPublicKey: worker.publicKey, reviewerPublicKey: reviewer.publicKey, identities,
  }), true);
  const blocked = await reviewSample({
    adapter, sample: bound, report, attestation, expected,
    workerPublicKey: worker.publicKey, reviewerPrivateKey: reviewer.privateKey, identities,
    rerun: async () => ({...report, functions: []}),
  });
  assert.equal(blocked.decision.body.decision, 'BLOCKED');
});

test('script syntax acceptance requires the interpreter result, not exit 0 alone', () => {
  const succeeded = output => ({status: 'COMMAND_SUCCEEDED', exitCode: 0, outputTruncated: false, output});
  assert.equal(scriptSyntaxAccepted('php', succeeded('No syntax errors detected in unit.php\n')), true);
  assert.equal(scriptSyntaxAccepted('php', succeeded('')), false);
  assert.equal(scriptSyntaxAccepted('ruby', succeeded('Syntax OK\n')), true);
  assert.equal(scriptSyntaxAccepted('ruby', succeeded('')), false);
  assert.equal(scriptSyntaxAccepted('lua', succeeded('')), true);
  assert.equal(scriptSyntaxAccepted('lua', succeeded('luac: unit.lua:1: syntax error\n')), false);
  assert.equal(scriptSyntaxAccepted('php', {status: 'COMMAND_SUCCEEDED', exitCode: 0, outputTruncated: true, output: 'No syntax errors detected'}), false);
  assert.equal(scriptSyntaxAccepted('php', {status: 'COMMAND_FAILED', exitCode: 1, outputTruncated: false, output: 'No syntax errors detected'}), false);
  assert.equal(scriptSyntaxAccepted('perl', succeeded('Syntax OK\n')), false);
});

test('host interpreters syntax-check an eligible file and do not execute it', {skip: process.env.TESTLAB_SCRIPT_INTERPRETERS !== '1'}, async () => {
  const php = await observeScriptSyntax('php', '<?php\nfunction add($left, $right) {\n  return $left + $right;\n}\n', 'add.php');
  assert.equal(php.invoked, true);
  assert.equal(php.agreement, 'PARSER_AND_INTERPRETER_ACCEPTED');
  assert.equal(php.nativeExecution, 'NOT_PERFORMED');
  assert.match(php.binary, /php/);
  const refused = await observeScriptSyntax('php', '<?php\nrequire "x.php";\n', 'bad.php');
  assert.equal(refused.invoked, false);
  assert.equal(refused.reason, 'SOURCE_NOT_ELIGIBLE');
  const ruby = await observeScriptSyntax('ruby', 'def pick(n)\n  if n > 0\n    return 1\n  else\n    return 0\n  end\nend\n', 'pick.rb');
  assert.equal(ruby.agreement, 'PARSER_AND_INTERPRETER_ACCEPTED');
  assert.equal(ruby.nativeExecution, 'NOT_PERFORMED');
  const lua = await observeScriptSyntax('lua', 'function add(left, right)\n  local sum = left + right\n  return sum\nend\n', 'add.lua');
  assert.equal(lua.agreement, 'PARSER_AND_INTERPRETER_ACCEPTED');
  assert.equal(lua.executed, false);
});

test('scalar model distinguishes integer zero from false comparison and language-specific logical operands',()=>{
 for(const language of ['php','ruby','lua']){
  for(const [suffix,expected] of [['zero-branch',language==='php'?0:1],['comparison-false',0],['zero-or',language==='php'?1:0]]){
   const model=executeRegisteredScriptModel(language+'-'+suffix);
   assert.equal(model.status,'OBSERVED');
   assert.equal(model.observed,expected);
   assert.equal(model.matched,true);
   assert.equal(model.nativeExecution,'NOT_PERFORMED');
   assert.match(model.sourceSha256,/^[a-f0-9]{64}$/);
   assert.match(model.invocationSha256,/^[a-f0-9]{64}$/);
  }
 }
});
