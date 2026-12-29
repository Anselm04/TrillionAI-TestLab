import assert from 'node:assert/strict';
import {test} from 'node:test';
import {analyzeScalaFlow, analyzeSubmittedScala, scalaSampleObservation} from '../src/scala-bounded-syntax.js';

const library = {path: 'lib.scala', source: '// λ\ndef increment(value: Int): Int = value + 1'};
const application = {
  path: 'app.scala',
  source: 'def selected(active: Boolean, value: Int): Int = { val next: Int = increment(value); if active then next else 0 }',
};

test('Scala declaration ranges use UTF-8 bytes and a syntax pass makes no execution claim', () => {
  const report = scalaSampleObservation(library.source, library.path);
  assert.equal(report.status, 'PARSED');
  const [declaration] = report.declarations;
  assert.equal(Buffer.from(library.source).subarray(declaration.startByte, declaration.endByte).toString(), 'increment');
  assert.equal(declaration.parameters[0].declaredType, 'Int');
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.executed, false);
});

test('submitted Scala resolves calls and lexical definitions across the file boundary', () => {
  const result = analyzeSubmittedScala([application, library]);
  assert.equal(result.status, 'ANALYZED');
  assert.equal(result.executed, false);
  assert.equal(result.reachability, 'NOT_DECIDED');
  const [edge] = result.calls;
  assert.equal(edge.call.path, application.path);
  assert.equal(edge.target.path, library.path);
  assert.equal(Buffer.from(library.source).subarray(edge.target.startByte, edge.target.endByte).toString(), 'increment');
  const nextRead = result.bindings.find(item => item.read.startByte === application.source.lastIndexOf('next'));
  assert.equal(nextRead.declaration.startByte, application.source.indexOf('next'));
});

test('Scala resolves nested shadowing and refuses self and forward initialization', () => {
  const source = 'def f(x: Int): Int = { val first: Int = x; { val x: Int = first + 1; x } }';
  const result = analyzeSubmittedScala([{path: 'main.scala', source}]);
  assert.equal(result.status, 'ANALYZED');
  assert.equal(result.bindings[0].declaration.startByte, source.indexOf('x'));
  assert.equal(result.bindings.at(-1).declaration.startByte, source.indexOf('x:', source.lastIndexOf('val')));
  for (const initializer of ['val x: Int = x;', 'val x: Int = y; val y: Int = 1;']) {
    const blocked = analyzeSubmittedScala([{path: 'main.scala', source: 'def f(x: Int): Int = { ' + initializer + ' x }'}]);
    assert.equal(blocked.status, 'DIAGNOSTICS');
    assert.equal(blocked.diagnostics[0].code, 'UNSUPPORTED_UNINITIALIZED_BINDING');
  }
});

test('Scala surfaces type failures, unresolved dependencies and ambiguous declarations', () => {
  const cases = [
    ['def f(): Int = increment(true)', 'TYPE_MISMATCH'],
    ['def f(): Int = increment()', 'ARITY_MISMATCH'],
    ['def f(): Int = absent(1)', 'UNRESOLVED_CALL'],
    ['def f(): Int = absent', 'UNRESOLVED_VALUE'],
    ['def f(increment: Int): Int = increment(1)', 'NON_CALLABLE_BINDING'],
    ['def increment(): Int = 0', 'DUPLICATE_OR_OVERLOADED_FUNCTION'],
  ];
  for (const [source, code] of cases) {
    const report = analyzeSubmittedScala([library, {path: 'main.scala', source}]);
    assert.ok(report.diagnostics.some(item => item.code === code), code);
    assert.notEqual(report.status, 'ANALYZED');
    assert.equal(report.executed, false);
  }
});

test('Scala rejects external syntax and incomplete inputs without an observable partial graph', () => {
  for (const [source, status] of [
    ['import external.Loader\ndef f(): Int = 1', 'REJECTED'],
    ['object C', 'UNSUPPORTED'],
    ['def f(): Int = if true then 1', 'SYNTAX_ERROR'],
    ['def f(): Int = 1 def g(): Int = 2', 'SYNTAX_ERROR'],
    ['def f(): Int = ' + '('.repeat(100) + '1' + ')'.repeat(100), 'UNSUPPORTED'],
  ]) {
    const file = {path: 'broken.scala', source};
    assert.equal(scalaSampleObservation(source, file.path).status, status);
    const report = analyzeSubmittedScala([library, file]);
    assert.equal(report.status, 'NOT_ANALYZED');
    assert.deepEqual(report.calls, []);
    assert.deepEqual(report.bindings, []);
  }
  assert.throws(() => analyzeSubmittedScala([library, library]), /Duplicate/);
  assert.throws(() => scalaSampleObservation('def f(): Int = 1', '../f.scala'), /relative path/);
});

test('Scala records syntactic successors and both branch reads without deciding reachability', () => {
  const source = 'def pick(active: Boolean, left: Int, right: Int): Int = if active then left + 1 else right';
  const report = analyzeScalaFlow(source, 'pick.scala');
  assert.equal(report.status, 'PARSED');
  assert.equal(report.executed, false);
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(report.reachability, 'NOT_DECIDED');
  assert.equal(report.dataFlow.reachingDefinitions, 'NOT_DECIDED');
  assert.equal(report.controlFlow.status, 'SYNTACTIC_SUCCESSORS');
  assert.equal(report.dataFlow.status, 'SYNTACTIC_MAY_REACHING');
  assert.equal(report.dependencies.status, 'NO_EXTERNAL_DEPENDENCY');
  assert.deepEqual(report.dependencies.edges, []);
  const edges = report.controlFlow.successors.map(item => item.edge);
  for (const edge of ['BODY', 'CONDITION', 'THEN', 'ELSE', 'LEFT', 'RIGHT']) assert.equal(edges.includes(edge), true, edge);
  assert.deepEqual(report.dataFlow.reads.map(item => item.name), ['active', 'left', 'right']);
  const call = analyzeScalaFlow('def use(value: Int): Int = increment(value)', 'use.scala');
  assert.equal(call.controlFlow.successors.some(item => item.edge === 'ARGUMENT'), true);
  assert.deepEqual(call.dataFlow.reads.map(item => item.name), ['value']);
  const block = analyzeScalaFlow('def f(x: Int): Int = { val y: Int = x; y }', 'block.scala');
  const blockEdges = block.controlFlow.successors.map(item => item.edge);
  for (const edge of ['ENTER', 'INIT', 'RESULT']) assert.equal(blockEdges.includes(edge), true, edge);
  assert.equal(block.dataFlow.reads.filter(item => item.name === 'x').length, 1);
});

test('Scala flow stays empty when the subset is rejected or incomplete', () => {
  const rejected = analyzeScalaFlow('import external.Loader\ndef f(): Int = 1', 'rejected.scala');
  assert.equal(rejected.status, 'REJECTED');
  assert.equal(rejected.dependencies.status, 'REJECTED');
  assert.deepEqual(rejected.controlFlow.successors, []);
  assert.deepEqual(rejected.dataFlow.reads, []);
  const broken = analyzeScalaFlow('def f(): Int = if true then 1', 'broken.scala');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  assert.equal(broken.controlFlow.status, 'NOT_RECORDED');
  assert.equal(broken.dependencies.status, 'NOT_RECORDED');
  assert.deepEqual(broken.nodes, []);
  assert.throws(() => analyzeScalaFlow('def f(): Int = 1', '../f.scala'), /relative path/);
});
