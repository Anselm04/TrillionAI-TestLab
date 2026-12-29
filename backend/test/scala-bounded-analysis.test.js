import assert from 'node:assert/strict';
import {test} from 'node:test';
import {analyzeSubmittedScala, scalaSampleObservation} from '../src/scala-bounded-syntax.js';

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

test('Scala submitted evidence is withheld on a later faulty function', () => {
  const good = {path: 'good.scala', source: '// λ\ndef f(x: Int): Int = x'};
  const valid = analyzeSubmittedScala([good, {path: 'caller.scala', source: 'def g(): Int = f(1)'}]);
  assert.equal(valid.status, 'ANALYZED');
  assert.equal(valid.bindings.length, 1);
  assert.equal(valid.calls.length, 1);
  const invalid = analyzeSubmittedScala([good, {path: 'caller.scala', source: 'def g(): Int = f(true)'}]);
  assert.equal(invalid.status, 'DIAGNOSTICS');
  assert.ok(invalid.diagnostics.some(d => d.code === 'TYPE_MISMATCH'));
  assert.deepEqual(invalid.bindings, []);
  assert.deepEqual(invalid.calls, []);
  assert.equal(invalid.sources[0].sourceSha256, valid.sources[0].sourceSha256);
});
