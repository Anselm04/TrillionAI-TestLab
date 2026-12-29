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

test('Scala function body ranges include delimiters and exclude trailing trivia', () => {
  const source = '// λ\ndef f(x: Int): Int = (x + 1); def g(): Int = { 2 } // trailing';
  const report = scalaSampleObservation(source, 'ranges.scala');
  assert.equal(report.status, 'PARSED');
  assert.deepEqual(report.declarations.map(d => Buffer.from(source).subarray(d.bodyStartByte, d.bodyEndByte).toString()), ['(x + 1)', '{ 2 }']);
  const broken = scalaSampleObservation('def f(): Int = (1', 'broken.scala');
  assert.equal(broken.status, 'SYNTAX_ERROR');
  assert.deepEqual(broken.declarations, []);
});


test('Scala expression ranges preserve UTF-8 grouping and nested operands', () => {
  const source = '// λ\ndef f(x: Int): Int = (x + 1) * 2';
  const report = scalaSampleObservation(source, 'ranges.scala');
  assert.equal(report.status, 'PARSED');
  assert.deepEqual(report.expressionRanges.map(r => Buffer.from(source).subarray(r.startByte, r.endByte).toString()), ['(x + 1) * 2', '(x + 1)', 'x', '1', '2']);
  for (const bad of ['def f(): Int = (1 + )', 'def f(): Int = 1 +']) {
    const rejected = scalaSampleObservation(bad, 'bad.scala');
    assert.notEqual(rejected.status, 'PARSED');
    assert.deepEqual(rejected.expressionRanges, []);
  }
});


test('Scala expression parent links form a deterministic forest within source bounds', () => {
  const source = '// λ\ndef f(x: Int): Int = (x + 1) * 2; def g(): Int = 3';
  const report = scalaSampleObservation(source, 'forest.scala');
  assert.equal(report.status, 'PARSED');
  assert.deepEqual(report.expressionRanges.map(n => [n.id, n.parentId]), [[0,null],[1,0],[2,1],[3,1],[4,0],[5,null]]);
  for (const n of report.expressionRanges) {
    assert.ok(n.startByte < n.endByte && n.endByte <= Buffer.byteLength(source));
    if (n.parentId !== null) {
      const parent = report.expressionRanges[n.parentId];
      assert.ok(parent.id < n.id && parent.startByte <= n.startByte && n.endByte <= parent.endByte);
    }
  }
  assert.deepEqual(scalaSampleObservation(source, 'forest.scala').expressionRanges, report.expressionRanges);
  assert.deepEqual(scalaSampleObservation(source + '; def bad(): Int = (', 'forest.scala').expressionRanges, []);
});


test('Scala expression edges distinguish syntactic roles and argument order', () => {
  const source = 'def f(x: Int): Int = { val y: Int = x + 1; if !false then g(y, x) else 0 }';
  const report = scalaSampleObservation(source, 'roles.scala');
  assert.equal(report.status, 'PARSED');
  assert.deepEqual(report.expressionRanges.map(n => [n.role, n.index]), [
    ['FUNCTION_BODY',null], ['LOCAL_INITIALIZER',0], ['LEFT_OPERAND',null], ['RIGHT_OPERAND',null],
    ['BLOCK_RESULT',null], ['CONDITION',null], ['OPERAND',null], ['TRUE_BRANCH',null],
    ['CALL_ARGUMENT',0], ['CALL_ARGUMENT',1], ['FALSE_BRANCH',null],
  ]);
  assert.equal(report.semanticAnalysis, 'NOT_IMPLEMENTED');
  const broken = scalaSampleObservation('def f(): Int = g(1,)', 'bad.scala');
  assert.notEqual(broken.status, 'PARSED');
  assert.deepEqual(broken.expressionRanges, []);
});


test('Scala integrated syntax and type evidence associates expressions with their owning function', () => {
  const source = '// λ\ndef f(x: Int): Int = x + 1; def g(): Boolean = f(2) > 0';
  const syntax = scalaSampleObservation(source, 'integrated.scala');
  assert.equal(syntax.status, 'PARSED');
  for (const n of syntax.expressionRanges) {
    assert.equal(Buffer.from(source).subarray(n.owner.startByte, n.owner.endByte).toString(), n.owner.name);
    if (n.parentId !== null) assert.deepEqual(n.owner, syntax.expressionRanges[n.parentId].owner);
  }
  const report = analyzeSubmittedScala([{path:'integrated.scala',source}]);
  assert.equal(report.status, 'ANALYZED');
  assert.ok(report.expressionTypes.some(n => n.functionName === 'f' && n.kind === 'binary' && n.type === 'Int'));
  assert.ok(report.expressionTypes.some(n => n.functionName === 'g' && n.kind === 'binary' && n.type === 'Boolean'));
  for (const n of report.expressionTypes) assert.ok(syntax.expressionRanges.some(e => e.owner.name === n.functionName && e.startByte === n.startByte && e.endByte === n.endByte && e.kind === n.kind));
  const broken = analyzeSubmittedScala([{path:'integrated.scala',source:source.replace('f(2)', 'f(true)')}]);
  assert.equal(broken.status, 'DIAGNOSTICS');
  assert.deepEqual(broken.expressionTypes, []);
  assert.deepEqual(broken.bindings, []);
  assert.deepEqual(broken.calls, []);
});
