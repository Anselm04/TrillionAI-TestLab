import assert from 'node:assert/strict';
import {test} from 'node:test';
import {derivePythonExceptionSuccessors} from '../src/python-exception-successors.js';

const pins = {sourceSha256: 'a'.repeat(64), revisionSha256: 'b'.repeat(64), analyzerSha256: 'c'.repeat(64)};
const site = (lineno, kind = 'INSTANCE') => ({lineno, kind, scope: 'run'});
const attempt = (changes = {}) => ({
  lineno: 2, star: false, hasElse: true, hasFinally: true,
  handlers: [{kind: 'NAMED'}, {kind: 'BARE'}],
  bodyRaises: [site(3)], handlerRaises: [site(5, 'RERAISE')], elseRaises: [site(9)], finallyRaises: [site(11)],
  ...changes
});
const report = tries => ({
  schemaVersion: 1, sourcePath: 'submitted.py', language: 'python', languageVersion: '3.12.8',
  status: 'UNRESOLVED_REMAINS', executed: false, sourceSha256: pins.sourceSha256,
  revisionSha256: pins.revisionSha256, coverage: {truncated: false}, tries,
  analyzer: {analyzerId: 'testlab-python-exception-flow', analyzerSha256: pins.analyzerSha256},
  unhandledRaises: [site(13)]
});

test('routes explicit raise sites through handler search and finally by try region', () => {
  const result = derivePythonExceptionSuccessors(report([attempt()]), pins);
  const [item] = result.tries;
  assert.deepEqual(item.handlerSelection.map(handler => handler.condition), [
    'RUNTIME_TYPE_MATCH_REQUIRED', 'IF_PRECEDING_HANDLERS_DO_NOT_MATCH'
  ]);
  assert.equal(item.noMatch, null);
  assert.equal(item.handlerEvaluationFailure, 'ENTER_FINALLY_WITH_PENDING_EXCEPTION');
  assert.deepEqual(item.sites.bodyRaises[0].successors, ['ORDERED_HANDLER_SEARCH']);
  for (const region of ['handlerRaises', 'elseRaises']) {
    assert.deepEqual(item.sites[region][0].successors, ['ENTER_FINALLY_WITH_PENDING_EXCEPTION']);
  }
  assert.deepEqual(item.sites.finallyRaises[0].successors, ['LEAVE_TRY_WITH_EXCEPTION']);
  assert.deepEqual(result.outsideRecordedTry[0].successors, ['SURROUNDING_RUNTIME_CONTEXT_UNRESOLVED']);
  assert.equal(result.reachability, 'NOT_DECIDED');
});

test('retains unresolved group dispatch and rejects invalid or incomplete evidence', () => {
  const named = [{kind: 'NAMED'}];
  const result = derivePythonExceptionSuccessors(report([
    attempt({handlers: named, hasFinally: false}), attempt({handlers: named, star: true})
  ]), pins);
  assert.equal(result.tries[0].noMatch, 'LEAVE_TRY_WITH_EXCEPTION');
  assert.equal(result.tries[1].handlerSelection, null);
  assert.deepEqual(result.tries[1].sites.bodyRaises[0].successors, ['EXCEPTION_GROUP_DISPATCH_UNRESOLVED']);
  assert.deepEqual(result.tries[1].sites.handlerRaises[0].successors, ['EXCEPTION_GROUP_RECOMBINATION_UNRESOLVED']);
  assert.throws(() => derivePythonExceptionSuccessors(report([attempt({star: true})]), pins), /handler order/);
  assert.throws(() => derivePythonExceptionSuccessors({...report([]), coverage: {truncated: true}}, pins), /Complete pinned/);
  assert.throws(() => derivePythonExceptionSuccessors(report([]), {...pins, sourceSha256: 'd'.repeat(64)}), /Complete pinned/);
});
