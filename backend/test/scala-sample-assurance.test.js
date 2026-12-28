import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {test} from 'node:test';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';

test('registered Scala sample replays a positive and a syntax-failure observation', async () => {
  const adapter = sampleAssuranceAdapter('scala-bounded-syntax');
  const path = 'lib.scala';
  const revisionSha256 = createHash('sha256').update('scala-sample-revision').digest('hex');
  for (const [source, expected] of [
    ['def f(x: Int): Boolean = x > 0', 'PARSED'],
    ['def f(x: Int): Boolean = if true then false', 'SYNTAX_ERROR'],
  ]) {
    const sample = {path, revisionSha256, source: Buffer.from(source)};
    const worker = adapter.bind(sample);
    const reviewer = adapter.bind(sample);
    const observed = adapter.canonicalize(await adapter.observe(worker), worker);
    assert.equal(observed.status, expected);
    assert.equal(observed.executed, false);
    assert.deepEqual(adapter.canonicalize(await adapter.observe(reviewer), reviewer), observed);
    assert.equal(adapter.canonicalize({...observed, sourceSha256: '0'.repeat(64)}, reviewer), null);
    assert.equal(adapter.canonicalize({...observed, executed: true}, reviewer), null);
  }
  assert.throws(() => adapter.bind({path, revisionSha256, source: Buffer.from([0xff])}));
});
