import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {createReviewedVyperFlow} from '../src/reviewed-native-grammar-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');
function fixture(terminal = false) {
  const branch = terminal ? 'if x:\n        return\n    else:\n        raise' : 'if x:\n        pass';
  const source = Buffer.from('def f(x: bool):\n    ' + branch + '\n    return\n');
  const row = (parent, kind, field, text, from = 0) => {
    const start = source.indexOf(text, from);
    assert.ok(start >= 0);
    return [parent, start, start + Buffer.byteLength(text), kind, field, false, false];
  };
  const nodes = [
    row(-1, 'Module', '', source.toString()),
    row(0, 'FunctionDef', 'body', source.toString().trim()),
    row(1, 'If', 'body', branch),
    row(2, 'Name', 'test', 'x', 20),
    ...(terminal ? [row(2, 'Return', 'body', 'return'), row(2, 'Raise', 'orelse', 'raise')]
      : [row(2, 'Pass', 'body', 'pass')]),
    row(1, 'Return', 'body', 'return', source.lastIndexOf('return')),
  ];
  const report = {schemaVersion: 1, language: 'vyper', status: 'PARSED', sourcePath: 'f.vy',
    sourceSha256: hash(source), sourceBytes: source.length, toolchainSha256: hash('compiler'), nodes,
    executed: false, productionReady: false, semanticAnalysis: 'NOT_IMPLEMENTED'};
  const runtime = {
    readBundle: async () => ({report, decision: {body: {reviewerKeyId: 'reviewer'}}}),
    verifyStored: async () => true,
  };
  const expected = {profileId: 'grammar-syntax:vyper', revisionSha256: hash('revision'),
    definitionSha256: hash('definition'), runId: 'test'};
  return {nodes, runtime, source, observation: {status: 'PASSED'}, expected};
}

test('reviewed Vyper flow joins branches and rechecks the bundle before accepting evidence', async () => {
  const options = fixture();
  const {parserEvidence, verifyParserEvidence} = await createReviewedVyperFlow(options);
  assert.deepEqual(parserEvidence.successors.map(({from, to, edge}) => [from, to, edge]), [
    [1, 2, 'ENTRY'], [2, 4, 'THEN'], [2, 5, 'ELSE'], [4, 5, 'NEXT'], [5, null, 'RETURN'],
  ]);
  assert.equal(parserEvidence.reachability, 'NOT_DECIDED');
  assert.equal(parserEvidence.executed, false);
  const review = value => verifyParserEvidence({parserEvidence: value, parserEvidenceSha256: hash(JSON.stringify(value))});
  assert.equal((await review(parserEvidence)).accepted, true);
  assert.equal((await review({...parserEvidence, successors: []})).accepted, false);
  options.runtime.verifyStored = async () => false;
  await assert.rejects(review(parserEvidence), /Reviewed native grammar/);
});

test('both terminal arms stop before the following statement', async () => {
  const options = fixture(true);
  const {parserEvidence} = await createReviewedVyperFlow(options);
  assert.deepEqual(parserEvidence.successors.filter(e => e.from === 2).map(e => e.to), [4, 5]);
  assert.deepEqual(parserEvidence.successors.filter(e => e.from >= 4).map(e => e.to), [null, null, null]);
});

test('unsupported, incomplete, stale or malformed Vyper reports never produce a partial graph', async () => {
  for (const change of [
    o => { o.nodes[5][3] = 'For'; },
    o => { o.nodes[4][4] = 'ignored'; },
    o => { o.nodes[3][0] = 99; },
    o => { o.nodes[4][1] = 0; },
    o => { o.nodes[3][5] = true; },
    o => { o.source[0] = 0; },
    o => { o.observation.status = 'FAILED'; },
    o => { o.expected.profileId = 'grammar-syntax:julia'; },
  ]) {
    const options = fixture();
    change(options);
    await assert.rejects(createReviewedVyperFlow(options), /Reviewed native grammar|Unsupported reviewed Vyper/);
  }
});
