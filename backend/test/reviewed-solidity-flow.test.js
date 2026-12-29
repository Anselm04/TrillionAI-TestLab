import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {createReviewedSolidityFlow} from '../src/reviewed-native-grammar-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');

function place(source, parent, kind, field, text, from = 0) {
  const start = source.indexOf(text, from);
  assert.ok(start >= 0, text);
  return [parent, start, start + Buffer.byteLength(text), kind, field, false, false];
}

function fixture(shape = 'branch') {
  const sourceText = shape === 'block'
    ? 'contract C { function f(bool x) external { if (x) { x = true; return; } return; } }'
    : shape === 'empty'
      ? 'contract C { function f() external { } }'
      : shape === 'straight'
        ? 'contract C { function f() external { uint y = 1; return; } }'
        : 'contract C { function f(bool x) external { if (x) return; else revert(); return; } }';
  const source = Buffer.from(sourceText);
  const row = (parent, kind, field, text, from = 0) => place(source, parent, kind, field, text, from);
  let nodes;
  if (shape === 'empty') {
    nodes = [
      row(-1, 'source_file', '', sourceText),
      row(0, 'contract_declaration', '', sourceText),
      row(1, 'identifier', 'name', 'C'),
      row(1, 'contract_body', 'body', '{ function f() external { } }'),
      row(3, 'function_definition', '', 'function f() external { }'),
      row(4, 'identifier', 'name', 'f'),
      row(4, 'function_body', 'body', '{ }'),
    ];
  } else if (shape === 'straight') {
    nodes = [
      row(-1, 'source_file', '', sourceText),
      row(0, 'contract_declaration', '', sourceText),
      row(1, 'identifier', 'name', 'C'),
      row(1, 'contract_body', 'body', '{ function f() external { uint y = 1; return; } }'),
      row(3, 'function_definition', '', 'function f() external { uint y = 1; return; }'),
      row(4, 'identifier', 'name', 'f'),
      row(4, 'function_body', 'body', '{ uint y = 1; return; }'),
      row(6, 'statement', '', 'uint y = 1;'),
      row(7, 'variable_declaration_statement', '', 'uint y = 1;'),
      row(6, 'statement', '', 'return;'),
      row(9, 'return_statement', '', 'return;'),
    ];
  } else if (shape === 'block') {
    const block = '{ x = true; return; }';
    nodes = [
      row(-1, 'source_file', '', sourceText),
      row(0, 'contract_declaration', '', sourceText),
      row(1, 'identifier', 'name', 'C'),
      row(1, 'contract_body', 'body', '{ function f(bool x) external { if (x) { x = true; return; } return; } }'),
      row(3, 'function_definition', '', 'function f(bool x) external { if (x) { x = true; return; } return; }'),
      row(4, 'identifier', 'name', 'f'),
      row(4, 'function_body', 'body', '{ if (x) { x = true; return; } return; }'),
      row(6, 'statement', '', 'if (x) { x = true; return; }'),
      row(7, 'if_statement', '', 'if (x) { x = true; return; }'),
      row(8, 'expression', 'condition', 'x', sourceText.indexOf('if (x)')),
      row(8, 'statement', 'body', block),
      row(10, 'block_statement', '', block),
      row(11, 'statement', '', 'x = true;'),
      row(12, 'expression_statement', '', 'x = true;'),
      row(11, 'statement', '', 'return;', sourceText.indexOf(block)),
      row(14, 'return_statement', '', 'return;', sourceText.indexOf(block)),
      row(6, 'statement', '', 'return;', sourceText.lastIndexOf('return;')),
      row(16, 'return_statement', '', 'return;', sourceText.lastIndexOf('return;')),
    ];
  } else {
    nodes = [
      row(-1, 'source_file', '', sourceText),
      row(0, 'contract_declaration', '', sourceText),
      row(1, 'identifier', 'name', 'C'),
      row(1, 'contract_body', 'body', '{ function f(bool x) external { if (x) return; else revert(); return; } }'),
      row(3, 'function_definition', '', 'function f(bool x) external { if (x) return; else revert(); return; }'),
      row(4, 'identifier', 'name', 'f'),
      row(4, 'function_body', 'body', '{ if (x) return; else revert(); return; }'),
      row(6, 'statement', '', 'if (x) return; else revert();'),
      row(7, 'if_statement', '', 'if (x) return; else revert();'),
      row(8, 'expression', 'condition', 'x', sourceText.indexOf('if (x)')),
      row(8, 'statement', 'body', 'return;', sourceText.indexOf('return;')),
      row(10, 'return_statement', '', 'return;', sourceText.indexOf('return;')),
      row(8, 'statement', 'body', 'revert();'),
      row(12, 'revert_statement', '', 'revert();'),
      row(6, 'statement', '', 'return;', sourceText.lastIndexOf('return;')),
      row(14, 'return_statement', '', 'return;', sourceText.lastIndexOf('return;')),
    ];
  }
  const report = {schemaVersion: 1, language: 'solidity', status: 'PARSED', sourcePath: 'C.sol',
    sourceSha256: hash(source), sourceBytes: source.length, toolchainSha256: hash('solidity-grammar'), nodes,
    executed: false, productionReady: false, semanticAnalysis: 'NOT_IMPLEMENTED'};
  const runtime = {
    readBundle: async () => ({report, decision: {body: {reviewerKeyId: 'reviewer'}}}),
    verifyStored: async () => true,
  };
  const expected = {profileId: 'grammar-syntax:solidity', revisionSha256: hash('revision'),
    definitionSha256: hash('definition'), runId: 'test'};
  return {nodes, runtime, source, observation: {status: 'PASSED'}, expected};
}

test('reviewed Solidity flow joins branches and stops both terminal arms', async () => {
  const options = fixture();
  const {parserEvidence, verifyParserEvidence} = await createReviewedSolidityFlow(options);
  assert.deepEqual(parserEvidence.nodes.map(node => node.kind), [
    'function_definition', 'if_statement', 'return_statement', 'revert_statement', 'return_statement',
  ]);
  assert.deepEqual(parserEvidence.successors.map(({from, to, edge}) => [from, to, edge]), [
    [4, 8, 'ENTRY'], [8, 11, 'THEN'], [8, 13, 'ELSE'], [11, null, 'RETURN'], [13, null, 'REVERT'], [15, null, 'RETURN'],
  ]);
  assert.equal(parserEvidence.reachability, 'NOT_DECIDED');
  assert.equal(parserEvidence.executed, false);
  assert.equal(parserEvidence.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(parserEvidence.productionReady, false);
  const review = value => verifyParserEvidence({parserEvidence: value, parserEvidenceSha256: hash(JSON.stringify(value))});
  assert.equal((await review(parserEvidence)).accepted, true);
  assert.equal((await review({...parserEvidence, successors: []})).accepted, false);
  options.runtime.verifyStored = async () => false;
  await assert.rejects(review(parserEvidence), /Reviewed native grammar/);
});

test('a missing else continues, and a block sequences only its statements', async () => {
  const blocked = await createReviewedSolidityFlow(fixture('block'));
  assert.deepEqual(blocked.parserEvidence.successors.map(({from, to, edge}) => [from, to, edge]), [
    [4, 8, 'ENTRY'], [8, 13, 'THEN'], [8, 17, 'ELSE'], [13, 15, 'NEXT'], [15, null, 'RETURN'], [17, null, 'RETURN'],
  ]);
  assert.ok(blocked.parserEvidence.nodes.every(node => node.kind !== 'block_statement'));
  const straight = await createReviewedSolidityFlow(fixture('straight'));
  assert.deepEqual(straight.parserEvidence.successors.map(edge => edge.edge), ['ENTRY', 'NEXT', 'RETURN']);
  const empty = await createReviewedSolidityFlow(fixture('empty'));
  assert.deepEqual(empty.parserEvidence.successors, [{from: 4, to: null, edge: 'ENTRY'}]);
});

test('unsupported, incomplete, stale or malformed Solidity reports never produce a partial graph', async () => {
  for (const change of [
    o => { o.nodes[11][3] = 'for_statement'; },
    o => { o.nodes[7][3] = 'state_variable_declaration'; },
    o => { o.nodes[1][3] = 'pragma_directive'; },
    o => { o.nodes.pop(); },
    o => { o.nodes[9][4] = 'ignored'; },
    o => { o.nodes[5][4] = 'body'; },
    o => { o.nodes[3][0] = 99; },
    o => { o.nodes[10][1] = 0; },
    o => { o.nodes[8][5] = true; },
    o => { o.source[0] = 0; },
    o => { o.observation.status = 'FAILED'; },
    o => { o.expected.profileId = 'grammar-syntax:vyper'; },
    o => { o.reportLanguage = 'vyper'; },
  ]) {
    const options = fixture();
    change(options);
    if (options.reportLanguage) {
      const bundle = await options.runtime.readBundle();
      options.runtime.readBundle = async () => ({...bundle, report: {...bundle.report, language: 'vyper'}});
    }
    await assert.rejects(createReviewedSolidityFlow(options), /Reviewed native grammar|Unsupported reviewed Solidity/);
  }
});
