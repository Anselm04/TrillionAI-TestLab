import assert from 'node:assert/strict';
import test from 'node:test';
import {listLanguageCatalog} from '../src/language-intelligence.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';

test('every registered language traces all 50 authoritative requirements without claiming release', () => {
  const matrix = languageRequirementTrace();
  assert.deepEqual(matrix.languages.map(language => language.id), listLanguageCatalog().map(language => language.id));
  assert.equal(matrix.requirements.length, 50);
  assert.equal(matrix.requirements[0].id, 'LANG-01');
  assert.equal(matrix.requirements.at(-1).id, 'LANG-50');
  assert.equal(matrix.productionReady, false);
  for (const language of matrix.languages) {
    assert.deepEqual(language.requirements.map(requirement => requirement.id), matrix.requirements.map(requirement => requirement.id));
    assert.equal(language.customerRunStatus, 'NOT_EXECUTED');
    assert.ok(language.requirements.every(row => Array.isArray(row.evidence) && row.scope));
  }
});

test('fixture qualification stays evidence for a scoped observation', () => {
  const [python] = languageRequirementTrace({languageId: 'python'}).languages;
  const query = id => python.requirements.find(row => row.id === id);
  assert.equal(query('LANG-02').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-02').evidence[0].qualification, 'FIXTURE_QUALIFIED');
  assert.equal(query('LANG-39').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(query('LANG-39').evidence[0].evidence.runId, '50887674871');
  assert.equal(query('LANG-50').status, 'UNASSESSED');
});

test('serialized language traces preserve the registered classification', () => {
  const {languages} = JSON.parse(JSON.stringify(languageRequirementTrace()));
  assert.deepEqual(
    languages.map(({id, family}) => ({id, family})),
    listLanguageCatalog().map(({id, kind}) => ({id, family: kind})),
  );
});

test('native execution and binary validation map only to their registered language evidence', () => {
  const row = (languageId, id) => languageRequirementTrace({languageId}).languages[0]
    .requirements.find(requirement => requirement.id === id);
  assert.deepEqual(row('javascript', 'LANG-04').evidence.map(({profileId}) => profileId), [
    'node.builtin-test', 'qemu-node',
  ]);
  assert.equal(row('python', 'LANG-04').evidence[0].profileId, 'python-runtime-fixture');
  assert.equal(row('webassembly', 'LANG-26').evidence[0].profileId, 'webassembly-core-module-validation');
  assert.equal(row('webassembly', 'LANG-26').status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(row('webassembly', 'LANG-04').status, 'UNASSESSED');
  assert.equal(row('dart', 'LANG-26').status, 'UNASSESSED');
});

test('missing registered parser and unreconciled evidence remain distinct', () => {
  const [dart] = languageRequirementTrace({languageId: 'dart'}).languages;
  assert.equal(dart.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(dart.requirements[1].evidence[0].profileId, 'dart-bounded-subset-syntax');
  assert.equal(dart.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(dart.requirements[6].status, 'PARTIALLY_IMPLEMENTED');
  const [zig] = languageRequirementTrace({languageId: 'zig'}).languages;
  assert.equal(zig.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(zig.requirements[1].evidence[0].profileId, 'zig-bounded-subset-syntax');
  assert.equal(zig.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [ada] = languageRequirementTrace({languageId: 'ada'}).languages;
  assert.equal(ada.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(ada.requirements[1].evidence[0].profileId, 'ada-bounded-subset-syntax');
  assert.equal(ada.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [assembly] = languageRequirementTrace({languageId: 'assembly'}).languages;
  assert.equal(assembly.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(assembly.requirements[1].evidence[0].profileId, 'assembly-bounded-subset-syntax');
  assert.equal(assembly.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [kotlin] = languageRequirementTrace({languageId: 'kotlin'}).languages;
  assert.equal(kotlin.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(kotlin.requirements[1].evidence[0].profileId, 'kotlin-bounded-subset-syntax');
  assert.equal(kotlin.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [csharp] = languageRequirementTrace({languageId: 'csharp'}).languages;
  assert.equal(csharp.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(csharp.requirements[1].evidence[0].profileId, 'csharp-bounded-subset-syntax');
  assert.equal(csharp.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  const [scala] = languageRequirementTrace({languageId: 'scala'}).languages;
  assert.equal(scala.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
  assert.equal(scala.requirements[1].evidence[0].profileId, 'scala-bounded-subset-syntax');
  assert.equal(scala.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-05').evidence.map(item => item.profileId), [
    'scala-bounded-submitted-types',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-06').evidence.map(item => item.profileId), [
    'scala-bounded-submitted-bindings', 'scala-bounded-submitted-calls',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-07').evidence.map(item => item.profileId), [
    'scala-bounded-subset-control-flow', 'scala-bounded-subset-syntactic-data-flow',
  ]);
  assert.deepEqual(scala.requirements.find(row => row.id === 'LANG-08').evidence.map(item => item.profileId), [
    'scala-bounded-subset-dependencies',
  ]);
  for (const languageId of ['swift', 'terraform', 'systemverilog', 'vyper']) {
    const [language] = languageRequirementTrace({languageId}).languages;
    assert.equal(language.requirements[1].status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(language.requirements[1].evidence[0].profileId, 'grammar-syntax:' + languageId);
    assert.equal(language.requirements[2].status, 'PARTIALLY_IMPLEMENTED');
    assert.equal(language.requirements.find(row => row.id === 'LANG-05').status, 'UNASSESSED');
  }
  assert.throws(() => languageRequirementTrace({languageId: 'unknown'}), /Unregistered language/);
  dart.requirements[1].scope = 'modified';
  assert.notEqual(languageRequirementTrace({languageId: 'dart'}).languages[0].requirements[1].scope, 'modified');
});

test('matrix accounting preserves all cells and does not count partial evidence as completion', () => {
  const matrix = languageRequirementTrace();
  const {summary} = matrix;
  assert.equal(summary.total, 2350);
  assert.equal(summary.applicable, 2350);
  assert.equal(Object.values(summary.counts).reduce((a, b) => a + b, 0), 2350);
  for (const [status, count] of Object.entries(summary.counts)) {
    assert.equal(count, matrix.languages.flatMap(language => language.requirements)
      .filter(row => row.status === status).length);
  }
  assert.deepEqual(summary.assessed, {numerator: 2350 - summary.counts.UNASSESSED, denominator: 2350});
  assert.deepEqual(summary.implemented, {numerator: 0, denominator: 2350});
  assert.deepEqual(summary.verified, {numerator: 0, denominator: 2350});
  const scoped = languageRequirementTrace({languageId: 'scala'}).summary;
  assert.equal(scoped.total, 50);
  assert.equal(scoped.verified.denominator, 50);
});

test('reviewed Vyper successors contribute only partial structural evidence', () => {
  const [language] = languageRequirementTrace({languageId: 'vyper'}).languages;
  const flow = language.requirements.find(row => row.id === 'LANG-07');
  assert.equal(flow.status, 'PARTIALLY_IMPLEMENTED');
  assert.deepEqual(flow.evidence.map(item => item.profileId), ['vyper-reviewed-statement-flow']);
  assert.equal(flow.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
});

test('reviewed Solidity successors contribute only partial structural evidence', () => {
  const [language] = languageRequirementTrace({languageId: 'solidity'}).languages;
  const flow = language.requirements.find(row => row.id === 'LANG-07');
  assert.equal(flow.status, 'PARTIALLY_IMPLEMENTED');
  assert.deepEqual(flow.evidence.map(item => item.profileId), ['solidity-reviewed-statement-flow']);
  assert.equal(flow.evidence[0].qualification, 'PARTIAL');
  assert.equal(flow.evidence[0].evidence.independentQualification, 'NOT_QUALIFIED');
  assert.equal(language.requirements.find(row => row.id === 'LANG-05').status, 'UNASSESSED');
});
