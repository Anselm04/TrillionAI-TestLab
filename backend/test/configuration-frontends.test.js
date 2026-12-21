import assert from 'node:assert/strict';
import test from 'node:test';
import {analyzeConfigurationSource as analyze} from '../src/configuration-frontends.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';

const yaml = source => analyze('yaml', source, 'fixtures/config.yml');
const dockerfile = source => analyze('dockerfile', source, 'fixtures/Dockerfile');
const slice = (source, range) => Buffer.from(source).subarray(range.startByte, range.endByte).toString();

test('YAML anchor references bind to the most recent declaration and retain UTF-8 spans', () => {
  const source = 'title: "🧪"\nfirst: &a [7]\nsecond: &a [8]\nthird: *a\n';
  const report = yaml(source);
  assert.equal(report.status, 'ANALYZED');
  assert.equal(report.executed, false);
  assert.deepEqual(report.nodes.filter(node => node.kind === 'PAIR').map(node => node.parentId), [0, 0, 0, 0]);
  assert.equal(report.nodes.find(node => node.kind === 'ALIAS').role, 'value');
  const [reference] = report.references;
  assert.equal(slice(source, reference), '*a');
  assert.equal(slice(source, report.nodes[reference.to]), '[8]');
});

test('YAML handles recursive references as graph edges and rejects cross-document and forward aliases', () => {
  const recursive = yaml('seq: &a [*a]\n');
  assert.equal(recursive.status, 'ANALYZED');
  const [edge] = recursive.references;
  assert.equal(recursive.nodes[edge.from].parentId, edge.to);
  for (const source of ['---\nfirst: &a 1\n---\nsecond: *a\n', 'first: *a\nsecond: &a 1\n']) {
    const result = yaml(source);
    assert.equal(result.status, 'INVALID');
    assert.equal(result.diagnostics[0].code, 'UNBOUND_ALIAS');
    assert.equal(slice(source, result.diagnostics[0]), '*a');
    assert.deepEqual(result.references, []);
  }
});

test('YAML reports parse errors and rejects unsupported dialects, tags and excessive nesting', () => {
  assert.equal(yaml('name: one\nname: two\n').diagnostics[0].code, 'DUPLICATE_KEY');
  assert.equal(yaml('name: [one\n').status, 'INVALID');
  assert.equal(yaml('%YAML 1.1\n---\non: yes\n').status, 'UNSUPPORTED');
  assert.equal(yaml('name: !app value\n').status, 'UNSUPPORTED');
  assert.equal(yaml('name: ' + '['.repeat(55) + 'x' + ']'.repeat(55)).status, 'LIMIT');
});

test('Dockerfile records stage inheritance, COPY references and external inputs', () => {
  const source = '# 🧪 stages\r\nARG BASE\r\nFROM $BASE AS base\r\nFROM base AS build\r\n' +
    'COPY --from=finish /tool /tool\r\nFROM scratch AS finish\r\nCOPY --from=0 /src /src\r\n' +
    'COPY --from=alpine:3 /external /external\r\n';
  const report = dockerfile(source);
  assert.equal(report.status, 'ANALYZED');
  assert.equal(report.executed, false);
  assert.deepEqual(report.references.map(edge => [edge.kind, edge.status, edge.from, edge.to, slice(source, edge)]), [
    ['FROM', 'DYNAMIC_REFERENCE', 0, null, '$BASE'],
    ['FROM', 'LOCAL_STAGE', 1, 0, 'base'],
    ['FROM', 'EMPTY_BASE', 2, null, 'scratch'],
    ['COPY_FROM', 'LOCAL_STAGE', 1, 2, 'finish'],
    ['COPY_FROM', 'LOCAL_STAGE', 2, 0, '0'],
    ['COPY_FROM', 'EXTERNAL_IMAGE_OR_CONTEXT', 2, null, 'alpine:3'],
  ]);
});

test('Dockerfile refuses incorrect stage declarations and local dependency cycles', () => {
  for (const [source, code] of [
    ['RUN echo hi\nFROM scratch\n', 'INSTRUCTION_BEFORE_FROM'],
    ['FROM alpine AS\n', 'INVALID_FROM'],
    ['FROM alpine AS named\nFROM scratch AS NAMED\n', 'DUPLICATE_STAGE'],
    ['FROM scratch\nCOPY --from=12 /a /b\n', 'UNKNOWN_STAGE_INDEX'],
    ['FROM alpine AS base\nCOPY --from=base /a /b\n', 'CYCLIC_STAGE_DEPENDENCY'],
    ['FROM alpine AS base\nCOPY --from=later /a /b\nFROM base AS later\n', 'CYCLIC_STAGE_DEPENDENCY'],
  ]) {
    const result = dockerfile(source);
    assert.equal(result.status, 'INVALID');
    assert.ok(result.diagnostics.some(finding => finding.code === code));
    assert.deepEqual(result.references, []);
  }
});

test('registered sample adapter seals configuration results to source and revision', async () => {
  const adapter = sampleAssuranceAdapter('yaml-static-configuration');
  const sample = {source: Buffer.from('ok: true'), path: 'app.yaml', revisionSha256: 'a'.repeat(64)};
  const bound = adapter.bind(sample);
  const observation = await adapter.observe(bound);
  assert.deepEqual(adapter.canonicalize(observation, bound), observation);
  assert.equal(adapter.canonicalize({...observation, executed: true}, bound), null);
  assert.equal(adapter.canonicalize({...observation, revisionSha256: 'b'.repeat(64)}, bound), null);
  assert.throws(() => adapter.bind({...sample, path: '../app.yaml'}), /Immutable configuration sample/);
});
