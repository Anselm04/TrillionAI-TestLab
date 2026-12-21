import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {analyzeProtobufSchema, analyzeSubmittedProtobuf, compareProtobufDeclarations} from '../src/protobuf-schema-analysis.js';

const hash = source => createHash('sha256').update(source).digest('hex');
const file = (path, body) => {
  const source = 'syntax = "proto3";\n' + body;
  return {path, source, sourceSha256: hash(source)};
};
const schema = (label, files) => ({revisionSha256: hash(label), files});
const common = file('common.proto', 'package api; message Input { string id = 1; }');
const service = file('service.proto', 'package api; import "common.proto";\n' +
  'message Output { map<string, Input> data = 1; optional int32 count = 2; }\n' +
  'service Gateway { rpc Load(Input) returns (stream Output); }');
const enrolled = schema('enrolled', [common, service]);

test('proto3 descriptors preserve field numbers, cardinality and RPC stream direction', () => {
  const report = analyzeSubmittedProtobuf(enrolled);
  assert.equal(report.status, 'DECLARATIONS_RESOLVED');
  assert.equal(report.generatedCode, false);
  assert.deepEqual(report.references.map(item => [item.owner, item.role, item.targetPath]), [
    ['.api.Output', 'FIELD', common.path],
    ['.api.Gateway', 'RPC_REQUEST', common.path],
    ['.api.Gateway', 'RPC_RESPONSE', service.path],
  ]);
  const declarations = report.files[1].declarations;
  assert.deepEqual(declarations[0].fields.map(field => [field.name, field.number, field.cardinality]), [
    ['data', 1, 'MAP'], ['count', 2, 'OPTIONAL'],
  ]);
  assert.equal(declarations[1].methods[0].responseStream, true);
});

test('protobuf rejects malformed declarations, unsupported imports and invalid names', () => {
  for (const [body, code] of [
    ['message Bad { string field = 19000; }', 'INVALID_FIELD_NUMBER'],
    ['enum Bad { FIRST = 1; }', 'PROTO3_ENUM_REQUIRES_ZERO_FIRST'],
    ['import public "common.proto";', 'IMPORT_MODE_UNSUPPORTED'],
    ['import "../common.proto";', 'NONCANONICAL_IMPORT'],
    ['message Bad { string field = ; }', 'PROTO_PARSE_ERROR'],
  ]) {
    const sample = file('bad.proto', body);
    const parsed = analyzeProtobufSchema(sample.path, sample.source);
    assert.equal(parsed.diagnostics[0].code, code);
    assert.deepEqual(parsed.declarations, []);
  }
});

test('protobuf direct import visibility, cycles and missing providers remain unresolved', () => {
  const missing = analyzeSubmittedProtobuf(schema('missing', [service]));
  assert.equal(missing.status, 'UNRESOLVED');
  assert.ok(missing.diagnostics.some(item => item.code === 'EXTERNAL_IMPORT_UNRESOLVED'));
  const noImport = file(service.path, 'package api; service Gateway { rpc Load(Input) returns (Input); }');
  assert.ok(analyzeSubmittedProtobuf(schema('hidden', [common, noImport])).diagnostics.every(item => item.code === 'IMPORT_REQUIRED'));
  const enumRpc = file('enum.proto', 'package api; enum Mode { ZERO=0; } service Gateway { rpc Load(Mode) returns (Mode); }');
  assert.equal(analyzeSubmittedProtobuf(schema('wrong-kind', [enumRpc])).diagnostics[0].code, 'WRONG_DECLARATION_KIND');
  const cyclic = analyzeSubmittedProtobuf(schema('cycle', [
    file('a.proto', 'import "b.proto"; message A {}'),
    file('b.proto', 'import "a.proto"; message B {}'),
  ]));
  assert.deepEqual(cyclic.diagnostics, [{code: 'IMPORT_CYCLE', paths: ['a.proto', 'b.proto']}]);
  assert.throws(() => analyzeSubmittedProtobuf(schema('changed', [{...common, sourceSha256: hash('stale')}])), /digest mismatch/);
});

test('protobuf retest reports field and RPC contract changes without inferring wire compatibility', () => {
  const first = file('schema.proto', 'message Input { string id=1; int32 old=2; int32 gone=3; } message Output {}\n' +
    'service Gateway { rpc Load(Input) returns (Output); }');
  const changed = file('schema.proto', 'message Input { bytes id=1; reserved 2; reserved "old"; } message Output {}\n' +
    'service Gateway { rpc Load(Input) returns (stream Output); }');
  const result = compareProtobufDeclarations(schema('before', [first]), schema('after', [changed]));
  assert.deepEqual(result.findings.map(item => [item.code, item.member]), [
    ['FIELD_CONTRACT_CHANGED_AT_NUMBER', 'id'],
    ['REMOVED_FIELD_WITHOUT_FULL_RESERVATION', 'gone'],
    ['RPC_CONTRACT_CHANGED', 'Load'],
  ]);
  assert.equal(result.compatibility, 'NOT_ESTABLISHED');
  assert.equal(result.status, 'CHANGES_REVIEW_REQUIRED');
});

test('pinned Buf compiler independently reproduces declaration and invalid-field controls',
  {skip: process.env.TESTLAB_PROTOBUF_REFERENCE !== '1', timeout: 30000}, async t => {
    const root = await mkdtemp(join(tmpdir(), 'testlab-proto-fixture-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    const buf = (args) => spawnSync('buf', args, {cwd: root, encoding: 'utf8', timeout: 12000, maxBuffer: 512 * 1024});
    const version = buf(['--version']);
    assert.equal(version.status, 0, version.error?.message ?? version.stderr);
    assert.equal(version.stdout.trim(), '1.76.0');
    for (const entry of enrolled.files) await writeFile(join(root, entry.path), entry.source, {flag: 'wx'});
    const built = buf(['build', '--as-file-descriptor-set', '--exclude-source-info', '-o', '-#format=json']);
    assert.equal(built.status, 0, built.error?.message ?? built.stderr);
    const descriptor = JSON.parse(built.stdout);
    const reference = new Map(descriptor.file.map(item => [item.name, item]));
    const report = analyzeSubmittedProtobuf(enrolled);
    for (const entry of report.files) {
      const compiled = reference.get(entry.sourcePath);
      assert.deepEqual(compiled.dependency ?? [], entry.imports);
      assert.deepEqual(compiled.messageType.map(message => message.field.map(field => [field.name, field.number])),
        entry.declarations.filter(item => item.kind === 'MESSAGE').map(message => message.fields.map(field => [field.name, field.number])));
    }
    const rpc = reference.get('service.proto').service[0].method[0];
    assert.deepEqual([rpc.name, rpc.inputType, rpc.outputType, rpc.serverStreaming], ['Load', '.api.Input', '.api.Output', true]);
    const faulty = file('bad.proto', 'message Bad { string forbidden = 19000; }');
    await writeFile(join(root, faulty.path), faulty.source, {flag: 'wx'});
    const rejected = buf(['build', '--as-file-descriptor-set', '--exclude-source-info', '-o', '-#format=json']);
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, /bad\.proto:2:\d+:.*field number.*(?:out of range|reserved)/i);
    assert.equal(analyzeProtobufSchema(faulty.path, faulty.source).diagnostics[0].code, 'INVALID_FIELD_NUMBER');
  });
