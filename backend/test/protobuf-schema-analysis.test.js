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
    ['import option "common.proto";', 'IMPORT_MODE_UNSUPPORTED'],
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

test('protobuf public re-exports are visible and ordinary imports are not', () => {
  const base = file('base.proto', 'message Base { string id = 1; }');
  const mid = file('mid.proto', 'import public "base.proto"; message Mid { int32 n = 1; }');
  const top = file('top.proto', 'import "mid.proto"; message Top { Base item = 1; }');
  const exposed = analyzeSubmittedProtobuf(schema('public-reexport', [base, mid, top]));
  assert.equal(exposed.status, 'DECLARATIONS_RESOLVED');
  assert.equal(exposed.generatedCode, false);
  assert.deepEqual(exposed.files.find(item => item.sourcePath === 'mid.proto').importEdges, [
    {path: 'base.proto', mode: 'PUBLIC'},
  ]);
  assert.equal(exposed.references.find(item => item.member === 'item').targetPath, 'base.proto');
  const outer = file('outer.proto', 'import public "mid.proto"; message Outer { int32 n = 1; }');
  const farther = file('top.proto', 'import "outer.proto"; message Top { Base item = 1; }');
  const transitive = analyzeSubmittedProtobuf(schema('public-transitive', [base, mid, outer, farther]));
  assert.equal(transitive.status, 'DECLARATIONS_RESOLVED');
  assert.equal(transitive.references.find(item => item.member === 'item').targetPath, 'base.proto');

  const hidden = file('mid.proto', 'import "base.proto"; message Mid { int32 n = 1; }');
  const privateImport = analyzeSubmittedProtobuf(schema('private-import', [base, hidden, top]));
  assert.equal(privateImport.status, 'UNRESOLVED');
  assert.deepEqual(privateImport.diagnostics.map(item => item.code), ['IMPORT_REQUIRED']);

  const missingPublic = file('mid.proto', 'import public "base.proto"; message Mid { int32 n = 1; }');
  const absent = analyzeSubmittedProtobuf(schema('public-missing', [missingPublic]));
  assert.equal(absent.diagnostics[0].code, 'EXTERNAL_IMPORT_UNRESOLVED');
  assert.equal(absent.diagnostics[0].mode, 'PUBLIC');
});

test('protobuf weak imports stay unresolved when the target was not submitted', () => {
  const optional = file('opt.proto', 'message Optional { string id = 1; }');
  const present = file('user.proto', 'import weak "opt.proto"; message User { Optional item = 1; }');
  const resolved = analyzeSubmittedProtobuf(schema('weak-present', [optional, present]));
  assert.equal(resolved.status, 'DECLARATIONS_RESOLVED');
  assert.deepEqual(resolved.files.find(item => item.sourcePath === 'user.proto').importEdges, [
    {path: 'opt.proto', mode: 'WEAK'},
  ]);
  assert.equal(resolved.references.find(item => item.member === 'item').targetPath, 'opt.proto');

  const absentSource = file('user.proto', 'import weak "opt.proto"; message User { string id = 1; }');
  const absent = analyzeSubmittedProtobuf(schema('weak-absent', [absentSource]));
  assert.equal(absent.status, 'UNRESOLVED');
  assert.deepEqual(absent.diagnostics.map(item => item.code), ['WEAK_IMPORT_ABSENT']);
  assert.equal(absent.executed, false);

  const unresolved = file('user.proto', 'import weak "opt.proto"; message User { Optional item = 1; }');
  const missingType = analyzeSubmittedProtobuf(schema('weak-type', [unresolved]));
  assert.ok(missingType.diagnostics.some(item => item.code === 'WEAK_IMPORT_ABSENT'));
  assert.ok(missingType.diagnostics.some(item => item.code === 'UNRESOLVED_TYPE'));
  assert.ok(missingType.diagnostics.every(item => item.code !== 'EXTERNAL_IMPORT_UNRESOLVED'));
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

    const publicRoot = await mkdtemp(join(tmpdir(), 'testlab-proto-public-'));
    t.after(() => rm(publicRoot, {recursive: true, force: true}));
    const publicBuf = (args) => spawnSync('buf', args, {cwd: publicRoot, encoding: 'utf8', timeout: 12000, maxBuffer: 512 * 1024});
    const publicFiles = [
      file('direct.proto', 'message Direct { string id = 1; }'),
      file('base.proto', 'message Base { string id = 1; }'),
      file('opt.proto', 'message Optional { string id = 1; }'),
      file('mixed.proto', 'import "direct.proto";\nimport public "base.proto";\nimport weak "opt.proto";\nmessage Mixed { Direct left = 1; Base middle = 2; Optional right = 3; }'),
    ];
    for (const entry of publicFiles) await writeFile(join(publicRoot, entry.path), entry.source, {flag: 'wx'});
    const publicBuild = publicBuf(['build', '--as-file-descriptor-set', '--exclude-source-info', '-o', '-#format=json']);
    assert.equal(publicBuild.status, 0, publicBuild.error?.message ?? publicBuild.stderr);
    const mixed = JSON.parse(publicBuild.stdout).file.find(item => item.name === 'mixed.proto');
    const mixedReport = analyzeSubmittedProtobuf(schema('buf-import-modes', publicFiles)).files.find(item => item.sourcePath === 'mixed.proto');
    const indexes = mode => mixedReport.importEdges.flatMap((edge, index) => edge.mode === mode ? [index] : []);
    assert.deepEqual(mixed.dependency, mixedReport.imports);
    assert.deepEqual(mixed.publicDependency ?? [], indexes('PUBLIC'));
    assert.deepEqual(mixed.weakDependency ?? [], indexes('WEAK'));
    assert.equal(analyzeSubmittedProtobuf(schema('buf-import-modes', publicFiles)).status, 'DECLARATIONS_RESOLVED');

    const weakRoot = await mkdtemp(join(tmpdir(), 'testlab-proto-weak-'));
    t.after(() => rm(weakRoot, {recursive: true, force: true}));
    const weakFile = file('user.proto', 'import weak "opt.proto"; message User { string id = 1; }');
    await writeFile(join(weakRoot, weakFile.path), weakFile.source, {flag: 'wx'});
    const weakBuild = spawnSync('buf', ['build', '--as-file-descriptor-set', '--exclude-source-info', '-o', '-#format=json'], {
      cwd: weakRoot, encoding: 'utf8', timeout: 12000, maxBuffer: 512 * 1024,
    });
    assert.notEqual(weakBuild.status, 0);
    assert.match(weakBuild.stderr, /imported file does not exist/);
    const weakReport = analyzeSubmittedProtobuf(schema('buf-weak-absent', [weakFile]));
    assert.equal(weakReport.status, 'UNRESOLVED');
    assert.equal(weakReport.diagnostics[0].code, 'WEAK_IMPORT_ABSENT');

    const faulty = file('bad.proto', 'message Bad { string forbidden = 19000; }');
    await writeFile(join(root, faulty.path), faulty.source, {flag: 'wx'});
    const rejected = buf(['build', '--as-file-descriptor-set', '--exclude-source-info', '-o', '-#format=json']);
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, /bad\.proto:2:\d+:.*field number.*(?:out of range|reserved)/i);
    assert.equal(analyzeProtobufSchema(faulty.path, faulty.source).diagnostics[0].code, 'INVALID_FIELD_NUMBER');
  });
