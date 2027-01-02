import assert from 'node:assert/strict';
import test from 'node:test';
import {validateYamlAgainstDeclaredSchema} from '../src/yaml-declared-schema.js';
import {validateDockerfileDeclaredContext} from '../src/dockerfile-declared-context.js';
import {observeRegisteredProtobufWire} from '../src/protobuf-wire-fixture.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),hash='b'.repeat(64);
const schema={kind:'mapping',properties:{app:{kind:'string',maxLength:12},enabled:{kind:'boolean'},mode:{kind:'string',maxLength:8,enum:['safe','test']},ports:{kind:'sequence',maxItems:2,items:{kind:'integer'}},nested:{kind:'mapping',properties:{value:{kind:'number'}},required:['value']}},required:['app','enabled']};
const yaml=(source,declared=schema)=>validateYamlAgainstDeclaredSchema({source,path:'config.yaml',schema:declared,revisionSha256});
const bytes=(source,range)=>Buffer.from(source).subarray(range.startByte,range.endByte).toString();
test('YAML actual core tags and bounded schema types bind exact UTF-8 fields and refuse value disclosure',()=>{
 const source='app: "🧪"\nenabled: true\nmode: safe\nports: [80, 443]\nnested:\n  value: 1.5\n';
 const result=yaml(source);assert.equal(result.status,'VALIDATED',JSON.stringify(result));assert.equal(result.executed,false);
 assert.equal(bytes(source,result.bindings.find(b=>b.field==='$/app'&&b.role==='VALUE_TYPE')),'"🧪"');
 assert.equal(bytes(source,result.bindings.find(b=>b.field==='$/nested/value'&&b.role==='VALUE_TYPE')),'1.5');
 assert.ok(result.bindings.every(b=>!Object.hasOwn(b,'value')));
 assert.deepEqual(result,yaml(source,{...schema,properties:Object.fromEntries(Object.entries(schema.properties).reverse())}));
 const altered={...schema,properties:{...schema.properties,enabled:{kind:'string',maxLength:8}}};
 assert.notEqual(yaml(source,altered).schemaSha256,result.schemaSha256);assert.equal(yaml(source,altered).status,'INVALID_CONFIGURATION');
});
test('YAML unknown, missing, wrong types, aliases, unsafe integer and sequence bounds fail closed',()=>{
 for(const [source,code] of [
  ['app: x\nenabled: yes\n','TYPE_MISMATCH'],
  ['app: x\n','MISSING_REQUIRED_FIELD'],
  ['app: x\nenabled: false\nsecret: x\n','UNKNOWN_FIELD'],
  ['app: x\nenabled: true\nports: [80,443,22]\n','SEQUENCE_LIMIT'],
  ['app: x\nenabled: true\nports: [9007199254740993]\n','TYPE_MISMATCH'],
  ['app: &a x\nenabled: true\nmode: *a\n','ALIAS_EXPANSION_NOT_SUPPORTED'],
  ['app: x\nenabled: true\nmode: unsafe\n','STRING_CONSTRAINT']
 ]){
  const r=yaml(source);assert.equal(r.status,'INVALID_CONFIGURATION',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.code===code));assert.deepEqual(r.bindings,[]);
 }
 assert.equal(yaml('app: x\napp: y\nenabled: true').status,'SOURCE_NOT_ANALYZED');
 assert.equal(yaml('app: x\nenabled: true\n---\napp: y\nenabled: true').status,'UNSUPPORTED');
 assert.throws(()=>yaml('app: x', {...schema,required:['missing']}),/Invalid/);
 const cycle={kind:'sequence',maxItems:1};cycle.items=cycle;assert.throws(()=>yaml('app: x',cycle),/bounded/);
});
const docker=(source,files=['a.txt','b.txt','src/foo'].map(path=>({path,sha256:hash})))=>validateDockerfileDeclaredContext({source,path:'Dockerfile',revisionSha256,files});
test('Dockerfile exact declared local COPY paths bind JSON and plain operands with inventory digest',()=>{
 const source='FROM scratch\nCOPY ["a.txt", "b.txt", "/app/"]\nCOPY src/foo /dest\n';
 const result=docker(source);assert.equal(result.status,'DECLARED_SOURCES_VALIDATED');assert.equal(result.executed,false);
 assert.deepEqual(result.bindings.map(r=>[r.source,bytes(source,r)]),[['a.txt','"a.txt"'],['b.txt','"b.txt"'],['src/foo','src/foo']]);
 const changed=docker(source,[{path:'a.txt',sha256:hash},{path:'src/foo',sha256:hash}]);
 assert.equal(changed.status,'INVALID_CONTEXT');assert.equal(changed.diagnostics[0].code,'COPY_SOURCE_NOT_IN_DECLARED_CONTEXT');
 assert.notEqual(changed.contextSha256,result.contextSha256);assert.deepEqual(changed.bindings,[]);
});
test('Dockerfile does not pretend glob, directory, ADD, flags or external stage contents are resolved',()=>{
 const source='FROM scratch AS base\nCOPY src/* /app/\nADD https://example.invalid/file /x\nCOPY --from=base /x /y\n';
 // A self-referential COPY is a malformed stage graph; use an independent final stage.
 const result=docker(source.replace('COPY --from=base','FROM scratch\nCOPY --from=base'));
 assert.equal(result.status,'PARTIAL_CONTEXT',JSON.stringify(result));
 assert.deepEqual(result.unassessed.map(x=>x.code),['COPY_SOURCE_NOT_EXACT_FILE','ADD_NOT_INTERPRETED','COPY_FLAGS_NOT_INTERPRETED']);
 assert.throws(()=>docker('FROM scratch\nCOPY ../secret /x',[{path:'../secret',sha256:hash}]),/Invalid context/);
 assert.equal(docker('FROM scratch\nCOPY ../secret /x').status,'PARTIAL_CONTEXT');
});
test('actual Protobuf wire encoding, default omission and decode match independent bytes; wrong/malformed rejected',()=>{
 const f=fixtureId=>observeRegisteredProtobufWire({fixtureId,revisionSha256});
 for(const id of ['positive','alternate']){
  const r=f(id);assert.equal(r.status,'FIXTURE_MATCHED',JSON.stringify(r));assert.deepEqual(r,f(id));assert.equal(r.wireSha256,r.oracleWireSha256);assert.equal(r.executed,true);
 }
 const bad=f('wrong-oracle');assert.equal(bad.status,'FIXTURE_MISMATCHED');assert.notEqual(bad.wireSha256,bad.oracleWireSha256);
 assert.equal(f('invalid-value').status,'VALUE_REJECTED');assert.equal(f('invalid-wire').status,'MALFORMED_WIRE_REJECTED');
 assert.equal(observeRegisteredProtobufWire({fixtureId:'positive',revisionSha256,schema:'external'}).status,'BLOCKED');
});
test('new data/configuration semantic profiles are scoped; no fake config execution evidence',()=>{
 const matrix=languageRequirementTrace();
 const get=(language,id)=>matrix.languages.find(l=>l.id===language).requirements.find(r=>r.id===id);
 for(const id of ['LANG-05','LANG-06'])assert.ok(get('yaml',id).evidence.some(e=>e.profileId==='yaml-declared-schema'));
 for(const id of ['LANG-06','LANG-08'])assert.ok(get('dockerfile',id).evidence.some(e=>e.profileId==='dockerfile-declared-context'));
 for(const id of ['LANG-04','LANG-16','LANG-47'])assert.ok(get('protobuf',id).evidence.some(e=>e.profileId==='protobuf-wire-fixture'));
 for(const language of ['yaml','dockerfile']){
  const row=get(language,'LANG-16');assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
  assert.ok(row.evidence.some(e=>e.profileId==='registered-config-runtime'&&e.qualification==='FIXTURE_QUALIFIED'&&e.evidence.runId==='53262293275'));
  assert.match(row.scope,/No customer source/);
 }
});
