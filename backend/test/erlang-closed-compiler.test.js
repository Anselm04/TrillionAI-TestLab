import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerErlangClosedToolchain,observeClosedErlangCompiler} from '../src/erlang-closed-compiler.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_ERLANG_ERLEXEC||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('erlang');
const source=`-module(fixture).
-export([add/2, probe/2]).
-spec add(integer(), integer()) -> integer().
add(A, B) -> A + B.
-spec probe(integer(), integer()) -> integer().
probe(A, B) -> Total = add(A, B), Total + 1.
`;
const req=(source,pin)=>({source,path:'fixture.erl',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual Erlang parse/lint/Core compiler binds distinct clause variables and native local call',{skip:!enabled},async()=>{
 const pin=await registerErlangClosedToolchain(),r=await observeClosedErlangCompiler(req(source,pin));
 assert.equal(r.status,'BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='A');
 assert.equal(d.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='A').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(r.observation.coreCalls[0].targetId,d.find(x=>x.name==='add').id);
 assert.deepEqual(d.filter(x=>x.kind==='FUNCTION').map(x=>x.declaredSignature),['integer -> integer -> integer','integer -> integer -> integer']);
 for(const x of [...d,...refs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedErlangCompiler(req(source,pin)),r);
});
test('actual native Erlang lint reports unbound variable; external calls, transforms and recursion refused',{skip:!enabled},async()=>{
 const pin=await registerErlangClosedToolchain(),r=await observeClosedErlangCompiler(req(source.replace('Total + 1','Missing + 1'),pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.equal(r.diagnostics[0].kind,'UNBOUND_VARIABLE');assert.equal(r.diagnostics[0].name,'Missing');
 for(const s of [source.replace('add(A, B),','erlang:halt(A, B),'),source.replace('A + B','add(A, B)'),source.replace('-module(fixture).','-module(fixture).\n-compile(export_all).')]){
  assert.equal((await observeClosedErlangCompiler(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Erlang scope evidence does not falsely claim inferred type checking',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-erlang-native-core');
  assert.equal(Boolean(e),l.id==='erlang'&&['LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
  if(l.id==='erlang'&&row.id==='LANG-05')assert.equal(row.status,'NOT_IMPLEMENTED');
 }
});
