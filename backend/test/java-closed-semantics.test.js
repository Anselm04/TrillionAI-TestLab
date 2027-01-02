import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerJavaClosedToolchain,observeClosedJavaSemantics} from '../src/java-closed-semantics.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),pinEnv=process.env.TESTLAB_JAVA_BIN;
const files=[
 {path:'src/demo/Util.java',source:'package demo; public final class Util { static int twice(int x){return x+x;} static long twice(long x){return x+x;} static long widen(long x){return x;} }'},
 {path:'src/demo/Runner.java',source:'package demo; public final class Runner { static long run(long x){var local=Util.twice(x);return local;} static int small(int x){var local=Util.twice(x);return local;} static long convert(int x){return Util.widen(x);} }'},
];
test('native javac attributes actual submitted multi-file overloads, types, symbols and widening',{skip:!pinEnv},async()=>{
 const pin=await registerJavaClosedToolchain();
 const request={files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const a=await observeClosedJavaSemantics(request);
 assert.equal(a.status,'SEMANTICS_OBSERVED',JSON.stringify(a));assert.equal(a.executedCustomerSource,false);
 const obs=a.observation;
 assert.equal(obs.calls.length,3);
 const byId=new Map(obs.declarations.map(d=>[d.id,d]));
 assert.equal(byId.get(obs.calls[0].targetId).type,'long');
 assert.equal(byId.get(obs.calls[1].targetId).type,'int');
 assert.deepEqual(obs.calls[2].arguments,[{type:'int',parameterType:'long'}]);
 assert.deepEqual(obs.dependencies,[{from:'src/demo/Runner.java',to:'src/demo/Util.java'}]);
 assert.equal(obs.declarations.filter(d=>d.kind==='LOCAL_VARIABLE'&&d.name==='local').length,2);
 for(const d of obs.declarations.filter(d=>d.kind==='LOCAL_VARIABLE'))assert.ok(obs.references.some(r=>r.declarationId===d.id&&r.type===d.type));
 assert.deepEqual(await observeClosedJavaSemantics({...request,files:[...files].reverse()}),a);
});
test('native compiler rejects invalid arguments and missing source, refuses external members/imports and source identity',{skip:!pinEnv},async()=>{
 const pin=await registerJavaClosedToolchain();
 const run=input=>observeClosedJavaSemantics({files:input,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 const negative=await run([files[0],{path:files[1].path,source:'package demo; public class Runner { static int run(){return Util.twice(true);} }'}]);
 assert.equal(negative.status,'COMPILER_REJECTED',JSON.stringify(negative));assert.ok(negative.observation.diagnostics.length);
 assert.equal((await run([files[1]])).status,'COMPILER_REJECTED');
 for(const source of ['import java.util.List; class Runner {static int run(){return 7;}}','class Runner {static int run(){return Math.abs(-7);}}','class Runner {static int run(){return Integer.MAX_VALUE;}}']){
  const r=await run([{path:'Runner.java',source}]);assert.notEqual(r.status,'SEMANTICS_OBSERVED',JSON.stringify(r));
 }
 assert.equal((await run([{path:'../Runner.java',source:'class Runner{}'}])).reason,'SOURCE_ADMISSION_REJECTED');
 assert.equal((await observeClosedJavaSemantics({files,revisionSha256,expectedToolchainSha256:'b'.repeat(64)})).reason,'TOOLCHAIN_MISMATCH');
});

test('broader Java compiler evidence augments only already scoped Java semantic, binding, dependency and reporting rows',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const evidence=row.evidence.find(e=>e.profileId==='submitted-java-native-closed-semantics');
  assert.equal(Boolean(evidence),language.id==='java'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(evidence){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(evidence.qualification,'PARTIAL');}
 }
});
