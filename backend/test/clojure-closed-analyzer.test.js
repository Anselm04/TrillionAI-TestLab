import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerClojureClosedToolchain,observeClosedClojureAnalyzer} from '../src/clojure-closed-analyzer.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_CLOJURE_ANALYZER_JARS||process.env.TESTLAB_MANAGED_NATIVE_LANGUAGES?.split(',').includes('clojure');
const source=`(fn [^long a ^long b]
  (let [a (+ a b)
        total (+ a b)]
    (+ total a)))
`;
const req=(source,pin)=>({source,path:'fixture.clj',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual JVM Clojure analyzer confirms shadowed native bindings and primitive long inference',{skip:!enabled},async()=>{
 const pin=await registerClojureClosedToolchain(),r=await observeClosedClojureAnalyzer(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,4);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),[as[0].id,as[1].id,as[1].id]);
 assert.ok(d.every(x=>x.nativeType==='long'));assert.ok(refs.every(x=>x.nativeType==='long'));assert.equal(r.observation.method.nativeReturnType,'long');assert.equal(r.observation.expressions.length,3);
 for(const x of [...d,...refs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedClojureAnalyzer(req(source,pin)),r);
});
test('actual Clojure analyzer emits unresolved var; foreign calls, reader evaluation and macros refused',{skip:!enabled},async()=>{
 const pin=await registerClojureClosedToolchain(),r=await observeClosedClojureAnalyzer(req(source.replace('(+ total a)','(+ total missing)'),pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.equal(r.diagnostics[0].name,'missing');
 for(const s of [source.replace('(+ total a)','(eval total)'),source.replace('(+ total a)','(System/exit 0)'),source.replace('(fn','(#= (fn')]){
  assert.equal((await observeClosedClojureAnalyzer(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('actual Clojure primitive type and binding evidence advances only scoped Clojure rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-clojure-native-analyzer');
  assert.equal(Boolean(e),l.id==='clojure'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
