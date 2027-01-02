import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerKotlinClosedToolchain,observeClosedKotlinIr} from '../src/kotlin-closed-ir.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const revisionSha256='a'.repeat(64),enabled=process.env.TESTLAB_KOTLIN_BIN&&process.env.TESTLAB_KOTLIN_JAVA;
const files=[
 {path:'src/Util.kt',source:'package fixture\nfun choose(v: Int): Int = v + 1\nfun choose(v: Long): Long = v + 2L\nfun keep(v: Int?): Int? = v\n'},
 {path:'src/Runner.kt',source:'package fixture\nfun run(v: Int): Int { val local = choose(v); return local }\nfun runLong(v: Long): Long { val local = choose(v); return local }\n'},
];
test('actual pinned Kotlin compiler IR attributes submitted overloads, inferred locals, references and cross-file call edges',{skip:!enabled},async()=>{
 const pin=await registerKotlinClosedToolchain();
 const request={files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256};
 const r=await observeClosedKotlinIr(request);
 assert.equal(r.status,'IR_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const obs=r.observation,byId=new Map(obs.functions.map(d=>[d.id,d]));
 assert.equal(obs.calls.length,2);
 assert.ok(obs.functions.some(f=>f.name==='keep'&&f.returnType==='Int?'));
 assert.match(r.normalizedIrSha256,/^[a-f0-9]{64}$/);
 assert.equal(byId.get(obs.calls[0].targetId).returnType,'Int');
 assert.equal(byId.get(obs.calls[1].targetId).returnType,'Long');
 assert.deepEqual(obs.locals.map(l=>l.type).sort(),['Int','Long']);
 assert.deepEqual(obs.dependencies,[{from:'src/Runner.kt',to:'src/Util.kt'}]);
 assert.ok(obs.references.some(ref=>ref.name==='local'&&ref.type==='Int'));
 assert.equal((await observeClosedKotlinIr({...request,files:[...files].reverse()})).observationSha256,r.observationSha256);
});
test('actual compiler rejects incompatible nullable/overload and missing submitted provider; admission refuses external syntax',{skip:!enabled},async()=>{
 const pin=await registerKotlinClosedToolchain();
 const run=files=>observeClosedKotlinIr({files,revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
 const invalid=await run([{path:'src/Bad.kt',source:'package fixture\nfun bad(v: Int?): Int = v\n'}]);
 assert.equal(invalid.status,'COMPILER_REJECTED',JSON.stringify(invalid));assert.ok(invalid.diagnostics.some(d=>d.code.includes('TYPE_MISMATCH')));
 const missing=await run([files[1]]);assert.equal(missing.status,'COMPILER_REJECTED',JSON.stringify(missing));
 const external=await run([{path:'Bad.kt',source:'package fixture\nimport java.io.File\nfun x(): Int = 7\n'}]);
 assert.equal(external.reason,'SOURCE_ADMISSION_REJECTED');
 const wrong=await observeClosedKotlinIr({files,revisionSha256,expectedToolchainSha256:'b'.repeat(64)});
 assert.equal(wrong.reason,'TOOLCHAIN_MISMATCH');
});

test('native Kotlin compiler IR advances scoped type/binding/dependency/reporting coverage only for Kotlin',()=>{
 for(const language of languageRequirementTrace().languages)for(const row of language.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-kotlin-native-ir-semantics');
  assert.equal(Boolean(p),language.id==='kotlin'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
