import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerSwiftClosedToolchain,observeClosedSwiftAst} from '../src/swift-closed-ast.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_SWIFT_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('swift');
const source=`func add(_ a: Int, _ b: Int) -> Int {
    return a + b
}
func probe(_ a: Int, _ b: Int) -> Int {
    let total = add(a, b)
    return total + 1
}
`;
const req=(source,pin)=>({source,path:'fixture.swift',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual native Swift compiler AST binds typed distinct parameters, local and direct call target with source coordinates',{skip:!enabled},async()=>{
 const pin=await registerSwiftClosedToolchain(),r=await observeClosedSwiftAst(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,d.find(x=>x.name==='add').id);
 assert.equal(r.observation.operators.length,2);
 assert.ok(d.filter(x=>x.kind==='FUNCTION').every(x=>x.nativeSignature==='(Int, Int) -> Int'));
 for(const x of [...d,...refs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedSwiftAst(req(source,pin)),r);
});
test('actual Swift typechecker rejects incorrect scalar and unresolved names; imports/recursion refused',{skip:!enabled},async()=>{
 const pin=await registerSwiftClosedToolchain();
 for(const s of [source.replace('a + b','a + "bad"'),source.replace('total + 1','missing + 1')]){
  const r=await observeClosedSwiftAst(req(s,pin));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 }
 for(const s of ['import Foundation\n'+source,source.replace('a + b','add(a, b)'),source.replace('a + b','unknown(a, b)')]){
  assert.equal((await observeClosedSwiftAst(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Swift type and binding evidence advances only scoped Swift rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-swift-native-ast');
  assert.equal(Boolean(e),l.id==='swift'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
