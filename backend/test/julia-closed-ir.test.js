import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerJuliaClosedToolchain,observeClosedJuliaIr} from '../src/julia-closed-ir.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_JULIA_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('julia');
const source=`function add(a::Int, b::Int)
    a + b
end
function probe(a::Int, b::Int)
    total = add(a, b)
    total + 1
end
`;
const req=(source,pin)=>({source,path:'fixture.jl',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual JuliaSyntax and native typed IR bind local slots, direct call coordinates and inferred integer type',{skip:!enabled},async()=>{
 const pin=await registerJuliaClosedToolchain(),r=await observeClosedJuliaIr(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.invokedCustomerFunctions,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,7);assert.notEqual(as[0].id,as[1].id);assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,d.find(x=>x.name==='add').id);
 assert.ok(d.filter(x=>x.kind==='FUNCTION').every(x=>x.nativeReturnType==='Int64'));
 assert.ok(refs.filter(x=>x.kind==='VALUE').every(x=>x.nativeType==='Int64'));
 for(const x of [...d,...refs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedJuliaIr(req(source,pin)),r);
});
test('actual Julia compiler IR observes undefined global, rejects arbitrary modules and recursive calls at admission',{skip:!enabled},async()=>{
 const pin=await registerJuliaClosedToolchain(),r=await observeClosedJuliaIr(req(source.replace('total + 1','unknownvalue + 1'),pin));
 assert.equal(r.status,'UNRESOLVED_GLOBAL_OBSERVED',JSON.stringify(r));assert.equal(r.diagnostics[0].name,'unknownvalue');
 for(const s of [source.replace('total + 1','Base.exit(1)'),source.replace('a + b','add(a, b)'),source.replace('function add','@eval function add')]){
  assert.equal((await observeClosedJuliaIr(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Julia typed IR advances only scoped Julia type, binding and reporting cells',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-julia-native-typed-ir');
  assert.equal(Boolean(e),l.id==='julia'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
