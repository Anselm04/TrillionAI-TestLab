import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerOcamlClosedToolchain,observeClosedOcamlTypedtree} from '../src/ocaml-closed-typedtree.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_OCAML_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('ocaml');
const source=`let add (a : int) (b : int) = a + b
let probe (a : int) (b : int) =
  let total = add a b in
  total + 1
`;
const req=(source,pin)=>({source,path:'fixture.ml',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual OCaml typedtree binds scoped parameters, local and function call with inferred signatures',{skip:!enabled},async()=>{
 const pin=await registerOcamlClosedToolchain(),r=await observeClosedOcamlTypedtree(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const ds=r.observation.declarations,refs=r.observation.references;
 assert.equal(ds.filter(d=>d.kind==='FUNCTION').length,2);
 assert.equal(ds.filter(d=>d.kind==='PARAMETER').length,4);
 assert.equal(ds.filter(d=>d.kind==='LOCAL').length,1);
 assert.deepEqual(ds.filter(d=>d.kind==='FUNCTION').map(d=>d.nativeSignature),['int -> int -> int','int -> int -> int']);
 const as=ds.filter(d=>d.name==='a');assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,ds.find(x=>x.name==='add').id);
 for(const d of ds)assert.equal(source.slice(d.range.startByte,d.range.endByte),d.name);
 for(const ref of refs)assert.equal(source.slice(ref.range.startByte,ref.range.endByte),ref.name);
 assert.deepEqual(await observeClosedOcamlTypedtree(req(source,pin)),r);
});
test('actual OCaml compiler rejects wrong scalar operand; recursion, external calls and unknown symbols fail closed',{skip:!enabled},async()=>{
 const pin=await registerOcamlClosedToolchain(),bad=source.replace('a + b','a + "bad"');
 const r=await observeClosedOcamlTypedtree(req(bad,pin));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.message.includes('string')));
 for(const s of [source.replace('let add','let rec add'),source.replace('add a b','unknown a b'),source.replace('total + 1','total + missing'),source.replace('add a b','Sys.command "bad"')]){
  assert.equal((await observeClosedOcamlTypedtree(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('actual OCaml typedtree advances only OCaml scoped type, binding and reporting cells',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-ocaml-native-typedtree');
  assert.equal(Boolean(e),l.id==='ocaml'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
