import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerRClosedToolchain,observeClosedRBytecode} from '../src/r-closed-bytecode.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_R_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('r');
const source=`add <- function(a, b) {
  a + b
}
probe <- function(a, b) {
  total <- add(a, b)
  total + 1
}
`;
const req=(source,pin)=>({source,path:'fixture.R',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('native R parser, codetools and bytecode compiler bind closed lexical variables and direct calls',{skip:!enabled},async()=>{
 const pin=await registerRClosedToolchain(),r=await observeClosedRBytecode(req(source,pin));
 assert.equal(r.status,'BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.invokedCustomerFunctions,false);
 const ds=r.observation.declarations,refs=r.observation.references,as=ds.filter(x=>x.name==='a');
 assert.equal(ds.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').targetId,ds.find(x=>x.name==='add').id);
 assert.ok(r.observation.bytecodeOperations.includes('probe:SETVAR.OP:total'));
 for(const x of [...ds,...refs])assert.equal(source.slice(x.range.startByte,x.range.endByte),x.name);
 assert.deepEqual(await observeClosedRBytecode(req(source,pin)),r);
});
test('actual codetools identifies a lexical free variable; external calls, evaluation and recursion refused',{skip:!enabled},async()=>{
 const pin=await registerRClosedToolchain(),r=await observeClosedRBytecode(req(source.replace('total + 1','unknownvalue + 1'),pin));
 assert.equal(r.status,'UNBOUND_VARIABLE_OBSERVED',JSON.stringify(r));assert.equal(r.diagnostics[0].name,'unknownvalue');
 for(const s of [source.replace('total + 1','system("bad")'),source.replace('a + b','add(a, b)'),source.replace('a + b','eval(a)')]){
  assert.equal((await observeClosedRBytecode(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native R literal/scope evidence advances scoped types and binding without general inference',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-r-native-bytecode');
  assert.equal(Boolean(e),l.id==='r'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
  if(l.id==='r'&&row.id==='LANG-05')assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
 }
});
test('native R parser literal values and exact token ranges distinguish integer, double, logical and character without body invocation',{skip:!enabled},async()=>{
 const pin=await registerRClosedToolchain(),s='integerprobe <- function(a) {\n  7L\n}\nrealprobe <- function(a) {\n  2.5\n}\nlogicalprobe <- function(a) {\n  TRUE\n}\ntextprobe <- function(a) {\n  "abc"\n}\n';
 const r=await observeClosedRBytecode(req(s,pin));assert.equal(r.status,'BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.invokedCustomerFunctions,false);
 assert.deepEqual(r.observation.literalTypes.map(l=>l.nativeType),['integer','double','logical','character']);
 for(const l of r.observation.literalTypes)assert.equal(s.slice(l.range.startByte,l.range.endByte),l.text);
 assert.deepEqual(await observeClosedRBytecode(req(s,pin)),r);
});
