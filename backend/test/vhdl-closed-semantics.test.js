import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerVhdlClosedToolchain,observeClosedVhdlSemantics} from '../src/vhdl-closed-semantics.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_GHDL_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('vhdl');
const source=`entity fixture is
 port(a,b: in integer; y: out integer);
end entity;
architecture rtl of fixture is
 function add(x,z: integer) return integer is
 begin
  return x+z;
 end function;
begin
 y <= add(a,b);
end architecture;
`;
const req=(source,pin)=>({source,path:'fixture.vhd',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual native GHDL semantic tree binds scalar entity ports, functions, parameters, references and call target',{skip:!enabled},async()=>{
 const pin=await registerVhdlClosedToolchain();
 const r=await observeClosedVhdlSemantics(req(source,pin));
 assert.equal(r.status,'SEMANTICS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const o=r.observation,decl=new Map(o.declarations.map(d=>[d.id,d]));
 assert.equal(o.declarations.filter(d=>d.kind==='PORT').length,3);
 assert.equal(o.declarations.filter(d=>d.kind==='PARAMETER').length,2);
 assert.equal(o.calls.length,1);assert.equal(decl.get(o.calls[0].targetId).name,'add');assert.equal(o.calls[0].returnType,'integer');
 for(const d of o.declarations)assert.equal(source.slice(d.range.startByte,d.range.endByte),d.name);
 for(const ref of o.references){assert.ok(decl.has(ref.declarationId));assert.equal(ref.type,decl.get(ref.declarationId).type);}
 assert.deepEqual(await observeClosedVhdlSemantics(req(source,pin)),r);
});
test('actual GHDL rejects incompatible inputs and outside mechanisms fail closed',{skip:!enabled},async()=>{
 const pin=await registerVhdlClosedToolchain();
 const bad=source.replace('port(a,b: in integer;','port(a: in boolean; b: in integer;');
 const r=await observeClosedVhdlSemantics(req(bad,pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 for(const value of ['library ieee;\n'+source,source.replace('return x+z;','return unknown(x);'),source.replace('y <= add(a,b);','process begin wait; end process;')]){
  assert.equal((await observeClosedVhdlSemantics(req(value,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
 assert.equal((await observeClosedVhdlSemantics({...req(source,pin),sourceSha256:'b'.repeat(64)})).reason,'INVALID_SOURCE_REQUEST');
});


test('GHDL compiler observation affects only scoped VHDL type, binding and reporting requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-vhdl-ghdl-semantics');
  assert.equal(Boolean(p),l.id==='vhdl'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
