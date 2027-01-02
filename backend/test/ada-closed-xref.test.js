import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerAdaClosedToolchain,observeClosedAdaXref} from '../src/ada-closed-xref.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_ADA_FRONTEND||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('ada');
const source=`procedure Fixture is
   function Twice (X : Integer) return Integer is
      Local : Integer := X + X;
   begin
      return Local;
   end Twice;
   function Run (X : Integer) return Integer is
      Local : Integer := Twice (X);
   begin
      return Local;
   end Run;
   function Widen (X : Long_Integer) return Long_Integer is
   begin
      return X + 1;
   end Widen;
   Value : Integer := Run (3);
begin
   null;
end Fixture;
`;
const req=(source,pin)=>({path:'fixture.adb',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual GNAT ALI cross references bind submitted functions, variables, types and native call coordinates',{skip:!enabled},async()=>{
 const pin=await registerAdaClosedToolchain();
 const r=await observeClosedAdaXref(req(source,pin));
 assert.equal(r.status,'XREF_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const obs=r.observation;
 assert.equal(obs.declarations.filter(d=>d.kind==='FUNCTION').length,3);
 assert.ok(obs.declarations.some(d=>d.kind==='FUNCTION'&&d.name==='Widen'&&d.type==='long_integer'));
 assert.equal(obs.declarations.filter(d=>d.kind==='LOCAL'&&d.name==='Local').length,2);
 assert.ok(obs.declarations.some(d=>d.kind==='PARAMETER'&&d.type==='integer'));
 assert.equal(obs.calls.length,2);
 assert.deepEqual(obs.calls.map(c=>[c.caller,c.target]),[['Run','Twice'],['Fixture','Run']]);
 for(const c of obs.calls)assert.equal(source.slice(c.range.startByte,c.range.endByte),c.target);
 for(const d of obs.declarations)assert.equal(source.slice(d.range.startByte,d.range.endByte),d.name);
 assert.deepEqual(await observeClosedAdaXref(req(source,pin)),r);
});
test('actual GNAT type rejection and closed grammar refuse foreign or unregistered calls',{skip:!enabled},async()=>{
 const pin=await registerAdaClosedToolchain();
 const invalid=source.replace('function Run (X : Integer)','function Run (X : Long_Integer)');
 const r=await observeClosedAdaXref(req(invalid,pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 for(const value of ['with Ada.Text_IO;\n'+source,source.replace('Twice (X);','Unregistered (X);'),source+'\npragma Import (C, Fixture);']){
  assert.equal((await observeClosedAdaXref(req(value,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
 assert.equal((await observeClosedAdaXref({...req(source,pin),sourceSha256:'b'.repeat(64)})).reason,'INVALID_SOURCE_REQUEST');
});

test('native GNAT cross references advance scoped Ada semantic and symbol requirements only',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-ada-native-gnat-xref');
  assert.equal(Boolean(p),l.id==='ada'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
