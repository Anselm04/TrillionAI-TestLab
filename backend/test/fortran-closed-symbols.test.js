import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerFortranClosedToolchain,observeClosedFortranSymbols} from '../src/fortran-closed-symbols.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_FORTRAN_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('fortran');
const source=`module fixture
implicit none
contains
integer function twice(x) result(y)
integer, intent(in) :: x
integer :: local
local = x+x
y = local
end function twice
integer function run(x) result(y)
integer, intent(in) :: x
integer :: local
local=twice(x)
y=local
end function run
real function scale(x) result(y)
real, intent(in) :: x
y=x+x
end function scale
end module fixture
`;
const req=(source,pin)=>({path:'fixture.f90',source,sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual native Fortran compiler namespace dump attributes scoped procedure, parameter, local types and direct call',{skip:!enabled},async()=>{
 const pin=await registerFortranClosedToolchain();
 const r=await observeClosedFortranSymbols(req(source,pin));
 assert.equal(r.status,'SYMBOLS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const byName=new Map(r.observation.functions.map(f=>[f.name,f]));
 assert.equal(byName.get('twice').returnType,'INTEGER 4');
 assert.equal(byName.get('scale').returnType,'REAL 4');
 assert.equal(byName.get('run').parameters[0].type,'INTEGER 4');
 assert.equal(byName.get('twice').locals[0].name,'local');
 assert.deepEqual(r.observation.calls,[{caller:'run',target:'twice'}]);
 assert.ok(r.observation.references.some(x=>x.function==='run'&&x.name==='x'&&x.type==='INTEGER 4'));
 assert.deepEqual(await observeClosedFortranSymbols(req(source,pin)),r);
});
test('actual native compiler rejects incompatible argument and closed module refuses external dependencies',{skip:!enabled},async()=>{
 const pin=await registerFortranClosedToolchain();
 const wrong=source.replace('integer function run(x) result(y)\ninteger, intent(in) :: x','integer function run(x) result(y)\nreal, intent(in) :: x');
 const r=await observeClosedFortranSymbols(req(wrong,pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.message.includes('Type mismatch')));
 for(const s of [source.replace('implicit none','use iso_c_binding\nimplicit none'),source.replace('local=twice(x)','local=unknown(x)'),source+'\ninclude "outside"']){
  assert.equal((await observeClosedFortranSymbols(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
 assert.equal((await observeClosedFortranSymbols({...req(source,pin),sourceSha256:'b'.repeat(64)})).reason,'INVALID_SOURCE_REQUEST');
});

test('actual Fortran native namespace evidence advances only scoped Fortran semantic/reference/reporting cells',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-fortran-native-symbols');
  assert.equal(Boolean(p),l.id==='fortran'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});
