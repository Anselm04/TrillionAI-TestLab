import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerHdlClosedToolchain,observeClosedHdlNetlist} from '../src/hdl-closed-netlist.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_IVERILOG_BIN||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes('verilog');
const source=kind=>`module fixture(input ${kind} signed [7:0] a, input ${kind} signed [7:0] b, output ${kind} signed [7:0] y);
${kind} signed [7:0] total;
assign total = a + b;
assign y = total;
endmodule
`;
const req=(language,source,pin)=>({language,source,path:language==='verilog'?'fixture.v':'fixture.sv',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
for(const [language,kind] of [['verilog','wire'],['systemverilog','logic']]){
 test('actual Icarus scalar packed-net type and connectivity evidence: '+language,{skip:!enabled},async()=>{
  const pin=await registerHdlClosedToolchain(),s=source(kind),r=await observeClosedHdlNetlist(req(language,s,pin));
  assert.equal(r.status,'NETLIST_OBSERVED',JSON.stringify(r));
  assert.equal(r.executedCustomerSource,false);
  assert.equal(r.observation.declarations.length,4);
  for(const d of r.observation.declarations){assert.equal(s.slice(d.range.startByte,d.range.endByte),d.name);assert.equal(d.width,8);assert.equal(d.signed,true);}
  assert.deepEqual(r.observation.connections.map(x=>[x.kind,x.target,x.inputs]),[['ADD','total',['a','b']],['BUFFER','y',['total']]]);
  assert.deepEqual(await observeClosedHdlNetlist(req(language,s,pin)),r);
 });
}
test('native SystemVerilog compiler diagnoses unresolved multiple drivers, unsupported source fails closed',{skip:!enabled},async()=>{
 const pin=await registerHdlClosedToolchain(),s=source('logic').replace('assign y = total;','assign y = total;\nassign y = b;');
 const r=await observeClosedHdlNetlist(req('systemverilog',s,pin));
 assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.message.includes('multiple drivers')));
 for(const x of [source('logic').replace('assign y = total;','assign y = missing;'),source('logic').replace('assign y = total;','always y = a;'),source('logic').replace('assign total = a + b;','assign total = y;')]){
  assert.equal((await observeClosedHdlNetlist(req('systemverilog',x,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native Icarus evidence only advances scoped Verilog and SystemVerilog type and binding rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const p=row.evidence.find(e=>e.profileId==='submitted-hdl-native-netlist');
  assert.equal(Boolean(p),['verilog','systemverilog'].includes(l.id)&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(p){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(p.qualification,'PARTIAL');}
 }
});

test('actual Verilog reserved identifier produces source-bound native syntax diagnostics rather than infrastructure refusal',{skip:!enabled},async()=>{
 const pin=await registerHdlClosedToolchain(),invalid=source('wire').replaceAll('total','module');
 const r=await observeClosedHdlNetlist(req('verilog',invalid,pin));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.some(d=>d.line===2&&/syntax error|Invalid module item/i.test(d.message)));assert.equal(r.executedCustomerSource,false);
});
