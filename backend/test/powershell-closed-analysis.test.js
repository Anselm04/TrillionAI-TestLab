import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerPowerShellClosedToolchain,observeClosedPowerShellAnalysis} from '../src/powershell-closed-analysis.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_PWSH_BIN||process.env.TESTLAB_MANAGED_NATIVE_LANGUAGES?.split(',').includes('powershell');
const source=`function Add-Value {
    param([int]$a, [int]$b)
    return $a + $b
}
function Get-Value {
    param([int]$a, [int]$b)
    [int]$total = Add-Value $a $b
    return $total + 1
}
`;
const req=(source,pin)=>({source,path:'fixture.ps1',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual PowerShell static compiler analysis identifies scoped tuple slots and integer type inference without script execution',{skip:!enabled},async()=>{
 const pin=await registerPowerShellClosedToolchain(),r=await observeClosedPowerShellAnalysis(req(source,pin));
 assert.equal(r.status,'TYPED_BINDINGS_OBSERVED',JSON.stringify(r));assert.equal(r.executedCustomerSource,false);
 const d=r.observation.declarations,refs=r.observation.references,as=d.filter(x=>x.name==='a');
 assert.equal(d.length,7);assert.equal(as.length,2);assert.notEqual(as[0].id,as[1].id);
 assert.deepEqual(refs.filter(x=>x.name==='a').map(x=>x.targetId),as.map(x=>x.id));
 assert.equal(refs.find(x=>x.kind==='CALL').staticCandidateId,d.find(x=>x.name==='Add-Value').id);
 for(const x of refs.filter(x=>x.kind==='REFERENCE'))assert.equal(x.nativeInferredType,'System.Int32');
 assert.equal(r.observation.expressions.length,2);assert.ok(r.observation.expressions.every(x=>x.nativeInferredType==='System.Int32'));
 assert.deepEqual(await observeClosedPowerShellAnalysis(req(source,pin)),r);
});
test('native PowerShell parser and static compiler identify malformed expression and unresolved lexical variable; external commands refused',{skip:!enabled},async()=>{
 const pin=await registerPowerShellClosedToolchain();
 const unknown=await observeClosedPowerShellAnalysis(req(source.replace('$total + 1','$missing + 1'),pin));
 assert.equal(unknown.status,'UNRESOLVED_VARIABLE_OBSERVED',JSON.stringify(unknown));assert.equal(unknown.diagnostics[0].name,'missing');
 const malformed=await observeClosedPowerShellAnalysis(req(source.replace('$a + $b','$a +'),pin));
 assert.equal(malformed.status,'PARSER_REJECTED',JSON.stringify(malformed));assert.ok(malformed.diagnostics.length);
 for(const s of [source.replace('Add-Value $a $b','Invoke-Expression $a $b'),source.replace('return $a + $b','return $(Get-ChildItem)'),source.replace('function Add-Value','function get-item')]){
  assert.equal((await observeClosedPowerShellAnalysis(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native PowerShell static type and scope evidence only advances scoped PowerShell rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-powershell-native-analysis');
  assert.equal(Boolean(e),l.id==='powershell'&&['LANG-05','LANG-06','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
