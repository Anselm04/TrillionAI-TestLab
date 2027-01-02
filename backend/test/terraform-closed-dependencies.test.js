import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerTerraformClosedToolchain,observeClosedTerraformDependencies} from '../src/terraform-closed-dependencies.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),revisionSha256='a'.repeat(64);
const enabled=process.env.TESTLAB_TERRAFORM_BIN&&process.env.TESTLAB_TERRAFORM_BINARY_SHA256;
const source=`variable "seed" {
  type = number
  default = 4
}
locals {
  base = var.seed + 2
  total = local.base + 3
}
output "result" {
  value = local.total
}
`;
const req=(source,pin)=>({source,path:'main.tf',sourceSha256:hash(source),revisionSha256,expectedToolchainSha256:pin.toolchainSha256});
test('actual provider-free Terraform graph identifies var/local/output references and planned number',{skip:!enabled},async()=>{
 const pin=await registerTerraformClosedToolchain(),r=await observeClosedTerraformDependencies(req(source,pin));
 assert.equal(r.status,'DEPENDENCIES_OBSERVED',JSON.stringify(r));assert.equal(r.applied,false);assert.equal(r.provisioned,false);
 assert.deepEqual(r.observation.referenceEdges.map(x=>[x.from,x.to]),[['local.base','var.seed'],['local.total','local.base'],['output.result','local.total']]);
 assert.deepEqual(r.observation.outputs,[{id:'output.result',type:'number',value:9}]);
 for(const e of r.observation.referenceEdges)assert.equal(source.slice(e.range.startByte,e.range.endByte),e.to);
 for(const d of r.observation.declarations)assert.equal(source.slice(d.range.startByte,d.range.endByte),d.name);
 assert.deepEqual(await observeClosedTerraformDependencies(req(source,pin)),r);
 const alt=await observeClosedTerraformDependencies(req(source.replace('default = 4','default = 6'),pin));assert.equal(alt.observation.outputs[0].value,11);
});
test('native Terraform rejects wrong numeric default; resources, providers, unknown references and cycles refused',{skip:!enabled},async()=>{
 const pin=await registerTerraformClosedToolchain(),bad=source.replace('default = 4','default = "bad"');
 const r=await observeClosedTerraformDependencies(req(bad,pin));assert.equal(r.status,'COMPILER_REJECTED',JSON.stringify(r));assert.ok(r.diagnostics.length);
 for(const s of [source+'resource "foo" "bar" {}\n',source+'provider "foo" {}\n',source.replace('var.seed + 2','var.missing + 2'),source.replace('var.seed + 2','local.total + 2')]){
  assert.equal((await observeClosedTerraformDependencies(req(s,pin))).reason,'SOURCE_ADMISSION_REJECTED');
 }
});


test('native provider-free Terraform dependency evidence advances only scoped Terraform trace rows',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){
  const e=row.evidence.find(p=>p.profileId==='submitted-terraform-provider-free-dependencies');
  assert.equal(Boolean(e),l.id==='terraform'&&['LANG-05','LANG-06','LANG-08','LANG-21'].includes(row.id));
  if(e){assert.equal(row.status,'PARTIALLY_IMPLEMENTED');assert.equal(e.qualification,'PARTIAL');}
 }
});
