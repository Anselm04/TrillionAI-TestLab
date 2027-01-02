import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {inspectElfArtifact} from '../src/elf-artifact.js';
import {registerFixedSystemsObjectToolchain,observeFixedSystemsObject,inspectFixedSystemsObject,fixedSystemsObjectFixture} from '../src/fixed-systems-object-provenance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const rev='a'.repeat(64);
for(const language of ['zig','fortran']){
 const binary=process.env[language==='zig'?'TESTLAB_ZIG_BIN':'TESTLAB_FORTRAN_BIN'];
 test('actual '+language+' object has reproducible native symbol extents',{skip:!binary,timeout:180000},async()=>{
  const t=await registerFixedSystemsObjectToolchain(language,{binary});
  const r=await observeFixedSystemsObject(language,{revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{binary});
  assert.equal(r.status,'SYSTEMS_OBJECT_MATCHED',JSON.stringify(r));assert.equal(r.observed.artifactSha256,r.reproducedArtifactSha256);
  assert.equal(r.observed.functions.length,2);for(const f of r.observed.functions){assert.ok(f.size>0);assert.match(f.bytesSha256,/^[a-f0-9]{64}$/);assert.equal(f.section,'.text.'+f.name);}
  assert.equal(r.executed,false);assert.equal(r.proof,'NOT_A_PROOF');
  assert.equal((await observeFixedSystemsObject(language,{revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{binary})).status,'BLOCKED');
  assert.throws(()=>inspectFixedSystemsObject(language,Buffer.alloc(64)));
 });
 test('actual '+language+' object rejects malformed symbol and section extents',{skip:!binary,timeout:90000},async()=>{
  const dir=await mkdtemp(join(tmpdir(),'testlab-systems-object-mutation-'));
  try{
   const tool=await registerFixedSystemsObjectToolchain(language,{binary}),fixture=fixedSystemsObjectFixture(language);
   await writeFile(join(dir,fixture.path),fixture.source);
   const args=[...tool.compileArgs];if(language==='fortran')args.unshift('-B'+dirname(tool.assembler.path)+'/', '-ffile-prefix-map='+dir+'=/testlab/fixed');
   const r=await runBoundedProcess({binary:language==='zig'?tool.native.tool.path:tool.native.driver.path,args,cwd:dir,timeoutMs:60000,outputLimit:32000});
   assert.equal(r.status,'COMMAND_SUCCEEDED',JSON.stringify(r));
   const bytes=await readFile(join(dir,'fixture.o')),elf=inspectElfArtifact(bytes),result=inspectFixedSystemsObject(language,bytes),sym=elf.sections.find(s=>s.name==='.symtab'),sh=Number(bytes.readBigUInt64LE(40)),fn=elf.sections.find(s=>s.name===result.functions[0].section);
   const mutations=[
    b=>b.writeBigUInt64LE(0n,sh+sym.index*64+56),
    b=>b.writeUInt32LE(0,sh+sym.index*64+40),
    b=>b.writeBigUInt64LE(0n,sh+fn.index*64+8),
    b=>b.writeBigUInt64LE(0n,sh+fn.index*64+32),
    b=>b.writeBigUInt64LE(BigInt(b.length+100),sh+fn.index*64+24),
   ];
   for(const mutate of mutations){const copy=Buffer.from(bytes);mutate(copy);assert.throws(()=>inspectFixedSystemsObject(language,copy));}
   assert.throws(()=>inspectFixedSystemsObject(language,bytes.subarray(0,40)));
   assert.throws(()=>inspectFixedSystemsObject(language==='zig'?'fortran':'zig',bytes));
  }finally{await rm(dir,{recursive:true,force:true});}
 });
 test('signed independent '+language+' object replay binds evidence',{skip:!binary,timeout:240000},async()=>{
  const t=await registerFixedSystemsObjectToolchain(language,{binary}),adapter=sampleAssuranceAdapter('fixed-'+language+'-object-provenance',{binary,expectedToolchainSha256:t.toolchainSha256}),fixture=fixedSystemsObjectFixture(language),sample={path:fixture.path,source:Buffer.from(fixture.source),revisionSha256:rev},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'SYSTEMS_OBJECT_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('unregistered')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
}
test('fixed systems object trace has only scoped artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-systems-object-provenance');assert.equal(Boolean(e),['zig','fortran'].includes(l.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
