import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {inspectJavaClassfile} from '../src/java-classfile.js';
import {registerFixedJavaClassfileToolchain,observeFixedJavaClassfile,FIXED_JAVA_CLASSFILE_SOURCE,projectFixedJavap} from '../src/fixed-java-classfile.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_JAVA_BIN,rev='a'.repeat(64);
test('actual javac and independent javap reproduce fixed artifact and cover native classfile structure',{skip:!binary,timeout:120000},async()=>{
 const tool=await registerFixedJavaClassfileToolchain({javaPath:binary}),r=await observeFixedJavaClassfile({revisionSha256:rev,expectedToolchainSha256:tool.toolchainSha256});
 assert.equal(r.status,'FIXED_JAVA_CLASSFILE_PROVENANCE_MATCHED',JSON.stringify(r));assert.equal(r.report.artifactSha256,r.reproducedArtifactSha256);
 assert.equal(r.report.methods.length,6);assert.equal(r.report.methods.find(m=>m.name==='dense').code.instructions[1].opcode,0xaa);
 assert.equal(r.report.methods.find(m=>m.name==='sparse').code.instructions[1].opcode,0xab);assert.equal(r.report.methods.find(m=>m.name==='div').code.exceptions[0].catchClass,'java/lang/ArithmeticException');
 assert.equal(r.report.methods.find(m=>m.name==='call').code.invocations[0].name,'branch');assert.equal(r.executed,false);assert.equal(r.verification,'JVM_TYPE_VERIFIER_NOT_PERFORMED');
 assert.equal((await observeFixedJavaClassfile({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)})).status,'BLOCKED');
});
test('actual classfile corrupted instruction, branch, pool and truncated inputs are rejected',{skip:!binary,timeout:60000},async()=>{
 const dir=await mkdtemp(join(tmpdir(),'testlab-classfile-test-'));
 try{
  const file=join(dir,'Fixture.java');await writeFile(file,FIXED_JAVA_CLASSFILE_SOURCE);
  const compiled=await runBoundedProcess({binary:join(dirname(binary),'javac'),args:['-proc:none','-g:source,lines','--release','21','-d',dir,file],cwd:dir});assert.equal(compiled.status,'COMMAND_SUCCEEDED');
  const bytes=await readFile(join(dir,'Fixture.class')),r=inspectJavaClassfile(bytes),branch=r.methods.find(m=>m.name==='branch').code,dense=r.methods.find(m=>m.name==='dense').code;
  for(const change of [b=>b[0]=0,b=>b[10]=255,b=>b[branch.fileOffset]=0xff,b=>b.writeInt16BE(1,branch.fileOffset+2),b=>b.writeInt32BE(1,dense.fileOffset+4)]){
   const copy=Buffer.from(bytes);change(copy);assert.throws(()=>inspectJavaClassfile(copy));
  }
  for(const n of [0,4,20,bytes.length-1])assert.throws(()=>inspectJavaClassfile(bytes.subarray(0,n)));
  assert.throws(()=>projectFixedJavap('Compiled from "Fixture.java"\nfinal class Fixture {'));
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('signed review independently reproduces fixed Java classfile evidence and refuses changed fixture',{skip:!binary,timeout:180000},async()=>{
 const tool=await registerFixedJavaClassfileToolchain({javaPath:binary}),adapter=sampleAssuranceAdapter('fixed-java-classfile-provenance',{binary,expectedToolchainSha256:tool.toolchainSha256});
 const sample={path:'Fixture.java',revisionSha256:rev,source:Buffer.from(FIXED_JAVA_CLASSFILE_SOURCE)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'CLASSFILE_PROVENANCE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('class Fixture{}')}));
 assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('language trace only advances scoped Java artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const p=row.evidence.find(x=>x.profileId==='registered-fixed-java-classfile-provenance');assert.equal(Boolean(p),l.id==='java'&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(p)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
