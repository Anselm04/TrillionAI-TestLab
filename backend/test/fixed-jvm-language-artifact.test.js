import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,delimiter} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {registerFixedJvmLanguageArtifactToolchain,observeFixedJvmLanguageArtifact,inspectFixedJvmLanguageClassfile,fixedJvmLanguageFixtures} from '../src/fixed-jvm-language-artifact.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const rev='a'.repeat(64),tools={kotlin:{compilerPath:process.env.TESTLAB_KOTLIN_BIN,javaPath:process.env.TESTLAB_KOTLIN_JAVA},scala:{compilerPath:process.env.TESTLAB_SCALA_DISTRIBUTION,javaPath:process.env.TESTLAB_SCALA_JAVA}};
for(const [language,f] of Object.entries(fixedJvmLanguageFixtures)){
 const {compilerPath,javaPath}=tools[language],enabled=compilerPath&&javaPath,options=language==='kotlin'?{kotlinPath:compilerPath,javaPath}:{scalaDistribution:compilerPath,javaPath};
 test('actual '+language+' fixed JVM artifact and opaque compiler metadata independently reproduce',{skip:!enabled,timeout:180000},async()=>{
  const t=await registerFixedJvmLanguageArtifactToolchain({language,...options}),r=await observeFixedJvmLanguageArtifact({language,revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},options);
  assert.equal(r.status,'FIXED_JVM_ARTIFACT_PROVENANCE_MATCHED',JSON.stringify(r));assert.equal(r.classfile.artifactSha256,r.reproducedArtifactSha256);assert.equal(r.artifacts.length,2);assert.ok(r.artifacts.some(a=>a.path===f.metadata));assert.equal(r.metadataInterpretation,'OPAQUE_DIGEST_ONLY');assert.equal(r.classfile.sourceFile,f.path);
  assert.deepEqual(r.projection.map(m=>m.name),['<init>','branch','call']);assert.ok(r.projection[1].branches.length);assert.equal(r.executed,false);assert.equal(r.verification,'JVM_TYPE_VERIFIER_NOT_PERFORMED');
  assert.equal((await observeFixedJvmLanguageArtifact({language,revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},options)).status,'BLOCKED');
 });
 test('actual '+language+' classfile rejects malformed and wrong-language source identity',{skip:!enabled,timeout:120000},async()=>{
  const dir=await mkdtemp(join(tmpdir(),'testlab-jvm-language-mut-'));try{
   const t=await registerFixedJvmLanguageArtifactToolchain({language,...options}),n=t.native;await writeFile(join(dir,f.path),f.source);await mkdir(join(dir,'out'));
   const args=language==='kotlin'?['-Xmx256m','-XX:ActiveProcessorCount=2','-cp',n.compiler.path,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-kotlin-home',n.kotlinRoot,'-no-stdlib','-no-reflect','-classpath',n.stdlib.path,'-jvm-target','17','-d','out',f.path]:[...n.compiler,'-classpath',n.runtimes.join(delimiter),'-release:17','-sourceroot',dir,'-d','out',f.path];
   const r=await runBoundedProcess({binary:n.java.path,args,cwd:dir,timeoutMs:60000,outputLimit:65536});assert.equal(r.status,'COMMAND_SUCCEEDED',r.output);const bytes=await readFile(join(dir,'out','fixture','Fixture.class')),report=inspectFixedJvmLanguageClassfile(bytes,language);
   const branch=report.methods.find(m=>m.name==='branch').code,corrupt=Buffer.from(bytes);corrupt[branch.fileOffset]=255;assert.throws(()=>inspectFixedJvmLanguageClassfile(corrupt,language));
   assert.throws(()=>inspectFixedJvmLanguageClassfile(bytes,language==='kotlin'?'scala':'kotlin'));
  }finally{await rm(dir,{recursive:true,force:true});}
 });
 test('signed actual '+language+' fixed JVM artifact independently replays exact source and outputs',{skip:!enabled,timeout:240000},async()=>{
  const t=await registerFixedJvmLanguageArtifactToolchain({language,...options}),adapter=sampleAssuranceAdapter('fixed-jvm-language-artifact',{language,compilerPath,javaPath,expectedToolchainSha256:t.toolchainSha256}),sample={path:f.path,revisionSha256:rev,source:Buffer.from(f.source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
  assert.equal(report.status,'JVM_ARTIFACT_PROVENANCE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('class Other')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
  const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
  const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
  const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
  assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
 });
}
test('fixed JVM class artifacts only advance the two enrolled languages',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-jvm-language-artifact');assert.equal(Boolean(e),['kotlin','scala'].includes(l.id)&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
