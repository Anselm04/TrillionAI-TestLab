import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {inspectElfArtifact} from '../src/elf-artifact.js';
import {registerFixedDartAotToolchain,observeFixedDartAot,inspectFixedDartKernel,inspectFixedDartAot,FIXED_DART_AOT_SOURCE} from '../src/fixed-dart-aot-provenance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_DART_BIN,rev='a'.repeat(64);
test('actual Dart virtual-root compiler reproduces exact kernel and AOT ELF artifacts',{skip:!binary,timeout:120000},async()=>{
 const t=await registerFixedDartAotToolchain({dartPath:binary}),r=await observeFixedDartAot({revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{dartPath:binary});
 assert.equal(r.status,'FIXED_DART_AOT_PROVENANCE_MATCHED',JSON.stringify(r));assert.equal(r.kernel.artifactSha256,r.reproducedKernelSha256);assert.equal(r.elf.artifactSha256,r.reproducedArtifactSha256);
 assert.deepEqual(r.elf.symbols.map(s=>s.name),['_kDartSnapshotBuildId','_kDartSnapshotData','_kDartSnapshotText']);assert.deepEqual(r.dependencyPaths,['fixture.dart','packages.json']);assert.equal(r.executed,false);assert.equal(r.proof,'NOT_A_PROOF');
 assert.equal((await observeFixedDartAot({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{dartPath:binary})).status,'BLOCKED');
});
test('actual Dart kernel header and native AOT dynamic symbols reject malformed artifacts',{skip:!binary,timeout:120000},async()=>{
 const dir=await mkdtemp(join(tmpdir(),'testlab-dart-aot-mutation-'));try{
  const t=await registerFixedDartAotToolchain({dartPath:binary}),n=t.components;
  await writeFile(join(dir,'fixture.dart'),FIXED_DART_AOT_SOURCE);await writeFile(join(dir,'packages.json'),'{"configVersion":2,"packages":[]}');
  const compiled=await runBoundedProcess({binary:n.runtime.path,args:[n.kernel.path,'--platform',n.platform.path,'--aot','--no-support-mirrors','--target-os','linux','--filesystem-root',dir,'--filesystem-scheme','testlab','--packages','testlab:///packages.json','--output=fixture.dill','testlab:///fixture.dart'],cwd:dir,timeoutMs:30000});assert.equal(compiled.status,'COMMAND_SUCCEEDED');
  const aot=await runBoundedProcess({binary:n.snapshot.path,args:['--snapshot_kind=app-aot-elf','--elf=fixture.aot','fixture.dill'],cwd:dir,timeoutMs:30000});assert.equal(aot.status,'COMMAND_SUCCEEDED');
  const kernel=await readFile(join(dir,'fixture.dill')),object=await readFile(join(dir,'fixture.aot')),elf=inspectElfArtifact(object),sym=elf.sections.find(s=>s.name==='.dynsym');assert.ok(inspectFixedDartKernel(kernel).version>0);assert.equal(inspectFixedDartAot(object).symbols.length,3);
  const damaged=Buffer.from(kernel);damaged[0]^=1;assert.throws(()=>inspectFixedDartKernel(damaged));
  for(const mutation of [b=>b[0]^=1,b=>b[Number(sym.fileOffset)+24+4]=0,b=>b.writeBigUInt64LE(0n,Number(sym.fileOffset)+24+16)]){
   const copy=Buffer.from(object);mutation(copy);assert.throws(()=>inspectFixedDartAot(copy));
  }
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('signed independent Dart AOT review binds the fixed source and both artifacts',{skip:!binary,timeout:180000},async()=>{
 const t=await registerFixedDartAotToolchain({dartPath:binary}),adapter=sampleAssuranceAdapter('fixed-dart-aot-provenance',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.dart',revisionSha256:rev,source:Buffer.from(FIXED_DART_AOT_SOURCE)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'DART_AOT_PROVENANCE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('void main(){}')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed Dart AOT only advances scoped artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-dart-aot-provenance');assert.equal(Boolean(e),l.id==='dart'&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
