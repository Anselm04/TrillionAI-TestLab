import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from '../src/bounded-process.js';
import {inspectElfArtifact} from '../src/elf-artifact.js';
import {registerFixedRustObjectToolchain,observeFixedRustObject,inspectFixedRustObject,FIXED_RUST_OBJECT_SOURCE} from '../src/fixed-rust-object-provenance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_RUSTC,rev='a'.repeat(64);
test('actual Rust compiler object reproduces exact ELF symbols, direct relocation and source line extents',{skip:!binary,timeout:120000},async()=>{
 const t=await registerFixedRustObjectToolchain({rustcPath:binary}),r=await observeFixedRustObject({revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{rustcPath:binary});
 assert.equal(r.status,'FIXED_RUST_OBJECT_PROVENANCE_MATCHED',JSON.stringify(r));assert.equal(r.observed.artifactSha256,r.reproducedArtifactSha256);
 assert.deepEqual(r.observed.functions.map(f=>f.name),['testlab_rust_branch','testlab_rust_call']);assert.equal(r.observed.relocation.symbol,'testlab_rust_branch');assert.equal(r.observed.relocation.type,'R_X86_64_PLT32');
 assert.equal(r.projection.lineSequences.length,2);assert.equal(r.projection.lineSequences[0].end,r.observed.functions[0].size);assert.equal(r.executed,false);assert.equal(r.proof,'NOT_A_PROOF');
 assert.equal((await observeFixedRustObject({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{rustcPath:binary})).status,'BLOCKED');
});
test('actual Rust object rejects corrupted section, symbol and relocation fields',{skip:!binary,timeout:60000},async()=>{
 const dir=await mkdtemp(join(tmpdir(),'testlab-rust-object-mutation-'));try{
  const file=join(dir,'fixture.rs'),out=join(dir,'fixture.o'),t=await registerFixedRustObjectToolchain({rustcPath:binary});await writeFile(file,FIXED_RUST_OBJECT_SOURCE);
  const r=await runBoundedProcess({binary:t.rust.components[0].path,args:[...t.compileArgs,'--target',t.target,'--sysroot',t.rust.sysroot,'--remap-path-prefix='+dir+'=/testlab/fixed','-o','fixture.o','fixture.rs'],cwd:dir,timeoutMs:30000});
  assert.equal(r.status,'COMMAND_SUCCEEDED');const bytes=await readFile(out),elf=inspectElfArtifact(bytes),rel=elf.sections.find(s=>s.name==='.rela.text.testlab_rust_call'),sym=elf.sections.find(s=>s.name==='.symtab'),sh=Number(bytes.readBigUInt64LE(40));
  assert.ok(inspectFixedRustObject(bytes).functions.length===2);
  for(const mutate of [b=>b[0]^=1,b=>b.writeBigUInt64LE(99999n,Number(rel.fileOffset)),b=>b.writeBigUInt64LE(0n,Number(rel.fileOffset)+8),b=>b.writeBigInt64LE(0n,Number(rel.fileOffset)+16),b=>b.writeBigUInt64LE(1n,sh+sym.index*64+56)]){
   const copy=Buffer.from(bytes);mutate(copy);assert.throws(()=>inspectFixedRustObject(copy));
  }
  assert.throws(()=>inspectFixedRustObject(bytes.subarray(0,40)));
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('independent signed Rust object replay binds exact source, revision and artifact',{skip:!binary,timeout:180000},async()=>{
 const t=await registerFixedRustObjectToolchain({rustcPath:binary}),adapter=sampleAssuranceAdapter('fixed-rust-object-provenance',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.rs',revisionSha256:rev,source:Buffer.from(FIXED_RUST_OBJECT_SOURCE)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'RUST_OBJECT_PROVENANCE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('fn main(){}')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed Rust object evidence advances only scoped artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-rust-object-provenance');assert.equal(Boolean(e),l.id==='rust'&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
