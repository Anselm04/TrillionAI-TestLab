import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from '../src/bounded-process.js';
import {registerFixedCSharpIlToolchain,observeFixedCSharpIl,inspectFixedManagedPe,inspectFixedPortablePdb,FIXED_CSHARP_IL_SOURCE} from '../src/fixed-csharp-il-provenance.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_DOTNET_BIN,rev='a'.repeat(64),config=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:'8.0.15'},rollForward:'Disable'}}),helper=fileURLToPath(new URL('../tools/CSharpFixedIlProbe.cs',import.meta.url));
test('actual Roslyn compiler reproduces PE, PDB, native IL control regions and source points',{skip:!binary,timeout:120000},async()=>{
 const t=await registerFixedCSharpIlToolchain({dotnetPath:binary}),r=await observeFixedCSharpIl({revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{dotnetPath:binary});
 assert.equal(r.status,'FIXED_CSHARP_IL_PROVENANCE_MATCHED',JSON.stringify(r));assert.equal(r.pe.artifactSha256,r.reproducedArtifactSha256);assert.equal(r.pdb.artifactSha256,r.reproducedPdbSha256);
 assert.deepEqual(r.projection.methods.map(m=>m.name),['Branch','Call','Divide']);assert.ok(r.projection.methods[0].branches.length);assert.equal(r.projection.methods[1].calls[0].name,'Branch');assert.equal(r.projection.methods[2].regions[0].catchType,'System.DivideByZeroException');assert.ok(r.projection.methods.every(m=>m.points.length));
 assert.equal(r.executed,false);assert.equal(r.verification,'CLR_TYPE_VERIFIER_NOT_PERFORMED');
 assert.equal((await observeFixedCSharpIl({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{dotnetPath:binary})).status,'BLOCKED');
});
test('actual PE and PDB structure rejects malformed and independently substituted debug artifacts',{skip:!binary,timeout:120000},async()=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-csharp-il-mut-'));try{
  const t=await registerFixedCSharpIlToolchain({dotnetPath:binary}),n=t.base.native,dirs=['first','second','probe'].map(x=>join(root,x));
  for(const dir of dirs)await mkdir(dir,{mode:0o700});
  async function run(dir,parts){return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+dir,'DOTNET_CLI_HOME='+dir,'DOTNET_ROOT='+dirname(n.binary.path),n.binary.path,...parts],cwd:dir,timeoutMs:30000,outputLimit:32000});}
  for(const [i,dir] of dirs.slice(0,2).entries()){
   const runtime=join(dir,'Probe.runtimeconfig.json');await writeFile(runtime,config);await writeFile(join(dir,'Fixture.cs'),i?FIXED_CSHARP_IL_SOURCE.replace('x + 1','x + 2'):FIXED_CSHARP_IL_SOURCE);
   const r=await run(dir,['exec','--runtimeconfig',runtime,'--depsfile',n.cscDeps.path,n.csc.path,'-nologo','-nostdlib+','-deterministic+','-langversion:12','-target:library','-debug:portable','-optimize-','-out:Fixture.dll','-pdb:Fixture.pdb','-pathmap:'+dir+'=/testlab/fixed',...n.references.map(x=>'-reference:'+x.path),'Fixture.cs']);assert.equal(r.status,'COMMAND_SUCCEEDED',r.output);
  }
  const dll=await readFile(join(dirs[0],'Fixture.dll')),pdb=await readFile(join(dirs[0],'Fixture.pdb'));assert.ok(inspectFixedManagedPe(dll).metadataBytes>0);assert.ok(inspectFixedPortablePdb(pdb).bytes>0);
  for(const mutate of [b=>b[0]^=1,b=>b.writeUInt32LE(0xffffffff,0x3c),b=>b.writeUInt32LE(0,b.readUInt32LE(0x3c)+24+96+14*8)]){const copy=Buffer.from(dll);mutate(copy);assert.throws(()=>inspectFixedManagedPe(copy));}
  const corrupt=Buffer.from(pdb);corrupt[0]^=1;assert.throws(()=>inspectFixedPortablePdb(corrupt));
  const dir=dirs[2],runtime=join(dir,'Probe.runtimeconfig.json');await writeFile(runtime,config);await writeFile(join(dir,'Program.cs'),await readFile(helper));
  const probe=await run(dir,['exec','--runtimeconfig',runtime,'--depsfile',n.cscDeps.path,n.csc.path,'-nologo','-nostdlib+','-deterministic+','-langversion:12','-target:exe','-nullable:enable','-out:Probe.dll',...n.references.map(x=>'-reference:'+x.path),'Program.cs']);assert.equal(probe.status,'COMMAND_SUCCEEDED',probe.output);
  const execute=pdb=>run(dir,['exec','--runtimeconfig',runtime,join(dir,'Probe.dll'),join(dirs[0],'Fixture.dll'),pdb]);
  assert.equal((await execute(join(dirs[0],'Fixture.pdb'))).status,'COMMAND_SUCCEEDED');assert.equal((await execute(join(dirs[1],'Fixture.pdb'))).status,'COMMAND_FAILED');
 }finally{await rm(root,{recursive:true,force:true});}
});
test('signed independent C# IL sample binds exact source, PE and portable PDB',{skip:!binary,timeout:180000},async()=>{
 const t=await registerFixedCSharpIlToolchain({dotnetPath:binary}),adapter=sampleAssuranceAdapter('fixed-csharp-il-provenance',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'Fixture.cs',revisionSha256:rev,source:Buffer.from(FIXED_CSHARP_IL_SOURCE)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'CSHARP_IL_PROVENANCE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('class Fixture{}')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed C# IL evidence advances only its scoped artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='registered-fixed-csharp-il-provenance');assert.equal(Boolean(e),l.id==='csharp'&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
