import {createHash} from 'node:crypto';
import {lstat,readFile,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,join,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {registerCSharpIntervalToolchain} from './csharp-interval-analysis.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',verification:'CLR_TYPE_VERIFIER_NOT_PERFORMED'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const helper=fileURLToPath(new URL('../tools/CSharpFixedIlProbe.cs',import.meta.url));
const config=JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version:'8.0.15'},rollForward:'Disable'}});
export const FIXED_CSHARP_IL_SOURCE=`public static class Fixture {
 public static int Branch(int x) { if (x > 0) return x + 1; return x - 1; }
 public static int Call(int x) { return Branch(x) * 2; }
 public static int Divide(int x) { try { return 8 / x; } catch (System.DivideByZeroException) { return 0; } }
}
`;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const run=(binary,args,cwd,signal,timeoutMs=30000)=>runBoundedProcess({binary:'/usr/bin/env',args:['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),binary,...args],cwd,signal,timeoutMs,outputLimit:131072});
const baseArgs=(n,runtime)=>['exec','--runtimeconfig',runtime,'--depsfile',n.cscDeps.path,n.csc.path,'-nologo','-nostdlib+','-deterministic+','-langversion:12',...n.references.map(r=>'-reference:'+r.path)];
const helperArgs=(n,runtime)=>[...baseArgs(n,runtime),'-target:exe','-nullable:enable','-out:Probe.dll','Program.cs'];
const fixtureArgs=(n,runtime,cwd)=>[...baseArgs(n,runtime),'-target:library','-debug:portable','-optimize-','-out:Fixture.dll','-pdb:Fixture.pdb','-pathmap:'+cwd+'=/testlab/fixed','Fixture.cs'];
async function bytes(path,limit=4*1024*1024){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>limit)throw Error('Artifact budget');
 const b=await readFile(path),after=await lstat(path);if(b.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return b;
}
export async function registerFixedCSharpIlToolchain({signal,dotnetPath}={}){
 const base=await registerCSharpIntervalToolchain({signal,dotnetPath});
 const identity={base,helperSha256:hash(await bytes(helper,32768)),sourceSha256:hash(FIXED_CSHARP_IL_SOURCE),configurationSha256:hash(JSON.stringify({config,helper:helperArgs(base.native,'Runtime.runtimeconfig.json'),fixture:fixtureArgs(base.native,'Runtime.runtimeconfig.json','<PRIVATE_DIR>'),execution:false})),configuration:'ROSLYN8_FIXED_PE_PORTABLE_PDB_IL'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Independent bounded PE32 header/CLR metadata and method body mapping.
// The native metadata reader supplies the fixed method RVAs; Node maps
// those addresses back to artifact bytes and verifies exact IL digests.
export function inspectFixedManagedPe(input,{managedEntryPoint=false}={}){
 if(typeof managedEntryPoint!=='boolean')throw Error('Invalid entry point scope');
 if(!(input instanceof Uint8Array)||input.length<512||input.length>4*1024*1024)throw Error('Managed PE budget');
 const b=Buffer.from(input),bound=(at,size)=>{if(!Number.isSafeInteger(at)||!Number.isSafeInteger(size)||at<0||size<0||at+size>b.length)throw Error('PE range');};
 if(b.readUInt16LE(0)!==0x5a4d)throw Error('Invalid DOS signature');
 const pe=b.readUInt32LE(0x3c);bound(pe,24);if(b.readUInt32LE(pe)!==0x4550)throw Error('Invalid PE signature');
 const machine=b.readUInt16LE(pe+4),sectionCount=b.readUInt16LE(pe+6),optSize=b.readUInt16LE(pe+20),opt=pe+24;
 if(machine!==0x14c||sectionCount<1||sectionCount>64||optSize<216)throw Error('Fixed managed PE32 required');bound(opt,optSize);
 if(b.readUInt16LE(opt)!==0x10b||b.readUInt32LE(opt+92)<15)throw Error('Managed data directories absent');
 const sections=[];const table=opt+optSize;bound(table,sectionCount*40);
 for(let i=0;i<sectionCount;i++){
  const at=table+i*40,name=b.subarray(at,at+8).toString('ascii').replace(/\0.*$/,''),virtualSize=b.readUInt32LE(at+8),rva=b.readUInt32LE(at+12),size=b.readUInt32LE(at+16),offset=b.readUInt32LE(at+20);
  if(size)bound(offset,size);sections.push({name,rva,virtualSize,size,offset,characteristics:b.readUInt32LE(at+36)});
 }
 const occupied=sections.filter(s=>s.size).sort((a,b)=>a.offset-b.offset);if(occupied.some((s,i)=>i>0&&s.offset<occupied[i-1].offset+occupied[i-1].size))throw Error('Overlapping PE section bytes');
 function map(rva,size){
  if(!Number.isSafeInteger(rva)||rva<0||!Number.isSafeInteger(size)||size<1)throw Error('RVA scope');
  const candidates=sections.filter(s=>rva>=s.rva&&rva+size<=s.rva+Math.min(s.size,s.virtualSize));
  if(candidates.length!==1)throw Error('Ambiguous or unmapped RVA');
  const section=candidates[0],offset=section.offset+rva-section.rva;bound(offset,size);return {offset,section};
 }
 const cliRva=b.readUInt32LE(opt+96+14*8),cliSize=b.readUInt32LE(opt+100+14*8);
 if(cliSize<72)throw Error('Missing CLR header');const cli=map(cliRva,72).offset;
 if(b.readUInt32LE(cli)<72)throw Error('Invalid CLR header');
 const metadataRva=b.readUInt32LE(cli+8),metadataSize=b.readUInt32LE(cli+12),metadata=map(metadataRva,metadataSize).offset;
 if(metadataSize<16||b.readUInt32LE(metadata)!==0x424a5342)throw Error('Invalid CLR metadata root');
 // No native entry point or mixed-mode fixture is admitted.
 const clrFlags=b.readUInt32LE(cli+16),entry=b.readUInt32LE(cli+20);if((clrFlags&1)!==1||(clrFlags&0x10)!==0||(managedEntryPoint?((entry>>>24)!==0x06||(entry&0xffffff)===0):entry!==0))throw Error('Unexpected CLR flags');
 return {artifactSha256:hash(b),bytes:b.length,format:'PE32_MANAGED_CLR_STRUCTURE',metadataSha256:hash(b.subarray(metadata,metadata+metadataSize)),metadataBytes:metadataSize,methodBody(rva){
  const {offset}=map(rva,1),kind=b[offset]&3;let ilOffset,len;
  if(kind===2){ilOffset=offset+1;len=b[offset]>>>2;}
  else if(kind===3){map(rva,12);const head=b.readUInt16LE(offset),headerSize=(head>>>12)*4;if(headerSize<12||headerSize>64)throw Error('Method header extent');map(rva,headerSize);ilOffset=offset+headerSize;len=b.readUInt32LE(offset+4);}
  else throw Error('Invalid method header');
  if(len<1||len>4096)throw Error('Method IL budget');const body=map(rva+ilOffset-offset,len);if(body.offset!==ilOffset||(body.section.characteristics&0x20000000)===0)throw Error('Method body section');
  return {rva,ilBytes:len,ilSha256:hash(b.subarray(ilOffset,ilOffset+len))};
 }};
}
export function inspectFixedPortablePdb(input){
 if(!(input instanceof Uint8Array)||input.length<16||input.length>4*1024*1024||Buffer.from(input).readUInt32LE(0)!==0x424a5342)throw Error('Portable PDB metadata header required');
 return {format:'PORTABLE_PDB_METADATA_HEADER',bytes:input.length,artifactSha256:hash(input)};
}
function projectNative(observed,pe){
 if(observed.status!=='OBSERVED'||! /^[a-f0-9]{40}$/.test(observed.pdbId??'')||!Array.isArray(observed.methods)||JSON.stringify(observed.methods.map(m=>m.name))!==JSON.stringify(['Branch','Call','Divide']))throw Error('Native metadata incomplete');
 for(const [i,m] of observed.methods.entries()){
  const direct=pe.methodBody(m.rva);if(direct.ilBytes!==m.ilBytes||direct.ilSha256!==m.ilSha256||m.document!=='/testlab/fixed/Fixture.cs'||!Number.isSafeInteger(m.maxStack)||m.maxStack<1||m.maxStack>64||!Array.isArray(m.instructions)||!m.instructions.length||m.instructions.length>1024||!Array.isArray(m.points)||!m.points.length||!Array.isArray(m.branches)||!Array.isArray(m.calls)||!Array.isArray(m.regions))throw Error('IL projection mismatch');
  let at=0;const offsets=new Set();for(const ins of m.instructions){if(ins.offset!==at||!Number.isSafeInteger(ins.length)||ins.length<1||ins.length>1028||!/^[a-z0-9_.]{1,48}$/.test(ins.opcode??''))throw Error('IL instruction projection');offsets.add(ins.offset);at+=ins.length;}
  if(m.calls.some(c=>!offsets.has(c.offset)||typeof c.name!=='string'||!['Branch','Call','Divide'].includes(c.name))||m.regions.some(r=>r.kind!=='CATCH'||!offsets.has(r.tryOffset)||!offsets.has(r.handlerOffset)||!Number.isSafeInteger(r.tryLength)||r.tryLength<1||!Number.isSafeInteger(r.handlerLength)||r.handlerLength<1||r.tryOffset+r.tryLength!==m.ilBytes&&!offsets.has(r.tryOffset+r.tryLength)||r.handlerOffset+r.handlerLength!==m.ilBytes&&!offsets.has(r.handlerOffset+r.handlerLength)))throw Error('IL call or exception projection');
  if(at!==m.ilBytes||m.branches.some(b=>!offsets.has(b.from)||!offsets.has(b.to))||m.points.some(p=>!offsets.has(p.offset)||p.line!==i+2||p.endLine!==i+2||!Number.isSafeInteger(p.column)||!Number.isSafeInteger(p.endColumn)||p.column<1||p.endColumn<p.column||p.endColumn>200))throw Error('IL branch or source point bounds');
 }
 if(!observed.methods[0].branches.length||observed.methods[1].calls.length!==1||observed.methods[1].calls[0].name!=='Branch'||observed.methods[2].regions.length!==1||observed.methods[2].regions[0].catchType!=='System.DivideByZeroException')throw Error('Fixed IL controls missing');
 return {pdbId:observed.pdbId,methods:observed.methods};
}
async function compile(tool,cwd,probe,signal){
 const n=tool.base.native,binary=n.binary.path,source=join(cwd,'Fixture.cs'),runtime=join(cwd,'Runtime.runtimeconfig.json'),dll=join(cwd,'Fixture.dll'),pdb=join(cwd,'Fixture.pdb');
 await writeFile(source,FIXED_CSHARP_IL_SOURCE,{mode:0o600,flag:'wx'});await writeFile(runtime,config,{mode:0o600,flag:'wx'});
 const compiled=await run(binary,fixtureArgs(n,runtime,cwd),cwd,signal);if(!good(compiled))throw Error('Fixed fixture compile unconfirmed');
 const dllBytes=await bytes(dll),pdbBytes=await bytes(pdb),pe=inspectFixedManagedPe(dllBytes),debug=inspectFixedPortablePdb(pdbBytes);
 const native=await run(binary,['exec','--runtimeconfig',probe.runtime,probe.artifact,dll,pdb],cwd,signal,15000);if(!good(native))throw Error('Native metadata inspection unconfirmed');
 const projection=projectNative(JSON.parse(native.output),pe);
 if(hash(await bytes(dll))!==pe.artifactSha256||hash(await bytes(pdb))!==debug.artifactSha256||hash(await bytes(source,32768))!==tool.sourceSha256||hash(await bytes(runtime,4096))!==hash(config))throw Error('Fixed artifact changed');
 const {methodBody,...header}=pe;
 return {pe:header,pdb:debug,projection,projectionSha256:hash(JSON.stringify(projection))};
}
export async function observeFixedCSharpIl(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedCSharpIlToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-csharp-il-'));
 try{
  const build=join(root,'probe'),a=join(root,'first'),b=join(root,'second');for(const p of [build,a,b])await mkdir(p,{mode:0o700});
  const program=join(build,'Program.cs'),runtime=join(build,'Probe.runtimeconfig.json'),artifact=join(build,'Probe.dll'),n=tool.base.native,binary=n.binary.path;
  const src=await bytes(helper,32768);if(hash(src)!==tool.helperSha256)return blocked('TOOLCHAIN_CHANGED');
  await writeFile(program,src,{mode:0o600,flag:'wx'});await writeFile(runtime,config,{mode:0o600,flag:'wx'});
  const helperBuild=await run(binary,helperArgs(n,runtime),build,signal);if(!good(helperBuild))return blocked('TRUSTED_HELPER_COMPILE_UNCONFIRMED');
  const probeSha256=hash(await bytes(artifact)),probe={runtime,artifact};
  const first=await compile(tool,a,probe,signal),second=await compile(tool,b,probe,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||hash(await bytes(artifact))!==probeSha256||hash(await bytes(program,32768))!==tool.helperSha256||hash(await bytes(runtime,4096))!==hash(config)||(await registerFixedCSharpIlToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_CSHARP_IL_PROVENANCE_MATCHED',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedArtifactSha256:second.pe.artifactSha256,reproducedPdbSha256:second.pdb.artifactSha256,...flags};
 }catch{return blocked('CSHARP_IL_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedCSharpIlSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned C# IL toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='Fixture.cs'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_CSHARP_IL_SOURCE)))throw Error('Exact fixed C# IL fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,pdbSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,pdbSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-csharp-il-provenance',language:'csharp',mode:'fixed-csharp-il-provenance',toolchain:'csharp-il:'+expectedToolchainSha256,passingStatuses:Object.freeze(['CSHARP_IL_PROVENANCE_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['CSHARP_IL_PROVENANCE_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.artifactSha256,report.pdbSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedCSharpIl({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{dotnetPath:binary});if(r.status!=='FIXED_CSHARP_IL_PROVENANCE_MATCHED')return evidence(bound,'BLOCKED',null,null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.pe.artifactSha256!==r.reproducedArtifactSha256||r.pdb.artifactSha256!==r.reproducedPdbSha256)throw Error('Unbound C# IL observation');return evidence(bound,'CSHARP_IL_PROVENANCE_MATCHED',r.pe.artifactSha256,r.pdb.artifactSha256,r.projectionSha256);}
 };
}
