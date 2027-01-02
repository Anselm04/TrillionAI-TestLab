import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {registerDartSemanticToolchain} from './dart-closed-semantics.js';
import {inspectElfArtifact} from './elf-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export const FIXED_DART_AOT_SOURCE=`@pragma('vm:never-inline')
int branch(int x) => x > 0 ? x + 1 : x - 1;
void main(List<String> args) { print(branch(args.length)); }
`;
const packages='{"configVersion":2,"packages":[]}';
const names=['_kDartSnapshotBuildId','_kDartSnapshotData','_kDartSnapshotText'];
const sections={_kDartSnapshotBuildId:'.note.gnu.build-id',_kDartSnapshotData:'.rodata',_kDartSnapshotText:'.text'};
async function pin(path,max=128*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>max)throw Error('Artifact budget');
 const h=createHash('sha256');let count=0;for await(const data of createReadStream(resolved)){count+=data.length;if(count>max)throw Error('Artifact budget');h.update(data);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
async function readBoundedArtifact(path,max){
 const before=await lstat(path);if(!before.isFile()||before.nlink!==1||before.size<1||before.size>max)throw Error('Artifact budget');
 const bytes=await readFile(path),after=await lstat(path);
 if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return bytes;
}
export async function registerFixedDartAotToolchain({signal,dartPath}={}){
 if(process.platform!=='linux'||process.arch!=='x64')throw Error('Fixed Linux x64 Dart target required');
 const base=await registerDartSemanticToolchain({signal,dartPath}),sdk=base.sdk,components={runtime:await pin(join(sdk,'bin','dartaotruntime')),kernel:await pin(join(sdk,'bin','snapshots','gen_kernel_aot.dart.snapshot')),platform:await pin(join(sdk,'lib','_internal','vm_platform_strong.dill')),snapshot:await pin(join(sdk,'bin','utils','gen_snapshot')),readelf:await pin('/usr/bin/readelf')};
 if(Object.entries(components).some(([role,c])=>role==='readelf'?!c.path.startsWith('/usr/bin/'):!c.path.startsWith(sdk+'/')))throw Error('Unenrolled compiler component');
 const v=await runBoundedProcess({binary:components.readelf.path,args:['--version'],signal,timeoutMs:5000,outputLimit:4000});if(!good(v)||!v.output.startsWith('GNU readelf'))throw Error('Readelf unavailable');
 const identity={base,components,readelfVersion:v.output.split('\n')[0],sourceSha256:hash(FIXED_DART_AOT_SOURCE),packagesSha256:hash(packages),configuration:'DART_FIXED_VIRTUAL_ROOT_KERNEL_AOT_ELF64_LINUX_X64'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
export function inspectFixedDartKernel(bytes){
 if(!(bytes instanceof Uint8Array)||bytes.length<16||bytes.length>32*1024*1024)throw Error('Kernel byte budget');
 const b=Buffer.from(bytes);if(b.readUInt32BE(0)!==0x90abcdef||!b.readUInt32BE(4))throw Error('Kernel header mismatch');
 return {format:'DART_KERNEL_HEADER_ONLY',version:b.readUInt32BE(4),bytes:b.length,artifactSha256:hash(b)};
}
export function inspectFixedDartAot(input){
 if(!(input instanceof Uint8Array)||input.length>32*1024*1024)throw Error('Dart snapshot budget');
 const b=Buffer.from(input),elf=inspectElfArtifact(b);
 if(elf.bits!==64||elf.byteOrder!=='LITTLE_ENDIAN'||elf.fileType!==3||elf.machine!==62||elf.sectionHeaderCount>256||elf.programHeaderCount<1)throw Error('Fixed Dart ELF target mismatch');
 const sh=Number(b.readBigUInt64LE(40)),header=i=>sh+i*64,byIndex=new Map(elf.sections.map(s=>[s.index,s]));
 const one=name=>{const found=elf.sections.filter(s=>s.name===name);if(found.length!==1)throw Error('Missing or duplicate section');return found[0];};
 const range=s=>b.subarray(Number(s.fileOffset),Number(s.fileOffset)+Number(s.size));
 const sym=one('.dynsym'),syh=header(sym.index),str=byIndex.get(b.readUInt32LE(syh+40));
 if(sym.type!==11||str?.name!=='.dynstr'||str.type!==3||b.readBigUInt64LE(syh+56)!==24n||Number(sym.size)!==96)throw Error('Fixed dynamic symbol shape');
 const table=range(sym),strings=range(str);if(!strings.length||strings[0]!==0||strings.at(-1)!==0)throw Error('Invalid dynamic string table');
 if(table.subarray(0,24).some(n=>n!==0))throw Error('Invalid null symbol');
 const result=[];
 for(let at=24;at<table.length;at+=24){
  const start=table.readUInt32LE(at),end=strings.indexOf(0,start);if(start>=strings.length||end<start||end-start>128)throw Error('Invalid symbol name');
  const nameBytes=strings.subarray(start,end);if(nameBytes.some(n=>n<32||n>126))throw Error('Symbol encoding');
  const name=nameBytes.toString('ascii'),index=table.readUInt16LE(at+6),value=table.readBigUInt64LE(at+8),size=table.readBigUInt64LE(at+16),section=byIndex.get(index);
  if(!Object.hasOwn(sections,name)||table[at+4]!==0x11||table[at+5]!==0||section?.name!==sections[name]||value!==BigInt(section.virtualAddress)||size!==BigInt(section.size)||size<1n)throw Error('Snapshot symbol bounds');
  const permissions=b.readBigUInt64LE(header(index)+8),executable=(permissions&4n)!==0n;
  if((permissions&2n)===0n||executable!==(name==='_kDartSnapshotText'))throw Error('Snapshot section permissions');
  result.push({name,index,address:Number(value),size:Number(size),section:section.name,bytesSha256:hash(range(section))});
 }
 result.sort((a,b)=>a.name.localeCompare(b.name));if(JSON.stringify(result.map(x=>x.name))!==JSON.stringify(names))throw Error('Snapshot symbols missing');
 return {format:'DART_AOT_ELF64_STRUCTURE',artifactSha256:elf.artifactSha256,bytes:elf.bytes,symbols:result};
}
function checkReadelf(output,observed){
 const rows=[];
 for(const line of output.split('\n')){
  const m=/^\s*\d+:\s+([0-9a-f]+)\s+(0x[0-9a-f]+|\d+)\s+OBJECT\s+GLOBAL\s+DEFAULT\s+(\d+)\s+(_kDartSnapshot\w+)\s*$/.exec(line);
  if(m)rows.push({name:m[4],index:Number(m[3]),address:parseInt(m[1],16),size:Number(m[2])});
 }
 rows.sort((a,b)=>a.name.localeCompare(b.name));
 if(JSON.stringify(rows)!==JSON.stringify(observed.symbols.map(({name,index,address,size})=>({name,index,address,size}))))throw Error('Native symbol projection mismatch');
 return rows;
}
async function compile(tool,cwd,signal){
 const source=join(cwd,'fixture.dart'),pkg=join(cwd,'packages.json'),kernel=join(cwd,'fixture.dill'),aot=join(cwd,'fixture.aot');
 await writeFile(source,FIXED_DART_AOT_SOURCE,{mode:0o600,flag:'wx'});await writeFile(pkg,packages,{mode:0o600,flag:'wx'});
 const native=tool.components;
 const compile=await runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'DART_SUPPRESS_ANALYTICS=1',native.runtime.path,native.kernel.path,'--platform',native.platform.path,'--aot','--no-support-mirrors','--target-os','linux','--filesystem-root',cwd,'--filesystem-scheme','testlab','--packages','testlab:///packages.json','--depfile=fixture.d','--output=fixture.dill','testlab:///fixture.dart'],cwd,signal,timeoutMs:30000,outputLimit:65536});
 if(!good(compile))throw Error('Kernel compilation unconfirmed');
 const deps=(await readBoundedArtifact(join(cwd,'fixture.d'),32768)).toString('utf8').trim();if(deps!=='fixture.dill: '+pkg+' '+source&&deps!=='fixture.dill: '+source+' '+pkg)throw Error('Unexpected fixture dependencies');
 const kernelReport=inspectFixedDartKernel(await readBoundedArtifact(kernel,32*1024*1024));
 const snapshot=await runBoundedProcess({binary:native.snapshot.path,args:['--snapshot_kind=app-aot-elf','--elf=fixture.aot','fixture.dill'],cwd,signal,timeoutMs:30000,outputLimit:65536});
 if(!good(snapshot))throw Error('Snapshot generation unconfirmed');
 const elf=inspectFixedDartAot(await readBoundedArtifact(aot,32*1024*1024));
 const readelf=await runBoundedProcess({binary:native.readelf.path,args:['--dyn-syms','--wide',aot],cwd,signal,timeoutMs:10000,outputLimit:65536});
 if(!good(readelf))throw Error('Readelf unconfirmed');
 const nativeSymbols=checkReadelf(readelf.output,elf);
 if((await pin(kernel,32*1024*1024)).sha256!==kernelReport.artifactSha256||(await pin(aot,32*1024*1024)).sha256!==elf.artifactSha256||hash(await readFile(source))!==tool.sourceSha256||hash(await readFile(pkg))!==tool.packagesSha256)throw Error('Artifact changed');
 return {kernel:kernelReport,elf,nativeSymbols,dependencyPaths:['fixture.dart','packages.json'],projectionSha256:hash(JSON.stringify(nativeSymbols))};
}
export async function observeFixedDartAot(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedDartAotToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-dart-aot-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await compile(tool,a,signal),second=await compile(tool,b,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedDartAotToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_DART_AOT_PROVENANCE_MATCHED',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedKernelSha256:second.kernel.artifactSha256,reproducedArtifactSha256:second.elf.artifactSha256,...flags};
 }catch{return blocked('DART_AOT_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedDartAotSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Dart AOT toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.dart'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_DART_AOT_SOURCE)))throw Error('Exact fixed Dart fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,kernelSha256,artifactSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,kernelSha256,artifactSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-dart-aot-provenance',language:'dart',mode:'fixed-dart-aot-provenance',toolchain:'dart-aot:'+expectedToolchainSha256,passingStatuses:Object.freeze(['DART_AOT_PROVENANCE_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['DART_AOT_PROVENANCE_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.kernelSha256,report.artifactSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedDartAot({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{dartPath:binary});if(r.status!=='FIXED_DART_AOT_PROVENANCE_MATCHED')return evidence(bound,'BLOCKED',null,null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.kernel.artifactSha256!==r.reproducedKernelSha256||r.elf.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound Dart AOT observation');return evidence(bound,'DART_AOT_PROVENANCE_MATCHED',r.kernel.artifactSha256,r.elf.artifactSha256,r.projectionSha256);}
 };
}
