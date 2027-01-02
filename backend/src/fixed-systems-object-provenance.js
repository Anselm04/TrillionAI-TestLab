import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute,dirname} from 'node:path';
import {registerZigClosedToolchain} from './zig-closed-ir.js';
import {registerFortranClosedToolchain} from './fortran-closed-symbols.js';
import {inspectElfArtifact} from './elf-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const profiles=Object.freeze({
 zig:Object.freeze({path:'fixture.zig',source:`export fn testlab_zig_add(x: i64) i64 {
    return x +% 1;
}
export fn testlab_zig_scale(x: i64) i64 {
    return x *% 2;
}
`,names:Object.freeze(['testlab_zig_add','testlab_zig_scale']),args:Object.freeze(['build-obj','fixture.zig','-O','ReleaseFast','-fstrip','-ffunction-sections','-target','x86_64-linux-gnu','-femit-bin=fixture.o','--cache-dir','cache','--global-cache-dir','global'])}),
 fortran:Object.freeze({path:'fixture.f90',source:`module fixture
implicit none
contains
integer(kind=8) function testlab_fortran_add(x) result(y)
integer(kind=8), intent(in) :: x
y = x + 1_8
end function testlab_fortran_add
integer(kind=8) function testlab_fortran_scale(x) result(y)
integer(kind=8), intent(in) :: x
y = x * 2_8
end function testlab_fortran_scale
end module fixture
`,names:Object.freeze(['__fixture_MOD_testlab_fortran_add','__fixture_MOD_testlab_fortran_scale']),args:Object.freeze(['-c','-O0','-g','-ffunction-sections','-o','fixture.o','fixture.f90'])})
});
function profileFor(language){if(!Object.hasOwn(profiles,language))throw Error('Unsupported fixed systems language');return profiles[language];}
export const fixedSystemsObjectFixture=language=>{const {path,source}=profileFor(language);return {path,source};};
async function pin(path){
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let n=0;for await(const b of createReadStream(resolved)){n+=b.length;if(n>128*1024*1024)throw Error('Artifact budget');h.update(b);}
 const after=await lstat(resolved);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerFixedSystemsObjectToolchain(language,{signal,binary}={}){
 const profile=profileFor(language);
 if(process.platform!=='linux'||process.arch!=='x64')throw Error('Fixed Linux x64 object required');
 const native=language==='zig'?await registerZigClosedToolchain({signal,zigPath:binary}):await registerFortranClosedToolchain({signal,compilerPath:binary});
 const readelf=await pin('/usr/bin/readelf');
 if(!readelf.path.startsWith('/usr/bin/'))throw Error('Unregistered readelf');
 const v=await runBoundedProcess({binary:readelf.path,args:['--version'],signal,timeoutMs:5000,outputLimit:4000});
 if(!good(v)||!v.output.startsWith('GNU readelf'))throw Error('Readelf unavailable');
 let assembler=null;
 if(language==='fortran'){
  const a=await runBoundedProcess({binary:native.driver.path,args:['-print-prog-name=as'],signal,timeoutMs:5000,outputLimit:4000});
  if(!good(a))throw Error('Assembler unavailable');
  const path=a.output.trim();assembler=await pin(path==='as'?'/usr/bin/as':path);
  const selected=await runBoundedProcess({binary:native.driver.path,args:['-B'+dirname(assembler.path)+'/', '-print-prog-name=as'],signal,timeoutMs:5000,outputLimit:4000});
  if(!good(selected))throw Error('Assembler selection unconfirmed');
  const selectedPath=selected.output.trim();
  if(JSON.stringify(await pin(selectedPath==='as'?'/usr/bin/as':selectedPath))!==JSON.stringify(assembler))throw Error('Assembler selection mismatch');
 }
 const identity={language,native,assembler,readelf,readelfVersion:v.output.split('\n')[0],sourceSha256:hash(profile.source),compileArgs:profile.args,target:'x86_64-linux-gnu',configuration:'FIXED_SYSTEMS_ELF64_FUNCTION_EXTENTS',pathPolicy:language==='fortran'?'PINNED_ASSEMBLER_AND_PRIVATE_DIRECTORY_REMAP':'PRIVATE_LOCAL_AND_GLOBAL_CACHE'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Never load or execute object code. Restrict this profile to fixed symbol extents.
export function inspectFixedSystemsObject(language,input){
 const profile=profileFor(language),expectedNames=profile.names;
 if(!(input instanceof Uint8Array)||input.length>1024*1024)throw Error('systems object budget');
 const b=Buffer.from(input),elf=inspectElfArtifact(b);
 if(elf.bits!==64||elf.byteOrder!=='LITTLE_ENDIAN'||elf.fileType!==1||elf.machine!==62||elf.programHeaderCount!==0||elf.sectionHeaderCount>256)throw Error('Fixed systems object target mismatch');
 const sectionOffset=Number(b.readBigUInt64LE(40)),sectionHeader=i=>sectionOffset+i*64,byIndex=new Map(elf.sections.map(s=>[s.index,s])),one=name=>{const rows=elf.sections.filter(s=>s.name===name);if(rows.length!==1)throw Error('Missing or duplicate section');return rows[0];};
 const range=s=>b.subarray(Number(s.fileOffset),Number(s.fileOffset)+Number(s.size));
 const symtab=one('.symtab'),symHeader=sectionHeader(symtab.index),strIndex=b.readUInt32LE(symHeader+40),strings=byIndex.get(strIndex);
 if(symtab.type!==2||strings?.type!==3||b.readBigUInt64LE(symHeader+56)!==24n||Number(symtab.size)%24!==0||Number(symtab.size)/24>1024)throw Error('Invalid symbol table');
 const stringTable=range(strings),symbolBytes=range(symtab),symbols=[];
 if(!stringTable.length||stringTable[0]!==0||stringTable.at(-1)!==0)throw Error('Invalid symbol strings');
 for(let at=0;at<symbolBytes.length;at+=24){
  const off=symbolBytes.readUInt32LE(at),end=stringTable.indexOf(0,off);if(off>=stringTable.length||end<off||end-off>256)throw Error('Symbol string budget');
  const nameBytes=stringTable.subarray(off,end);if(nameBytes.some(n=>n<32||n>126))throw Error('Symbol string encoding');
  const name=nameBytes.toString('ascii'),info=symbolBytes[at+4],other=symbolBytes[at+5],index=symbolBytes.readUInt16LE(at+6),value=symbolBytes.readBigUInt64LE(at+8),size=symbolBytes.readBigUInt64LE(at+16);
  symbols.push({name,kind:info&15,binding:info>>>4,visibility:other&3,index,value,size});
 }
 const funcs=symbols.filter(s=>s.kind===2&&s.binding===1);
 if(JSON.stringify(funcs.map(f=>f.name).sort())!==JSON.stringify(expectedNames))throw Error('Unexpected fixed function symbols');
 const functions=funcs.map(s=>{
  const section=byIndex.get(s.index);
  if(s.visibility!==0||!section||section.type!==1||one('.text.'+s.name).index!==s.index||s.value!==0n||s.size<1n||s.size>4096n||s.size!==BigInt(section.size))throw Error('Function byte extent mismatch');
  const sh=sectionHeader(section.index);if((b.readBigUInt64LE(sh+8)&6n)!==6n)throw Error('Function section not alloc/executable');
  return {name:s.name,section:section.name,index:s.index,value:Number(s.value),size:Number(s.size),bytesSha256:hash(range(section))};
 }).sort((a,b)=>a.name.localeCompare(b.name));
 return {artifactSha256:elf.artifactSha256,bytes:elf.bytes,functions};
}
function nativeProjection(sym,observed){
 const funcs=[];
 for(const row of sym.split('\n')){
  const m=/^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+GLOBAL\s+DEFAULT\s+(\d+)\s+(\S+)\s*$/.exec(row);
  if(m)funcs.push({name:m[4],index:Number(m[3]),value:parseInt(m[1],16),size:Number(m[2])});
 }
 funcs.sort((a,b)=>a.name.localeCompare(b.name));
 if(JSON.stringify(funcs)!==JSON.stringify(observed.functions.map(({name,index,value,size})=>({name,index,value,size}))))throw Error('Readelf symbol disagreement');
 return {symbols:funcs};
}
async function compile(tool,cwd,signal){
 const profile=profileFor(tool.language),file=join(cwd,profile.path),out=join(cwd,'fixture.o');
 await writeFile(file,profile.source,{mode:0o600,flag:'wx'});
 const args=[...tool.compileArgs];
 if(tool.language==='fortran')args.unshift('-B'+dirname(tool.assembler.path)+'/','-ffile-prefix-map='+cwd+'=/testlab/fixed');
 const r=await runBoundedProcess({binary:tool.language==='zig'?tool.native.tool.path:tool.native.driver.path,args,cwd,signal,timeoutMs:60000,outputLimit:32000});
 if(!good(r))throw Error('Compile unconfirmed');
 const st=await lstat(out);if(!st.isFile()||st.nlink!==1||st.size>1024*1024)throw Error('Artifact budget');
 const observed=inspectFixedSystemsObject(tool.language,await readFile(out));
 const v=await runBoundedProcess({binary:tool.readelf.path,args:['--symbols','--wide',out],cwd,signal,timeoutMs:10000,outputLimit:131072});
 if(!good(v))throw Error('Readelf unconfirmed');
 const projection=nativeProjection(v.output,observed);
 if((await pin(out)).sha256!==observed.artifactSha256||hash(await readFile(file))!==tool.sourceSha256)throw Error('Artifact changed');
 return {observed,projection,projectionSha256:hash(JSON.stringify(projection))};
}
export async function observeFixedSystemsObject(language,input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedSystemsObjectToolchain(language,{...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-systems-object-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await compile(tool,a,signal),second=await compile(tool,b,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedSystemsObjectToolchain(language,{...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'SYSTEMS_OBJECT_MATCHED',language,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedArtifactSha256:second.observed.artifactSha256,...flags};
 }catch{return blocked('OBJECT_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedSystemsObjectSampleAdapter(language,options={}){
 const profile=profileFor(language);
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned systems object toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!==profile.path||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(profile.source)))throw Error('Exact fixed systems object fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,projectionSha256)=>({schemaVersion:1,status,language,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-'+language+'-object-provenance',language,mode:'fixed-elf-object-provenance',toolchain:language+'-object:'+expectedToolchainSha256,passingStatuses:Object.freeze(['SYSTEMS_OBJECT_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['SYSTEMS_OBJECT_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.artifactSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedSystemsObject(language,{revisionSha256:bound.revisionSha256,expectedToolchainSha256},{binary});if(r.status!=='SYSTEMS_OBJECT_MATCHED')return evidence(bound,'BLOCKED',null,null);if(r.language!==language||r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.observed.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound systems object observation');return evidence(bound,r.status,r.observed.artifactSha256,r.projectionSha256);}
 };
}
