import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {registerRustOwnershipToolchain} from './rust-closed-ownership.js';
import {inspectElfArtifact} from './elf-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export const FIXED_RUST_OBJECT_SOURCE=`#![no_std]
#[no_mangle]
pub extern "C" fn testlab_rust_branch(x:i64)->i64 {
    if x > 0 { x + 1 } else { x - 1 }
}
#[no_mangle]
pub extern "C" fn testlab_rust_call(x:i64)->i64 {
    testlab_rust_branch(x) * 2
}
`;
const expectedNames=['testlab_rust_branch','testlab_rust_call'];
const args=['--crate-type','lib','--crate-name','testlab_rust_object','--edition=2021','--emit=obj','-C','opt-level=0','-C','debuginfo=2','-C','panic=abort','-C','overflow-checks=off','-C','relocation-model=static'];
async function pin(path){
 const resolved=await realpath(path),before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let n=0;for await(const b of createReadStream(resolved)){n+=b.length;if(n>128*1024*1024)throw Error('Artifact budget');h.update(b);}
 const after=await lstat(resolved);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerFixedRustObjectToolchain({signal,rustcPath}={}){
 const rust=await registerRustOwnershipToolchain({signal,rustcPath});if(!/^x86_64-.*linux-gnu$/.test(rust.host))throw Error('Fixed Rust Linux x64 object required');
 const readelf=await pin('/usr/bin/readelf');if(!readelf.path.startsWith('/usr/bin/'))throw Error('Unregistered readelf');
 const v=await runBoundedProcess({binary:readelf.path,args:['--version'],signal,timeoutMs:5000,outputLimit:4000});if(!good(v)||!v.output.startsWith('GNU readelf'))throw Error('Readelf unavailable');
 const identity={rust,readelf,readelfVersion:v.output.split('\n')[0],sourceSha256:hash(FIXED_RUST_OBJECT_SOURCE),compileArgs:args,target:rust.host,configuration:'FIXED_RUST_ELF64_SYMBOL_RELOCATION_DEBUG_PROJECTION'};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// ELF64 little-endian relocatable symbol/RELA projection. No object is
// loaded, linked or executed. Only two exact fixed source symbols and a
// direct relocation are eligible for this specific provenance profile.
export function inspectFixedRustObject(input){
 if(!(input instanceof Uint8Array)||input.length>1024*1024)throw Error('Rust object budget');
 const b=Buffer.from(input),elf=inspectElfArtifact(b);
 if(elf.bits!==64||elf.byteOrder!=='LITTLE_ENDIAN'||elf.fileType!==1||elf.machine!==62||elf.programHeaderCount!==0||elf.sectionHeaderCount>256)throw Error('Fixed Rust object target mismatch');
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
  if(s.visibility!==0||!section||section.name!=='.text.'+s.name||s.value!==0n||s.size<1n||s.size>4096n||s.size!==BigInt(section.size))throw Error('Function byte extent mismatch');
  const sh=sectionHeader(section.index);if((b.readBigUInt64LE(sh+8)&6n)!==6n)throw Error('Function section not alloc/executable');
  return {name:s.name,section:section.name,index:s.index,value:Number(s.value),size:Number(s.size),bytesSha256:hash(range(section))};
 }).sort((a,b)=>a.name.localeCompare(b.name));
 const relocation=one('.rela.text.testlab_rust_call'),rh=sectionHeader(relocation.index),target=byIndex.get(b.readUInt32LE(rh+44));
 if(relocation.type!==4||b.readUInt32LE(rh+40)!==symtab.index||b.readBigUInt64LE(rh+56)!==24n||target?.name!=='.text.testlab_rust_call'||Number(relocation.size)!==24)throw Error('Fixed relocation table mismatch');
 const data=range(relocation),offset=data.readBigUInt64LE(0),info=data.readBigUInt64LE(8),symbol=symbols[Number(info>>32n)],type=Number(info&0xffffffffn),addend=data.readBigInt64LE(16);
 if(type!==4||symbol?.name!=='testlab_rust_branch'||symbol.kind!==2||symbol.binding!==1||offset+4n>BigInt(target.size)||addend!==-4n)throw Error('Direct call relocation mismatch');
 return {artifactSha256:elf.artifactSha256,bytes:elf.bytes,functions,relocation:{section:target.name,offset:Number(offset),type:'R_X86_64_PLT32',symbol:symbol.name,addend:Number(addend)},debugSections:elf.sections.filter(s=>s.name?.startsWith('.debug_')).map(s=>({name:s.name,bytes:Number(s.size)}))};
}
function nativeProjection(sym,rel,line,observed){
 const funcs=[];for(const row of sym.split('\n')){
  const m=/^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+FUNC\s+GLOBAL\s+DEFAULT\s+(\d+)\s+(\S+)\s*$/.exec(row);
  if(m)funcs.push({name:m[4],index:Number(m[3]),value:parseInt(m[1],16),size:Number(m[2])});
 }
 funcs.sort((a,b)=>a.name.localeCompare(b.name));const wanted=observed.functions.map(({name,index,value,size})=>({name,index,value,size}));
 if(JSON.stringify(funcs)!==JSON.stringify(wanted))throw Error('Readelf symbol disagreement');
 const matches=rel.split('\n').filter(x=>/^\s*[0-9a-f]+\s+[0-9a-f]+\s+R_X86_64_PLT32\s+[0-9a-f]+\s+testlab_rust_branch\s+-\s+4\s*$/.test(x));
 if(matches.length!==1||parseInt(matches[0].trim().split(/\s+/)[0],16)!==observed.relocation.offset)throw Error('Readelf relocation disagreement');
 const segments=[];let current=[];
 // Readelf decoded line tables present each section-relative sequence
 // ending in a '-' row. Match the two fixed function line domains.
 for(const row of line.split('\n')){
  const m=/^fixture\.rs\s+(\d+|-)\s+(0x[0-9a-f]+|0)(?:\s+.*)?$/.exec(row);
  if(!m)continue;
  const address=parseInt(m[2],16);
  if(m[1]==='-'){if(!current.length)throw Error('Empty line sequence');segments.push({rows:current,end:address});current=[];}
  else current.push({line:Number(m[1]),offset:address});
 }
 if(current.length||segments.length!==2)throw Error('Line sequence count mismatch');
 const lineDomains=[[3,4,5],[7,8,9]];
 for(const [i,s] of segments.entries()){
  if(s.end!==observed.functions[i].size||s.rows[0].offset!==0||!s.rows.some(r=>r.line===lineDomains[i][0])||lineDomains[i].some(n=>!s.rows.some(r=>r.line===n))||s.rows.some((r,j)=>r.offset>=s.end||j>0&&r.offset<s.rows[j-1].offset||r.line!==0&&!lineDomains[i].includes(r.line)))throw Error('Line range mismatch');
 }
 return {symbols:funcs,directRelocation:observed.relocation,lineSequences:segments};
}
async function compile(tool,cwd,signal){
 const file=join(cwd,'fixture.rs'),out=join(cwd,'fixture.o');await writeFile(file,FIXED_RUST_OBJECT_SOURCE,{mode:0o600,flag:'wx'});
 const r=await runBoundedProcess({binary:tool.rust.components[0].path,args:[...args,'--target',tool.target,'--sysroot',tool.rust.sysroot,'--remap-path-prefix='+cwd+'=/testlab/fixed','-o','fixture.o','fixture.rs'],cwd,signal,timeoutMs:30000,outputLimit:32000});if(!good(r))throw Error('Compile unconfirmed');
 const st=await lstat(out);if(!st.isFile()||st.nlink!==1||st.size>1024*1024)throw Error('Artifact budget');
 const observed=inspectFixedRustObject(await readFile(out));
 const reports=[];for(const command of [['--symbols','--wide'],['--relocs','--wide'],['--debug-dump=decodedline','--wide']]){
  const v=await runBoundedProcess({binary:tool.readelf.path,args:[...command,out],cwd,signal,timeoutMs:10000,outputLimit:131072});if(!good(v))throw Error('Readelf unconfirmed');reports.push(v.output);
 }
 const projection=nativeProjection(...reports,observed);
 if((await pin(out)).sha256!==observed.artifactSha256||hash(await readFile(file))!==tool.sourceSha256)throw Error('Artifact changed');
 return {observed,projection,projectionSha256:hash(JSON.stringify(projection))};
}
export async function observeFixedRustObject(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedRustObjectToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-rust-object-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await compile(tool,a,signal),second=await compile(tool,b,signal);
  if(JSON.stringify(first)!==JSON.stringify(second)||(await registerFixedRustObjectToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_RUST_OBJECT_PROVENANCE_MATCHED',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,...first,reproducedArtifactSha256:second.observed.artifactSha256,...flags};
 }catch{return blocked('OBJECT_PROVENANCE_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedRustObjectSampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Rust object toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='fixture.rs'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(FIXED_RUST_OBJECT_SOURCE)))throw Error('Exact fixed Rust object fixture required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,artifactSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,artifactSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-rust-object-provenance',language:'rust',mode:'fixed-elf-object-provenance',toolchain:'rust-object:'+expectedToolchainSha256,passingStatuses:Object.freeze(['RUST_OBJECT_PROVENANCE_MATCHED']),bind,
  canonicalize(report,bound){if(!report||!['RUST_OBJECT_PROVENANCE_MATCHED','BLOCKED'].includes(report.status))return null;const d=[report.artifactSha256,report.projectionSha256];if(report.status==='BLOCKED'?d.some(x=>x!==null):d.some(x=>typeof x!=='string'||!sha.test(x)))return null;const r=evidence(bound,report.status,...d);return JSON.stringify(r)===JSON.stringify(report)?r:null;},
  async observe(bound){const r=await observeFixedRustObject({revisionSha256:bound.revisionSha256,expectedToolchainSha256},{rustcPath:binary});if(r.status!=='FIXED_RUST_OBJECT_PROVENANCE_MATCHED')return evidence(bound,'BLOCKED',null,null);if(r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.observed.artifactSha256!==r.reproducedArtifactSha256)throw Error('Unbound Rust object observation');return evidence(bound,'RUST_OBJECT_PROVENANCE_MATCHED',r.observed.artifactSha256,r.projectionSha256);}
 };
}
