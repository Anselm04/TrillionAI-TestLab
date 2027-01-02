import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp,open,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {inspectElfArtifact} from './elf-artifact.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerRustOwnershipToolchain} from './rust-closed-ownership.js';
import {runBoundedProcess} from './bounded-process.js';

const sha=/^[a-f0-9]{64}$/;
const hash=b=>createHash('sha256').update(b).digest('hex');
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const confirmed=r=>['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(r.status)&&Number.isInteger(r.exitCode)&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const ids=new Set(['compatible','field-order-drift','field-width-drift','missing-export','wrong-runtime-oracle']);
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executed:false,executionAttempted,...flags});
const sectionName='.testlab_layout';
const cSource=`typedef struct { unsigned char tag; unsigned int count; unsigned short delta; } Packet;
#define FIELD_SIZE(member) sizeof(((Packet*)0)->member)
__attribute__((used,section(".testlab_layout"))) const unsigned int c_layout[] = {
 sizeof(Packet), _Alignof(Packet), __builtin_offsetof(Packet,tag), FIELD_SIZE(tag),
 __builtin_offsetof(Packet,count), FIELD_SIZE(count), __builtin_offsetof(Packet,delta), FIELD_SIZE(delta)
};
extern unsigned int testlab_rust_value(Packet);
unsigned int testlab_c_value(Packet p) { return p.count + p.delta; }
int testlab_call(void) {
 Packet p = { 3, 11, 7 };
 return (int)testlab_rust_value(p);
}
`;
const start='.text\n.globl _start\n_start:\n call testlab_call\n mov %eax,%edi\n mov $60,%eax\n syscall\n.section .note.GNU-stack,"",@progbits\n';
function rustSource(id){
 const fields=id==='field-order-drift'?'delta:u16, count:u32, tag:u8':id==='field-width-drift'?'tag:u16, count:u32, delta:u16':'tag:u8, count:u32, delta:u16';
 const exported=id==='missing-export'?'other_rust_value':'testlab_rust_value';
 return `#![no_std]
use core::mem::{size_of,size_of_val,align_of,offset_of};
#[repr(C)]
#[derive(Clone,Copy)]
pub struct Packet { ${fields} }
const FIELD_PROBE:Packet=Packet{tag:0,count:0,delta:0};
#[used]
#[link_section=".testlab_layout"]
pub static RUST_LAYOUT:[u32;8]=[
 size_of::<Packet>() as u32,align_of::<Packet>() as u32,
 offset_of!(Packet,tag) as u32,size_of_val(&FIELD_PROBE.tag) as u32,
 offset_of!(Packet,count) as u32,size_of_val(&FIELD_PROBE.count) as u32,
 offset_of!(Packet,delta) as u32,size_of_val(&FIELD_PROBE.delta) as u32
];
extern "C" { fn testlab_c_value(p:Packet)->u32; }
#[no_mangle]
pub extern "C" fn ${exported}(p:Packet)->u32 {
 let sum=(p.tag as u32).wrapping_add(p.count).wrapping_add(p.delta as u32);
 sum.wrapping_add(unsafe { testlab_c_value(p) }).wrapping_add(3)
}
`;
}
async function artifact(path,max=1024*1024){
 const handle=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{
  const before=await handle.stat();if(!before.isFile()||before.nlink!==1||before.size<1||before.size>max)throw Error('Artifact budget');
  const bytes=await handle.readFile(),after=await handle.stat();
  if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
  return bytes;
 }finally{await handle.close();}
}
function nativeFormat(elf){return elf.bits===64&&elf.machine===62&&elf.byteOrder==='LITTLE_ENDIAN';}
export function decodeRustCLayoutObject(bytes){
 const elf=inspectElfArtifact(bytes); bytes=Buffer.from(bytes);
 if(!nativeFormat(elf)||elf.fileType!==1)throw Error('Expected fixed architecture relocatable');
 const sections=elf.sections.filter(s=>s.name===sectionName);
 if(sections.length!==1||sections[0].type!==1||!sections[0].occupiesFileBytes||sections[0].size!=='32'||elf.sections.some(s=>s.name==='.rela'+sectionName||s.name==='.rel'+sectionName))throw Error('Unexpected layout section');
 const at=Number(sections[0].fileOffset),v=Array.from({length:8},(_,i)=>bytes.readUInt32LE(at+4*i));
 const [size,alignment]=v;
 const fields=['tag','count','delta'].map((name,i)=>({name,offset:v[2+i*2],size:v[3+i*2]}));
 if(size<1||size>64||![1,2,4,8,16].includes(alignment)||size%alignment||fields.some(f=>![1,2,4,8].includes(f.size)||f.offset+f.size>size))throw Error('Invalid layout descriptor');
 const ordered=[...fields].sort((a,b)=>a.offset-b.offset);
 if(ordered.some((f,i)=>i>0&&f.offset<ordered[i-1].offset+ordered[i-1].size))throw Error('Overlapping fields');
 return {size,alignment,fields};
}
export async function registerRustCAbiToolchain({signal}={}){
 if(process.platform!=='linux'||process.arch!=='x64')throw Error('Fixed Linux x64 profile');
 const [native,rust]=await Promise.all([registerNativeInterfaceToolchain({signal}),registerRustOwnershipToolchain({signal})]);
 if(native.target!=='x86_64-linux-gnu'||rust.host!=='x86_64-unknown-linux-gnu')throw Error('Incompatible compiler targets');
 const identity={schemaVersion:1,native,rust};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}

export async function observeRegisteredRustCAbi(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!ids.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerRustCAbiToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const sources={'caller.c':cSource,'provider.rs':rustSource(fixtureId),'start.s':start};
 const cArgs=['-std=c11','-c','-O2','-g0','-fno-ident','-nostdinc','-fno-stack-protector','-fno-pie','-Wall','-Wextra','-Werror','-o','caller.o','caller.c'];
 const rustArgs=['--crate-type','lib','--crate-name','testlab_abi','--edition=2021','--target',tool.rust.host,'--sysroot',tool.rust.sysroot,'--emit=obj','-C','panic=abort','-C','opt-level=2','-C','relocation-model=static','-o','provider.o','provider.rs'];
 const asArgs=['--64','-o','start.o','start.s'],linkArgs=['-static','-nostdlib','--no-undefined','--build-id=none','-z','noexecstack','-e','_start','-o','interface.elf','start.o','caller.o','provider.o'];
 const expected=fixtureId==='wrong-runtime-oracle'?43:42;
 const scope={revisionSha256,inputsSha256:hash(JSON.stringify(Object.entries(sources).map(([k,v])=>[k,hash(v)]))),toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({fixtureId,cArgs,rustArgs,asArgs,linkArgs,expected}))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-rust-c-abi-'));let executionAttempted=false;
 const run=(binary,args)=>runBoundedProcess({binary,args,cwd,signal,timeoutMs:30000,outputLimit:16000});
 const exact=async()=>!signal?.aborted&&(await registerRustCAbiToolchain({signal})).toolchainSha256===expectedToolchainSha256&&(await Promise.all(Object.entries(sources).map(async([k,v])=>hash(await artifact(join(cwd,k),8192))===hash(v)))).every(Boolean);
 try{
  for(const [name,source] of Object.entries(sources))await writeFile(join(cwd,name),source,{flag:'wx',mode:0o600});
  const c=tool.native.compilers[0],assembler=c.components.find(x=>x.role==='assembler');
  for(const [binary,args] of [[c.components[0].path,cArgs],[tool.rust.components[0].path,rustArgs],[assembler.path,asArgs]])if(!good(await run(binary,args)))return blocked('COMPILATION_UNCONFIRMED');
  const names=['caller.o','provider.o','start.o'],objects=await Promise.all(names.map(n=>artifact(join(cwd,n))));
  if(objects.map(inspectElfArtifact).some(e=>e.fileType!==1||!nativeFormat(e)))return blocked('OBJECT_FORMAT');
  const objectSha256=objects.map(hash),layouts={c:decodeRustCLayoutObject(objects[0]),rust:decodeRustCLayoutObject(objects[1])};
  const matched=JSON.stringify(layouts.c)===JSON.stringify(layouts.rust);
  // Link even a mismatched trusted fixture to show that successful symbol
  // resolution is not layout acceptance; never launch a rejected layout.
  const linking=await run(tool.native.linker.path,linkArgs);
  if(!await exact()||!(await Promise.all(names.map(async(n,i)=>hash(await artifact(join(cwd,n)))===objectSha256[i]))).every(Boolean))return blocked('EVIDENCE_CHANGED');
  const common={fixtureId,scope,layouts,objectSha256,layoutMatch:matched,...flags};
  if(!good(linking)){
   if(fixtureId==='missing-export'&&matched&&confirmed(linking)&&linking.exitCode!==0&&/undefined reference/.test(linking.output)&&/testlab_rust_value/.test(linking.output))return {status:'SYMBOL_LINK_REJECTED',...common,linked:false,executionAttempted:false,executed:false};
   return blocked('LINK_UNCONFIRMED');
  }
  if(fixtureId==='missing-export')return blocked('NEGATIVE_ACCEPTED');
  const linkedPath=join(cwd,'interface.elf'),bytes=await artifact(linkedPath),elf=inspectElfArtifact(bytes);
  if(!nativeFormat(elf)||elf.fileType!==2||elf.entryPoint==='0'||elf.programs.some(p=>p.type===2||p.type===3||(p.type===1&&(p.flags&3)===3)||(p.type===0x6474e551&&(p.flags&1)))||!elf.sections.some(s=>s.name==='.text'&&s.occupiesFileBytes&&s.size!=='0'))return blocked('LINKED_ARTIFACT_POLICY');
  const linkEvidence={...common,linked:true,artifactSha256:hash(bytes)};
  if(!matched)return {status:'LAYOUT_MISMATCH',...linkEvidence,executionAttempted:false,executed:false};
  if(!['compatible','wrong-runtime-oracle'].includes(fixtureId))return blocked('NEGATIVE_ACCEPTED');
  if(signal?.aborted)return blocked('CANCELLED');
  executionAttempted=true;
  const result=await run(linkedPath,[]);
  if(!confirmed(result)||result.output!==''||result.exitCode<0||result.exitCode>125)return blocked('RUNTIME_UNCONFIRMED',true);
  if(hash(await artifact(linkedPath))!==linkEvidence.artifactSha256||!await exact())return blocked('EVIDENCE_CHANGED',true);
  return {status:result.exitCode===expected?'ABI_FIXTURE_MATCHED':'ABI_FIXTURE_MISMATCHED',...linkEvidence,executionAttempted:true,executed:true,expected,observed:result.exitCode,
   limitations:['Fixed trusted x86-64 C repr(C) Rust by-value struct call in both directions only; no customer execution','Layout agreement and a runtime sample do not prove arbitrary ABI compatibility, padding semantics, other architectures or production isolation']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED',executionAttempted);}
 finally{await rm(cwd,{recursive:true,force:true});}
}
