import {createHash} from 'node:crypto';
import {mkdtemp,lstat,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeCompilerLoadedClosure} from './native-compiler-loaded-closure.js';
import {registerNativeObjectToolchain} from './native-object-replay.js';
import {inspectElfArtifact} from './elf-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const profiles={c:{name:'fixture.c',standard:'c11'},cpp:{name:'fixture.cpp',standard:'c++17'}};
const source=language=>`struct Packet { unsigned char tag; void *payload; long count; unsigned short code; };
${language==='c'?'_Static_assert':'static_assert'}(sizeof(unsigned int)==4,"layout record requires exactly four-byte unsigned ints");
__attribute__((used, section(".testlab_layout"), aligned(4)))
const unsigned int layout[] = {sizeof(void *),sizeof(long),sizeof(long double),sizeof(struct Packet),__alignof__(struct Packet),
 __builtin_offsetof(struct Packet,tag),__builtin_offsetof(struct Packet,payload),__builtin_offsetof(struct Packet,count),__builtin_offsetof(struct Packet,code)};
`;
const expected=[{bits:32,machine:3,layout:{pointerBytes:4,longBytes:4,longDoubleBytes:12,packetBytes:16,packetAlignment:4,offsets:[0,4,8,12]}},
 {bits:64,machine:62,layout:{pointerBytes:8,longBytes:8,longDoubleBytes:16,packetBytes:32,packetAlignment:8,offsets:[0,8,16,24]}}];
const args=(language,bits)=>['-m'+bits,'-std='+profiles[language].standard,'-ffreestanding','-nostdinc','-fno-ident','-fno-pic','-fno-pie','-g0','-Wall','-Wextra','-Werror','-c',profiles[language].name,'-o','fixture.o'];
const configDigest=language=>hash(JSON.stringify(expected.map(v=>args(language,v.bits))));
function readLayout(bytes,bits){
 if(bytes.length>1024*1024)throw Error('Object budget');
 const object=inspectElfArtifact(bytes);
 if(object.bits!==bits||object.machine!==(bits===32?3:62)||object.byteOrder!=='LITTLE_ENDIAN'||object.fileType!==1||object.entryPoint!=='0')throw Error('Unexpected target object');
 const sections=object.sections.filter(s=>s.name==='.testlab_layout');
 if(sections.length!==1||sections[0].type!==1||sections[0].size!=='36'||!sections[0].occupiesFileBytes)throw Error('Invalid layout record');
 const offset=Number(sections[0].fileOffset),v=Array.from({length:9},(_,i)=>bytes.readUInt32LE(offset+4*i));
 return {bits,machine:object.machine,artifactSha256:object.artifactSha256,layoutSectionSha256:hash(bytes.subarray(offset,offset+36)),
  layout:{pointerBytes:v[0],longBytes:v[1],longDoubleBytes:v[2],packetBytes:v[3],packetAlignment:v[4],offsets:v.slice(5)}};
}
export async function registerNativeTargetLayoutToolchain({language,signal}={}){
 if(!Object.hasOwn(profiles,language)||process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Target layout unavailable');
 const native=await registerNativeObjectToolchain(language,{signal});if(native.target!=='x86_64-linux-gnu')throw Error('Expected SysV x86 GNU target');
 const loadedClosure=await registerNativeCompilerLoadedClosure({language,signal});if(loadedClosure.toolchainSha256!==native.toolchainSha256)throw Error('Compiler and loader enrollment mismatch');
 const body={language,native,loadedClosure,sourceSha256:hash(source(language)),configurationSha256:configDigest(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeFixedNativeTargetLayout(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(profiles,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_TARGET_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeTargetLayoutToolchain({language,signal});}catch{return blocked('TARGET_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TARGET_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-target-layout-'));
 try{
  const inputPath=join(cwd,profiles[language].name),out=join(cwd,'fixture.o');await writeFile(inputPath,source(language),{mode:0o600,flag:'wx'});const targets=[];
  for(const spec of expected){
   const r=await runBoundedProcess({binary:tool.native.components[0].path,args:args(language,spec.bits),cwd,signal,timeoutMs:30000,outputLimit:8192});
   if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated)return blocked('TARGET_COMPILATION_UNCONFIRMED');
   const before=await lstat(out);if(!before.isFile()||before.size<1||before.size>1024*1024)return blocked('TARGET_ARTIFACT_BUDGET');
   const bytes=await readFile(out),after=await lstat(out);if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))return blocked('TARGET_ARTIFACT_CHANGED');
   targets.push(readLayout(bytes,spec.bits));await rm(out);
  }
  if(signal?.aborted||hash(await readFile(inputPath))!==tool.sourceSha256||(await registerNativeTargetLayoutToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TARGET_EVIDENCE_CHANGED');
  const matched=targets.every((t,i)=>t.bits===expected[i].bits&&t.machine===expected[i].machine&&JSON.stringify(t.layout)===JSON.stringify(expected[i].layout));
  return {status:matched?'FIXED_NATIVE_TARGET_LAYOUT_MATCHED':'FIXED_NATIVE_TARGET_LAYOUT_MISMATCH',language,scope:{revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},targets,...flags};
 }catch{return blocked('TARGET_LAYOUT_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateFixedNativeTargetLayout(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(profiles,language)||r.language!==language||r.status!=='FIXED_NATIVE_TARGET_LAYOUT_MATCHED'||r.executed!==false||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.revisionSha256!==revisionSha256||r.scope?.toolchainSha256!==toolchainSha256||r.scope?.sourceSha256!==hash(source(language))||r.scope?.configurationSha256!==configDigest(language)||!Array.isArray(r.targets)||r.targets.length!==2)return false;
 return r.targets.every((v,i)=>v&&v.bits===expected[i].bits&&v.machine===expected[i].machine&&typeof v.artifactSha256==='string'&&sha.test(v.artifactSha256)&&typeof v.layoutSectionSha256==='string'&&sha.test(v.layoutSectionSha256)&&JSON.stringify(v.layout)===JSON.stringify(expected[i].layout));
}
