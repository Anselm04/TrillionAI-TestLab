import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {homedir,tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerJavaBindingToolchain} from './java-compiler-bindings.js';
import {inspectElfArtifact} from './elf-artifact.js';

const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const allowed=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal','binary']);
const completed=result=>result.status==='COMMAND_SUCCEEDED'&&result.exitCode===0&&result.terminationConfirmed&&!result.outputTruncated;
const confirmed=result=>['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(result.status)&&Number.isInteger(result.exitCode)&&result.terminationConfirmed&&!result.outputTruncated;
const blocked=(reason,compiled=false,executionAttempted=false)=>({status:'BLOCKED',reason,compiled,executionAttempted,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
const languages=new Set(['c','cpp','assembly','rust','java','shell']);
const fixtureIds=new Set(['add','zero-branch','nonzero-branch','wrong-oracle','invalid-source']);
const startAsm=first=>'.text\n.globl _start\n_start:\n mov $'+first+', %edi\n mov $3, %esi\n call probe\n mov %eax, %edi\n mov $60, %eax\n syscall\n.section .note.GNU-stack,"",@progbits\n';

async function fileHash(path,max=128*1024*1024,privateArtifact=true){
 const before=await lstat(path);if(!before.isFile()||(privateArtifact&&before.nlink!==1)||before.size<1||before.size>max)throw Error('Unregistered artifact');
 const h=createHash('sha256');let count=0;
 for await(const chunk of createReadStream(path)){count+=chunk.length;if(count>max)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(path);
 if(count!==before.size||['dev','ino','size','mode','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return h.digest('hex');
}
async function version(binary,args,signal){
 const result=await runBoundedProcess({binary,args,timeoutMs:10000,outputLimit:4000,signal});
 if(!completed(result))throw Error('Version unavailable');return result.output.trim().slice(0,500);
}

// Only operator-installed tools and fixtures hard-coded here are eligible.
// Host execution is deliberate for these tiny trusted programs; it is not
// a secure sandbox and never accepts submitted source, build scripts or argv.
export async function registerCompiledRuntime({language,binary,signal}={}){
 if(!languages.has(language)||process.platform!=='linux')throw Error('Unregistered execution profile');
 if(['c','cpp','assembly'].includes(language)){
  if(binary!==undefined||process.arch!=='x64')throw Error('Fixed Linux x64 GNU execution profile required');
  const native=await registerNativeInterfaceToolchain({signal});
  if(!/^x86_64-/.test(native.target))throw Error('Unregistered GNU target');
  const enrollment={schemaVersion:1,language,target:native.target,native};
  return {...enrollment,toolchainSha256:digest(JSON.stringify(enrollment))};
 }
 if(language==='java'){
  const java=await registerJavaBindingToolchain({binary,signal});
  const enrollment={schemaVersion:1,language,java};
  return {...enrollment,toolchainSha256:digest(JSON.stringify(enrollment))};
 }
 const candidate=language==='shell'?'/bin/sh':binary??'/usr/bin/rustc';
 if(typeof candidate!=='string'||!candidate.startsWith('/')||candidate.includes('\0')||candidate.split('/').includes('..')||(language==='shell'&&binary!==undefined))throw Error('Unregistered executable');
 const executable=await realpath(candidate);
 if(language==='shell'){
  if(!['/usr/bin/dash','/usr/bin/bash'].includes(executable))throw Error('Unregistered POSIX shell');
 }else if(!(executable.startsWith('/usr/bin/')||executable.startsWith('/root/.rustup/toolchains/')||executable.startsWith(join(homedir(),'.rustup','toolchains')+'/'))||!executable.endsWith('/rustc'))throw Error('Unregistered Rust compiler');
 const components=[{path:executable,sha256:await fileHash(executable,512*1024*1024,false)}];
 if(language==='rust'){
  const sysroot=await version(executable,['--print','sysroot'],signal);
  // Explicitly pin the compiler runtime driver where distributed as a shared object.
  const {readdir}=await import('node:fs/promises');
  const lib=join(sysroot,'lib');
  for(const name of (await readdir(lib)).filter(n=>/^librustc_driver-[a-f0-9]+\.so$/.test(n)).sort()){
   const path=await realpath(join(lib,name));if(!path.startsWith(sysroot+'/'))throw Error('Compiler driver outside sysroot');
   components.push({path,sha256:await fileHash(path,512*1024*1024,false)});
  }
 }
 const enrollment={schemaVersion:1,language,components,...(language==='rust'?{version:await version(executable,['--version'],signal)}:{version:'POSIX_SH_FIXED_BINARY'})};
 return {...enrollment,toolchainSha256:digest(JSON.stringify(enrollment))};
}
function sourceFixture(language,id){
 const zero=id==='zero-branch',branch=zero||id==='nonzero-branch',arg=zero?0:7,invalid=id==='invalid-source',expected=id==='wrong-oracle'?11:branch?(zero?1:0):10;
 const expr=branch?'a == 0 ? 1 : 0':'a + b';
 if(language==='c'||language==='cpp'){
  const prefix=language==='cpp'?'extern "C" ':'';
  return {expected,files:{[language==='c'?'fixture.c':'fixture.cpp']:prefix+'int probe(int a, int b) { return '+(invalid?'a +':expr)+'; }\n','start.s':startAsm(arg)}};
 }
 if(language==='assembly')return {expected,files:{'fixture.s':invalid?'.text\ninvalid_instruction\n':
  '.text\n.globl _start\n_start:\n mov $'+arg+',%edi\n '+(branch?'cmp $0,%edi\n sete %dil\n movzbl %dil,%edi':'add $3,%edi')+'\n mov $60,%eax\n syscall\n.section .note.GNU-stack,"",@progbits\n'}};
 if(language==='rust')return {expected,files:{'fixture.rs':'fn probe(a:i32,b:i32)->i32 { '+(invalid?'a +':branch?'if a == 0 { 1 } else { 0 }':'a + b')+' }\nfn main() { std::process::exit(probe('+arg+',3)); }\n'}};
 if(language==='java')return {expected,files:{'Fixture.java':'class Fixture { static int probe(int a,int b){return '+(invalid?'a +':expr)+';} public static void main(String[] args){System.exit(probe('+arg+',3));} }\n'}};
 return {expected,files:{'fixture.sh':invalid?'if then\n':branch?'a='+arg+'\nif [ "$a" -eq 0 ]; then exit 1; else exit 0; fi\n':'a=7\nb=3\nexit "$((a+b))"\n'}};
}
function invocation(enrolled,language){
 if(['c','cpp','assembly'].includes(language)){
  const native=enrolled.native,as=native.compilers[0].components.find(c=>c.role==='assembler').path,ld=native.linker.path;
  const common=['-c','-g0','-fno-ident','-nostdinc','-fno-stack-protector','-fno-pie','-fno-builtin','-o','fixture.o'];
  const compile=language==='assembly'?[{binary:as,args:['--64','-o','fixture.o','fixture.s']}]:[
   {binary:native.compilers.find(c=>c.language===language).components[0].path,args:[language==='c'?'-std=c11':'-std=c++17',...common,...(language==='cpp'?['-nostdinc++','-fno-exceptions','-fno-rtti','fixture.cpp']:['fixture.c'])]},
   {binary:as,args:['--64','-o','start.o','start.s']}
  ];
  compile.push({binary:ld,args:['-static','-nostdlib','--no-undefined','--build-id=none','-z','noexecstack','-e','_start','-o','fixture.elf',...(language==='assembly'?['fixture.o']:['start.o','fixture.o'])]});
  return {compile,artifact:'fixture.elf',run:{args:[]}};
 }
 if(language==='rust')return {compile:[{binary:enrolled.components[0].path,args:['--edition','2021','--crate-name','testlab_fixture','-C','opt-level=0','-o','fixture.elf','fixture.rs']}],artifact:'fixture.elf',run:{args:[]}};
 if(language==='java')return {compile:[],run:{binary:enrolled.java.components[0].path,args:['-Xmx128m','-XX:ActiveProcessorCount=2','Fixture.java']}};
 return {compile:[],run:{binary:enrolled.components[0].path,args:['fixture.sh']}};
}

export async function observeRegisteredCompiledRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!allowed.has(k))||!languages.has(input.language)||!fixtureIds.has(input.fixtureId)||
    typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal,binary}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerCompiledRuntime({language,binary,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const fixture=sourceFixture(language,fixtureId),plan=invocation(tool,language);
 const sourceDigests=Object.entries(fixture.files).map(([name,text])=>[name,digest(text)]);
 const scope={revisionSha256,inputsSha256:digest(JSON.stringify(sourceDigests)),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify({plan,oracle:fixture.expected}))};
 const directory=await mkdtemp(join(tmpdir(),'testlab-compiled-runtime-'));let compiled=false,executed=false;
 try{
  for(const [name,text] of Object.entries(fixture.files))await writeFile(join(directory,name),text,{flag:'wx',mode:0o600});
  for(const step of plan.compile){
   if(signal?.aborted)return blocked('CANCELLED',compiled);
   const result=await runBoundedProcess({...step,cwd:directory,timeoutMs:20000,outputLimit:16000,signal});
   if(!completed(result)){
    if(fixtureId==='invalid-source'&&confirmed(result)&&result.exitCode!==0)return {status:'COMPILER_REJECTED',scope,compiled:false,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
    return blocked('COMPILATION_UNCONFIRMED',false);
   }
  }
  compiled=plan.compile.length>0;
  let artifactSha256=null,artifactPath;
  if(plan.artifact){
   artifactPath=join(directory,plan.artifact);artifactSha256=await fileHash(artifactPath,64*1024*1024);
   const elf=inspectElfArtifact(await readFile(artifactPath));
   if(elf.artifactSha256!==artifactSha256||![2,3].includes(elf.fileType)||
      (language!=='rust'&&(elf.fileType!==2||elf.machine!==62||elf.programs.some(p=>p.type===2||p.type===3||p.type===1&&(p.flags&3)===3))))return blocked('ARTIFACT_POLICY_MISMATCH',compiled);
  }
  if((await registerCompiledRuntime({language,binary,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_CHANGED',compiled);
  for(const [name,hash] of sourceDigests)if(await fileHash(join(directory,name),65536)!==hash)return blocked('SOURCE_CHANGED',compiled);
  if(signal?.aborted)return blocked('CANCELLED',compiled);
  executed=true;
  const result=await runBoundedProcess({...plan.run,binary:artifactPath??plan.run.binary,cwd:directory,timeoutMs:10000,outputLimit:4096,signal});
  if(!confirmed(result))return blocked(signal?.aborted?'CANCELLED':'RUNTIME_UNCONFIRMED',compiled,true);
  if(artifactPath&&await fileHash(artifactPath,64*1024*1024)!==artifactSha256)return blocked('ARTIFACT_CHANGED',compiled,true);
  for(const [name,hash] of sourceDigests)if(await fileHash(join(directory,name),65536)!==hash)return blocked('SOURCE_CHANGED',compiled,true);
  if(fixtureId==='invalid-source'){
   if(plan.compile.length===0&&result.exitCode!==0&&result.output.trim())return {status:'SOURCE_REJECTED',scope,compiled:false,executed:false,interpreterInvoked:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
   return blocked('INVALID_SOURCE_ACCEPTED_OR_UNCONFIRMED',compiled,true);
  }
  if(result.output!==''||result.exitCode<0||result.exitCode>125)return blocked('RUNTIME_OUTPUT_UNCONFIRMED',compiled,true);
  return {status:result.exitCode===fixture.expected?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,artifactSha256,observed:result.exitCode,expected:fixture.expected,compiled,executed:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',limitations:['Fixed trusted scalar exit-status fixture only','No secure customer sandbox, arbitrary source or full dependency/host custody claim']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED',compiled,executed);}
 finally{await rm(directory,{recursive:true,force:true});}
}
