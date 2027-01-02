import {createHash} from 'node:crypto';
import {lstat,mkdtemp,mkdir,rm,writeFile,readFile,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerObjectiveCClosedToolchain} from './objective-c-closed-ast.js';
import {inspectElfArtifact} from './elf-artifact.js';
import {registerFixedPythonBytecodeToolchain,inspectFixedPythonPycHeader} from './fixed-python-bytecode.js';
import {fixedManagedLanguages,registerFixedManagedArtifact,runFixedManagedArtifact} from './fixed-managed-runtime-artifact.js';
import {fixedNodeLanguages,registerFixedNodeArtifact,runFixedNodeArtifact,emitFixedNodeArtifact} from './fixed-node-runtime-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
export const nativeDeadlineLanguages=Object.freeze(['c','cpp','python','go','java',...fixedNodeLanguages,...fixedManagedLanguages]);
const variants=['baseline','delayed'],delay=id=>id==='baseline'?2:3;
const flags={executedCustomerSource:false,physicalHardwareQualified:false,hardRealtimeQualified:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
function core(language,id){return `${language==='cpp'?'extern "C" ':''}unsigned int testlab_step(unsigned int incoming,unsigned int *remaining){
 unsigned int flags=0;
 if(*remaining>0){--*remaining;if(*remaining==0)flags|=2;}
 if(incoming&&*remaining==0){*remaining=${delay(id)};flags|=1;}
 return flags;
}
`;}
function harness(language){return `#include <stdio.h>
${language==='cpp'?'extern "C" ':''}unsigned int testlab_step(unsigned int incoming,unsigned int *remaining);
int main(void){
 unsigned int remaining=0;
 for(unsigned int tick=1;tick<=10;tick++){
  unsigned int flags=testlab_step(tick==2||tick==6,&remaining);
  if(printf("%u|%u|%u|%u\\n",tick,flags&1,(flags>>1)&1,remaining)<0)return 1;
 }
 return 0;
}
`;}
const nativeArgs=language=>['-std='+(language==='c'?'c11':'c++17'),'-O2','-g0','-Wall','-Wextra','-Werror','-fno-ident','-Wl,--build-id=none','-o','fixture','core.'+language,'harness.'+language];
const armArgs=language=>['-x',language==='c'?'c':'c++','-std='+(language==='c'?'c11':'c++17'),'-target','aarch64-none-elf','-ffreestanding','-nostdinc',...(language==='cpp'?['-nostdinc++','-fno-exceptions','-fno-rtti']:[]),'-O2','-fno-ident','-c','-o','target.o','core.'+language];
const pythonSource=id=>`def step(incoming, remaining):
    flags=0
    if remaining>0:
        remaining-=1
        if remaining==0: flags|=2
    if incoming and remaining==0:
        remaining=${delay(id)}
        flags|=1
    return flags,remaining

remaining=0
for tick in range(1,11):
    flags,remaining=step(tick in (2,6),remaining)
    print(f"{tick}|{flags&1}|{(flags>>1)&1}|{remaining}")
`;
const goModule='module testlab.local/native-deadline\n\ngo 1.27.5\n';
const goSource=id=>`package main
import "fmt"
func step(incoming bool,remaining uint32)(uint32,uint32){
 var flags uint32
 if remaining>0{remaining--;if remaining==0{flags|=2}}
 if incoming&&remaining==0{remaining=${delay(id)};flags|=1}
 return flags,remaining
}
func main(){var remaining uint32
 for tick:=1;tick<=10;tick++{var flags uint32;flags,remaining=step(tick==2||tick==6,remaining);fmt.Printf("%d|%d|%d|%d\\n",tick,flags&1,(flags>>1)&1,remaining)}
}
`;
const javaSource=id=>`public final class Fixture {
 static int remaining=0;
 static int step(boolean incoming){
  int flags=0;if(remaining>0){remaining--;if(remaining==0)flags|=2;}
  if(incoming&&remaining==0){remaining=${delay(id)};flags|=1;}return flags;
 }
 public static void main(String[] args){
  for(int tick=1;tick<=10;tick++){int flags=step(tick==2||tick==6);System.out.printf("%d|%d|%d|%d%n",tick,flags&1,(flags>>1)&1,remaining);}
 }
}
`;
function nodeSource(language,id){
 const typed=language==='typescript',t=type=>typed?': '+type:'';
 return (typed?'declare const console: { log(message: string): void };\n':'')+`let remaining=0;
 function step(incoming${t('boolean')})${t('number')}{
  let flags=0;if(remaining>0){remaining--;if(remaining===0)flags|=2;}
  if(incoming&&remaining===0){remaining=${delay(id)};flags|=1;}return flags;
 }
 for(let tick=1;tick<=10;tick++){
  const flags=step(tick===2||tick===6);
  console.log(tick+'|'+(flags&1)+'|'+((flags>>1)&1)+'|'+remaining);
 }
 `;
}
function managedSource(language,id){
 if(language==='dart')return `int remaining=0;
 int step(bool incoming){int flags=0;if(remaining>0){remaining--;if(remaining==0)flags|=2;}
 if(incoming&&remaining==0){remaining=${delay(id)};flags|=1;}return flags;}
 void main(){for(int tick=1;tick<=10;tick++){final flags=step(tick==2||tick==6);
 print('$tick|${'$'}{flags&1}|${'$'}{(flags>>1)&1}|$remaining');}}
 `;
 return `using System;
 public static class Fixture {
 static int remaining=0;
 static int Step(bool incoming){int flags=0;if(remaining>0){remaining--;if(remaining==0)flags|=2;}
 if(incoming&&remaining==0){remaining=${delay(id)};flags|=1;}return flags;}
 public static void Main(){for(int tick=1;tick<=10;tick++){int flags=Step(tick==2||tick==6);
 Console.WriteLine($"{tick}|{flags&1}|{(flags>>1)&1}|{remaining}");}}
 }
 `;
}
const hostOnly=language=>['python','go','java',...fixedNodeLanguages,...fixedManagedLanguages].includes(language);
const fixtureSource=(language,id)=>language==='python'?pythonSource(id):language==='go'?goSource(id):language==='java'?javaSource(id):fixedManagedLanguages.includes(language)?managedSource(language,id):nodeSource(language,id);
const sourceSha=language=>hash(JSON.stringify(hostOnly(language)?variants.map(v=>fixtureSource(language,v)):[harness(language),...variants.map(v=>core(language,v))]));
const configuration=language=>hash(JSON.stringify(hostOnly(language)?[language==='python'?'CPYTHON_3128_CHECKED_HASH_PYC_OPT0':language==='go'?['GO_BUILD_TRIMPATH',hash(goModule)]:language==='java'?'JAVAC_NO_DEBUG':language==='dart'?'DART_AOT_ELF':language==='csharp'?'ROSLYN_DETERMINISTIC_MANAGED_PE':['NODE_CHECK_AND_EXECUTE_FIXED_COMMONJS',language==='typescript'?'STRICT_CLOSED_TYPECHECK':'DIRECT_JS'],[2,6],10,2,'VIRTUAL_TICKS_NOT_REAL_TIME']: [nativeArgs(language),armArgs(language),[2,6],10,2,'VIRTUAL_TICKS_HOST_NOT_REAL_TIME_ARM_OBJECT_NOT_EXECUTED']));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function digestFile(path,limit=2*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved,{bigint:true});
 if(!before.isFile()||before.size<1n||before.size>BigInt(limit))throw Error('Artifact budget');
 const content=await readFile(resolved),after=await lstat(resolved,{bigint:true});
 if(BigInt(content.length)!==before.size||['dev','ino','size','ctimeNs','mtimeNs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:hash(content)};
}
export async function registerNativeDeadlineToolchain({language,signal}={}){
 if(!nativeDeadlineLanguages.includes(language))throw Error('Unregistered native deadline fixture');
 if(language==='python'){
  const python=await registerFixedPythonBytecodeToolchain({signal}),body={language,python,sourceSha256:sourceSha(language),configurationSha256:configuration(language)};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(fixedManagedLanguages.includes(language)){
  const host=await registerFixedManagedArtifact(language,signal),body={language,host,sourceSha256:sourceSha(language),configurationSha256:configuration(language)};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(fixedNodeLanguages.includes(language)){
  const host=await registerFixedNodeArtifact(language,signal),body={language,host,sourceSha256:sourceSha(language),configurationSha256:configuration(language)};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 if(['go','java'].includes(language)){
  const host=await registerFixedDependencyToolchain({language,signal}),body={language,host,sourceSha256:sourceSha(language),configurationSha256:configuration(language)};
  return {...body,toolchainSha256:hash(JSON.stringify(body))};
 }
 const native=await registerNativeInterfaceToolchain({signal}),cross=await registerObjectiveCClosedToolchain({signal}),readelf=await digestFile('/usr/bin/readelf',16*1024*1024),body={language,native,cross,readelf,sourceSha256:sourceSha(language),configurationSha256:configuration(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function oracle(id){
 return Array.from({length:10},(_,i)=>{const tick=i+1,arrival=[2,6].find(a=>tick>=a&&tick<=a+delay(id));return {tick,accepted:[2,6].includes(tick)?1:0,done:[2+delay(id),6+delay(id)].includes(tick)?1:0,remaining:arrival===undefined?0:Math.max(0,arrival+delay(id)-tick)};});
}
function parse(output){
 const rows=output.trim().split('\n').map(l=>{const m=/^(\d+)\|([01])\|([01])\|([0-3])$/.exec(l);if(!m)throw Error('Invalid tick row');return {tick:Number(m[1]),accepted:Number(m[2]),done:Number(m[3]),remaining:Number(m[4])};});
 if(rows.length!==10||rows.some((r,i)=>r.tick!==i+1))throw Error('Incomplete trace');return rows;
}
function summarize(rows){
 const accepted=[],latencies=[];
 for(const r of rows){if(r.done){if(!accepted.length)throw Error('Unexpected completion');latencies.push(r.tick-accepted.shift());}if(r.accepted)accepted.push(r.tick);}
 if(accepted.length||latencies.length!==2)throw Error('Missing completion');return {latencies,missedDeadlines:latencies.filter(n=>n>2).length};
}
async function runOne(tool,id,cwd,signal){
 const l=tool.language;
 if(fixedManagedLanguages.includes(l)){
  const source=managedSource(l,id),runtime=await runFixedManagedArtifact({language:l,source,tool:tool.host,cwd,signal,outputLimit:4096}),rows=parse(runtime.output);
  if(JSON.stringify(rows)!==JSON.stringify(oracle(id)))throw Error('Tick oracle mismatch');
  return {id,hostArtifactSha256:runtime.artifactSha256,armArtifactSha256:null,armTarget:null,armObjectExecuted:false,rows,...summarize(rows)};
 }
 if(fixedNodeLanguages.includes(l)){
  const source=nodeSource(l,id),runtime=await runFixedNodeArtifact({language:l,source,tool:tool.host,cwd,signal,outputLimit:4096}),rows=parse(runtime.output);
  if(JSON.stringify(rows)!==JSON.stringify(oracle(id)))throw Error('Tick oracle mismatch');
  return {id,hostArtifactSha256:runtime.artifactSha256,armArtifactSha256:null,armTarget:null,armObjectExecuted:false,rows,...summarize(rows)};
 }
 if(l==='python'){
  const file=join(cwd,'fixture.py'),out=join(cwd,'fixture.pyc'),fixture=pythonSource(id),binary=tool.python.base.python.path;
  await writeFile(file,fixture,{mode:0o600,flag:'wx'});
  const compile='import py_compile,sys; py_compile.compile(sys.argv[1],cfile=sys.argv[2],dfile="fixture.py",doraise=True,optimize=0,invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)';
  const b=await runBoundedProcess({binary,args:['-I','-S','-B','-c',compile,file,out],cwd,signal,timeoutMs:10000,outputLimit:4096});
  if(!good(b))throw Error('Native bytecode compile failed');
  const pin=await digestFile(out,32768),sourceHash=await runBoundedProcess({binary,args:['-I','-S','-B','-c','import importlib.util,sys; print(importlib.util.source_hash(open(sys.argv[1],"rb").read()).hex())',file],cwd,signal,timeoutMs:5000,outputLimit:1024});
  if(!good(sourceHash)||inspectFixedPythonPycHeader(await readFile(out),tool.python.magic,sourceHash.output.trim()).artifactSha256!==pin.sha256)throw Error('Bytecode header mismatch');
  const r=await runBoundedProcess({binary,args:['-I','-S','-B',out],cwd,signal,timeoutMs:10000,outputLimit:4096});
  if(!good(r)||hash(await readFile(file))!==hash(fixture)||(await digestFile(out,32768)).sha256!==pin.sha256)throw Error('Bytecode runtime changed');
  const rows=parse(r.output);if(JSON.stringify(rows)!==JSON.stringify(oracle(id)))throw Error('Tick oracle mismatch');
  return {id,hostArtifactSha256:pin.sha256,armArtifactSha256:null,armTarget:null,armObjectExecuted:false,rows,...summarize(rows)};
 }
 if(['go','java'].includes(l)){
  const file=join(cwd,l==='go'?'fixture.go':'Fixture.java'),out=join(cwd,l==='go'?'fixture':'Fixture.class'),fixture=fixtureSource(l,id);await writeFile(file,fixture,{flag:'wx',mode:0o600});
  let build,command=out,runArgs=[];
  if(l==='go'){
   const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});await writeFile(join(cwd,'go.mod'),goModule,{flag:'wx',mode:0o600});
   build=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,tool.host.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',out,'.'],cwd,signal,timeoutMs:120000,outputLimit:16384});
  }else{
   build=await runBoundedProcess({binary:tool.host.extra[0].path,args:['-g:none','-d',cwd,file],cwd,signal,timeoutMs:30000,outputLimit:16384});command=tool.host.binary.path;runArgs=['-classpath',cwd,'Fixture'];
  }
  if(!good(build))throw Error('Native host compile failed');
  const pin=await digestFile(out,16*1024*1024),r=await runBoundedProcess({binary:command,args:runArgs,cwd,signal,timeoutMs:10000,outputLimit:4096});
  if(!good(r)||hash(await readFile(file))!==hash(fixture)||(await digestFile(out,16*1024*1024)).sha256!==pin.sha256||l==='go'&&hash(await readFile(join(cwd,'go.mod')))!==hash(goModule))throw Error('Host runtime changed');
  const rows=parse(r.output);if(JSON.stringify(rows)!==JSON.stringify(oracle(id)))throw Error('Tick oracle mismatch');
  return {id,hostArtifactSha256:pin.sha256,armArtifactSha256:null,armTarget:null,armObjectExecuted:false,rows,...summarize(rows)};
 }
 const corePath=join(cwd,'core.'+l),harnessPath=join(cwd,'harness.'+l),host=join(cwd,'fixture'),target=join(cwd,'target.o');
 await writeFile(corePath,core(l,id),{mode:0o600,flag:'wx'});await writeFile(harnessPath,harness(l),{mode:0o600,flag:'wx'});
 const compiler=tool.native.compilers.find(c=>c.language===l),build=await runBoundedProcess({binary:compiler.components[0].path,args:nativeArgs(l),cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(build))throw Error('Native compile failed');
 const cross=await runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.cross.library?['LD_LIBRARY_PATH='+tool.cross.library]:[]),tool.cross.compiler.path,...armArgs(l)],cwd,signal,timeoutMs:30000,outputLimit:16384});
 if(!good(cross))throw Error('ARM object compile failed');
 const hostPin=await digestFile(host),targetPin=await digestFile(target),elf=inspectElfArtifact(await readFile(target));
 const text=elf.sections.filter(s=>s.name==='.text');
 if(elf.artifactSha256!==targetPin.sha256||elf.machine!==183||elf.fileType!==1||elf.bits!==64||elf.byteOrder!=='LITTLE_ENDIAN'||elf.programHeaderCount!==0||text.length!==1||Number(text[0].size)<1)throw Error('ARM artifact target mismatch');
 const sym=await runBoundedProcess({binary:tool.readelf.path,args:['--symbols','--wide',target],cwd,signal,timeoutMs:10000,outputLimit:8192});
 const matches=sym.output.split('\n').map(x=>/^\s*\d+:\s+[0-9a-f]+\s+[1-9]\d*\s+FUNC\s+GLOBAL\s+DEFAULT\s+(\d+)\s+testlab_step\s*$/.exec(x)).filter(Boolean);
 if(!good(sym)||matches.length!==1||Number(matches[0][1])!==text[0].index||sym.output.split('\n').some(x=>/^\s*[1-9]\d*:\s+[0-9a-f]+\s+\d+\s+\S+\s+(?:GLOBAL|WEAK)\s+\S+\s+UND\s+\S+/.test(x)))throw Error('ARM symbol closure mismatch');
 const execution=await runBoundedProcess({binary:host,args:[],cwd,signal,timeoutMs:10000,outputLimit:4096});
 if(!good(execution)||hash(await readFile(corePath))!==hash(core(l,id))||hash(await readFile(harnessPath))!==hash(harness(l))||(await digestFile(host)).sha256!==hostPin.sha256||(await digestFile(target)).sha256!==targetPin.sha256)throw Error('Runtime evidence changed');
 const rows=parse(execution.output);if(JSON.stringify(rows)!==JSON.stringify(oracle(id)))throw Error('Tick oracle mismatch');
 return {id,hostArtifactSha256:hostPin.sha256,armArtifactSha256:targetPin.sha256,armTarget:'aarch64-none-elf',armObjectExecuted:false,rows,...summarize(rows)};
}
export async function observeNativeDeadline(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!nativeDeadlineLanguages.includes(input.language)||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeDeadlineToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-native-deadline-'));
 try{
  const records=[];
  for(const id of variants){const cwd=await mkdtemp(join(root,id+'-'));records.push(await runOne(tool,id,cwd,signal));}
  if(records[0].missedDeadlines!==0||records[1].missedDeadlines!==2||records[0].hostArtifactSha256===records[1].hostArtifactSha256||!hostOnly(language)&&records[0].armArtifactSha256===records[1].armArtifactSha256||(await registerNativeDeadlineToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('DEADLINE_CONTROLS_UNCONFIRMED');
  return {status:'FIXED_NATIVE_DEADLINE_MATCHED',language,scope:{fixtureId:'fixed-native-deadline',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},records,...flags};
 }catch{return blocked('DEADLINE_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function validateNativeDeadlineReport(r,language,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_NATIVE_DEADLINE_MATCHED'||!nativeDeadlineLanguages.includes(language)||r.language!==language||r.scope?.fixtureId!=='fixed-native-deadline'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==sourceSha(language)||r.scope.configurationSha256!==configuration(language)||!Array.isArray(r.records)||r.records.length!==2||Object.entries(flags).some(([k,v])=>r[k]!==v))return false;
 return r.records[0].hostArtifactSha256!==r.records[1].hostArtifactSha256&&(hostOnly(language)||r.records[0].armArtifactSha256!==r.records[1].armArtifactSha256)&&r.records.every((record,i)=>Object.keys(record).sort().join(',')==='armArtifactSha256,armObjectExecuted,armTarget,hostArtifactSha256,id,latencies,missedDeadlines,rows'&&record.id===variants[i]&&sha.test(record.hostArtifactSha256??'')&&(!fixedNodeLanguages.includes(language)||record.hostArtifactSha256===hash(emitFixedNodeArtifact(language,nodeSource(language,variants[i]))))&&(hostOnly(language)?record.armArtifactSha256===null&&record.armTarget===null:sha.test(record.armArtifactSha256??'')&&record.armTarget==='aarch64-none-elf')&&record.armObjectExecuted===false&&JSON.stringify(record.rows)===JSON.stringify(oracle(variants[i]))&&JSON.stringify({latencies:record.latencies,missedDeadlines:record.missedDeadlines})===JSON.stringify(summarize(oracle(variants[i]))));
}
