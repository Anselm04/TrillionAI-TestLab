import {createHash} from 'node:crypto';
import {lstat,mkdtemp,mkdir,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {fixedManagedLanguages,registerFixedManagedArtifact,runFixedManagedArtifact} from './fixed-managed-runtime-artifact.js';
import {fixedNodeLanguages,registerFixedNodeArtifact,runFixedNodeArtifact,emitFixedNodeArtifact} from './fixed-node-runtime-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
export const nativeRuntimeProtocolLanguages=Object.freeze(['c','cpp','go','java',...fixedNodeLanguages,...fixedManagedLanguages]);
const flags={executedTrustedFixture:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags,executedTrustedFixture:false});
const cSource=`#define _POSIX_C_SOURCE 200809L
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int fd=-1;
static const char *scenario;
static void event(const char *operation,const char *result){
 if(printf("%s|%s|%s\\n",scenario,operation,result)<0)exit(3);
}
static void acquire(void){
 if(fd>=0){event("open","REFUSED");return;}
 fd=open("fixture.bin",O_RDONLY|O_NOFOLLOW);
 if(fd<0)exit(4);
 struct stat s;if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_size!=1)exit(5);
 event("open","OPENED");
}
static void consume(void){
 if(fd<0){event("read","REFUSED");return;}
 unsigned char byte=0;
 if(lseek(fd,0,SEEK_SET)!=0||read(fd,&byte,1)!=1||byte!=7)exit(6);
 event("read","CONSUMED");
}
static void release(const char *operation,int record){
 if(fd<0){if(record)event(operation,"REFUSED");return;}
 int old=fd;if(close(old))exit(7);
 fd=-1;errno=0;if(fcntl(old,F_GETFD)!=-1||errno!=EBADF)exit(8);
 if(record)event(operation,"RELEASED");
}
static void end(void){if(fd>=0)exit(9);event("end","CLOSED");}
int main(void){
 scenario="healthy";acquire();consume();release("close",1);end();
 scenario="read_before";consume();acquire();release("close",1);end();
 scenario="double_open";acquire();acquire();consume();release("close",1);end();
 scenario="double_close";acquire();release("close",1);release("close",1);end();
 scenario="read_after";acquire();release("close",1);consume();end();
 scenario="cancel";acquire();release("cancel",1);consume();end();
 scenario="missing_close_evidence";acquire();consume();release("close",0);end();
 return 0;
}
`;
const goSource=`package main
import ("fmt";"os")
var file *os.File
var scenario string
func event(op,result string){fmt.Printf("%s|%s|%s\\n",scenario,op,result)}
func acquire(){if file!=nil{event("open","REFUSED");return};f,e:=os.Open("fixture.bin");if e!=nil{panic(e)};s,e:=f.Stat();if e!=nil||!s.Mode().IsRegular()||s.Size()!=1{panic("bad fixture")};file=f;event("open","OPENED")}
func consume(){if file==nil{event("read","REFUSED");return};b:=make([]byte,1);n,e:=file.ReadAt(b,0);if n!=1||e!=nil||b[0]!=7{panic("bad fixture")};event("read","CONSUMED")}
func release(op string,record bool){if file==nil{if record{event(op,"REFUSED")};return};old:=file;if e:=old.Close();e!=nil{panic(e)};file=nil;if _,e:=old.Stat();e==nil{panic("handle not released")};if record{event(op,"RELEASED")}}
func end(){if file!=nil{panic("handle not released")};event("end","CLOSED")}
func main(){
 scenario="healthy";acquire();consume();release("close",true);end();
 scenario="read_before";consume();acquire();release("close",true);end();
 scenario="double_open";acquire();acquire();consume();release("close",true);end();
 scenario="double_close";acquire();release("close",true);release("close",true);end();
 scenario="read_after";acquire();release("close",true);consume();end();
 scenario="cancel";acquire();release("cancel",true);consume();end();
 scenario="missing_close_evidence";acquire();consume();release("close",false);end();
}
`;
const javaSource=`import java.nio.*;
import java.nio.channels.*;
import java.nio.file.*;
public final class Fixture {
 static FileChannel file=null;
 static String scenario;
 static void event(String op,String result){System.out.println(scenario+"|"+op+"|"+result);}
 static void acquire() throws Exception {if(file!=null){event("open","REFUSED");return;}file=FileChannel.open(Path.of("fixture.bin"),StandardOpenOption.READ);if(file.size()!=1)throw new IllegalStateException();event("open","OPENED");}
 static void consume() throws Exception {if(file==null){event("read","REFUSED");return;}var b=ByteBuffer.allocate(1);if(file.read(b,0)!=1||b.get(0)!=7)throw new IllegalStateException();event("read","CONSUMED");}
 static void release(String op,boolean record) throws Exception {if(file==null){if(record)event(op,"REFUSED");return;}var old=file;old.close();file=null;if(old.isOpen())throw new IllegalStateException();if(record)event(op,"RELEASED");}
 static void end(){if(file!=null)throw new IllegalStateException();event("end","CLOSED");}
 public static void main(String[] args) throws Exception {
 scenario="healthy";acquire();consume();release("close",true);end();
 scenario="read_before";consume();acquire();release("close",true);end();
 scenario="double_open";acquire();acquire();consume();release("close",true);end();
 scenario="double_close";acquire();release("close",true);release("close",true);end();
 scenario="read_after";acquire();release("close",true);consume();end();
 scenario="cancel";acquire();release("cancel",true);consume();end();
 scenario="missing_close_evidence";acquire();consume();release("close",false);end();
 }
}
`;
function nodeSource(language){
 const typed=language==='typescript',t=(type)=>typed?': '+type:'';
 const declarations=typed?`declare const require: (module: 'node:fs') => {
  openSync(path: string, flags: string): number;
  fstatSync(fd: number): {isFile(): boolean; size: number};
  readSync(fd: number, bytes: { [index: number]: number }, offset: number, length: number, position: number): number;
  closeSync(fd: number): void;
 };
 declare const Buffer: {alloc(size: number): {[index: number]: number}};
 declare const console: {log(message: string): void};
 declare const Error: {new(message: string): {message: string}};
 `:'';
 return declarations+`const fs=require('node:fs');
 let fd${t('number | null')}=null;
 let scenario${t('string')}='';
 function event(op${t('string')},result${t('string')}){console.log(scenario+'|'+op+'|'+result);}
 function acquire(){
  if(fd!==null){event('open','REFUSED');return;}
  fd=fs.openSync('fixture.bin','r');const stat=fs.fstatSync(fd);
  if(!stat.isFile()||stat.size!==1)throw new Error('bad fixture');event('open','OPENED');
 }
 function consume(){
  if(fd===null){event('read','REFUSED');return;}
  const bytes=Buffer.alloc(1);if(fs.readSync(fd,bytes,0,1,0)!==1||bytes[0]!==7)throw new Error('bad read');
  event('read','CONSUMED');
 }
 function release(op${t('string')},record${t('boolean')}){
  if(fd===null){if(record)event(op,'REFUSED');return;}
  const old=fd;fs.closeSync(old);fd=null;let released=false;
  try{fs.fstatSync(old);}catch(e){released=(${typed?'(e as {code?: string})':'e'}).code==='EBADF';}
  if(!released)throw new Error('descriptor not released');if(record)event(op,'RELEASED');
 }
 function end(){if(fd!==null)throw new Error('descriptor remains');event('end','CLOSED');}
 scenario='healthy';acquire();consume();release('close',true);end();
 scenario='read_before';consume();acquire();release('close',true);end();
 scenario='double_open';acquire();acquire();consume();release('close',true);end();
 scenario='double_close';acquire();release('close',true);release('close',true);end();
 scenario='read_after';acquire();release('close',true);consume();end();
 scenario='cancel';acquire();release('cancel',true);consume();end();
 scenario='missing_close_evidence';acquire();consume();release('close',false);end();
 `;
}
const dartSource=`import 'dart:io';
RandomAccessFile? file;String scenario='';
void event(String op,String result)=>print('$scenario|$op|$result');
void acquire(){if(file!=null){event('open','REFUSED');return;}
 final f=File('fixture.bin').openSync(mode:FileMode.read);if(f.lengthSync()!=1)throw StateError('bad fixture');file=f;event('open','OPENED');}
void consume(){final f=file;if(f==null){event('read','REFUSED');return;}f.setPositionSync(0);if(f.readByteSync()!=7)throw StateError('bad read');event('read','CONSUMED');}
void release(String op,bool record){final f=file;if(f==null){if(record)event(op,'REFUSED');return;}
 f.closeSync();file=null;bool released=false;try{f.lengthSync();}on FileSystemException{released=true;}
 if(!released)throw StateError('file not closed');if(record)event(op,'RELEASED');}
void end(){if(file!=null)throw StateError('file open');event('end','CLOSED');}
void main(){
 scenario='healthy';acquire();consume();release('close',true);end();
 scenario='read_before';consume();acquire();release('close',true);end();
 scenario='double_open';acquire();acquire();consume();release('close',true);end();
 scenario='double_close';acquire();release('close',true);release('close',true);end();
 scenario='read_after';acquire();release('close',true);consume();end();
 scenario='cancel';acquire();release('cancel',true);consume();end();
 scenario='missing_close_evidence';acquire();consume();release('close',false);end();
}
`;
const csharpSource=`using System;
using System.IO;
public static class Fixture{
 static FileStream? file;static string scenario="";
 static void Event(string op,string result)=>Console.WriteLine($"{scenario}|{op}|{result}");
 static void Acquire(){if(file!=null){Event("open","REFUSED");return;}
 var f=new FileStream("fixture.bin",FileMode.Open,FileAccess.Read,FileShare.Read);if(f.Length!=1)throw new InvalidOperationException();file=f;Event("open","OPENED");}
 static void Consume(){var f=file;if(f==null){Event("read","REFUSED");return;}f.Position=0;if(f.ReadByte()!=7)throw new InvalidOperationException();Event("read","CONSUMED");}
 static void Release(string op,bool record){var f=file;if(f==null){if(record)Event(op,"REFUSED");return;}
 f.Dispose();file=null;bool released=false;try{f.ReadByte();}catch(ObjectDisposedException){released=true;}
 if(!released||f.CanRead)throw new InvalidOperationException();if(record)Event(op,"RELEASED");}
 static void End(){if(file!=null)throw new InvalidOperationException();Event("end","CLOSED");}
 public static void Main(){
 scenario="healthy";Acquire();Consume();Release("close",true);End();
 scenario="read_before";Consume();Acquire();Release("close",true);End();
 scenario="double_open";Acquire();Acquire();Consume();Release("close",true);End();
 scenario="double_close";Acquire();Release("close",true);Release("close",true);End();
 scenario="read_after";Acquire();Release("close",true);Consume();End();
 scenario="cancel";Acquire();Release("cancel",true);Consume();End();
 scenario="missing_close_evidence";Acquire();Consume();Release("close",false);End();
 }}
`;
const goModule='module testlab.local/runtime-protocol\n\ngo 1.27.5\n';
const sourceFor=language=>language==='go'?goSource:language==='java'?javaSource:fixedNodeLanguages.includes(language)?nodeSource(language):language==='dart'?dartSource:language==='csharp'?csharpSource:cSource;
const sourceName=language=>language==='go'?'fixture.go':language==='java'?'Fixture.java':'fixture.'+language;
const cases=Object.freeze({
 healthy:['open','read','close','end'],read_before:['read','open','close','end'],double_open:['open','open','read','close','end'],
 double_close:['open','close','close','end'],read_after:['open','close','read','end'],cancel:['open','cancel','read','end'],missing_close_evidence:['open','read','close','end']
});
const expected=Object.keys(cases).map(id=>({id,monitorStatus:id==='missing_close_evidence'?'REJECTED':'MATCHED'}));
const negativeEvents=[{operation:'open',result:'OPENED'},{operation:'read',result:'CONSUMED'},{operation:'end',result:'CLOSED'}];
const controlsMatch=records=>JSON.stringify(records.map(({id,monitorStatus})=>({id,monitorStatus})))===JSON.stringify(expected)&&JSON.stringify(records.at(-1)?.events)===JSON.stringify(negativeEvents);
const data=Buffer.from([7]);
const args=language=>['-std='+(language==='c'?'c11':'c++17'),'-O2','-g0','-Wall','-Wextra','-Werror','-fno-ident','-Wl,--build-id=none','-o','fixture','fixture.'+language];
const configuration=language=>hash(JSON.stringify({cases,expected,dataSha256:hash(data),args:language==='go'?['GOENV=off','-trimpath','-buildvcs=false','-ldflags=-buildid=',hash(goModule)]:language==='java'?['javac','-d','java -classpath']:fixedNodeLanguages.includes(language)?['node --check','node fixed CommonJS',language==='typescript'?'closed typed fs contract and native compiler':'direct source']:language==='dart'?['DART_AOT_ELF','RANDOM_ACCESS_FILE']:language==='csharp'?['ROSLYN_MANAGED_PE','FILE_STREAM']:args(language),monitor:'INDEPENDENT_FINITE_RESOURCE_TRACE_V1'}));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerNativeRuntimeProtocolToolchain({language,signal}={}){
 if(!nativeRuntimeProtocolLanguages.includes(language))throw Error('Unsupported native runtime protocol profile');
 const native=fixedManagedLanguages.includes(language)?await registerFixedManagedArtifact(language,signal):fixedNodeLanguages.includes(language)?await registerFixedNodeArtifact(language,signal):['c','cpp'].includes(language)?await registerNativeInterfaceToolchain({signal}):await registerFixedDependencyToolchain({language,signal}),body={language,native,sourceSha256:hash(sourceFor(language)),configurationSha256:configuration(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function evaluate(id,events){
 const ops=cases[id];if(events.length!==ops.length)return 'REJECTED';
 let open=false;
 for(const [i,event] of events.entries()){
  if(event.operation!==ops[i])return 'REJECTED';
  let wanted;
  switch(event.operation){
   case 'open':wanted=open?'REFUSED':'OPENED';if(!open)open=true;break;
   case 'read':wanted=open?'CONSUMED':'REFUSED';break;
   case 'close':case 'cancel':wanted=open?'RELEASED':'REFUSED';open=false;break;
   case 'end':if(open||i!==events.length-1)return 'REJECTED';wanted='CLOSED';break;
   default:return 'REJECTED';
  }
  if(wanted!==event.result)return 'REJECTED';
 }
 return open?'REJECTED':'MATCHED';
}
export function monitorNativeRuntimeProtocolTrace(output){
 if(typeof output!=='string'||Buffer.byteLength(output)>16384)throw Error('Trace budget');
 const groups=new Map(Object.keys(cases).map(k=>[k,[]]));let last=-1;
 for(const line of output.trim().split('\n')){
  const m=/^([a-z_]+)\|(open|read|close|cancel|end)\|(OPENED|CONSUMED|RELEASED|REFUSED|CLOSED)$/.exec(line);
  if(!m||!groups.has(m[1]))throw Error('Unexpected runtime event');
  const index=Object.keys(cases).indexOf(m[1]);if(index<last||index>last+1)throw Error('Unexpected scenario order');last=index;
  const values=groups.get(m[1]);if(values.length>=8)throw Error('Trace event budget');values.push({operation:m[2],result:m[3]});
 }
 if([...groups.values()].some(v=>!v.length))throw Error('Missing scenario');
 return [...groups].map(([id,events])=>({id,monitorStatus:evaluate(id,events),events}));
}
export async function observeNativeRuntimeProtocol(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!nativeRuntimeProtocolLanguages.includes(input.language)||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeRuntimeProtocolToolchain({language,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-runtime-protocol-'));
 try{
  const file=join(cwd,sourceName(language)),bin=join(cwd,language==='java'?'Fixture.class':'fixture'),fixture=join(cwd,'fixture.bin');
  await writeFile(fixture,data,{flag:'wx',mode:0o400});
  if(fixedNodeLanguages.includes(language)||fixedManagedLanguages.includes(language)){
   const run=fixedManagedLanguages.includes(language)?runFixedManagedArtifact:runFixedNodeArtifact;
   const runtime=await run({language,source:sourceFor(language),tool:tool.native,cwd,signal});
   const records=monitorNativeRuntimeProtocolTrace(runtime.output);
   if(hash(await readFile(fixture))!==hash(data)||(await registerNativeRuntimeProtocolToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('EVIDENCE_CHANGED');
   return {status:controlsMatch(records)?'FIXED_NATIVE_PROTOCOL_MATCHED':'FIXED_NATIVE_PROTOCOL_MISMATCH',language,scope:{fixtureId:'fixed-native-runtime-protocol',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},artifactSha256:runtime.artifactSha256,traceSha256:hash(JSON.stringify(records)),records,...flags};
  }
  await writeFile(file,sourceFor(language),{flag:'wx',mode:0o600});
  let build,command=bin,runArgs=[];
  if(language==='go'){
   const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});
   build=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,tool.native.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',bin,'.'],cwd,signal,timeoutMs:120000,outputLimit:16384});
  }else if(language==='java'){
   build=await runBoundedProcess({binary:tool.native.extra[0].path,args:['-d',cwd,file],cwd,signal,timeoutMs:30000,outputLimit:16384});command=tool.native.binary.path;runArgs=['-classpath',cwd,'Fixture'];
  }else{
   const compiler=tool.native.compilers.find(x=>x.language===language);
   build=await runBoundedProcess({binary:compiler.components[0].path,args:args(language),cwd,signal,timeoutMs:30000,outputLimit:16384});
  }
  if(!good(build))return blocked('COMPILE_UNCONFIRMED');
  const st=await lstat(bin);if(!st.isFile()||st.nlink!==1||st.size<1||st.size>16*1024*1024)return blocked('ARTIFACT_UNCONFIRMED');
  const artifactSha256=hash(await readFile(bin)),runtime=await runBoundedProcess({binary:command,args:runArgs,cwd,signal,timeoutMs:10000,outputLimit:16384});
  if(!good(runtime))return blocked('RUNTIME_UNCONFIRMED');
  const records=monitorNativeRuntimeProtocolTrace(runtime.output);
  if(!good(runtime)||hash(await readFile(bin))!==artifactSha256||hash(await readFile(file))!==tool.sourceSha256||hash(await readFile(fixture))!==hash(data)||(language==='go'&&hash(await readFile(join(cwd,'go.mod')))!==hash(goModule))||(await registerNativeRuntimeProtocolToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('EVIDENCE_CHANGED');
  const matched=controlsMatch(records);
  return {status:matched?'FIXED_NATIVE_PROTOCOL_MATCHED':'FIXED_NATIVE_PROTOCOL_MISMATCH',language,scope:{fixtureId:'fixed-native-runtime-protocol',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},artifactSha256,traceSha256:hash(JSON.stringify(records)),records,...flags};
 }catch{return blocked('RUNTIME_PROTOCOL_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateNativeRuntimeProtocolReport(r,language,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_NATIVE_PROTOCOL_MATCHED'||!nativeRuntimeProtocolLanguages.includes(language)||r.language!==language||r.scope?.fixtureId!=='fixed-native-runtime-protocol'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(sourceFor(language))||r.scope.configurationSha256!==configuration(language)||!sha.test(r.artifactSha256??'')||!Array.isArray(r.records)||r.records.length!==expected.length||r.executedTrustedFixture!==true||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||r.proof!=='NOT_A_PROOF')return false;
 try{
  if(fixedNodeLanguages.includes(language)&&r.artifactSha256!==hash(emitFixedNodeArtifact(language,sourceFor(language))))return false;
  const raw=r.records.flatMap(row=>row.events.map(e=>row.id+'|'+e.operation+'|'+e.result)).join('\n'),actual=monitorNativeRuntimeProtocolTrace(raw);
  return JSON.stringify(actual)===JSON.stringify(r.records)&&controlsMatch(actual)&&hash(JSON.stringify(actual))===r.traceSha256;
 }catch{return false;}
}
