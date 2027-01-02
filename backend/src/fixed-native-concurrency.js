import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,externalServiceCalled:false,nativeDataRaceDetector:'NOT_RUN',proof:'NOT_A_PROOF',productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const nodeSource=`
import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
if(!isMainThread){
 const a=new Int32Array(workerData.shared);
 if(workerData.mode==='atomic')Atomics.add(a,0,1);
 else{
  const before=Atomics.load(a,0);
  Atomics.add(a,1,1);Atomics.notify(a,1);
  while(Atomics.load(a,1)<2){if(Atomics.wait(a,1,1,3000)==='timed-out')throw Error('barrier timeout');}
  Atomics.store(a,0,before+1);
 }
 parentPort.postMessage('completed');
}else{
 for(const mode of ['atomic','read-modify-write']){
  const shared=new SharedArrayBuffer(8),a=new Int32Array(shared);
  const complete=await Promise.all([0,1].map(()=>new Promise((resolve,reject)=>{
   const w=new Worker(new URL(import.meta.url),{workerData:{shared,mode}});let message=false;
   w.on('message',m=>{if(m!=='completed'||message)reject(Error('worker message'));message=true;});
   w.on('error',reject);w.on('exit',code=>code===0&&message?resolve(1):reject(Error('worker exit')));
  })));
  console.log(mode+'|'+complete.length+'|'+Atomics.load(a,0));
 }
}
`;
const pythonSource=`
from threading import Thread, Lock, Barrier
for mode in ("atomic","read-modify-write"):
 counter=[0]; completed=[]; errors=[]; lock=Lock(); barrier=Barrier(2,timeout=3)
 def work():
  try:
   if mode=="atomic":
    with lock: counter[0]+=1
   else:
    old=counter[0]; barrier.wait(); counter[0]=old+1
   with lock: completed.append(True)
  except Exception: errors.append(True)
 threads=[Thread(target=work) for _ in range(2)]
 for t in threads: t.start()
 for t in threads: t.join(5)
 if errors or any(t.is_alive() for t in threads): raise RuntimeError("Worker incomplete")
 print(mode+"|"+str(len(completed))+"|"+str(counter[0]))
`;
const javaSource=`import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
public final class Fixture {
 public static void main(String[] args) throws Exception {
  for(String mode : new String[]{"atomic","read-modify-write"}){
   var count=new AtomicInteger();var completed=new AtomicInteger();var errors=new AtomicInteger();var barrier=new CyclicBarrier(2);
   Runnable work=()->{try{
    if(mode.equals("atomic"))count.incrementAndGet();
    else{int old=count.get();barrier.await(3,TimeUnit.SECONDS);count.set(old+1);}
    completed.incrementAndGet();
   }catch(Exception e){errors.incrementAndGet();}};
   var a=new Thread(work);var b=new Thread(work);a.start();b.start();a.join(5000);b.join(5000);
   if(a.isAlive()||b.isAlive()||errors.get()!=0)throw new IllegalStateException("Worker incomplete");
   System.out.println(mode+"|"+completed.get()+"|"+count.get());
  }
 }
}`;
const goSource=`package main
import("fmt";"sync";"sync/atomic";"time")
func main(){
 for _,mode:=range []string{"atomic","read-modify-write"}{
  var count int32;var completed int32;var wg sync.WaitGroup;ready:=make(chan bool,2);release:=make(chan bool)
  for i:=0;i<2;i++{wg.Add(1);go func(){defer wg.Done()
   if mode=="atomic"{atomic.AddInt32(&count,1)}else{old:=atomic.LoadInt32(&count);ready<-true;<-release;atomic.StoreInt32(&count,old+1)}
   atomic.AddInt32(&completed,1)
  }()}
  if mode!="atomic"{for i:=0;i<2;i++{select{case <-ready:case <-time.After(3*time.Second):panic("barrier timeout")}};close(release)}
  done:=make(chan bool);go func(){wg.Wait();close(done)}()
  select{case <-done:case <-time.After(5*time.Second):panic("worker incomplete")}
  fmt.Printf("%s|%d|%d\\n",mode,atomic.LoadInt32(&completed),atomic.LoadInt32(&count))
 }
}`;
function nativeThreadSource(cpp){
 const header=cpp?'#include <atomic>':'#include <stdatomic.h>';
 const value=cpp?'std::atomic_int':'atomic_int';
 const load=x=>cpp?x+'.load(std::memory_order_seq_cst)':'atomic_load(&'+x+')';
 const store=(x,v)=>cpp?x+'.store('+v+',std::memory_order_seq_cst)':'atomic_store(&'+x+','+v+')';
 const inc=x=>cpp?x+'.fetch_add(1,std::memory_order_seq_cst)':'atomic_fetch_add(&'+x+',1)';
 return `#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
${header}
static ${value} counter;
static ${value} completed;
static pthread_barrier_t barrier;
static int guarded;
static void *work(void *unused){
 (void)unused;
 if(guarded){${inc('counter')};}
 else{
  int old=${load('counter')};
  int rc=pthread_barrier_wait(&barrier);
  if(rc!=0 && rc!=PTHREAD_BARRIER_SERIAL_THREAD)abort();
  ${store('counter','old+1')};
 }
 ${inc('completed')};
 return NULL;
}
int main(void){
 for(int mode=0;mode<2;mode++){
  guarded=mode==0;
  ${store('counter','0')};${store('completed','0')};
  pthread_t a,b;
  if(pthread_barrier_init(&barrier,NULL,2))return 2;
  if(pthread_create(&a,NULL,work,NULL)||pthread_create(&b,NULL,work,NULL))return 3;
  if(pthread_join(a,NULL)||pthread_join(b,NULL)||pthread_barrier_destroy(&barrier))return 4;
  if(printf("%s|%d|%d\\n",guarded?"atomic":"read-modify-write",${load('completed')},${load('counter')})<0)return 5;
 }
 return 0;
}
`;
}
const sources={javascript:{name:'fixture.mjs',source:nodeSource},python:{name:'fixture.py',source:pythonSource},java:{name:'Fixture.java',source:javaSource},go:{name:'fixture.go',source:goSource},c:{name:'fixture.c',source:nativeThreadSource(false)},cpp:{name:'fixture.cpp',source:nativeThreadSource(true)}};
export const nativeConcurrencyLanguages=Object.freeze(Object.keys(sources).sort());
const goModule='module testlab.local/fixed-concurrency\n\ngo 1.27.5\n';
const oracle=[{id:'atomic',workersCompleted:2,finalValue:2,lostUpdates:0},{id:'read-modify-write',workersCompleted:2,finalValue:1,lostUpdates:1}];
const configurationSha256=hash(JSON.stringify({oracle,goModule,mode:'FIXED_TWO_WORKERS_DETERMINISTIC_BARRIER'}));
const cArgs=language=>['-std='+(language==='c'?'c11':'c++17'),'-O2','-g0','-Wall','-Wextra','-Werror','-pthread','-fno-ident','-Wl,--build-id=none','-o','fixture',sources[language].name];
const configurationFor=language=>['c','cpp'].includes(language)?hash(JSON.stringify([configurationSha256,cArgs(language),'LINKED_RUNTIME_DIGESTS'])):configurationSha256;
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function artifact(path){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');let size=0;const h=createHash('sha256');
 for await(const b of createReadStream(path)){size+=b.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(b);}
 const after=await lstat(path);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return h.digest('hex');
}
async function linkedRuntime(binary,cwd,signal){
 const r=await runBoundedProcess({binary:'/usr/bin/ldd',args:[binary],cwd,signal,timeoutMs:5000,outputLimit:16384});
 if(!good(r)||r.output.includes('not found'))throw Error('Linked runtime unavailable');
 const paths=[];
 for(const line of r.output.split('\n').map(x=>x.trim()).filter(Boolean)){
  if(/^linux-vdso\.so\.1\s+\(0x[0-9a-f]+\)$/.test(line))continue;
  const m=/^(?:[^ ]+ => )?(\/[^ ]+)\s+\(0x[0-9a-f]+\)$/.exec(line);
  if(!m)throw Error('Unrecognized linked runtime row');
  if(!paths.includes(m[1]))paths.push(m[1]);
 }
 paths.sort();
 if(!paths.length||paths.length>16)throw Error('Linked runtime budget');
 const components=[];for(const p of paths){const path=await realpath(p);components.push({path,sha256:await artifact(path)});}
 return hash(JSON.stringify(components));
}
export async function registerNativeConcurrencyToolchain({language,signal}={}){
 if(!Object.hasOwn(sources,language)||signal?.aborted)throw Error('Unregistered concurrency fixture');
 const native=['c','cpp'].includes(language)?await registerNativeInterfaceToolchain({signal}):await registerFixedDependencyToolchain({language,signal}),body={language,native,sourceSha256:hash(sources[language].source),configurationSha256:configurationFor(language)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
export async function observeNativeConcurrency(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(sources,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_CONCURRENCY_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input,fixture=sources[language];let tool;
 try{tool=await registerNativeConcurrencyToolchain({language,signal});}catch{return blocked('CONCURRENCY_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('CONCURRENCY_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-concurrency-'));
 try{
  const path=join(cwd,fixture.name);await writeFile(path,fixture.source,{mode:0o600,flag:'wx'});
  let command=tool.native.binary?.path,args=language==='python'?['-I','-B',path]:[path],artifactPath=null,artifactSha256=null,runtimeComponentsSha256=null;
  if(['c','cpp'].includes(language)){
   const compiler=tool.native.compilers.find(c=>c.language===language);artifactPath=join(cwd,'fixture');
   const r=await runBoundedProcess({binary:compiler.components[0].path,args:cArgs(language),cwd,signal,timeoutMs:30000});if(!good(r))return blocked('CONCURRENCY_COMPILE_UNCONFIRMED');
   command=artifactPath;args=[];
  }else if(language==='java'){
   const r=await runBoundedProcess({binary:tool.native.extra[0].path,args:['-d',cwd,path],cwd,signal,timeoutMs:30000});if(!good(r))return blocked('CONCURRENCY_COMPILE_UNCONFIRMED');
   artifactPath=join(cwd,'Fixture.class');args=['-classpath',cwd,'Fixture'];
  }else if(language==='go'){
   await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});
   artifactPath=join(cwd,'fixture');const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,tool.native.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',artifactPath,'.'],cwd,timeoutMs:120000,signal});if(!good(r))return blocked('CONCURRENCY_COMPILE_UNCONFIRMED');
   command=artifactPath;args=[];
  }
  if(artifactPath)artifactSha256=await artifact(artifactPath);
  if(['c','cpp'].includes(language))runtimeComponentsSha256=await linkedRuntime(artifactPath,cwd,signal);
  const r=await runBoundedProcess({binary:command,args,cwd,signal,timeoutMs:15000,outputLimit:2048});
  if(!good(r))return blocked('CONCURRENCY_EXECUTION_UNCONFIRMED');
  const lines=r.output.trim().split('\n');if(lines.length!==2)return blocked('CONCURRENCY_CONTROL_COUNT_MISMATCH');
  const records=lines.map((line,i)=>{const [id,workers,value,...extra]=line.split('|');if(extra.length||id!==oracle[i].id||!/^\d{1,2}$/.test(workers??'')||!/^\d{1,2}$/.test(value??''))throw Error('Malformed concurrency observation');return {id,workersCompleted:Number(workers),finalValue:Number(value),lostUpdates:Number(workers)-Number(value)};});
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||(artifactPath&&await artifact(artifactPath)!==artifactSha256)||(runtimeComponentsSha256&&await linkedRuntime(artifactPath,cwd,signal)!==runtimeComponentsSha256)||(language==='go'&&hash(await readFile(join(cwd,'go.mod')))!==hash(goModule))||(await registerNativeConcurrencyToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('CONCURRENCY_EVIDENCE_CHANGED');
  return {status:JSON.stringify(records)===JSON.stringify(oracle)?'FIXED_NATIVE_CONCURRENCY_MATCHED':'FIXED_NATIVE_CONCURRENCY_MISMATCH',language,
   scope:{fixtureId:'fixed-native-concurrency',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256:tool.configurationSha256},artifactSha256,...(runtimeComponentsSha256?{runtimeComponentsSha256}:{}),records,...flags};
 }catch{return blocked('CONCURRENCY_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateNativeConcurrencyReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(sources,language)||r.language!==language||r.status!=='FIXED_NATIVE_CONCURRENCY_MATCHED'||r.executedCustomerSource!==false||r.nativeDataRaceDetector!=='NOT_RUN'||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-native-concurrency'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(sources[language].source)||r.scope.configurationSha256!==configurationFor(language)||
 (['java','go','c','cpp'].includes(language)?!sha.test(r.artifactSha256??''):r.artifactSha256!==null))return false;
 return (['c','cpp'].includes(language)?sha.test(r.runtimeComponentsSha256??''):r.runtimeComponentsSha256===undefined)&&JSON.stringify(r.records)===JSON.stringify(oracle);
}
