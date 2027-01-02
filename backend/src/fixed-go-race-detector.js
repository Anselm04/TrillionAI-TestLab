import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,mkdir,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const source=`package main
import ("fmt";"os";"sync";"sync/atomic")
func main(){
 var value int32
 var wg sync.WaitGroup
 ready:=make(chan bool,2); release:=make(chan bool)
 mode:=os.Args[1]
 for i:=0;i<2;i++{
  wg.Add(1);go func(){defer wg.Done()
   if mode=="safe"{atomic.AddInt32(&value,1)}else{old:=value;ready<-true;<-release;value=old+1}
  }()
 }
 if mode=="race"{<-ready;<-ready;close(release)}
 wg.Wait();fmt.Println("RESULT",value)
}
`;
const moduleText='module testlab.local/fixed-race\n\ngo 1.27.5\n',raceLine=source.split('\n').findIndex(l=>l.includes('value=old+1'))+1;
const configurationSha256=hash(JSON.stringify({moduleText,raceLine,goarch:'amd64',goamd64:'v1',goos:'linux',raceDetector:true,exitCode:66,expected:[2,1]}));
async function pin(path,max=256*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>max)throw Error('Race tool artifact budget');
 const h=createHash('sha256');let count=0;for await(const chunk of createReadStream(resolved)){count+=chunk.length;if(count>max)throw Error('Race artifact budget');h.update(chunk);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Race artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerFixedGoRaceToolchain({signal}={}){
 if(signal?.aborted||process.platform!=='linux'||process.arch!=='x64')throw Error('Go race platform unavailable');
 const go=await registerFixedDependencyToolchain({language:'go',signal}),native=await registerNativeInterfaceToolchain({signal});
 const env=await runBoundedProcess({binary:go.binary.path,args:['env','GOROOT','GOTOOLDIR','GOOS','GOARCH'],signal,timeoutMs:10000});if(!completed(env))throw Error('Go race toolchain unavailable');
 const [root,dir,os,arch]=env.output.trim().split('\n');if(os!=='linux'||arch!=='amd64'||dir!==join(root,'pkg','tool','linux_amd64')||await realpath(root)!==root)throw Error('Go race target mismatch');
 const components=await Promise.all(['compile','link','asm','cgo'].map(x=>pin(join(dir,x))));components.push(await pin(join(root,'src','runtime','race','internal','amd64v1','race_linux.syso')));
 if(components.some(c=>!c.path.startsWith(root+'/')))throw Error('Race toolchain escaped SDK');
 const body={go,native,components,sourceSha256:hash(source),configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const expected=[{mode:'safe',exitCode:0,finalValue:2,raceDetected:false,diagnosticLine:null},{mode:'race',exitCode:66,finalValue:1,raceDetected:true,diagnosticLine:raceLine}];
export async function observeFixedGoRace(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return blocked('INVALID_RACE_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedGoRaceToolchain({signal});}catch{return blocked('RACE_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('RACE_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fixed-go-race-'));
 try{
  const path=join(cwd,'fixture.go'),goMod=join(cwd,'go.mod'),cache=join(cwd,'cache'),out=join(cwd,'fixture');
  await writeFile(path,source,{mode:0o600,flag:'wx'});await writeFile(goMod,moduleText,{mode:0o600,flag:'wx'});await mkdir(cache,{mode:0o700});
  const cc=tool.native.compilers.find(c=>c.language==='c').components[0].path;
  const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','GOCACHE='+cache,'CGO_ENABLED=1','GOOS=linux','GOARCH=amd64','GOAMD64=v1','CC='+cc,tool.go.binary.path,'build','-race','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',out,'.'],cwd,timeoutMs:180000,signal});
  if(!completed(r))return blocked('RACE_COMPILE_UNCONFIRMED');
  const artifactSha256=(await pin(out)).sha256,records=[];
  for(const mode of ['safe','race']){
   const result=await runBoundedProcess({binary:'/usr/bin/env',args:['GORACE=exitcode=66 halt_on_error=0',out,mode],cwd,signal,timeoutMs:15000,outputLimit:32768});
   if(!result.terminationConfirmed||result.outputTruncated||!['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(result.status))return blocked('RACE_EXECUTION_UNCONFIRMED');
   const lines=result.output.trim().split('\n'),values=lines.filter(l=>/^RESULT [0-9]$/.test(l));
   if(values.length!==1)return blocked('RACE_RESULT_UNCONFIRMED');
   const hasWarning=lines.includes('WARNING: DATA RACE'),summary=lines.some(l=>/^Found [1-9][0-9]* data race\(s\)$/.test(l));
   const locations=lines.filter(l=>new RegExp('testlab\\.local/fixed-race/fixture\\.go:'+raceLine+'(?: |$)').test(l));
   const raceDetected=hasWarning&&summary&&locations.length>=2&&result.exitCode===66;
   if((hasWarning||summary)&&!raceDetected)return blocked('RACE_DIAGNOSTIC_UNCONFIRMED');
   if(!raceDetected&&(!completed(result)||lines.length!==1))return blocked('SAFE_RACE_CONTROL_UNCONFIRMED');
   records.push({mode,exitCode:result.exitCode,finalValue:Number(values[0].slice(7)),raceDetected,diagnosticLine:raceDetected?raceLine:null});
  }
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||hash(await readFile(goMod))!==hash(moduleText)||(await pin(out)).sha256!==artifactSha256||(await registerFixedGoRaceToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('RACE_EVIDENCE_CHANGED');
  return {status:JSON.stringify(records)===JSON.stringify(expected)?'FIXED_GO_RACE_MATCHED':'FIXED_GO_RACE_MISMATCH',language:'go',
   scope:{fixtureId:'fixed-go-race-detector',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256},artifactSha256,records,...flags};
 }catch{return blocked('RACE_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateFixedGoRaceReport(r,revisionSha256,toolchainSha256){
 if(!r||r.language!=='go'||r.status!=='FIXED_GO_RACE_MATCHED'||r.executedCustomerSource!==false||r.productionReady!==false||r.deploymentAuthorized!==false||
 r.scope?.fixtureId!=='fixed-go-race-detector'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==hash(source)||r.scope.configurationSha256!==configurationSha256||
 typeof r.artifactSha256!=='string'||!sha.test(r.artifactSha256))return false;
 return JSON.stringify(r.records)===JSON.stringify(expected);
}
