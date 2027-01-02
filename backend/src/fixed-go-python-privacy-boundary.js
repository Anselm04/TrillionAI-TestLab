import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm,writeFile,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerGoPrivacyToolchain,observeGoPrivacyFlow} from './go-privacy-flow.js';
import {registerGoCrossImageToolchain} from './fixed-go-cross-image.js';
import {registerCrossLanguageInformationFlow} from './fixed-cross-language-information-flow.js';
import {runBoundedProcess} from './bounded-process.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,externalServiceCalled:false,sourceProved:false,productionReady:false,deploymentAuthorized:false,proof:'FIXED_NATIVE_DECLARED_BOUNDARY_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const sender='package fixture\nfunc packet(x string) {}\nfunc relay(x string) string {return x}\nfunc sendSensitive(secret,label string){local:=relay(secret);packet(local)}\nfunc sendPublic(secret,label string){local:=relay(label);packet(local)}\n';
const nativeSender=sender.replace('package fixture','package main\nimport ("encoding/json";"fmt";"os")').replace('func packet(x string) {}','func packet(x string) {b,e:=json.Marshal(struct{Payload string `json:"payload"`}{x}); if e!=nil {os.Exit(3)};fmt.Println(string(b))}')+'func main(){if len(os.Args)!=2{os.Exit(2)};switch os.Args[1]{case "sensitive":sendSensitive("fixed-sensitive","fixed-public");case "public":sendPublic("fixed-sensitive","fixed-public");default:os.Exit(4)}}\n';
const receiver='def publish(value):\n    return value\ndef entry(payload, unused):\n    return publish(payload)\n';
const receiverRunner='\nimport json,sys\npacket=json.loads(sys.argv[1]); print(entry(packet["payload"],"unused-sensitive"))\n';
const workerRunner='import sys,json,runpy; assert sys.version_info[:3]==(3,12,8); module=runpy.run_path(sys.argv[1]); print(json.dumps(module["analyze"](json.loads(sys.argv[2])),separators=(",",":")))';
const cases=[{id:'sensitive-unapproved',entry:'sendSensitive',argument:'sensitive',value:'fixed-sensitive',origin:'SENSITIVE',authorized:false,expected:'LEAK'},{id:'sensitive-approved',entry:'sendSensitive',argument:'sensitive',value:'fixed-sensitive',origin:'SENSITIVE',authorized:true,expected:'AUTHORIZED'},{id:'public-unapproved',entry:'sendPublic',argument:'public',value:'fixed-public',origin:'PUBLIC',authorized:false,expected:'PUBLIC'},{id:'public-approved',entry:'sendPublic',argument:'public',value:'fixed-public',origin:'PUBLIC',authorized:true,expected:'PUBLIC'}];
const moduleText='module testlab.local/privacy-boundary\n\ngo 1.27.5\n';
const sourceSha256=hash(JSON.stringify([sender,nativeSender,receiver])),configurationSha256=hash(JSON.stringify({sourceSha256,cases,receiverRunner,workerRunner,moduleText,transport:'FIXED_LOCAL_JSON_PAYLOAD'}));
const okay=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerFixedGoPythonPrivacyBoundary({signal}={}){
 const [privacy,compiler,python]=await Promise.all([registerGoPrivacyToolchain({signal}),registerGoCrossImageToolchain({signal}),registerCrossLanguageInformationFlow({signal})]);
 const body={privacy,compiler,python,sourceSha256,configurationSha256,implementationSha256:hash(await readFile(new URL(import.meta.url)))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
async function artifact(path){
 const before=await lstat(path);if(!before.isFile()||before.nlink!==1||before.size<1||before.size>32*1024*1024)throw Error('Artifact budget');
 const b=await readFile(path),after=await lstat(path);if(b.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return hash(b);
}
export async function observeFixedGoPythonPrivacyBoundary(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return block('INVALID_GO_PYTHON_BOUNDARY_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool,cwd;
 try{tool=await registerFixedGoPythonPrivacyBoundary({signal});}catch{return block('GO_PYTHON_BOUNDARY_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('GO_PYTHON_BOUNDARY_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-native-privacy-boundary-'));const cache=join(cwd,'cache'),bin=join(cwd,'sender');
  await mkdir(cache,{mode:0o700});await writeFile(join(cwd,'go.mod'),moduleText,{mode:0o600,flag:'wx'});await writeFile(join(cwd,'main.go'),nativeSender,{mode:0o600,flag:'wx'});
  const build=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','CGO_ENABLED=0','GOCACHE='+cache,tool.compiler.go.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',bin,'.'],cwd,signal,timeoutMs:120000});
  if(!okay(build))return block('GO_PYTHON_BOUNDARY_BUILD_UNCONFIRMED');
  const artifactSha256=await artifact(bin),records=[];
  for(const c of cases){
   const policy={entryFunction:c.entry,sensitiveParameters:[0],sinks:[{function:'packet',authorized:true}]};
   const observed=await observeGoPrivacyFlow({path:'sender.go',source:sender,sourceSha256:hash(sender),revisionSha256,expectedToolchainSha256:tool.privacy.toolchainSha256,policy,signal},{workerPath:tool.privacy.native.worker.path});
   if(observed.status!=='SCOPED_FLOW_RECORDED'||observed.flows.length!==1||observed.flows[0].origin!==c.origin)return block('GO_BOUNDARY_SOURCE_FLOW_UNCONFIRMED');
   const packet=await runBoundedProcess({binary:bin,args:[c.argument],cwd,signal,timeoutMs:5000,outputLimit:1024});
   const canonical=JSON.stringify({payload:c.value});if(!okay(packet)||packet.output!==canonical+'\n')return block('GO_BOUNDARY_PACKET_UNCONFIRMED');
   const destinationPolicy={entryFunction:'entry',sensitiveParameters:[c.origin==='SENSITIVE'?0:1],sinks:[{function:'publish',authorized:c.authorized}]};
   const request={path:'receiver.py',sourceBase64:Buffer.from(receiver).toString('base64'),sourceSha256:hash(receiver),revisionSha256,policy:destinationPolicy};
   const analysis=await runBoundedProcess({binary:tool.python.python.path,args:['-I','-B','-c',workerRunner,tool.python.worker.path,JSON.stringify(request)],cwd,signal,timeoutMs:10000,outputLimit:32000});
   const delivered=await runBoundedProcess({binary:tool.python.python.path,args:['-I','-B','-c',receiver+receiverRunner,canonical],cwd,signal,timeoutMs:10000,outputLimit:1024});
   if(!okay(analysis)||!okay(delivered)||delivered.output!==c.value+'\n')return block('PYTHON_BOUNDARY_RECEIVER_UNCONFIRMED');
   const destination=JSON.parse(analysis.output),flow=destination.flows?.[0];
   if(!flow||destination.flows.length!==1||destination.executedCustomerSource!==false||destination.scope?.sourceSha256!==request.sourceSha256||destination.scope?.revisionSha256!==revisionSha256||destination.scope?.analyzerSha256!==tool.python.worker.sha256||flow.origin!==c.origin||flow.classification!==c.expected)return block('PYTHON_BOUNDARY_FLOW_UNCONFIRMED');
   records.push({id:c.id,origin:c.origin,declaredPolicy:c.authorized,classification:flow.classification,packetSha256:hash(canonical),deliveredValueSha256:hash(c.value),sender:observed.flows[0],receiver:flow});
  }
  if(signal?.aborted||await artifact(bin)!==artifactSha256||hash(await readFile(join(cwd,'main.go')))!==hash(nativeSender)||hash(await readFile(join(cwd,'go.mod')))!==hash(moduleText)||(await registerFixedGoPythonPrivacyBoundary({signal})).toolchainSha256!==expectedToolchainSha256)return block('GO_PYTHON_BOUNDARY_EVIDENCE_CHANGED');
  const r={status:'FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED',scope:{fixtureId:'fixed-go-python-privacy-boundary',revisionSha256,sourceSha256,configurationSha256,toolchainSha256:expectedToolchainSha256},artifactSha256,records,...flags};
  return validateFixedGoPythonPrivacyBoundary(r,revisionSha256,expectedToolchainSha256)?r:block('GO_PYTHON_BOUNDARY_REPORT_UNCONFIRMED');
 }catch{return block('GO_PYTHON_BOUNDARY_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
function spanOf(value,text,path){
 if(!value||!Number.isInteger(value.startByte)||!Number.isInteger(value.endByte)||value.startByte<0||value.endByte<=value.startByte||value.endByte>Buffer.byteLength(text)||(path!==undefined&&value.path!==path))return null;
 return Buffer.from(text).subarray(value.startByte,value.endByte).toString('utf8');
}
function validFlows(v,c){
 const a=v.sender,b=v.receiver,entryStart=sender.indexOf('func '+c.entry+'('),param=c.origin==='SENSITIVE'?'secret':'label',expectedParam=sender.indexOf(param,entryStart);
 return a?.sink==='packet'&&a.argumentIndex===0&&a.authorization===true&&a.origin===c.origin&&a.classification===(c.origin==='SENSITIVE'?'AUTHORIZED':'PUBLIC')&&spanOf(a.callRange,sender)==='packet(local)'&&a.callRange.startByte>entryStart&&a.argumentRange.startByte>a.callRange.startByte&&a.argumentRange.endByte<a.callRange.endByte&&spanOf(a.argumentRange,sender)==='local'&&spanOf(a.sinkDeclarationRange,sender)==='packet'&&Array.isArray(a.trail)&&a.trail.length>0&&a.trail.length<=32&&a.trail.every(s=>spanOf(s,sender)!==null)&&a.trail.some(s=>s.startByte===expectedParam&&spanOf(s,sender)===param)&&
 b?.sink==='publish'&&b.argumentIndex===0&&b.authorization===c.authorized&&b.origin===c.origin&&b.classification===c.expected&&spanOf(b.callRange,receiver,'receiver.py')==='publish(payload)'&&spanOf(b.argumentRange,receiver,'receiver.py')==='payload'&&spanOf(b.sinkDeclarationRange,receiver,'receiver.py')?.startsWith('def publish(value):')&&Array.isArray(b.trail)&&b.trail.length>0&&b.trail.length<=32&&b.trail.every(s=>spanOf(s,receiver,'receiver.py')!==null);
}
export function validateFixedGoPythonPrivacyBoundary(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.fixtureId!=='fixed-go-python-privacy-boundary'||r.scope.revisionSha256!==revisionSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.scope.toolchainSha256!==toolchainSha256||!sha.test(r.artifactSha256??'')||!Array.isArray(r.records)||r.records.length!==cases.length)return false;
 return r.records.every((v,i)=>{const c=cases[i];return v.id===c.id&&v.origin===c.origin&&v.declaredPolicy===c.authorized&&v.classification===c.expected&&v.packetSha256===hash(JSON.stringify({payload:c.value}))&&v.deliveredValueSha256===hash(c.value)&&validFlows(v,c);});
}
