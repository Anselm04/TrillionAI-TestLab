import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,realpath} from 'node:fs/promises';
import {isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {observeTypedInformationFlow} from './typed-information-flow.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,externalServiceCalled:false,sourceProved:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const profiles={
 'sensitive-unapproved':{source:'secret',authorized:false,expected:'LEAK'},
 'sensitive-approved':{source:'secret',authorized:true,expected:'AUTHORIZED'},
 'public-unapproved':{source:'label',authorized:false,expected:'PUBLIC'},
};
const pythonWorker=fileURLToPath(new URL('../tools/python-information-flow.py',import.meta.url));
const nodeSource=field=>`/** @param {string} value */
function send(value){ return JSON.stringify({payload:value}); }
/** @param {string} secret @param {string} label */
function entry(secret,label){ const local=${field}; return send(local); }
`;
const receiver=`def publish(value):
    return value
def entry(payload, unused):
    return publish(payload)
`;
const senderRunner='\nconsole.log(entry("fixed-sensitive","fixed-public"));';
const receiverRunner='\nimport json,sys\npacket=json.loads(sys.argv[1]); print(entry(packet["payload"],"unused-sensitive"))\n';
const workerRunner='import sys,json,runpy; assert sys.version_info[:3]==(3,12,8); module=runpy.run_path(sys.argv[1]); print(json.dumps(module["analyze"](json.loads(sys.argv[2])),separators=(",",":")))';
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Registered runtime missing');const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Runtime budget');
 let n=0;const h=createHash('sha256');for await(const b of createReadStream(resolved)){n+=b.length;if(n>512*1024*1024)throw Error('Runtime budget');h.update(b);}
 const after=await lstat(resolved);if(n!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Runtime changed');return {path:resolved,sha256:h.digest('hex')};
}
const okay=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerCrossLanguageInformationFlow({signal}={}){
 const node=await pin(process.execPath),python=await pin(process.env.TESTLAB_PYTHON_SCALAR_BIN),worker=await pin(pythonWorker);
 const version=await runBoundedProcess({binary:python.path,args:['--version'],timeoutMs:5000,signal});
 if(!okay(version)||version.output.trim()!=='Python 3.12.8')throw Error('Pinned Python version mismatch');
 const body={node,python,worker,nodeVersion:process.version,pythonVersion:version.output.trim(),configurationSha256:hash(JSON.stringify([profiles,receiver,senderRunner,receiverRunner,workerRunner]))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// The boundary is explicit and fixed: actual local synthetic JSON bytes
// carry the sender's value to receiver parameter 0. Labeling is derived
// from the native analyzed sender sink argument, not inferred from data.
export async function observeCrossLanguageInformationFlow(input={}){
 if(!input||Object.keys(input).some(k=>!['fixtureId','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(profiles,input.fixtureId)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return block('INVALID_FIXED_FLOW_REQUEST');
 const {fixtureId,revisionSha256,expectedToolchainSha256,signal}=input,profile=profiles[fixtureId];
 let tool;try{tool=await registerCrossLanguageInformationFlow({signal});}catch{return block('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('TOOLCHAIN_MISMATCH');
 try{
  const sender=nodeSource(profile.source),sourceSha256=hash(sender),policy={entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'send',authorized:true}]};
  const observed=observeTypedInformationFlow({path:'sender.js',source:sender,sourceSha256,revisionSha256,policy});
  if(observed.status!=='SCOPED_FLOW_RECORDED'||observed.flows.length!==1||!['PUBLIC','SENSITIVE'].includes(observed.flows[0].origin))return block('SOURCE_FLOW_UNCONFIRMED');
  const label=observed.flows[0].origin,packet=await runBoundedProcess({binary:tool.node.path,args:['--input-type=module','-e',sender+senderRunner],timeoutMs:10000,outputLimit:4096,signal});
  if(!okay(packet))return block('FIXED_SENDER_UNCONFIRMED');
  const bytes=packet.output.trim(),value=JSON.parse(bytes);
  if(!value||Object.keys(value).join(',')!=='payload'||typeof value.payload!=='string'||value.payload!==(profile.source==='secret'?'fixed-sensitive':'fixed-public'))return block('BOUNDARY_PACKET_UNCONFIRMED');
  const destinationPolicy={entryFunction:'entry',sensitiveParameters:[label==='SENSITIVE'?0:1],sinks:[{function:'publish',authorized:profile.authorized}]};
  const request={path:'receiver.py',sourceBase64:Buffer.from(receiver).toString('base64'),sourceSha256:hash(receiver),revisionSha256,policy:destinationPolicy};
  const analysis=await runBoundedProcess({binary:tool.python.path,args:['-I','-B','-c',workerRunner,tool.worker.path,JSON.stringify(request)],timeoutMs:10000,outputLimit:32000,signal});
  const delivered=await runBoundedProcess({binary:tool.python.path,args:['-I','-B','-c',receiver+receiverRunner,bytes],timeoutMs:10000,outputLimit:4096,signal});
  if(!okay(analysis)||!okay(delivered)||delivered.output.trim()!==value.payload)return block('FIXED_RECEIVER_UNCONFIRMED');
  const destination=JSON.parse(analysis.output),flow=destination.flows?.[0];
  if(!flow||destination.flows.length!==1||destination.executedCustomerSource!==false||destination.scope?.sourceSha256!==request.sourceSha256||destination.scope?.revisionSha256!==revisionSha256||destination.scope?.analyzerSha256!==tool.worker.sha256||flow.origin!==label||signal?.aborted||(await registerCrossLanguageInformationFlow({signal})).toolchainSha256!==expectedToolchainSha256)return block('DESTINATION_FLOW_UNCONFIRMED');
  return {status:flow.classification===profile.expected?'FIXED_BOUNDARY_FLOW_MATCHED':'FIXED_BOUNDARY_FLOW_MISMATCH',scope:{fixtureId,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:hash(JSON.stringify([sourceSha256,request.sourceSha256])),configurationSha256:tool.configurationSha256},
   boundary:{field:'payload',sourceLanguage:'javascript',destinationLanguage:'python',sourceOrigin:label,packetSha256:hash(bytes),deliveredValueSha256:hash(value.payload),destinationParameter:0,declaredPolicy:profile.authorized,classification:flow.classification},sender:observed.flows[0],receiver:flow,...flags};
 }catch{return block('BOUNDARY_OBSERVATION_UNCONFIRMED');}
}
