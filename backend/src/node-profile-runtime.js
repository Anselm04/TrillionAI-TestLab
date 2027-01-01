import {mkdir,open,rename,rm,realpath,lstat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {join,isAbsolute,relative,sep} from 'node:path';
import {randomUUID,createPublicKey} from 'node:crypto';
import {executeVmNodeRun} from './vm-node-runner.js';
import {attestNodeReport,nodeProfileDefinition,nodeEvidenceDigest,verifyNodeReview,verifyNodeAttestation,nodeKeyId} from './node-execution-review.js';
const runId=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const traceId=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const limit=1024*1024;
async function writeBundle(root,id,value){
 const data=JSON.stringify(value);if(Buffer.byteLength(data)>limit)throw Error('Node review bundle limit');
 const temporary=join(root,'.'+randomUUID());let fd;
 try{fd=await open(temporary,'wx',0o600);await fd.writeFile(data);await fd.sync();await fd.close();fd=null;await rename(temporary,join(root,id+'.json'));const dir=await open(root,'r');try{await dir.sync();}finally{await dir.close();}}
 finally{await fd?.close();await rm(temporary,{force:true});}
}
async function readBundle(root,id){
 if(!runId.test(id??''))throw Error('Invalid evidence identity');
 const fd=await open(join(root,id+'.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{const s=await fd.stat();if(!s.isFile()||s.size<1||s.size>limit)throw Error('Invalid evidence bundle');return JSON.parse(await fd.readFile('utf8'));}finally{await fd.close();}
}
// Trusted controller registry only. Private reviewer keys are deliberately not
// accepted here. The review callback must use the separately operated reviewer.
export async function createNodeProfileRuntime({profiles,workspaceRoot,snapshotRoot,reportRoot,bundleRoot,workerPrivateKey,workerPublicKey:remotePublicKey,dispatchWorker,reviewerPublicKey,review,checkCapacity,execute=executeVmNodeRun,requireExecutionContext=false}={}){
 const remote=dispatchWorker!==undefined||remotePublicKey!==undefined;
 if(remote&&(typeof dispatchWorker!=='function'||remotePublicKey?.type!=='public'||workerPrivateKey!==undefined))throw Error('Exclusive remote worker configuration required');
 if(!Array.isArray(profiles)||!profiles.length||profiles.length>500||![workspaceRoot,snapshotRoot,reportRoot,bundleRoot].every(x=>typeof x==='string'&&isAbsolute(x))||(!remote&&workerPrivateKey?.type!=='private')||reviewerPublicKey?.type!=='public'||typeof review!=='function'||typeof checkCapacity!=='function')throw Error('Protected VM runtime configuration required');
 profiles=structuredClone(profiles);
 const traceByProfile=new Map();
 for(const profile of profiles){
  if(profile?.traceTestId===undefined)continue;
  if(typeof profile.traceTestId!=='string'||!traceId.test(profile.traceTestId))throw Error('Invalid VM trace test identity');
  traceByProfile.set(profile.id,{testId:profile.traceTestId,environmentId:'qemu-node-v1'});
 }
 const workerPublicKey=remote?remotePublicKey:createPublicKey(workerPrivateKey);const seen=new Set();
 if(nodeKeyId(workerPublicKey)===nodeKeyId(reviewerPublicKey))throw Error('Independent authorities required');
 for(const root of [snapshotRoot,reportRoot,bundleRoot]){
  await mkdir(root,{recursive:true,mode:0o700});const s=await lstat(root);
  if(await realpath(root)!==root||!s.isDirectory()||(s.mode&0o077)!==0||s.uid!==process.getuid?.())throw Error('Private canonical worker state required');
 }
 const roots=[await realpath(workspaceRoot),snapshotRoot,reportRoot,bundleRoot];
 for(let i=0;i<roots.length;i++)for(let j=i+1;j<roots.length;j++)for(const [a,b] of [[roots[i],roots[j]],[roots[j],roots[i]]]){const rel=relative(a,b);if(!rel||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep)))throw Error('Separate source and worker state roots required');}
 async function verifyStored(observation,expected,bundle){
  try{
   const trace=traceByProfile.get(expected.profileId);
   if(trace&&(observation.testId!==trace.testId||observation.environmentId!==trace.environmentId))return false;
   const b=bundle??await readBundle(bundleRoot,expected.runId);
   return observation.runId===expected.runId&&observation.profileId===expected.profileId&&observation.definitionSha256===expected.definitionSha256&&observation.revisionSha256===expected.revisionSha256&&observation.evidenceId===expected.runId&&observation.reportSha256===nodeEvidenceDigest(b.report)&&observation.attestationSha256===nodeEvidenceDigest(b.attestation)&&observation.status===b.report.status&&b.review?.body.decision==='EVIDENCE_ACCEPTED'&&verifyNodeReview({...b,expected,profile:profiles.find(p=>p.id===expected.profileId),workerPublicKey,reviewerPublicKey,requireExecutionContext});
  }catch{return false;}
 }
 async function recover(expected,signal) {
  if(typeof dispatchWorker?.lookup!=='function'||signal?.aborted)return null;
  const profile=profiles.find(candidate=>candidate.id===expected.profileId);
  if(!profile||expected.revisionSha256!==profile.revisionSha256||
     expected.definitionSha256!==nodeProfileDefinition(profile)||!runId.test(expected.runId??''))return null;
  let receipt;
  try {
   receipt=await dispatchWorker.lookup(expected,signal);
  } catch {
   return null;
  }
  if(receipt?.status!=='RECORDED'||signal?.aborted)return null;
  const {report,attestation}=receipt.result??{};
  if(!verifyNodeAttestation({report,attestation,expected,profile,workerPublicKey,requireExecutionContext}))return null;
  const reviewed=await review({expected,report,attestation},signal);
  const bundle={report,attestation,...reviewed};
  const observation={...expected,...traceByProfile.get(expected.profileId),evidenceId:expected.runId,status:report.status,
   reportSha256:nodeEvidenceDigest(report),attestationSha256:nodeEvidenceDigest(attestation)};
  if(signal?.aborted||!await verifyStored(observation,expected,bundle))return null;
  await writeBundle(bundleRoot,expected.runId,bundle);
  return {observation,bundle};
 }
 const registered=profiles.map(source=>{
  const profile=structuredClone(source),definitionSha256=nodeProfileDefinition(profile);
  if(seen.has(profile.id))throw Error('Duplicate VM profile');seen.add(profile.id);
  return {id:profile.id,definitionSha256,
   async execute(expected,signal){
    if(expected.profileId!==profile.id||expected.definitionSha256!==definitionSha256||expected.revisionSha256!==profile.revisionSha256||!runId.test(expected.runId??''))throw Error('Unapproved VM context');
    signal?.throwIfAborted();
    let report,attestation;
    if(remote){
     const result=await dispatchWorker(expected,signal);
     ({report,attestation}=result??{});
     if(!verifyNodeAttestation({report,attestation,expected,profile,workerPublicKey,requireExecutionContext}))throw Error('Invalid remote worker evidence');
    }else{
     report=await execute({...profile,executionContext:expected,workspaceRoot,snapshotRoot,reportRoot,signal,checkCapacity});
     attestation=attestNodeReport({report,expected,profile,workerPrivateKey,requireExecutionContext});
    }
    signal?.throwIfAborted();
    await writeBundle(bundleRoot,expected.runId,{report,attestation});
    return {...expected,...traceByProfile.get(profile.id),evidenceId:expected.runId,status:report.status,reportSha256:nodeEvidenceDigest(report),attestationSha256:nodeEvidenceDigest(attestation)};
   },
   async verify(observation,expected,signal){
    if(signal?.aborted)return false;
    try{
     const b=await readBundle(bundleRoot,expected.runId);
     const result=await review({expected,report:b.report,attestation:b.attestation},signal);
     if(signal?.aborted||!verifyNodeReview({...b,...result,expected,profile,workerPublicKey,reviewerPublicKey,requireExecutionContext})||result.review.body.decision!=='EVIDENCE_ACCEPTED')return false;
     await writeBundle(bundleRoot,expected.runId,{...b,...result});
     return !signal?.aborted&&await verifyStored(observation,expected);
    }catch{return false;}
   }};
 });
 return {profiles:registered,verifyStored,recover,readBundle:id=>readBundle(bundleRoot,id)};
}
