import {createHash} from 'node:crypto';
import {constants} from 'node:fs';
import {mkdtemp,open,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runGuestProcess} from './guest-sandbox.js';
import {DurableExecution} from './durable-execution.js';
import {TLC_SHA256} from './tlc-formal-verification.js';

const hash=x=>createHash('sha256').update(x).digest('hex'),mutations=['omitSecondFairness','disableSecondJob','omitFirstFairness'];
const terminal=3,actions=['runA','runB','pause'];
const flags={productionReady:false,deploymentAuthorized:false,publicExecutionAuthorized:false};
function advance(state,action,mutation){
 if(action==='pause')return state;
 const bit=action==='runA'?1:2;
 if(action==='runB'&&mutation==='disableSecondJob')return state;
 return state|bit;
}
function enabled(state,action,mutation){return advance(state,action,mutation)!==state;}
function fair(action,mutation){return action==='runA'?mutation!=='omitFirstFairness':action==='runB'?mutation!=='omitSecondFairness':false;}
export function checkFixedDurableProgress(mutation){
 if(mutation!==undefined&&!mutations.includes(mutation))throw Error('Unknown fixed progress mutation');
 const queue=[{state:0,trace:[0]}],seen=new Set();let failure;
 while(queue.length){
  const {state,trace}=queue.shift();if(seen.has(state))continue;seen.add(state);
  // All non-stuttering edges strictly increase the two-bit completed set.
  // Therefore every infinite path eventually remains in one state. The
  // only fair nonterminal lassos are states with no continuously enabled
  // action covered by weak fairness. This is not a general SCC checker.
  if(state!==terminal&&!actions.some(a=>fair(a,mutation)&&enabled(state,a,mutation))&&!failure)failure={state,trace,loop:[state,state],fairness:'WEAK_FAIRNESS'};
  for(const action of actions){const next=advance(state,action,mutation);if(next!==state&&!seen.has(next))queue.push({state:next,trace:[...trace,next]});}
 }
 return {status:failure?'FAIR_NONTERMINAL_LASSO':'FINITE_FAIR_PROGRESS_HOLDS',statesChecked:seen.size,...(failure?{counterexample:failure}:{}),...flags};
}
export async function observeDurableProgressWitnesses({signal}={}){
 const root=await mkdtemp(join(tmpdir(),'testlab-durable-progress-')),witnesses=[];
 try{
  const revisionSha256=hash(await readFile(new URL('./durable-execution.js',import.meta.url))),projectionSha256=hash(await readFile(new URL(import.meta.url)));
  const profile={id:'fixed-progress-fixture',definitionSha256:projectionSha256,
   async execute(context,signal){if(signal?.aborted)throw Error('Cancelled');let sum=0;for(let x=0;x<8;x++)sum+=x;return {...context,status:'PASSED',evidenceId:'fixed-progress',sum};},
   async verify(observation,context,signal){return !signal?.aborted&&observation.status==='PASSED'&&observation.sum===28&&observation.evidenceId==='fixed-progress'&&Object.keys(context).every(k=>context[k]===observation[k]);}};
  for(let state=0;state<=terminal;state++)for(const action of actions){
   if(signal?.aborted)throw Error('Cancelled');
   const path=join(root,state+'-'+action+'.sqlite');let db=new DurableExecution(path,{profiles:[profile]});
   try{
    const ids=[0,1].map(()=>db.submit({profileId:profile.id,revisionSha256}).runId);
    const read=async()=>{let mask=0;for(const [i,id] of ids.entries()){const current=db.get(id);if(!['QUEUED','VERIFIED'].includes(current.state)||current.integrity!==true)throw Error('Unexpected durable state');
     if(current.state==='VERIFIED'){if(!await db.verifyStoredObservation({runId:id,observation:current.result.observation,signal}))throw Error('Stored progress evidence invalid');mask|=1<<i;}}return mask;};
    for(let i=0;i<2;i++)if(state&(1<<i)){
     const r=await db.runNext({expectedRunId:ids[i],checkCapacity:()=>true,signal});if(r.state!=='VERIFIED')throw Error('Prefix unconfirmed');
    }
    db.close();db=new DurableExecution(path,{profiles:[profile]});const before=await read();if(before!==state)throw Error('Prefix mismatch');
    const r=await db.runNext({expectedRunId:ids[action==='runB'?1:0],checkCapacity:()=>action!=='pause',signal});
    db.close();db=new DurableExecution(path,{profiles:[profile]});const after=await read(),match=after===advance(state,action);
    const expectedStatus=action==='pause'?'PAUSED':enabled(state,action)?'VERIFIED':'IDLE_OR_BUSY';
    const status=r.state??r.status;if(!match||status!==expectedStatus)throw Error('Unexpected durable transition');
    witnesses.push({before,action,after,status});
   }finally{db.close();}
  }
  if(signal?.aborted||revisionSha256!==hash(await readFile(new URL('./durable-execution.js',import.meta.url)))||projectionSha256!==hash(await readFile(new URL(import.meta.url))))throw Error('Evidence drift');
  return {status:'MATCHED_FIXED_PROGRESS_TRANSITIONS',revisionSha256,projectionSha256,transitionsChecked:witnesses.length,witnessesSha256:hash(JSON.stringify(witnesses)),witnesses,...flags};
 }catch{return {status:'INCONCLUSIVE',reason:'DURABLE_PROGRESS_WITNESS_UNCONFIRMED',...flags};}finally{await rm(root,{recursive:true,force:true});}
}
function compile(mutation){
 return {module:[
 '---- MODULE Progress ----',
 'VARIABLES a, b',
 'vars == <<a,b>>',
 'Init == (a = FALSE) /\\ (b = FALSE)',
 'RunA == (~a) /\\ (a\' = TRUE) /\\ UNCHANGED b',
 'RunB == '+(mutation==='disableSecondJob'?'FALSE /\\ UNCHANGED vars':'(~b) /\\ (b\' = TRUE) /\\ UNCHANGED a'),
 'Next == RunA \\/ RunB \\/ UNCHANGED vars',
 'Spec == Init /\\ [][Next]_vars'+(mutation==='omitFirstFairness'?'':' /\\ WF_vars(RunA)')+(mutation==='omitSecondFairness'?'':' /\\ WF_vars(RunB)'),
 'Live == <>(a /\\ b)',
 '====',''].join('\n'),config:'SPECIFICATION Spec\nPROPERTY Live\n'};
}
async function solve(config,query,signal){
 if(signal?.aborted||process.platform!=='linux'||!process.getuid||process.getuid()===0||await realpath(config.library)!==config.library||await realpath(config.java)!==config.java)return null;
 const file=await open(config.library,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);let bytes;
 try{const stat=await file.stat();if(!stat.isFile()||stat.size!==2274532)return null;bytes=await file.readFile();}
 finally{await file.close();}
 if(hash(bytes)!==TLC_SHA256)return null;
 const root=await mkdtemp(join(tmpdir(),'testlab-fixed-temporal-tlc-'));
 try{
  const jar=join(root,'tla2tools.jar'),mod=join(root,'Progress.tla'),cfg=join(root,'Progress.cfg');
  await Promise.all([[jar,bytes],[mod,query.module],[cfg,query.config]].map(([path,data])=>writeFile(path,data,{mode:0o600,flag:'wx'})));
  const r=await runGuestProcess(config.java,['-Xmx128m','-XX:+UseParallelGC','-Djava.io.tmpdir='+root,'-Djava.rmi.server.hostname=127.0.0.1','-jar',jar,'-workers','1','-seed','0','-fp','0','-metadir',join(root,'states'),'-config',cfg,mod],{signal,timeoutMs:15000,outputLimit:32768});
  if(signal?.aborted||!r.cleanupVerified||r.timedOut||r.truncated||r.error)return null;
  const lines=r.stdout.split(/\r?\n/);
  if(r.exitCode===0&&lines.some(l=>l.startsWith('Model checking completed. No error has been found.')))return 'LIVE';
  if(r.exitCode===13&&lines.includes('Error: Temporal properties were violated.'))return 'LIVENESS_VIOLATION';
  return null;
 }finally{await rm(root,{recursive:true,force:true});}
}
export async function evaluateFixedDurableProgress(config,{mutation,signal}={}){
 const inconclusive=reason=>({status:'INCONCLUSIVE',reason,...flags});
 if(!config||typeof config.library!=='string'||!isAbsolute(config.library)||typeof config.java!=='string'||!isAbsolute(config.java)||config.librarySha256!==TLC_SHA256||config.version!=='1.7.4'||(mutation!==undefined&&!mutations.includes(mutation)))return inconclusive('PINNED_FIXED_TEMPORAL_MODEL_REQUIRED');
 const independent=checkFixedDurableProgress(mutation),implementation=await observeDurableProgressWitnesses({signal});
 if(implementation.status!=='MATCHED_FIXED_PROGRESS_TRANSITIONS')return inconclusive('DURABLE_WITNESS_UNCONFIRMED');
 const query=compile(mutation);let result;
 try{result=await solve(config,query,signal);}catch{return inconclusive('TEMPORAL_SOLVER_UNCONFIRMED');}
 if(result!==(independent.counterexample?'LIVENESS_VIOLATION':'LIVE'))return inconclusive('TEMPORAL_SOLVER_AND_REPLAY_DISAGREE');
 return {status:independent.counterexample?'MODEL_LIVENESS_DISPROVEN_WITH_COUNTEREXAMPLE':'MODEL_LIVENESS_PROVEN_WITH_STATED_FAIRNESS',
  scope:'FIXED_TWO_JOB_DURABLE_MODEL',querySha256:hash(JSON.stringify(query)),tool:{name:'TLC',version:'1.7.4',librarySha256:TLC_SHA256},
  assumptions:['Only two admitted fixed jobs; no new work arrives.','Each requested run with available capacity terminates and its enrolled fixed-fixture verifier accepts.','The declared scheduler weak fairness is an assumption, not an implementation guarantee.'],
  implementation,statesChecked:independent.statesChecked,...(independent.counterexample?{counterexample:independent.counterexample}:{}),...flags};
}
