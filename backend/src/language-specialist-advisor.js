import {createHash} from 'node:crypto';
import {listLanguageReferenceEditions,languageReferenceCorpusSha256} from './language-reference-corpus.js';
import {planLanguageVerificationStrategy,verificationGoals} from './language-verification-strategy.js';
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,modelExecutionAuthorized:false,customerExecutionAuthorized:false,sourceProved:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
export function catalogLanguageSpecialists(){
 return listLanguageReferenceEditions().map(({languageId,editions})=>({specialistId:'language-advisor:'+languageId,languageId,editions,referenceCorpusSha256:languageReferenceCorpusSha256,goals:Object.keys(verificationGoals),qualification:'ADVISORY_ONLY',...flags}));
}
// A bounded operator-selected inference adapter may suggest a permutation
// of registered verification requirements. The built-in specialist is
// deterministic and usable offline, not a claimed trained language AI.
export async function adviseLanguageSpecialist(input={}, {proposeOrder,signal,timeoutMs=1000}={}){
 if(!input||Object.keys(input).some(k=>!['languageId','goal','revisionSha256','referenceEdition','referenceCorpusSha256','maxRecommendations'].includes(k))||
 typeof input.languageId!=='string'||typeof input.goal!=='string'||!Object.hasOwn(verificationGoals,input.goal)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||
 !Number.isSafeInteger(input.maxRecommendations)||input.maxRecommendations<1||input.maxRecommendations>16||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>5000||signal?.aborted)return blocked('INVALID_SPECIALIST_REQUEST');
 const enrollment=catalogLanguageSpecialists().find(x=>x.languageId===input.languageId);
 if(!enrollment||!enrollment.editions.includes(input.referenceEdition)||input.referenceCorpusSha256!==languageReferenceCorpusSha256)return blocked('REFERENCE_SPECIALIST_UNREGISTERED_OR_STALE');
 const {languageId,goal,revisionSha256,referenceEdition,referenceCorpusSha256,maxRecommendations}=input;
 const plan=planLanguageVerificationStrategy({languageId,goal,revisionSha256,referenceEdition,referenceCorpusSha256}),stages=plan.stages;
 const cardRows=plan.referenceKnowledge?.cards??[],stageMap=new Map(stages.map(s=>[s.requirementId,s]));
 const severity={IMPLEMENT_OR_AUDIT:0,EXTERNAL_BLOCKER:1,QUALIFY_CANDIDATE:2,REVALIDATE_REGISTERED_PROFILE:3};
 let order=[...stages].sort((a,b)=>severity[a.disposition]-severity[b.disposition]||a.requirementId.localeCompare(b.requirementId)).map(s=>s.requirementId),adviceSource='DETERMINISTIC_RULE_GROUNDED';
 let adapterStatus='NOT_CONFIGURED';
 if(proposeOrder!==undefined){
  if(typeof proposeOrder!=='function')return blocked('INVALID_OPERATOR_ADVISER');
  // This context contains only registered reference/requirement metadata,
  // not customer source, secrets, credentials or executable commands.
  const controller=new AbortController(),abort=()=>controller.abort(),onAbort=()=>controller.abort();
  signal?.addEventListener('abort',onAbort,{once:true});
  let timer,proposal;
  try{
   const timeout=new Promise(resolve=>{timer=setTimeout(()=>{abort();resolve(null);},timeoutMs);});
   const cancellation=new Promise(resolve=>controller.signal.addEventListener('abort',()=>resolve(null),{once:true}));
   const context={languageId,goal,registeredRequirements:stages.map(({requirementId,requirementStatus,disposition})=>({requirementId,requirementStatus,disposition})),
    referenceCards:cardRows.map(({ruleId,rule,requirements,cardSha256})=>({ruleId,rule,requirements,cardSha256}))};
   proposal=await Promise.race([Promise.resolve().then(()=>proposeOrder(structuredClone(context),controller.signal)).catch(()=>null),timeout,cancellation]);
  }finally{clearTimeout(timer);signal?.removeEventListener('abort',onAbort);controller.abort();}
  if(signal?.aborted)return blocked('CANCELLED');
  if(Array.isArray(proposal)&&proposal.length===order.length&&new Set(proposal).size===order.length&&proposal.every(id=>stageMap.has(id))){
   order=[...proposal];adviceSource='VALIDATED_OPERATOR_ADVISER_ORDER';adapterStatus='ORDER_ACCEPTED';
  }else adapterStatus='ORDER_REJECTED_OR_UNAVAILABLE';
 }
 const all=order.map(id=>{
  const stage=stageMap.get(id),references=cardRows.filter(card=>card.requirements.includes(id)).map(({ruleId,cardSha256})=>({ruleId,cardSha256}));
  return {requirementId:id,disposition:stage.disposition,status:stage.requirementStatus,registeredProfiles:stage.profiles.map(p=>p.profileId),references,
   freshQualificationRequired:true};
 });
 return {status:plan.status==='GAPS_REMAIN'?'GAPS_REMAIN':'REVIEW_REQUIRED',specialistId:enrollment.specialistId,languageId,goal,revisionSha256,
  referenceCorpusSha256,strategySha256:plan.strategySha256,adviceSource,adapterStatus,referenceStatus:plan.referenceKnowledge.status,
  recommendations:all.slice(0,maxRecommendations),remainingRequirementIds:all.slice(maxRecommendations).map(r=>r.requirementId),
  missingRequirementIds:all.filter(r=>['IMPLEMENT_OR_AUDIT','EXTERNAL_BLOCKER'].includes(r.disposition)).map(r=>r.requirementId),
  recommendationSha256:digest(all),...flags};
}
