import {createHash} from 'node:crypto';
import {lookupLanguageReferenceCorpus} from './language-reference-corpus.js';
import {languageRequirementTrace} from './language-requirement-trace.js';

const sha=/^[a-f0-9]{64}$/;
const allowed=new Set(['languageId','goal','revisionSha256','referenceEdition','referenceCorpusSha256']);
const stages={
 SYNTAX:['LANG-01','LANG-02','LANG-03'],
 SEMANTIC:['LANG-02','LANG-05','LANG-06','LANG-07','LANG-08'],
 EXECUTION:['LANG-02','LANG-04','LANG-16','LANG-39','LANG-47'],
 FORMAL:['LANG-05','LANG-07','LANG-17','LANG-29','LANG-34','LANG-35'],
 SECURITY:['LANG-05','LANG-10','LANG-11','LANG-13','LANG-43','LANG-46'],
 WHOLE_SYSTEM:['LANG-08','LANG-09','LANG-25','LANG-49','LANG-50'],
 DIFFERENTIAL:['LANG-04','LANG-16','LANG-30','LANG-31','LANG-32'],
 NUMERICAL:['LANG-05','LANG-16','LANG-30','LANG-36'],
};
export const verificationGoals=Object.freeze(Object.fromEntries(Object.entries(stages).map(([goal,ids])=>[goal,Object.freeze(ids)])));
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');

/**
 * Select a deterministic verification strategy using the actual requirement
 * trace for a registered language and exact requested revision. This is a
 * trusted planning boundary, not execution authorization. Historical fixture
 * qualification is a candidate for fresh qualification, not proof of the
 * requested revision, tool availability, deployment or customer safety.
 */
export function planLanguageVerificationStrategy(input={}){
 if(!input||Object.getPrototypeOf(input)!==Object.prototype||Object.keys(input).some(k=>!allowed.has(k))||
    typeof input.languageId!=='string'||typeof input.goal!=='string'||!Object.hasOwn(verificationGoals,input.goal)||
    typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256))throw TypeError('Registered language, verification goal and exact revision required');
 const {languageId,goal,revisionSha256,referenceEdition,referenceCorpusSha256}=input;
 const reference=referenceEdition===undefined&&referenceCorpusSha256===undefined?undefined:lookupLanguageReferenceCorpus({languageId,edition:referenceEdition,expectedCorpusSha256:referenceCorpusSha256,requirementIds:[...verificationGoals[goal]]});
 const [language]=languageRequirementTrace({languageId}).languages;
 const selected=verificationGoals[goal].map(requirementId=>{
  const row=language.requirements.find(cell=>cell.id===requirementId);
  if(!row)throw Error('Missing registered language requirement');
  const profiles=row.evidence.map(e=>{
   if(!e.profileId||!e.qualification||!e.implementation)throw Error('Incomplete registered language profile');
   return {
   profileId:e.profileId,implementation:e.implementation,qualification:e.qualification,
   observationRevision:typeof e.evidence?.revision==='string'?e.evidence.revision:null,
   requiresFreshVerification:true,
  };}).sort((a,b)=>a.profileId<b.profileId?-1:a.profileId>b.profileId?1:0);
  const disposition=row.status==='EXTERNALLY_BLOCKED'?'EXTERNAL_BLOCKER':
   profiles.length===0?'IMPLEMENT_OR_AUDIT':
   profiles.some(p=>p.qualification!=='FIXTURE_QUALIFIED')?'QUALIFY_CANDIDATE':'REVALIDATE_REGISTERED_PROFILE';
  return {requirementId,requirementStatus:row.status,disposition,scope:row.scope,profiles,liveToolStatus:'NOT_CHECKED'};
 });
 const body={schemaVersion:1,languageId,goal,revisionSha256,
  status:selected.some(stage=>stage.disposition==='IMPLEMENT_OR_AUDIT'||stage.disposition==='EXTERNAL_BLOCKER')?'GAPS_REMAIN':'REVIEW_REQUIRED',
  stages:selected,...(reference?{referenceKnowledge:reference}:{}),executed:false,customerExecutionAuthorized:false,cacheReuseAuthorized:false,productionReady:false,deploymentAuthorized:false,
  limitations:['Advisory strategy derived from registered source-linked evidence scopes','Historical observations require fresh exact-revision qualification','No arbitrary command, tool installation, proof, execution or customer authorization']};
 return {...body,strategySha256:digest(body)};
}
