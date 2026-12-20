import {createHash,createPublicKey} from 'node:crypto';
import {normalizeRecoveryContainment,qualifyRecovery} from './chaos-recovery.js';
import {compareReviewedFixtureRevisions} from './reviewed-fixture-comparison.js';
import {verifySupplyChain} from './supply-chain-verification.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha=/^[a-f0-9]{64}$/;
const valid=(v,r)=>typeof v==='string'&&r.test(v);
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const supplyChecks=['sbom','vulnerability-scan','build-provenance'];
function recoveryFindings(report){
 const scenarioId=typeof report?.scenarioId==='string'&&id.test(report.scenarioId)?report.scenarioId:'recovery';
 const violations=Array.isArray(report?.violations)?report.violations:null;
 const issues=violations&&violations.every(rule=>typeof rule==='string')?violations.map(rule=>({rule})):[{rule:'INCOMPLETE_RECOVERY_EVIDENCE'}];
 if(report?.checks===undefined)return [{checkId:scenarioId,issues}];
 if(!Array.isArray(report.checks)||!report.checks.length||report.checks.length>32||
  report.checks.some(item=>!valid(item?.checkId,id)||!Array.isArray(item.issues)||
   item.issues.some(issue=>!['FAULT_PROPAGATED','COMPONENT_NOT_RECOVERED'].includes(issue?.rule))))return null;
 const globalIssues=issues.filter(issue=>!['FAULT_PROPAGATED','COMPONENT_NOT_RECOVERED'].includes(issue.rule));
 return [{checkId:'scenario:'+scenarioId,issues:globalIssues},...report.checks.map(item=>({
  checkId:'component:'+item.checkId,issues:item.issues,
 }))];
}
// Trusted local registration only. Collectors and recovery callbacks must
// enforce isolation and bounded execution outside this adapter.
export function createRecoverySupplyProfile({kind,profileId,testId,environmentId,revisionSha256,fixtureSha256,config,checkCapacity,verifyReport}={}){
 if(!['recovery','supply-chain'].includes(kind)||![profileId,testId,environmentId].every(v=>valid(v,id))||![revisionSha256,fixtureSha256].every(v=>valid(v,sha))||!config||typeof checkCapacity!=='function'||typeof verifyReport!=='function')throw Error('Invalid profile');
 let definition,run,pass,fail,contractSha256;
 if(kind==='recovery'){
  const scenario=structuredClone(config.scenario),adapter={...config.adapter},verifyObservation=config.verifyObservation;
  if(!scenario||adapter.environmentId!==environmentId||adapter.revisionSha256!==revisionSha256||adapter.scenarioId!==scenario.id||adapter.fault!==scenario.fault||[adapter.baseline,adapter.exercise,adapter.cleanup,verifyObservation].some(v=>typeof v!=='function'))throw Error('Invalid recovery registration');
  const containment=normalizeRecoveryContainment(scenario.containment);
  if(containment)scenario.containment=containment;
  definition={scenario};
  contractSha256=hash({kind:'recovery-v1',version:1,testId,environmentId,scenario:{
   id:scenario.id,fault:scenario.fault,maxRecoveryMs:scenario.maxRecoveryMs,maxLostRecords:scenario.maxLostRecords,
   ...(containment?{containment}:{}),
  }});
  pass='DECLARED_RECOVERY_CHECKS_PASSED';fail='VERIFIED_FAILURE';
  run=(c,signal)=>qualifyRecovery({scope:{mode:'isolated-test',revisionSha256,environmentId},scenario,adapter:{
   ...adapter,baseline:(ctx,s)=>adapter.baseline({...ctx,runId:c.runId},s),exercise:(ctx,s)=>adapter.exercise({...ctx,runId:c.runId},s),cleanup:ctx=>adapter.cleanup({...ctx,runId:c.runId})
  },verifyObservation:o=>verifyObservation(o,structuredClone(c)),checkCapacity,signal});
 }else{
  const artifactSha256=config.artifactSha256,collect=config.collect,p=config.policy;
  if(!valid(artifactSha256,sha)||typeof collect!=='function'||!p?.keys||!p.requiredTools||!Number.isSafeInteger(p.maxAgeMs)||p.maxAgeMs<1||p.maxAgeMs>31536000000)throw Error('Invalid supply chain registration');
  const keys=Object.entries(p.keys);
  if(!keys.length||keys.length>100)throw Error('Invalid trust roots');
  const policy={maxAgeMs:p.maxAgeMs,requiredTools:structuredClone(p.requiredTools),keys:Object.fromEntries(keys.sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>{
   if(!valid(k,id)||!Array.isArray(v.kinds)||!v.kinds.length||v.kinds.some(x=>!supplyChecks.includes(x)))throw Error('Invalid signer');
   const key=createPublicKey(v.publicKey);if(key.asymmetricKeyType!=='ed25519')throw Error('Invalid public key');
   return [k,{publicKey:key.export({type:'spki',format:'pem'}),kinds:[...new Set(v.kinds)].sort()}];
  }))};
  definition={artifactSha256,policy};
  contractSha256=hash({kind,version:1,testId,environmentId,maxAgeMs:policy.maxAgeMs,
   requiredTools:supplyChecks.map(check=>policy.requiredTools[check]),keys:policy.keys});
  pass='DECLARED_SIGNED_EVIDENCE_VERIFIED';fail='VERIFIED_FINDINGS';
  run=async(c,signal)=>{
   const data=await collect(structuredClone(c),signal);
   if(signal?.aborted||data?.runId!==c.runId||data.revisionSha256!==revisionSha256||data.definitionSha256!==c.definitionSha256||data.artifactSha256!==artifactSha256||!Array.isArray(data.evidence)||data.evidence.length>30)throw Error('Evidence context mismatch');
   return verifySupplyChain({artifactSha256,revisionSha256,policy,evidence:data.evidence});
  };
 }
 const definitionSha256=hash({kind,version:1,testId,environmentId,fixtureSha256,definition});
 const bound=c=>c?.profileId===profileId&&c.revisionSha256===revisionSha256&&c.definitionSha256===definitionSha256&&valid(c.runId,id);
 const status=r=>r?.status===pass?'PASSED':r?.status===fail?'FAILED':null;
 return Object.freeze({kind,id:profileId,definitionSha256,contractSha256,async execute(c,signal){
  if(!bound(c)||signal?.aborted||await checkCapacity()!==true||signal?.aborted)throw Error('Execution refused');
  const report=await run(c,signal),observed=status(report);
  if(!observed||signal?.aborted)throw Error('Incomplete engine result');
  return {...c,testId,environmentId,status:observed,report,evidenceId:hash({runId:c.runId,report})};
 },async verify(o,c,signal){
  if(!bound(c)||!bound(o)||o.runId!==c.runId||o.testId!==testId||o.environmentId!==environmentId||!status(o.report)||status(o.report)!==o.status||o.evidenceId!==hash({runId:c.runId,report:o.report}))return false;
  return !signal?.aborted&&await verifyReport(structuredClone(o.report),{...c,testId,environmentId},signal)===true&&!signal?.aborted;
 }});
}
export function compareReviewedRecoveryRevisions(options){
 if(options?.before?.profile?.kind!=='recovery'||options?.after?.profile?.kind!=='recovery'){
  return {schemaVersion:1,status:'CONTRACT_MISMATCH',checks:[],productionReady:false,deploymentAuthorized:false};
 }
 return compareReviewedFixtureRevisions({...options,findings:recoveryFindings});
}

export function compareReviewedSupplyChainRevisions(options){
 if(options?.before?.profile?.kind!=='supply-chain'||options?.after?.profile?.kind!=='supply-chain'){
  return {schemaVersion:1,status:'CONTRACT_MISMATCH',checks:[],productionReady:false,deploymentAuthorized:false};
 }
 return compareReviewedFixtureRevisions({...options,findings(report){
  if(!Array.isArray(report?.results)||report.results.length!==supplyChecks.length)return null;
  const results=new Map(report.results.map(item=>[item.kind,item]));
  const checks=[];
  for(const checkId of supplyChecks){
   const status=results.get(checkId)?.status;
   if(status!=='SIGNED_EVIDENCE_VERIFIED'&&!(checkId==='vulnerability-scan'&&status==='VERIFIED_FINDINGS'))return null;
   checks.push({checkId,issues:status==='VERIFIED_FINDINGS'?[{rule:status}]:[]});
  }
  return checks;
 }});
}
