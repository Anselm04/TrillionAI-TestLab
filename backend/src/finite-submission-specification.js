import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {SubmissionAdmission} from './submission-admission.js';
import {verifyFiniteSpecification,compareFiniteSpecificationObservations} from './finite-specification-coverage.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[0-9a-f]{64}$/;
const v=varName=>({var:varName}),n=value=>({value}),plus=(left,right)=>({op:'add',left,right}),le=(left,right)=>({op:'le',left,right}),and=(...args)=>({op:'and',args}),not=arg=>({op:'not',arg});
const settings={
 bytes:{tenantBytes:4,globalBytes:6,tenantCount:2,globalCount:3},
 counts:{tenantBytes:100,globalBytes:100,tenantCount:3,globalCount:4},
 custody:{tenantBytes:4,globalBytes:6,tenantCount:3,globalCount:4}
};
export function fixedSubmissionSpecification(revisionSha256,mode){
 if(typeof revisionSha256!=='string'||!sha.test(revisionSha256)||!Object.hasOwn(settings,mode))throw Error('Invalid fixed admission specification');
 if(mode==='custody'){
  const admitted={op:'eq',left:v('mutation'),right:n(0)};
  return {revisionSha256,domain:[{name:'mutation',min:0,max:8}],assumption:{op:'true'},clauses:[{id:'intact-custody-admit',authority:'registered-submission-custody-specification',guard:admitted,expect:true},{id:'damaged-custody-refuse',authority:'registered-submission-custody-specification',guard:not(admitted),expect:false}]};
 }
 const bytes=mode==='bytes',policy=settings[mode],
 domain=bytes?[{name:'tenant',min:0,max:4},{name:'foreign',min:0,max:4},{name:'candidate',min:0,max:5}]:[{name:'tenant',min:0,max:3},{name:'foreign',min:0,max:3}];
 const total=plus(v('tenant'),v('foreign')),candidate=bytes?v('candidate'):n(1),
 assumption=le(total,n(bytes?policy.globalBytes:policy.globalCount)),
 admitted=and(le(plus(v('tenant'),candidate),n(bytes?policy.tenantBytes:policy.tenantCount)),le(plus(total,candidate),n(bytes?policy.globalBytes:policy.globalCount)));
 return {revisionSha256,domain,assumption,clauses:[{id:'admit-within-budget',authority:'registered-submission-specification',guard:admitted,expect:true},{id:'reject-outside-budget',authority:'registered-submission-specification',guard:not(admitted),expect:false}]};
}
const sourceFiles=['submission-admission.js','submission-manifest.js','immutable-node-runner.js','finite-submission-specification.js','finite-specification-coverage.js'];
async function closure(){
 const rows=[];for(const name of sourceFiles)rows.push({name,sha256:hash(await readFile(new URL(name,import.meta.url)))});
 return hash(JSON.stringify(rows));
}
const entry=(bytes,serial)=>({type:'file',path:'fixture-'+serial+'.txt',bytes,sha256:hash('synthetic-'+bytes+'-'+serial)});
// Each projection uses a fresh actual SQLite ledger, actual original
// reserve and reopened admission. A refusal must not change either table.
// Both sides coherently removed or a fully rewritten policy+authority are
// explicitly outside this bounded single/paired corruption domain.
async function observeCustodyDomain(root,signal){
 const policy=settings.custody,observations=[];
 const mutations=[
  null,
  'UPDATE submissions SET bytes=1',
  'UPDATE submission_reservation_custody SET bytes=1',
  'DELETE FROM submissions',
  'DELETE FROM submission_reservation_custody',
  "UPDATE submissions SET state='UNCERTAIN'",
  "UPDATE submissions SET bytes=7; UPDATE submission_reservation_custody SET bytes=7",
  "UPDATE submission_policy SET policy=json_set(policy,'$.globalBytes',10)",
  'DELETE FROM submission_policy; DELETE FROM submission_reservation_custody'
 ];
 const snapshot=path=>{const db=new DatabaseSync(path,{readOnly:true});try{return {rows:db.prepare('SELECT * FROM submissions ORDER BY id').all(),custody:db.prepare('SELECT * FROM submission_reservation_custody ORDER BY id').all(),policy:db.prepare('SELECT * FROM submission_policy ORDER BY id').all()};}finally{db.close();}};
 for(const [mutation,sql] of mutations.entries()){
  if(signal?.aborted)throw Error('Cancelled');
  const path=join(root,'custody-'+mutation+'.sqlite'),ledger=new SubmissionAdmission(path,policy);
  try{ledger.reserve({tenantId:'tenant-a',entries:[entry(2,0)]});}finally{ledger.close();}
  if(sql){const db=new DatabaseSync(path);try{db.exec(sql);}finally{db.close();}}
  const before=snapshot(path);let reopened,value=false;
  try{
   reopened=new SubmissionAdmission(path,policy);
   const accepted=reopened.reserve({tenantId:'tenant-a',entries:[entry(1,1)]});
   value=reopened.get('tenant-a',accepted.id)?.state==='RESERVED';
   if(!value)throw Error('Accepted reservation unconfirmed');
  }catch(e){if(!['Persistent submission policy mismatch','Submission reservation accounting mismatch'].includes(e.message))throw e;}
  finally{reopened?.close();}
  const after=snapshot(path);
  if(value){
   if(after.rows.length!==before.rows.length+1||after.custody.length!==before.custody.length+1||JSON.stringify(after.rows)!==JSON.stringify(after.custody))throw Error('Paired reservation not committed');
  }else if(JSON.stringify(before)!==JSON.stringify(after))throw Error('Refused reservation changed custody');
  observations.push({input:{mutation},value});
 }
 return observations;
}
export async function verifyFixedSubmissionSpecification({revisionSha256,mode,config,approval,authorPublicKey,reviewerPublicKey,signal}={}){
 const flags={productionReady:false,deploymentAuthorized:false,liveCustomerSource:false};
 let specification;
 try{specification=fixedSubmissionSpecification(revisionSha256,mode);}catch{return {status:'INCONCLUSIVE',reason:'INVALID_SUBMISSION_SPECIFICATION',...flags};}
 const reviewed=await verifyFiniteSpecification(specification,config,{approval,authorPublicKey,reviewerPublicKey,signal});
 if(reviewed.status!=='FINITE_SPECIFICATION_COVERED'||reviewed.authority!=='DISTINCT_SIGNED_KEYS_VERIFIED')return {status:'INCONCLUSIVE',reason:'SPECIFICATION_UNCONFIRMED',reviewed,...flags};
 const before=await closure(),root=await mkdtemp(join(tmpdir(),'testlab-finite-admission-'));
 try{
  const observations=mode==='custody'?await observeCustodyDomain(root,signal):[];let serial=0;const bytes=mode==='bytes',policy=settings[mode];
  if(mode!=='custody')for(let tenant=0;tenant<=(bytes?4:3);tenant++)for(let foreign=0;foreign<=(bytes?4:3);foreign++){
   if(tenant+foreign>(bytes?policy.globalBytes:policy.globalCount))continue;
   for(let candidate=0;candidate<=(bytes?5:0);candidate++){
    if(signal?.aborted)return {status:'INCONCLUSIVE',reason:'CANCELLED',...flags};
    const path=join(root,'admission-'+serial+'.sqlite');serial++;
    let ledger=new SubmissionAdmission(path,policy),closed=false;
    try{
     const reserve=(id,size,i)=>ledger.reserve({tenantId:id,entries:[entry(size,i)]});
     // Each baseline reservation is made through the actual transaction.
     if(bytes){if(tenant)reserve('tenant-a',tenant,0);if(foreign)reserve('tenant-b',foreign,1);}
     else{for(let i=0;i<tenant;i++)reserve('tenant-a',1,i);for(let i=0;i<foreign;i++)reserve('tenant-b',1,10+i);}
     ledger.close();closed=true;ledger=new SubmissionAdmission(path,policy);closed=false;
     let value;
     try{const accepted=reserve('tenant-a',bytes?candidate:1,100);value=ledger.get('tenant-a',accepted.id)?.state==='RESERVED';if(!value)throw Error('Committed admission unconfirmed');}
     catch(e){if(e.message!=='Submission admission budget exceeded')throw e;value=false;}
     ledger.close();closed=true;
     const db=new DatabaseSync(path,{readOnly:true});
     try{
      const rows=db.prepare('SELECT tenant, COUNT(*) AS count, COALESCE(SUM(bytes),0) AS bytes, SUM(CASE WHEN state=\'RESERVED\' THEN 0 ELSE 1 END) AS other FROM submissions GROUP BY tenant').all();
      const a=rows.find(r=>r.tenant==='tenant-a'),b=rows.find(r=>r.tenant==='tenant-b');
      if(rows.some(r=>!['tenant-a','tenant-b'].includes(r.tenant)||r.other!==0)||
       (a?.count??0)!==(bytes?Number(tenant>0):tenant)+Number(value)||(b?.count??0)!==(bytes?Number(foreign>0):foreign)||
       (a?.bytes??0)!==tenant+(value?(bytes?candidate:1):0)||(b?.bytes??0)!==foreign)throw Error('Admission accounting mismatch after reopen');
     }finally{db.close();}
     observations.push({input:bytes?{tenant,foreign,candidate}:{tenant,foreign},value});
    }finally{if(!closed)ledger.close();}
   }
  }
  if(signal?.aborted||before!==await closure())return {status:'INCONCLUSIVE',reason:'IMPLEMENTATION_CHANGED',...flags};
  const conformance=compareFiniteSpecificationObservations(specification,observations);
  return {status:conformance.status==='FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH'?'FIXED_SUBMISSION_SPECIFICATION_MATCHED':conformance.status==='FINITE_IMPLEMENTATION_MISMATCH'?'FIXED_SUBMISSION_SPECIFICATION_MISMATCH':'INCONCLUSIVE',mode,sourceClosureSha256:before,reviewed,conformance,observations,...flags};
 }catch{return {status:'INCONCLUSIVE',reason:'ADMISSION_OBSERVATION_UNCONFIRMED',...flags};}finally{await rm(root,{recursive:true,force:true});}
}
