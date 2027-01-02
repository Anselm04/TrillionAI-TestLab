import {createHash,createPublicKey,verify,sign} from 'node:crypto';
import {mkdtemp,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runGuestProcess} from './guest-sandbox.js';
const sha=/^[0-9a-f]{64}$/,id=/^[A-Za-z][A-Za-z0-9._:-]{0,63}$/;
const hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x));
const bridge=fileURLToPath(new URL('./z3-formal-bridge.py',import.meta.url));
const flags={sourceConformance:'NOT_ASSESSED',completeness:'NO_GENERAL_COMPLETENESS_CLAIM',productionReady:false,deploymentAuthorized:false};
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const boundedInt=x=>Number.isSafeInteger(x)&&x>=-1000&&x<=1000;
const int=x=>x<0?'(- '+(-x)+')':String(x);
const operators=new Set(['eq','ne','lt','le','gt','ge']);
const fail=reason=>({status:'SPECIFICATION_INCONCLUSIVE',reason,...flags});
function normalize(input){
 if(!exact(input,'assumption,clauses,domain,revisionSha256')||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||!Array.isArray(input.domain)||input.domain.length<1||input.domain.length>4||!Array.isArray(input.clauses)||input.clauses.length<1||input.clauses.length>16)throw Error('Invalid finite specification');
 const names=new Set();let size=1;
 const domain=input.domain.map(r=>{
  if(!exact(r,'max,min,name')||typeof r.name!=='string'||!id.test(r.name)||names.has(r.name)||!boundedInt(r.min)||!boundedInt(r.max)||r.min>r.max)throw Error('Invalid finite domain');
  names.add(r.name);size*=r.max-r.min+1;if(size>4096)throw Error('Finite domain budget exceeded');return {name:r.name,min:r.min,max:r.max};
 });
 let work=0;
 function term(t,depth=0){
  if(++work>512||depth>8)throw Error('Specification term budget');
  if(exact(t,'value')&&boundedInt(t.value))return {value:t.value};
  if(exact(t,'var')&&names.has(t.var))return {var:t.var};
  if(exact(t,'left,op,right')&&['add','sub'].includes(t.op))return {op:t.op,left:term(t.left,depth+1),right:term(t.right,depth+1)};
  throw Error('Invalid predicate term');
 }
 function predicate(p,depth=0){
  if(++work>512||depth>8)throw Error('Specification predicate budget');
  if(exact(p,'op')&&['true','false'].includes(p.op))return {op:p.op};
  if(exact(p,'left,op,right')&&operators.has(p.op))return {op:p.op,left:term(p.left),right:term(p.right)};
  if(exact(p,'arg,op')&&p.op==='not')return {op:'not',arg:predicate(p.arg,depth+1)};
  if(exact(p,'args,op')&&['and','or'].includes(p.op)&&Array.isArray(p.args)&&p.args.length>=2&&p.args.length<=8)return {op:p.op,args:p.args.map(x=>predicate(x,depth+1))};
  throw Error('Unsupported finite predicate');
 }
 const assumption=predicate(input.assumption),ids=new Set();
 const clauses=input.clauses.map(c=>{
  if(!exact(c,'authority,expect,guard,id')||typeof c.id!=='string'||!id.test(c.id)||ids.has(c.id)||typeof c.authority!=='string'||(c.authority!==''&&!id.test(c.authority))||!(typeof c.expect==='boolean'||boundedInt(c.expect)))throw Error('Invalid specification clause');
  ids.add(c.id);return {id:c.id,authority:c.authority,guard:predicate(c.guard),expect:c.expect};
 });
 return {revisionSha256:input.revisionSha256,domain,assumption,clauses};
}
function truth(p,env){
 if(p.op==='true'||p.op==='false')return p.op==='true';
 if(p.op==='and')return p.args.every(x=>truth(x,env));
 if(p.op==='or')return p.args.some(x=>truth(x,env));
 if(p.op==='not')return !truth(p.arg,env);
 const get=t=>Object.hasOwn(t,'value')?t.value:Object.hasOwn(t,'var')?env[t.var]:t.op==='add'?get(t.left)+get(t.right):get(t.left)-get(t.right),a=get(p.left),b=get(p.right);
 switch(p.op){case 'eq':return a===b;case 'ne':return a!==b;case 'lt':return a<b;case 'le':return a<=b;case 'gt':return a>b;case 'ge':return a>=b;}
 throw Error('Unknown predicate');
}
function enumerate(model){
 const clauses=model.clauses,seen=new Map(clauses.map(c=>[c.id,{id:c.id,authority:c.authority,applicable:0,firstWitness:null}]));
 let domainStates=0,assumed=0,uncovered=0,conflicting=0,uncoveredWitness=null,conflictingWitness=null;
 const visit=(idx,env)=>{
  if(idx<model.domain.length){
   const {name,min,max}=model.domain[idx];
   for(let x=min;x<=max;x++)visit(idx+1,{...env,[name]:x});
   return;
  }
  domainStates++;if(!truth(model.assumption,env))return;assumed++;
  const active=clauses.filter(c=>truth(c.guard,env));
  for(const c of active){const row=seen.get(c.id);row.applicable++;row.firstWitness??=env;}
  if(!active.length){uncovered++;uncoveredWitness??=env;}
  if(new Set(active.map(c=>c.expect)).size>1){conflicting++;conflictingWitness??={input:env,requirements:active.map(c=>({id:c.id,expect:c.expect}))};}
 };
 visit(0,{});
 const rows=[...seen.values()].map(row=>({...row,vacuous:row.applicable===0,missingAuthority:row.authority===''}));
 return {domainStates,assumed,uncovered,conflicting,uncoveredWitness,conflictingWitness,rows};
}
function resultOf(model){
 const observations=enumerate(model),specificationSha256=digest(model),{assumed,uncovered,conflicting,rows}=observations;
 const status=!assumed?'SPECIFICATION_VACUOUS_ASSUMPTION':conflicting?'SPECIFICATION_CONTRADICTION':uncovered||rows.some(r=>r.vacuous||r.missingAuthority)?'SPECIFICATION_GAPS':'FINITE_SPECIFICATION_COVERED';
 return {status,specificationSha256,revisionSha256:model.revisionSha256,observations,authority:'NOT_VERIFIED',solver:'NOT_RUN',...flags};
}
export function assessFiniteSpecification(input){return resultOf(normalize(input));}
function keyDigest(key){return hash(key.export({type:'spki',format:'der'}));}
const envelope=(model,author,reviewer)=>Buffer.from('TestLab finite specification authority v1\0'+JSON.stringify({revisionSha256:model.revisionSha256,specificationSha256:digest(model),authorKeySha256:keyDigest(author),reviewerKeySha256:keyDigest(reviewer)}));
function checkKeys(author,reviewer){
 if(author?.type!=='public'||reviewer?.type!=='public'||author.asymmetricKeyType!=='ed25519'||reviewer.asymmetricKeyType!=='ed25519'||keyDigest(author)===keyDigest(reviewer))throw Error('Distinct independent approval keys required');
}
export function signFiniteSpecificationRole(input,{role,privateKey,authorPublicKey,reviewerPublicKey}={}){
 const model=normalize(input);checkKeys(authorPublicKey,reviewerPublicKey);
 if(!['author','reviewer'].includes(role)||privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519')throw Error('Approval role and one Ed25519 private key required');
 const actual=createPublicKey(privateKey),expected=role==='author'?authorPublicKey:reviewerPublicKey;
 if(keyDigest(actual)!==keyDigest(expected))throw Error('Approval key does not match role');
 return sign(null,envelope(model,authorPublicKey,reviewerPublicKey),privateKey).toString('base64');
}
function validApproval(model,approval,author,reviewer){
 try{checkKeys(author,reviewer);if(!exact(approval,'authorSignature,reviewerSignature')||Object.values(approval).some(x=>typeof x!=='string'||!(/^[A-Za-z0-9+/]{86}==$/.test(x))))return false;
  const p=envelope(model,author,reviewer);
  return verify(null,p,author,Buffer.from(approval.authorSignature,'base64'))&&verify(null,p,reviewer,Buffer.from(approval.reviewerSignature,'base64'));
 }catch{return false;}
}
export function verifyFiniteSpecificationAuthority(input,approval,{authorPublicKey,reviewerPublicKey}={}){
 try{return validApproval(normalize(input),approval,authorPublicKey,reviewerPublicKey);}catch{return false;}
}
function compileQueries(model){
 const symbols=new Map(model.domain.map((r,i)=>[r.name,'x'+i]));
 const op=(name,...xs)=>'('+name+' '+xs.join(' ')+')';
 const cv=t=>Object.hasOwn(t,'value')?int(t.value):Object.hasOwn(t,'var')?symbols.get(t.var):op(t.op==='add'?'+':'-',cv(t.left),cv(t.right));
 function expr(p){
  if(['true','false'].includes(p.op))return p.op;
  if(['and','or'].includes(p.op))return op(p.op,...p.args.map(expr));
  if(p.op==='not')return op('not',expr(p.arg));
  const operators={eq:'=',ne:'distinct',lt:'<',le:'<=',gt:'>',ge:'>='};
  return op(operators[p.op],cv(p.left),cv(p.right));
 }
 const preamble=['(set-logic QF_LIA)','(set-option :timeout 2500)',...model.domain.flatMap(r=>['(declare-const '+symbols.get(r.name)+' Int)',op('assert',op('and',op('<=',int(r.min),symbols.get(r.name)),op('<=',symbols.get(r.name),int(r.max))))]),op('assert',expr(model.assumption))];
 const clauses=model.clauses.map(c=>expr(c.guard));
 const conflicts=[];
 for(let i=0;i<clauses.length;i++)for(let j=i+1;j<clauses.length;j++)if(model.clauses[i].expect!==model.clauses[j].expect)conflicts.push(op('and',clauses[i],clauses[j]));
 const or=xs=>xs.length===0?'false':xs.length===1?xs[0]:op('or',...xs);
 const items=[{id:'assumption',expr:'true'},{id:'uncovered',expr:op('not',or(clauses))},{id:'contradictory',expr:or(conflicts)},...model.clauses.map((c,i)=>({id:'clause:'+c.id,expr:clauses[i]}))];
 return items.map(x=>({id:x.id,query:[...preamble,op('assert',x.expr),'(check-sat)',''].join('\n')}));
}
export async function verifyFiniteSpecification(input,config,{approval,authorPublicKey,reviewerPublicKey,signal}={}){
 let model;try{model=normalize(input);}catch{return fail('INVALID_SPECIFICATION');}
 const report=resultOf(model);
 if(!validApproval(model,approval,authorPublicKey,reviewerPublicKey))return {...report,status:'SPECIFICATION_INCONCLUSIVE',reason:'INDEPENDENT_AUTHORITY_UNCONFIRMED'};
 if(signal?.aborted||!config||typeof config.library!=='string'||!isAbsolute(config.library)||typeof config.librarySha256!=='string'||!sha.test(config.librarySha256)||typeof config.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(config.version)||process.platform!=='linux'||!process.getuid||process.getuid()===0)return {...report,status:'SPECIFICATION_INCONCLUSIVE',reason:'PINNED_SOLVER_REQUIRED'};
 const facts=report.observations,expected=[facts.assumed>0,facts.uncovered>0,facts.conflicting>0,...facts.rows.map(c=>c.applicable>0)];
 const queries=compileQueries(model),results=[];
 let root;
 try{
  if(await realpath(config.library)!==config.library)throw Error('Unconfirmed solver path');
  root=await mkdtemp(join(tmpdir(),'testlab-finite-specification-'));
  for(let i=0;i<queries.length;i++){
   if(signal?.aborted)throw Error('Cancelled');
   const {id,query}=queries[i];if(Buffer.byteLength(query)>65536)throw Error('SMT budget');
   const p=join(root,'model-'+i+'.smt2');await writeFile(p,query,{mode:0o600,flag:'wx'});
   const r=await runGuestProcess('/usr/bin/python3',['-I','-B',bridge,config.library,config.librarySha256,config.version,p],{signal,timeoutMs:5000,outputLimit:4096});
   if(signal?.aborted||!r.cleanupVerified||r.timedOut||r.truncated||r.error||r.exitCode!==0)throw Error('Unconfirmed solver result');
   const parsed=JSON.parse(r.stdout),expect=expected[i]?'sat':'unsat';
   if(parsed.version!==config.version||parsed.status!==expect)return {...report,status:'SPECIFICATION_INCONCLUSIVE',reason:'SOLVER_AND_ENUMERATION_DISAGREE',checks:[...results,{id,expected:expect,actual:parsed.status,querySha256:hash(query)}]};
   results.push({id,expected:expect,actual:parsed.status,querySha256:hash(query)});
  }
  return {...report,authority:'DISTINCT_SIGNED_KEYS_VERIFIED',authorityKeys:{author:keyDigest(authorPublicKey),reviewer:keyDigest(reviewerPublicKey)},solver:{name:'Z3',version:config.version,librarySha256:config.librarySha256,checks:results},scope:'Finite declared integer domain and exact reviewed clauses only'};
 }catch{return {...report,status:'SPECIFICATION_INCONCLUSIVE',reason:'SOLVER_UNCONFIRMED',checks:results};}finally{if(root)await rm(root,{recursive:true,force:true});}
}

// Match observed implementation outputs against every feasible assignment. The
// caller must acquire the implementation outputs separately; this function
// neither executes user code nor grants authority to the observation producer.
export function compareFiniteSpecificationObservations(input,observations){
 const model=normalize(input),report=resultOf(model);
 if(report.status!=='FINITE_SPECIFICATION_COVERED'||!Array.isArray(observations)||observations.length>4096)return {...report,status:'IMPLEMENTATION_CONFORMANCE_INCONCLUSIVE'};
 const expected=new Map(),keys=model.domain.map(d=>d.name);
 const visit=(i,env)=>{
  if(i<model.domain.length){const {name,min,max}=model.domain[i];for(let v=min;v<=max;v++)visit(i+1,{...env,[name]:v});return;}
  if(!truth(model.assumption,env))return;
  expected.set(JSON.stringify(keys.map(k=>env[k])),model.clauses.find(c=>truth(c.guard,env)).expect);
 };
 visit(0,{});
 const seen=new Set(),mismatches=[];
 for(const row of observations){
  if(!exact(row,'input,value')||!row.input||typeof row.input!=='object'||Array.isArray(row.input)||Object.keys(row.input).sort().join(',')!==[...keys].sort().join(',')||!(typeof row.value==='boolean'||boundedInt(row.value))||keys.some(k=>!boundedInt(row.input[k])))return {...report,status:'IMPLEMENTATION_CONFORMANCE_INCONCLUSIVE',reason:'MALFORMED_OBSERVATION'};
  const key=JSON.stringify(keys.map(k=>row.input[k]));
  if(!expected.has(key)||seen.has(key))return {...report,status:'IMPLEMENTATION_CONFORMANCE_INCONCLUSIVE',reason:'UNEXPECTED_OR_DUPLICATE_ASSIGNMENT'};
  seen.add(key);if(expected.get(key)!==row.value)mismatches.push({input:row.input,expected:expected.get(key),actual:row.value});
 }
 if(seen.size!==expected.size)return {...report,status:'IMPLEMENTATION_CONFORMANCE_INCONCLUSIVE',reason:'MISSING_ASSIGNMENTS',expected:expected.size,observed:seen.size};
 return {...report,status:mismatches.length?'FINITE_IMPLEMENTATION_MISMATCH':'FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH',expected:expected.size,observed:seen.size,mismatchCount:mismatches.length,firstMismatch:mismatches[0]??null,observationsSha256:digest(observations),sourceConformance:'FINITE_OBSERVATIONS_ONLY'};
}


// Expose only the admitted integer assignment set, not expected clause
// values. A source-model verifier must derive its own observations.
export function finiteSpecificationAssignments(input,{maxAssignments=64}={}){
 const model=normalize(input),report=resultOf(model);
 if(report.status!=='FINITE_SPECIFICATION_COVERED'||!Number.isSafeInteger(maxAssignments)||maxAssignments<1||maxAssignments>4096||report.observations.assumed>maxAssignments)throw Error('Finite source assignment budget or specification unconfirmed');
 const assignments=[];
 const visit=(i,env)=>{
  if(i<model.domain.length){const {name,min,max}=model.domain[i];for(let n=min;n<=max;n++)visit(i+1,{...env,[name]:n});return;}
  if(truth(model.assumption,env))assignments.push({...env});
 };
 visit(0,{});return {assignments,specificationSha256:report.specificationSha256};
}
