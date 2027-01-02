import {createHash} from 'node:crypto';
import {mkdtemp,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runGuestProcess} from './guest-sandbox.js';
import {validateV8JitTranslationReport} from './fixed-v8-jit-translation.js';
import {validateJavaJitTranslationReport} from './fixed-java-jit-translation.js';
import {validateNativeTranslationReport} from './fixed-native-translation-validation.js';

const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const bridge=fileURLToPath(new URL('./z3-formal-bridge.py',import.meta.url));
const num=n=>'(_ bv'+n+' 32)';
const op=(f,a,b)=>'('+f+' '+a+' '+b+')';
const add=(a,b)=>op('bvadd',a,b),mul=(n,b)=>op('bvmul',num(n),b),and=(a,n)=>op('bvand',a,num(n));
const initial=add(op('bvxor',add(mul(17,'x'),mul(13,'y')),op('bvshl','n',num(3))),'(ite (= '+and('n',1)+' '+num(0)+') '+mul(3,'x')+' '+mul(5,'y')+')');
const times=i=>and(add('n',num(i)),15);
const loop=[0,1,2,3].reduce((prior,i)=>mul(3,add(prior,times(i))),initial);
const closed=[81,27,9,3].reduce((prior,c,i)=>add(prior,mul(c,times(i))),mul(81,initial));
function fixedQuery(mutant){
 const candidate=mutant?'(ite (and (= x '+num(7)+') (= y '+num(11)+')) '+add(loop,num(1))+' '+loop+')':loop;
 return '(set-logic QF_BV)\n(set-option :timeout 2500)\n(declare-const x (_ BitVec 32))\n(declare-const y (_ BitVec 32))\n'+
 '(define-fun n () (_ BitVec 32) '+add('x','y')+')\n(assert (bvule x '+num(15)+'))\n(assert (bvule y '+num(15)+'))\n'+
 '(assert (not (= '+candidate+' '+closed+')))\n(check-sat)\n';
}
async function solve(query,config,signal){
 if(signal?.aborted||process.platform!=='linux'||!process.getuid||process.getuid()===0||await realpath(config.library)!==config.library)return null;
 const root=await mkdtemp(join(tmpdir(),'testlab-fixed-translation-z3-'));
 try{
  const path=join(root,'fixed.smt2');await writeFile(path,query,{flag:'wx',mode:0o600});
  const result=await runGuestProcess('/usr/bin/python3',['-I','-B',bridge,config.library,config.librarySha256,config.version,path],{timeoutMs:5000,outputLimit:4096,signal});
  if(signal?.aborted||!result.cleanupVerified||result.timedOut||result.exitCode!==0||result.error||result.truncated)return null;
  const parsed=JSON.parse(result.stdout);return parsed.version===config.version&&['sat','unsat'].includes(parsed.status)?parsed.status:null;
 }finally{await rm(root,{recursive:true,force:true});}
}
/** Internal fixed formula only; no arbitrary SMT-LIB, user code or solver flags. */
export async function evaluateFixedNativeTranslationModel({report,language,revisionSha256,toolchainSha256,config,signal}={}){
 const unconfirmed=reason=>({status:'INCONCLUSIVE',reason,productionReady:false,deploymentAuthorized:false});
 if(!(language==='javascript'?validateV8JitTranslationReport(report,revisionSha256,toolchainSha256):language==='java'?validateJavaJitTranslationReport(report,revisionSha256,toolchainSha256):validateNativeTranslationReport(report,language,revisionSha256,toolchainSha256)))return unconfirmed('NATIVE_DOMAIN_UNCONFIRMED');
 if(!config||typeof config.library!=='string'||!isAbsolute(config.library)||typeof config.librarySha256!=='string'||!sha.test(config.librarySha256)||typeof config.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(config.version))return unconfirmed('PINNED_SOLVER_REQUIRED');
 const queries=[fixedQuery(false),fixedQuery(true)];
 let results;
 try{results=[];for(const query of queries)results.push(await solve(query,config,signal));}
 catch{return unconfirmed('SOLVER_UNCONFIRMED');}
 if(results[0]!=='unsat'||results[1]!=='sat')return unconfirmed('SOLVER_AND_DOMAIN_WITNESS_DISAGREE');
 return {status:'PROVEN_WITHIN_STATED_ASSUMPTIONS',scope:'FIXED_FINITE_UINT32_RECURRENCE_ONLY',revisionSha256,language,toolchainSha256,
  assumptions:['Both inputs are integers in the inclusive range 0..15.',language==='python'?'All fixed CPython intermediate integer values in this domain fit unsigned 32-bit range, so the declared bitvector operations agree with exact integers.':language==='javascript'?'All fixed V8 Number and bitwise intermediate values in this domain are nonnegative and fit signed 32-bit range, so the declared bitvector operations agree with exact native results.':language==='java'?'All fixed Java signed int intermediate values in this domain are nonnegative and fit signed 32-bit range, so the declared bitvector operations agree with native integer semantics.':'Arithmetic uses the declared unsigned 32-bit operations.','The registered native reports exhaustively cover the same finite domain. No proof of compiler correctness.'],
  nativeReportSha256:hash(JSON.stringify(report)),oracleSha256:report.oracleSha256,querySha256:queries.map(hash),
  solver:{name:'Z3',version:config.version,librarySha256:config.librarySha256,results},counterexample:report.variants[2].firstMismatch,domainCount:256,
  productionReady:false,deploymentAuthorized:false};
}
