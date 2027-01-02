import {proveRustIntegerLoopProgress} from './rust-interval-analysis.js';
import {proveDartIntegerLoopProgress} from './dart-interval-analysis.js';
import {proveCSharpIntegerLoopProgress} from './csharp-interval-analysis.js';
import {proveJavaIntegerLoopProgress} from './java-interval-analysis.js';
import {proveNativeCIntegerLoopProgress} from './native-c-interval-analysis.js';
import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {proveClosedIntegerLoopProgress} from './closed-integer-loop-progress.js';
import {proveGoIntegerLoopProgress} from './go-interval-analysis.js';
import {provePythonIntegerLoopProgress} from './python-interval-analysis.js';
import {registeredScriptIntervalToolchainSha256} from './integer-interval-sample-adapter.js';
const sha=/^[a-f0-9]{64}$/,ident=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x)),same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const interval=v=>exact(v,'max,min')&&Number.isSafeInteger(v.min)&&Number.isSafeInteger(v.max)&&v.min<=v.max;
const osPath=v=>typeof v==='string'&&isAbsolute(v)&&!v.includes('\0')&&!v.split('/').includes('..');
const suffix={javascript:'js',typescript:'ts',python:'py',go:'go',c:'c',cpp:'cpp',java:'java',csharp:'cs',dart:'dart',rust:'rs'};
const reasons=/^[A-Z][A-Z0-9_]{0,79}$/;
export function createLoopProgressSampleAdapter(language,options={}){
 if(!Object.hasOwn(suffix,language)||!options||Object.keys(options).some(k=>!['inputs','maxIterations','expectedToolchainSha256','binary','solver','library'].includes(k))||!options.inputs||typeof options.inputs!=='object'||Array.isArray(options.inputs)||!Number.isSafeInteger(options.maxIterations)||options.maxIterations<0||options.maxIterations>1_000_000||
 !sha.test(options.expectedToolchainSha256??'')||!exact(options.solver,'library,librarySha256,version')||!osPath(options.solver.library)||!sha.test(options.solver.librarySha256??'')||typeof options.solver.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(options.solver.version))throw Error('Pinned loop proof configuration required');
 const keys=Object.keys(options.inputs);if(keys.length!==1||!ident.test(keys[0])||!interval(options.inputs[keys[0]]))throw Error('Exactly one declared loop parameter required');
 const inputs={[keys[0]]:{min:options.inputs[keys[0]].min,max:options.inputs[keys[0]].max}},maxIterations=options.maxIterations,expectedToolchainSha256=options.expectedToolchainSha256,binary=options.binary,library=options.library,solver=structuredClone(options.solver);
 const clang=['c','cpp'].includes(language),native=clang||['python','go','java','csharp','dart','rust'].includes(language);
 if(library!==undefined&&(!clang||!osPath(library)))throw Error('Invalid native loop library');
 if(native?!osPath(binary):binary!==undefined||expectedToolchainSha256!==registeredScriptIntervalToolchainSha256)throw Error('Pinned loop frontend required');
 const configSha256=digest({language,inputs,maxIterations,expectedToolchainSha256,solver}),pathPattern=new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+suffix[language]+'$');
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!pathPattern.test(sample.path)||typeof sample.revisionSha256!=='string'||!sha.test(sample.revisionSha256)||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Invalid immutable loop sample');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid UTF-8 loop source');
  return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,observation,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,configSha256,maxIterations,scope:'SINGLE_CLOSED_MONOTONE_INTEGER_LOOP',executed:false,sourceProved:false,universalTerminationProved:false,observation,reason});
 function positive(r,bound){
  const p=r?.proof,range=p?.range,s=r?.solver;
  if(!p||!Number.isSafeInteger(p.bound)||p.bound<0||p.bound>maxIterations||!['INCREASING','DECREASING'].includes(p.direction)||!Number.isSafeInteger(p.step)||p.step<1||!Number.isSafeInteger(p.guardBoundary)||typeof p.inclusive!=='boolean'||typeof p.entryMayIterate!=='boolean'||p.entryMayIterate!==(p.bound>0)||!interval(p.orientedEnvelope)||
   !exact(range,'endByte,path,startByte')||range.path!==bound.path||!Number.isSafeInteger(range.startByte)||!Number.isSafeInteger(range.endByte)||range.startByte<0||range.endByte<=range.startByte||range.endByte>bound.source.length||
   !sha.test(r.querySha256??'')||s?.name!=='Z3'||s.version!==solver.version||s.librarySha256!==solver.librarySha256||s.status!=='unsat')return null;
  return {proof:{bound:p.bound,range:{path:range.path,startByte:range.startByte,endByte:range.endByte},direction:p.direction,step:p.step,guardBoundary:p.guardBoundary,inclusive:p.inclusive,entryMayIterate:p.entryMayIterate,orientedEnvelope:p.orientedEnvelope},querySha256:r.querySha256,solver:{name:'Z3',version:solver.version,librarySha256:solver.librarySha256,status:'unsat'}};
 }
 return {id:'isolated-'+language+'-closed-loop-progress',language,mode:'closed-monotone-loop-progress',toolchain:'loop:'+configSha256,passingStatuses:Object.freeze(['LOOP_BOUND_CONFIRMED']),bind,
  canonicalize(report,bound){
   if(!report||!['LOOP_BOUND_CONFIRMED','INCONCLUSIVE'].includes(report.status))return null;
   const ok=report.status==='LOOP_BOUND_CONFIRMED',o=ok?positive(report.observation,bound):null;if(ok?!o:!reasons.test(report.reason??''))return null;
   const canonical=evidence(bound,report.status,o,ok?null:report.reason);return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const input={path:bound.path,source:Buffer.from(bound.source).toString('utf8'),sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,inputs};
   let r;if(language==='go')r=await proveGoIntegerLoopProgress({...input,expectedToolchainSha256},solver,{workerPath:binary});else if(language==='python')r=await provePythonIntegerLoopProgress({...input,expectedToolchainSha256},solver,{pythonPath:binary});else if(language==='rust')r=await proveRustIntegerLoopProgress({...input,expectedToolchainSha256},solver,{rustcPath:binary});else if(language==='dart')r=await proveDartIntegerLoopProgress({...input,expectedToolchainSha256},solver,{dartPath:binary});else if(language==='csharp')r=await proveCSharpIntegerLoopProgress({...input,expectedToolchainSha256},solver,{dotnetPath:binary});else if(language==='java')r=await proveJavaIntegerLoopProgress({...input,expectedToolchainSha256},solver,{javaPath:binary});else if(clang)r=await proveNativeCIntegerLoopProgress({...input,language,expectedToolchainSha256},solver,{compilerPath:binary,libraryPath:library});else r=await proveClosedIntegerLoopProgress(input,solver);
   if(!['CLOSED_MONOTONE_LOOP_BOUND_VERIFIED','CLOSED_LOOP_GUARD_UNREACHABLE'].includes(r?.status))return evidence(bound,'INCONCLUSIVE',null,reasons.test(r?.reason??'')?r.reason:'LOOP_PROGRESS_UNCONFIRMED');
   if(r.executedCustomerSource!==false||r.sourceProved!==false||r.universalTerminationProved!==false||r.scope?.sourceSha256!==bound.sourceSha256||r.scope.revisionSha256!==bound.revisionSha256||r.scope.path!==bound.path||!same(r.scope.inputIntervals,inputs))throw Error('Unconfirmed loop scope');
   if(r.proof.bound>maxIterations)return evidence(bound,'INCONCLUSIVE',null,'APPROVED_LOOP_BOUND_NOT_CONFIRMED');
   const o=positive(r,bound);if(!o)throw Error('Invalid loop proof observation');return evidence(bound,'LOOP_BOUND_CONFIRMED',o,null);
  }
 };
}
