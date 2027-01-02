import {integerModelExtensions,nativeIntegerModelLanguages} from './integer-model-language-registry.js';
import {analyzeRubyIntegerIntervals} from './ruby-interval-analysis.js';
import {analyzePhpIntegerIntervals} from './php-interval-analysis.js';
import {analyzeLuaIntegerIntervals} from './lua-interval-analysis.js';
import {analyzeNativeSingleIntegerIntervals} from './native-single-integer-interval.js';
import {analyzeScalaIntegerIntervals} from './scala-interval-analysis.js';
import {analyzeKotlinIntegerIntervals} from './kotlin-interval-analysis.js';
import {analyzeSwiftIntegerIntervals} from './swift-interval-analysis.js';
import {analyzeRustIntegerIntervals} from './rust-interval-analysis.js';
import {analyzeDartIntegerIntervals} from './dart-interval-analysis.js';
import {analyzeCSharpIntegerIntervals} from './csharp-interval-analysis.js';
import {analyzeJavaIntegerIntervals} from './java-interval-analysis.js';
import {analyzeNativeCIntegerIntervals} from './native-c-interval-analysis.js';
import {createHash} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {analyzeClosedIntegerIntervals} from './closed-interval-analysis.js';
import {registerGoIntervalToolchain,analyzeGoIntegerIntervals} from './go-interval-analysis.js';
import {registerPythonIntervalToolchain,analyzePythonIntegerIntervals} from './python-interval-analysis.js';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from './typescript-syntax.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex'),digest=x=>hash(JSON.stringify(x));
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const pathExt=integerModelExtensions;
const name=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const reasons=/^[A-Z][A-Z0-9_]{0,79}$/;
const interval=v=>exact(v,'max,min')&&Number.isSafeInteger(v.min)&&Number.isSafeInteger(v.max)&&v.min<=v.max;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const scriptPin=digest({version:PINNED_TYPESCRIPT_VERSION,implementationSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256});
export const registeredScriptIntervalToolchainSha256=scriptPin;
function normalizedInputs(raw){
 if(!raw||typeof raw!=='object'||Array.isArray(raw))throw Error('Explicit bounded parameter intervals required');
 const keys=Object.keys(raw).sort();if(!keys.length||keys.length>16||keys.some(k=>!name.test(k)||!interval(raw[k])))throw Error('Invalid parameter interval scope');
 return Object.fromEntries(keys.map(k=>[k,{min:raw[k].min,max:raw[k].max}]));
}
// Operator options are immutable, protected role configuration, never
// supplied by the analyzed source. Domain + tool identities form a part
// of the signed sample definition rather than just the output receipt.
export function createIntegerIntervalSampleAdapter(language,options={}){
 if(!Object.hasOwn(pathExt,language)||!options||Object.keys(options).some(k=>!['inputs','expectedToolchainSha256','binary','expectedInterval','library','javaBinary'].includes(k)))throw Error('Unsupported interval sample profile');
 const inputs=normalizedInputs(options.inputs),inputsSha256=digest(inputs);
 if(options.expectedInterval!==undefined&&!interval(options.expectedInterval))throw Error('Invalid approved return interval');
 const expectedInterval=options.expectedInterval===undefined?null:{min:options.expectedInterval.min,max:options.expectedInterval.max};
 const within=v=>expectedInterval!==null&&v.min>=expectedInterval.min&&v.max<=expectedInterval.max;
 const expected=options.expectedToolchainSha256;
 if(typeof expected!=='string'||!sha.test(expected))throw Error('Pinned interval toolchain required');
 const clang=['c','cpp'].includes(language),native=nativeIntegerModelLanguages.includes(language),binary=options.binary,library=options.library,javaBinary=options.javaBinary;
 if(['kotlin','scala'].includes(language)?(typeof javaBinary!=='string'||!isAbsolute(javaBinary)||javaBinary.includes('\0')||javaBinary.split('/').includes('..')):javaBinary!==undefined)throw Error('Invalid JVM toolchain registration');
 if(library!==undefined&&(!clang||typeof library!=='string'||!isAbsolute(library)||library.includes('\0')||library.split('/').includes('..')))throw Error('Invalid native interval library');
 if(native?(typeof binary!=='string'||!isAbsolute(binary)||binary.includes('\0')||binary.split('/').includes('..')):binary!==undefined||expected!==scriptPin)throw Error('Invalid interval toolchain registration');
 const configurationSha256=digest({language,inputs,expectedInterval,expectedToolchainSha256:expected,...(['kotlin','scala'].includes(language)?{javaBinary}: {})}),toolchain='interval:'+configurationSha256;
 const pathPattern=new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+pathExt[language]+'$');
 const bind=sample=>{
  if(!sample||typeof sample.path!=='string'||sample.path.length>256||!pathPattern.test(sample.path)||typeof sample.revisionSha256!=='string'||!sha.test(sample.revisionSha256)||!(sample.source instanceof Uint8Array)||sample.source.length<1||sample.source.length>32768)throw Error('Invalid immutable interval sample');
  const source=Buffer.from(sample.source);if(!Buffer.from(source.toString('utf8')).equals(source))throw Error('Invalid UTF-8 source');
  return {path:sample.path,revisionSha256:sample.revisionSha256,sourceSha256:hash(source),source};
 };
 const evidence=(bound,status,observation,reason)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,inputsSha256,expectedInterval,configurationSha256,toolchainSha256:expected,scope:'CLOSED_INTEGER_ABSTRACT_OVERAPPROXIMATION',executed:false,sourceProved:false,terminationProved:false,observation,reason});
 function canonicalObservation(o,bound){
  if(!o||!interval(o.returnInterval)||!Array.isArray(o.trace)||o.trace.length<1||o.trace.length>256||o.trace.at(-1)?.kind!=='RETURN'||!same(o.trace.at(-1)?.interval,o.returnInterval))return null;
  const validRange=r=>exact(r,'endByte,path,startByte')&&r.path===bound.path&&Number.isSafeInteger(r.startByte)&&Number.isSafeInteger(r.endByte)&&r.startByte>=0&&r.endByte>r.startByte&&r.endByte<=bound.source.length;
  const trace=[];
  for(const row of o.trace){
   const range=row.range??row.sourceStatementRange;
   if(!validRange(range))return null;
   const r={path:range.path,startByte:range.startByte,endByte:range.endByte};
   if(row.kind==='ASSIGN'&&typeof row.name==='string'&&name.test(row.name)&&interval(row.interval))trace.push({kind:row.kind,range:r,name:row.name,interval:{min:row.interval.min,max:row.interval.max}});
   else if(row.kind==='RETURN'&&interval(row.interval))trace.push({kind:row.kind,range:r,interval:{min:row.interval.min,max:row.interval.max}});
   else if(row.kind==='BRANCH'&&typeof row.trueAbstractReachable==='boolean'&&typeof row.falseAbstractReachable==='boolean')trace.push({kind:row.kind,range:r,trueAbstractReachable:row.trueAbstractReachable,falseAbstractReachable:row.falseAbstractReachable});
   else if(row.kind==='LOOP'&&Number.isSafeInteger(row.iterations)&&row.iterations>=1&&row.iterations<=12&&typeof row.widened==='boolean')trace.push({kind:row.kind,range:r,iterations:row.iterations,widened:row.widened});
   else return null;
  }
  return {returnInterval:{min:o.returnInterval.min,max:o.returnInterval.max},trace};
 }
 return {
  id:'isolated-'+language+'-closed-integer-interval',language,mode:'closed-integer-interval',toolchain,passingStatuses:Object.freeze([expectedInterval===null?'INTERVALS_OBSERVED':'INTERVAL_BOUND_CONFIRMED']),bind,
  canonicalize(report,bound){
   if(!report||!['INTERVALS_OBSERVED','INTERVAL_BOUND_CONFIRMED','BLOCKED','INCONCLUSIVE'].includes(report.status))return null;
   const positive=['INTERVALS_OBSERVED','INTERVAL_BOUND_CONFIRMED'].includes(report.status),observation=positive?canonicalObservation(report.observation,bound):null;
   if(positive?!observation:!reasons.test(report.reason??''))return null;
   if(positive&&(expectedInterval===null?report.status!=='INTERVALS_OBSERVED':report.status!=='INTERVAL_BOUND_CONFIRMED'||!within(observation.returnInterval)))return null;
   const canonical=evidence(bound,report.status,observation,positive?null:report.reason);
   return same(report,canonical)?canonical:null;
  },
  async observe(bound){
   const source=Buffer.from(bound.source).toString('utf8'),input={path:bound.path,source,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,inputs};
   let result;
   if(language==='go')result=await analyzeGoIntegerIntervals({...input,expectedToolchainSha256:expected},{workerPath:binary});
   else if(language==='python')result=await analyzePythonIntegerIntervals({...input,expectedToolchainSha256:expected},{pythonPath:binary});
   else if(language==='ruby')result=await analyzeRubyIntegerIntervals({...input,expectedToolchainSha256:expected},{binary});
   else if(language==='php')result=await analyzePhpIntegerIntervals({...input,expectedToolchainSha256:expected},{binary});
   else if(language==='lua')result=await analyzeLuaIntegerIntervals({...input,expectedToolchainSha256:expected},{binary});
   else if(['zig','fortran'].includes(language))result=await analyzeNativeSingleIntegerIntervals({...input,language,expectedToolchainSha256:expected},{binary});
   else if(language==='scala')result=await analyzeScalaIntegerIntervals({...input,expectedToolchainSha256:expected},{distribution:binary,javaPath:javaBinary});
   else if(language==='kotlin')result=await analyzeKotlinIntegerIntervals({...input,expectedToolchainSha256:expected},{kotlinPath:binary,javaPath:javaBinary});
   else if(language==='swift')result=await analyzeSwiftIntegerIntervals({...input,expectedToolchainSha256:expected},{swiftPath:binary});
   else if(language==='rust')result=await analyzeRustIntegerIntervals({...input,expectedToolchainSha256:expected},{rustcPath:binary});
   else if(language==='dart')result=await analyzeDartIntegerIntervals({...input,expectedToolchainSha256:expected},{dartPath:binary});
   else if(language==='csharp')result=await analyzeCSharpIntegerIntervals({...input,expectedToolchainSha256:expected},{dotnetPath:binary});
   else if(language==='java')result=await analyzeJavaIntegerIntervals({...input,expectedToolchainSha256:expected},{javaPath:binary});
   else if(clang)result=await analyzeNativeCIntegerIntervals({...input,language,expectedToolchainSha256:expected},{compilerPath:binary,libraryPath:library});
   else result=analyzeClosedIntegerIntervals(input);
   if(!['INTERVALS_OBSERVED','BLOCKED','INCONCLUSIVE'].includes(result.status)||result.executedCustomerSource!==false||result.terminationProved!==false||result.productionReady!==false||result.deploymentAuthorized!==false)throw Error('Unbound interval observation');
   if(result.status!=='INTERVALS_OBSERVED')return evidence(bound,result.status,null,reasons.test(result.reason??'')?result.reason:'INTERVAL_OBSERVATION_UNCONFIRMED');
   const s=result.scope;if(s?.path!==bound.path||s.sourceSha256!==bound.sourceSha256||s.revisionSha256!==bound.revisionSha256||!same(normalizedInputs(s.inputIntervals),inputs)||
    (native?s.toolchainSha256!==expected:s.compilerSha256!==PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256||s.compilerVersion!==PINNED_TYPESCRIPT_VERSION))throw Error('Unconfirmed interval observation scope');
   const observation=canonicalObservation(result,bound);if(!observation)throw Error('Invalid interval source trace');
   if(expectedInterval!==null&&!within(observation.returnInterval))return evidence(bound,'INCONCLUSIVE',null,'ABSTRACT_BOUND_NOT_CONFIRMED');
   return evidence(bound,expectedInterval===null?result.status:'INTERVAL_BOUND_CONFIRMED',observation,null);
  }
 };
}
