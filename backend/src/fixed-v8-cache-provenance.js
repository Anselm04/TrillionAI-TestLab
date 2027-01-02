import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,readFile,realpath,mkdtemp,mkdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {typeCheckTypeScriptFile} from './typescript-syntax.js';
import {registerEngineRuntime} from './registered-engine-runtime.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/v8-fixed-cache-worker.mjs',import.meta.url));
const profiles={javascript:{path:'fixture.js',source:'function transform(x) { return x * 3 + 2; }\n'},typescript:{path:'fixture.ts',source:'function transform(x: number): number { return x * 3 + 2; }\n'}};
const fixedEmitted='"use strict";\nfunction transform(x) { return x * 3 + 2; }\n';
const engineArgs=['--predictable','--random-seed=1234','--no-lazy'];
const flags={executed:false,executedCustomerSource:false,cacheReuseAuthorized:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export const fixedV8CacheFixture=language=>{if(!Object.hasOwn(profiles,language))throw Error('Unknown fixture');return {...profiles[language]};};
function emit(language){
 const f=fixedV8CacheFixture(language);if(language==='javascript')return f.source;
 if(typeCheckTypeScriptFile(f.source,f.path).status!=='CHECKED')throw Error('Fixed TypeScript native type check failed');
 const r=ts.transpileModule(f.source,{fileName:f.path,compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS,sourceMap:false},reportDiagnostics:true});
 if(r.diagnostics?.length||r.outputText!==fixedEmitted)throw Error('Fixed TypeScript emit mismatch');return r.outputText;
}
async function pin(path,max=256*1024*1024){
 const resolved=await realpath(path),before=await lstat(resolved,{bigint:true});
 if(!before.isFile()||before.size<1n||before.size>BigInt(max))throw Error('Pin budget');
 const digest=createHash('sha256');let total=0;for await(const b of createReadStream(resolved)){total+=b.length;if(total>max)throw Error('Pin budget');digest.update(b);}
 const after=await lstat(resolved,{bigint:true});
 if(BigInt(total)!==before.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))throw Error('Pin changed');
 return {path:resolved,sha256:digest.digest('hex')};
}
export async function registerFixedV8CacheToolchain(language,{signal}={}){
 const f=fixedV8CacheFixture(language),engine=language==='typescript'?await registerEngineRuntime('typescript'):await registerFixedDependencyToolchain({language:'javascript',signal}),node=await pin(process.execPath),worker=await pin(helper,32768);
 const r=await runBoundedProcess({binary:node.path,args:[...engineArgs,worker.path,'--pins'],signal,timeoutMs:5000,outputLimit:4096});
 if(!good(r))throw Error('V8 native cache unavailable');
 const info=JSON.parse(r.output);
 if(typeof info.node!=='string'||typeof info.v8!=='string'||!Number.isSafeInteger(info.tag)||info.tag<0||info.tag>0xffffffff)throw Error('Invalid native engine identity');
 const body={language,engine,node,worker,info,sourceSha256:hash(f.source),emittedSha256:hash(emit(language)),configurationSha256:hash(JSON.stringify([engineArgs,language==='typescript'?'ES2022_COMMONJS_NO_SOURCE_MAP':'JAVASCRIPT_SOURCE','OPAQUE_V8_CACHE_EXACT_SOURCE_NEVER_EXECUTED']))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// The native cache header/version tag is not an authorization boundary.
// An exact digest of every source and generated cache byte is mandatory.
export function checkFixedV8CacheBinding(source,cache,expected){
 if(typeof source!=='string'||!(cache instanceof Uint8Array)||cache.length<32||cache.length>32768||!expected||!sha.test(expected.sourceSha256??'')||!sha.test(expected.cacheSha256??''))return false;
 return hash(source)===expected.sourceSha256&&hash(cache)===expected.cacheSha256;
}
async function runOne(tool,cwd,signal){
 const source=emit(tool.language),file=join(cwd,'fixture.js'),cache=join(cwd,'cache.bin');
 await writeFile(file,source,{mode:0o600,flag:'wx'});
 const run=(mode,expected)=>runBoundedProcess({binary:tool.node.path,args:[...engineArgs,tool.worker.path,mode,file,cache,tool.emittedSha256,...(expected?[expected]:[])],cwd,signal,timeoutMs:10000,outputLimit:4096});
 const generated=await run('create');if(!good(generated))throw Error('V8 cache creation failed');
 const report=JSON.parse(generated.output),st=await lstat(cache);if(!st.isFile()||st.nlink!==1||st.size<32||st.size>32768)throw Error('Cache budget');
 const data=await readFile(cache),expected={sourceSha256:tool.emittedSha256,cacheSha256:report.cacheSha256};
 if(report.tag!==tool.info.tag||report.bytes!==data.length||!checkFixedV8CacheBinding(source,data,expected))throw Error('Digest mismatch');
 const positive=await run('review',report.cacheSha256),negative=await run('reject-length',report.cacheSha256);
 if(!good(positive)||!good(negative))throw Error('Native cache replay unconfirmed');
 const accepted=JSON.parse(positive.output),rejected=JSON.parse(negative.output);
 if(accepted.cachedDataRejected!==false||rejected.cachedDataRejected!==true||[accepted,rejected].some(x=>x.tag!==tool.info.tag||x.cacheSha256!==report.cacheSha256))throw Error('Native cache controls unconfirmed');
 const changed=source.replace('3 + 2','4 + 2'),corrupt=Buffer.from(data);corrupt[0]^=1;
 if(changed===source||changed.length!==source.length||checkFixedV8CacheBinding(changed,data,expected)||checkFixedV8CacheBinding(source,corrupt,expected)||!checkFixedV8CacheBinding(await readFile(file,'utf8'),await readFile(cache),expected))throw Error('Exact source/cache controls unconfirmed');
 return {cacheSha256:report.cacheSha256,bytes:report.bytes,engineTag:report.tag,nativeAccepted:true,nativeLengthMismatchRejected:true,sameLengthSourceSubstitutionRefused:true,cacheMutationRefused:true};
}
export async function observeFixedV8Cache(language,input={}){
 if(!Object.hasOwn(profiles,language)||!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedV8CacheToolchain(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-v8-cache-'));
 try{
  const a=join(root,'first'),b=join(root,'second');await mkdir(a,{mode:0o700});await mkdir(b,{mode:0o700});
  const first=await runOne(tool,a,signal),second=await runOne(tool,b,signal);
  if(!same(first,second)||(await registerFixedV8CacheToolchain(language,{signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'FIXED_V8_CACHE_MATCHED',language,revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,emittedSha256:tool.emittedSha256,projection:first,projectionSha256:hash(JSON.stringify(first)),...flags};
 }catch{return blocked('CACHE_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function createFixedV8CacheSampleAdapter(language,options={}){
 const f=fixedV8CacheFixture(language);
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned V8 cache toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!==f.path||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!Buffer.from(sample.source).equals(Buffer.from(f.source)))throw Error('Exact fixed V8 source required');
  return {path:sample.path,source:Buffer.from(sample.source),sourceSha256:hash(sample.source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,emittedSha256,cacheSha256,projectionSha256)=>({schemaVersion:1,status,language,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,emittedSha256,cacheSha256,projectionSha256,...flags});
 return {id:'isolated-fixed-'+language+'-v8-cache',language,mode:'opaque-native-cache-provenance',toolchain:language+'-v8-cache:'+expectedToolchainSha256,passingStatuses:Object.freeze(['FIXED_V8_CACHE_MATCHED']),bind,
  canonicalize(report,bound){
   if(!report||!['FIXED_V8_CACHE_MATCHED','BLOCKED'].includes(report.status))return null;
   const values=[report.emittedSha256,report.cacheSha256,report.projectionSha256];
   if(report.status==='BLOCKED'?values.some(x=>x!==null):values.some(x=>typeof x!=='string'||!sha.test(x))||report.emittedSha256!==hash(emit(language)))return null;
   const canonical=evidence(bound,report.status,...values);return same(canonical,report)?canonical:null;
  },
  async observe(bound){
   if(await realpath(binary)!==await realpath(process.execPath))return evidence(bound,'BLOCKED',null,null,null);
   const r=await observeFixedV8Cache(language,{revisionSha256:bound.revisionSha256,expectedToolchainSha256});
   if(r.status!=='FIXED_V8_CACHE_MATCHED')return evidence(bound,'BLOCKED',null,null,null);
   if(r.language!==language||r.sourceSha256!==bound.sourceSha256||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.cacheReuseAuthorized!==false)throw Error('Unbound V8 cache observation');
   return evidence(bound,r.status,r.emittedSha256,r.projection.cacheSha256,r.projectionSha256);
  }
 };
}
