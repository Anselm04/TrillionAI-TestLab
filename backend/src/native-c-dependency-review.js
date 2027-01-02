import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm,writeFile,readFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join,posix} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {registerNativeCIntervalToolchain} from './native-c-interval-analysis.js';
import {describeDependencyGraph} from './dependency-cycles.js';
import {runBoundedProcess} from './bounded-process.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const languages=['c','cpp'],fileName=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:c|cpp|h|hpp)$/;
const flags={executed:false,executedCustomerSource:false,cacheReuseAuthorized:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerNativeCDependencyToolchain(language,options={}){
 if(!languages.includes(language))throw Error('UNREGISTERED_LANGUAGE');
 const native=await registerNativeCIntervalToolchain({...options,language}),body={native,configuration:'CLOSED_NATIVE_QUOTED_INCLUDE_DEPENDENCY_V1',implementationSha256:hash(await readFile(new URL(import.meta.url)))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function admit(language,files){
 if(!Array.isArray(files)||!files.length||files.length>64)throw Error('INVALID_MANIFEST');
 const map=new Map(),spellings=new Set();let bytes=0;
 for(const f of files){
  if(!f||Object.keys(f).sort().join(',')!=='path,source,sourceSha256'||typeof f.path!=='string'||f.path.length>256||!fileName.test(f.path)||typeof f.source!=='string'||!f.source.length||Buffer.byteLength(f.source)>32768||!sha.test(f.sourceSha256??'')||hash(f.source)!==f.sourceSha256||map.has(f.path)||spellings.has(f.path.toLowerCase())||
   (language==='c'&&/\.(cpp|hpp)$/.test(f.path)||language==='cpp'&&/\.c$/.test(f.path)))throw Error('INVALID_MANIFEST');
  bytes+=Buffer.byteLength(f.source);if(bytes>256*1024)throw Error('MANIFEST_BYTE_BUDGET');
  map.set(f.path,f);spellings.add(f.path.toLowerCase());
 }
 const graph=new Map(),rows=[];
 for(const f of map.values()){
  const dependencies=[];
  // Reject all alternate C directive spellings, comments, line splices,
  // string literals other than exact include lines, and non-ASCII syntax.
  // No macros, system headers, conditionals, generated paths or search dirs.
  for(const line of f.source.split('\n')){
   const inc=/^#include "([^"]+)"$/.exec(line.trim());
   if(inc){
    if(!fileName.test(inc[1])||! /\.(h|hpp)$/.test(inc[1]))throw Error('UNSUPPORTED_INCLUDE');
    const target=posix.join(posix.dirname(f.path),inc[1]);
    if(!map.has(target)||dependencies.includes(target))throw Error('MISSING_OR_DUPLICATE_INCLUDE');
    dependencies.push(target);
   }else if(!/^[A-Za-z0-9_ \t{}();,+*\-<>=!]*$/.test(line)||/\b__\w*|\b(?:import|module|asm)\b/.test(line))throw Error('OUTSIDE_CLOSED_PREPROCESSOR');
  }
  graph.set(f.path,new Set(dependencies));
  rows.push({path:f.path,sourceSha256:f.sourceSha256,dependencies:[...dependencies].sort(),complete:true});
 }
 const described=describeDependencyGraph(graph);
 if(described.cycles.length)throw Error('INCLUDE_CYCLE_UNCONFIRMED');
 return {map,rows:rows.sort((a,b)=>a.path.localeCompare(b.path,'en')),graph,described};
}
function closure(graph,path){
 const seen=new Set([path]);for(const item of seen)for(const dependent of graph.get(item))seen.add(dependent);return [...seen].sort();
}
async function nativeRun(language,tool,admitted,cwd,signal){
 const n=tool.native.native,observed=[];
 for(const f of admitted.map.values()){
  const path=join(cwd,f.path);await mkdir(dirname(path),{recursive:true,mode:0o700});await writeFile(path,f.source,{mode:0o600,flag:'wx'});
 }
 for(const row of admitted.rows){
  const r=await runBoundedProcess({binary:'/usr/bin/env',args:[...(n.library?['LD_LIBRARY_PATH='+n.library]:[]),n.compiler.path,'-x',language==='c'?'c':'c++','-std='+tool.native.configuration.standard,'-target','x86_64-unknown-linux-gnu','-nostdinc',...(language==='cpp'?['-nostdinc++']:[]),'-M','-MT','testlab-target',row.path],cwd,signal,timeoutMs:10000,outputLimit:65536});
  if(!good(r)||!r.output.startsWith('testlab-target:'))throw Error('NATIVE_INCLUDE_UNCONFIRMED');
  const tokens=r.output.slice('testlab-target:'.length).replace(/\\\n/g,' ').trim().split(/\s+/).map(x=>x.startsWith('./')?x.slice(2):x);
  if(tokens.some(x=>!fileName.test(x)||!admitted.map.has(x))||JSON.stringify([...new Set(tokens)].sort())!==JSON.stringify(closure(admitted.graph,row.path)))throw Error('NATIVE_INCLUDE_CLOSURE_MISMATCH');
  observed.push({path:row.path,dependencies:[...new Set(tokens)].sort()});
 }
 for(const f of admitted.map.values())if(hash(await readFile(join(cwd,f.path)))!==f.sourceSha256)throw Error('SOURCE_CHANGED');
 return observed;
}
export async function observeNativeCDependencies(language,input={},options={}){
 if(!languages.includes(language)||!input||Object.keys(input).some(k=>!['files','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let admitted,tool;
 try{admitted=admit(language,input.files);}catch(e){return blocked(e.message);}
 try{tool=await registerNativeCDependencyToolchain(language,{...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-native-include-'));
 try{
  const a=join(root,'first'),b=join(root,'second');for(const p of [a,b])await mkdir(p,{mode:0o700});
  const first=await nativeRun(language,tool,admitted,a,signal),second=await nativeRun(language,tool,admitted,b,signal);
  if(!isDeepStrictEqual(first,second)||(await registerNativeCDependencyToolchain(language,{...options,signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('REPRODUCTION_UNCONFIRMED');
  return {status:'NATIVE_INCLUDE_CLOSURE_RECORDED',language,revisionSha256,toolchainSha256:expectedToolchainSha256,manifestSha256:hash(JSON.stringify(admitted.rows)),rows:admitted.rows,graph:admitted.described,nativeClosureSha256:hash(JSON.stringify(first)),...flags};
 }catch(e){return blocked(/^[A-Z][A-Z0-9_]{0,79}$/.test(e.message??'')?e.message:'INCLUDE_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
// Native observations for both exact revisions are required. Reverse both
// graphs to include removed references and files. Never authorize reuse.
export async function compareNativeCDependencyImpact(language,before,after,options={}){
 if(before?.revisionSha256===after?.revisionSha256)return blocked('DISTINCT_REVISIONS_REQUIRED');
 const prior=await observeNativeCDependencies(language,before,options),current=await observeNativeCDependencies(language,after,options);
 if(prior.status!=='NATIVE_INCLUDE_CLOSURE_RECORDED'||current.status!=='NATIVE_INCLUDE_CLOSURE_RECORDED'||prior.toolchainSha256!==current.toolchainSha256)return blocked('DEPENDENCY_COMPARISON_UNCONFIRMED');
 const oldRows=new Map(prior.rows.map(r=>[r.path,r])),newRows=new Map(current.rows.map(r=>[r.path,r])),all=[...new Set([...oldRows.keys(),...newRows.keys()])].sort();
 const changed=all.filter(p=>!isDeepStrictEqual(oldRows.get(p),newRows.get(p))),dependents=new Map(all.map(p=>[p,new Set()]));
 for(const {from,to} of [...prior.graph.edges,...current.graph.edges])dependents.get(to).add(from);
 const affected=new Set(changed);for(const p of affected)for(const d of dependents.get(p))affected.add(d);
 return {status:'NATIVE_DECLARED_IMPACT_RECORDED',language,beforeRevisionSha256:prior.revisionSha256,afterRevisionSha256:current.revisionSha256,beforeObservationSha256:hash(JSON.stringify(prior)),afterObservationSha256:hash(JSON.stringify(current)),changed,recheck:[...affected].filter(p=>newRows.has(p)).sort(),removed:changed.filter(p=>!newRows.has(p)),...flags};
}
export function createNativeCDependencySampleAdapter(language,options={}){
 if(!languages.includes(language)||Object.keys(options).some(k=>!['binary','libraryPath','expectedToolchainSha256'].includes(k))||typeof options.binary!=='string'||!isAbsolute(options.binary)||options.libraryPath!==undefined&&(typeof options.libraryPath!=='string'||!isAbsolute(options.libraryPath))||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned native include toolchain required');
 const {binary,libraryPath,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='manifest.json'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!sample.source.length||sample.source.length>512*1024)throw Error('Immutable native include manifest required');
  const source=Buffer.from(sample.source),text=source.toString('utf8');if(!Buffer.from(text).equals(source))throw Error('Invalid manifest UTF-8');
  const parsed=JSON.parse(text);
  if(!parsed||Object.keys(parsed).join(',')!=='files'||JSON.stringify(parsed)!==text)throw Error('Canonical manifest required');
  admit(language,parsed.files);
  return {path:sample.path,source,sourceSha256:hash(source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,manifestSha256,nativeClosureSha256)=>({schemaVersion:1,status,language,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,manifestSha256,nativeClosureSha256,...flags});
 return {id:'isolated-'+language+'-native-include-closure',language,mode:'native-include-closure',toolchain:language+'-includes:'+expectedToolchainSha256,passingStatuses:Object.freeze(['NATIVE_INCLUDE_CLOSURE_RECORDED']),bind,
  canonicalize(report,bound){
   if(!report||!['NATIVE_INCLUDE_CLOSURE_RECORDED','BLOCKED'].includes(report.status))return null;
   const values=[report.manifestSha256,report.nativeClosureSha256];
   if(report.status==='BLOCKED'?values.some(x=>x!==null):values.some(x=>typeof x!=='string'||!sha.test(x)))return null;
   if(report.status!=='BLOCKED'&&hash(JSON.stringify(admit(language,JSON.parse(bound.source.toString('utf8')).files).rows))!==report.manifestSha256)return null;
   const canonical=evidence(bound,report.status,...values);return JSON.stringify(canonical)===JSON.stringify(report)?canonical:null;
  },
  async observe(bound){
   const {files}=JSON.parse(bound.source.toString('utf8'));
   const r=await observeNativeCDependencies(language,{files,revisionSha256:bound.revisionSha256,expectedToolchainSha256},{compilerPath:binary,libraryPath});
   if(r.status!=='NATIVE_INCLUDE_CLOSURE_RECORDED')return evidence(bound,'BLOCKED',null,null);
   if(r.language!==language||r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.cacheReuseAuthorized!==false)throw Error('Unbound native include evidence');
   return evidence(bound,r.status,r.manifestSha256,r.nativeClosureSha256);
  }
 };
}
