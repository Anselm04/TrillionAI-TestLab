import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {isAbsolute} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {registerJavaClosedToolchain,observeClosedJavaSemantics} from './java-closed-semantics.js';
import {describeDependencyGraph} from './dependency-cycles.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executed:false,executedCustomerSource:false,cacheReuseAuthorized:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
export async function registerJavaDependencyToolchain(options={}){
 const native=await registerJavaClosedToolchain(options),body={native,configuration:'CLOSED_JAVA_NATIVE_DEPENDENCY_IMPACT_V1',implementationSha256:hash(await readFile(new URL(import.meta.url)))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function project(report){
 const manifest=report.scope.manifest,obs=report.observation,byId=new Map(obs.declarations.map(x=>[x.id,x])),map=new Map(manifest.map(x=>[x.path,new Set()]));
 for(const edge of obs.dependencies){if(!map.has(edge.from)||!map.has(edge.to))throw Error('DEPENDENCY_OUTSIDE_MANIFEST');map.get(edge.from).add(edge.to);}
 // Include the complete target signature and source identity in the local
 // semantic projection, not just caller text or a bare dependency filename.
 const rows=manifest.map(f=>{
  const local={
   declarations:obs.declarations.filter(d=>d.range.path===f.path),
   references:obs.references.filter(r=>r.range.path===f.path),
   calls:obs.calls.filter(c=>c.range.path===f.path).map(c=>({...c,target:byId.get(c.targetId)}))
  };
  if(local.calls.some(c=>!c.target))throw Error('UNKNOWN_NATIVE_BINDING');
  return {path:f.path,sourceSha256:f.sourceSha256,semanticSha256:hash(JSON.stringify(local)),dependencies:[...map.get(f.path)].sort(),complete:true};
 });
 return {rows,graph:describeDependencyGraph(map)};
}
export async function observeJavaDependencies(input={},options={}){
 if(!input||Object.keys(input).some(k=>!['files','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 let tool;
 try{tool=await registerJavaDependencyToolchain({...options,signal:input.signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==input.expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const req={files:input.files,revisionSha256:input.revisionSha256,expectedToolchainSha256:tool.native.toolchainSha256,signal:input.signal};
 try{
  const first=await observeClosedJavaSemantics(req,options),second=await observeClosedJavaSemantics(req,options);
  if(first.status!=='SEMANTICS_OBSERVED'||!isDeepStrictEqual(first,second)||(await registerJavaDependencyToolchain({...options,signal:input.signal})).toolchainSha256!==input.expectedToolchainSha256||input.signal?.aborted)return blocked('JAVA_DEPENDENCY_UNCONFIRMED');
  const projection=project(first);
  return {status:'JAVA_DEPENDENCY_RECORDED',revisionSha256:input.revisionSha256,toolchainSha256:input.expectedToolchainSha256,manifestSha256:first.scope.manifestSha256,nativeObservationSha256:first.observationSha256,...projection,...flags};
 }catch{return blocked('JAVA_DEPENDENCY_UNCONFIRMED');}
}
export async function compareJavaDependencyImpact(before,after,options={}){
 if(before?.revisionSha256===after?.revisionSha256)return blocked('DISTINCT_REVISIONS_REQUIRED');
 const prior=await observeJavaDependencies(before,options),next=await observeJavaDependencies(after,options);
 if(prior.status!=='JAVA_DEPENDENCY_RECORDED'||next.status!=='JAVA_DEPENDENCY_RECORDED'||prior.toolchainSha256!==next.toolchainSha256)return blocked('JAVA_DEPENDENCY_COMPARISON_UNCONFIRMED');
 const oldRows=new Map(prior.rows.map(r=>[r.path,r])),newRows=new Map(next.rows.map(r=>[r.path,r])),all=[...new Set([...oldRows.keys(),...newRows.keys()])].sort();
 const changed=all.filter(p=>!isDeepStrictEqual(oldRows.get(p),newRows.get(p))),dependents=new Map(all.map(p=>[p,new Set()]));
 for(const {from,to} of [...prior.graph.edges,...next.graph.edges])dependents.get(to).add(from);
 const affected=new Set(changed);for(const p of affected)for(const d of dependents.get(p))affected.add(d);
 return {status:'JAVA_DECLARED_IMPACT_RECORDED',beforeRevisionSha256:prior.revisionSha256,afterRevisionSha256:next.revisionSha256,beforeObservationSha256:hash(JSON.stringify(prior)),afterObservationSha256:hash(JSON.stringify(next)),changed,recheck:[...affected].filter(p=>newRows.has(p)).sort(),removed:changed.filter(p=>!newRows.has(p)),...flags};
}
function manifestDigest(files){
 if(!Array.isArray(files)||!files.length||files.length>8)throw Error('Bounded Java manifest required');
 const seen=new Set();let size=0;
 const rows=files.map(f=>{
  if(!f||Object.keys(f).sort().join(',')!=='path,source'||typeof f.path!=='string'||f.path.length>200||! /^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/.test(f.path)||seen.has(f.path.toLowerCase())||typeof f.source!=='string'||!f.source.length||f.source.length>8192||! /^[\x09\x0a\x0d\x20-\x7e]*$/.test(f.source))throw Error('Invalid Java source manifest');
  seen.add(f.path.toLowerCase());size+=f.source.length;if(size>32768)throw Error('Java source budget');
  return {path:f.path,sourceSha256:hash(f.source),bytes:f.source.length};
 }).sort((a,b)=>a.path.localeCompare(b.path));
 return hash(JSON.stringify(rows));
}
export function createJavaDependencySampleAdapter(options={}){
 if(Object.keys(options).sort().join(',')!=='binary,expectedToolchainSha256'||typeof options.binary!=='string'||!isAbsolute(options.binary)||!sha.test(options.expectedToolchainSha256??''))throw Error('Pinned Java dependency toolchain required');
 const {binary,expectedToolchainSha256}=options;
 const bind=sample=>{
  if(sample?.path!=='manifest.json'||!sha.test(sample.revisionSha256??'')||!(sample.source instanceof Uint8Array)||!sample.source.length||sample.source.length>65536)throw Error('Immutable Java manifest required');
  const source=Buffer.from(sample.source),text=source.toString('utf8');if(!Buffer.from(text).equals(source))throw Error('Invalid UTF-8');
  const parsed=JSON.parse(text);if(!parsed||Object.keys(parsed).join(',')!=='files'||JSON.stringify(parsed)!==text||!Array.isArray(parsed.files))throw Error('Canonical manifest required');
  manifestDigest(parsed.files);
  return {path:sample.path,source,sourceSha256:hash(source),revisionSha256:sample.revisionSha256};
 };
 const evidence=(bound,status,manifestSha256,projectionSha256)=>({schemaVersion:1,status,sourcePath:bound.path,sourceSha256:bound.sourceSha256,revisionSha256:bound.revisionSha256,toolchainSha256:expectedToolchainSha256,manifestSha256,projectionSha256,...flags});
 return {id:'isolated-java-native-dependency-review',language:'java',mode:'native-dependency-closure',toolchain:'java-dependency:'+expectedToolchainSha256,passingStatuses:Object.freeze(['JAVA_DEPENDENCY_RECORDED']),bind,
  canonicalize(report,bound){if(!report||!['JAVA_DEPENDENCY_RECORDED','BLOCKED'].includes(report.status))return null;const values=[report.manifestSha256,report.projectionSha256];if(report.status==='BLOCKED'?values.some(x=>x!==null):values.some(x=>typeof x!=='string'||!sha.test(x)))return null;if(report.status!=='BLOCKED'&&manifestDigest(JSON.parse(bound.source.toString('utf8')).files)!==report.manifestSha256)return null;const canonical=evidence(bound,report.status,...values);return JSON.stringify(canonical)===JSON.stringify(report)?canonical:null;},
  async observe(bound){const {files}=JSON.parse(bound.source.toString('utf8')),r=await observeJavaDependencies({files,revisionSha256:bound.revisionSha256,expectedToolchainSha256},{javaPath:binary});if(r.status!=='JAVA_DEPENDENCY_RECORDED')return evidence(bound,'BLOCKED',null,null);if(r.revisionSha256!==bound.revisionSha256||r.toolchainSha256!==expectedToolchainSha256||r.cacheReuseAuthorized!==false)throw Error('Unbound Java dependency observation');return evidence(bound,r.status,r.manifestSha256,hash(JSON.stringify(r)));}
 };
}
