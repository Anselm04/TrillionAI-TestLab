import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const helper=fileURLToPath(new URL('../tools/JavaClosedBindingProbe.java',import.meta.url));
const keys=new Set(['files','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.java$/;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled tool required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerJavaClosedToolchain({signal,javaPath=process.env.TESTLAB_JAVA_BIN}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Toolchain unavailable');
 const launcher=await pin(javaPath),root=dirname(dirname(launcher.path));
 if(!launcher.path.endsWith('/bin/java'))throw Error('Expected enrolled launcher');
 const components={launcher,modules:await pin(join(root,'lib','modules')),jvm:await pin(join(root,'lib','server','libjvm.so')),javac:await pin(join(root,'bin','javac')),helper:await pin(helper)};
 const version=await runBoundedProcess({binary:launcher.path,args:['--version'],signal,timeoutMs:5000,outputLimit:4000});
 if(!good(version)||!/^openjdk 21(?:[.\s]|$)/.test(version.output))throw Error('JDK version mismatch');
 const identity={schemaVersion:1,compiler:'javac',version:version.output.split('\n')[0],components};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admitted(input){
 if(!Array.isArray(input)||!input.length||input.length>8)return null;
 const seen=new Set(),files=[];let total=0;
 for(const f of input){
  if(!f||Object.keys(f).length!==2||typeof f.path!=='string'||!pathPattern.test(f.path)||f.path.length>200||seen.has(f.path.toLowerCase())||
     typeof f.source!=='string'||f.source.length<1||f.source.length>8192||!/^[\x09\x0a\x0d\x20-\x7e]*$/.test(f.source)||/\\u/i.test(f.source))return null;
  total+=f.source.length;if(total>32768)return null;
  let depth=0;for(const c of f.source){if(c==='('||c==='{'){if(++depth>64)return null;}else if(c===')'||c==='}')depth=Math.max(0,depth-1);}
  seen.add(f.path.toLowerCase());files.push({path:f.path,source:f.source});
 }
 return files.sort((a,b)=>a.path.localeCompare(b.path));
}
const scalar=t=>['int','long','boolean','void'].includes(t);
const id=r=>r.path+':'+r.startByte+':'+r.endByte;
function parseReport(output,files){
 const source=new Map(files.map(f=>[f.path,f.source])),lines=output.trimEnd().split('\n'),status=lines.shift();
 if(status==='UNSUPPORTED'&&lines.length===0)return {status:'UNSUPPORTED_SOURCE'};
 if(!['SEMANTICS','REJECTED'].includes(status)||!lines.length||lines.length>1024)throw Error('Invalid compiler output');
 const range=(path,start,end,empty=false)=>{
  if(!source.has(path)||!/^\d{1,6}$/.test(start)||!/^\d{1,6}$/.test(end))throw Error('Invalid range');
  const a=Number(start),b=Number(end);if(a<0||b<a||!empty&&b===a||b>source.get(path).length)throw Error('Invalid range');
  return {path,startByte:a,endByte:b};
 };
 const text=r=>source.get(r.path).slice(r.startByte,r.endByte);
 if(status==='REJECTED'){
  if(lines.length>64)throw Error('Diagnostic budget');
  const diagnostics=lines.map(line=>{
   const [kind,p,a,b,code,...rest]=line.split('\t');
   if(kind!=='ERROR'||rest.length||!/^compiler\.[a-z0-9._]+$/.test(code))throw Error('Invalid diagnostic');
   return {code,range:range(p,a,b,true)};
  });
  return {status:'COMPILER_REJECTED',diagnostics};
 }
 const declarations=[],references=[],calls=[],byId=new Map();
 for(const line of lines){
  // Preserve trailing empty parameter list; trimEnd only strips the final
  // newline, so a last empty-argument record may need a restored field.
  const [kind,p,a,b,...rest]=line.split('\t'),r=range(p,a,b);
  if(kind==='DECL'&&(rest.length===4||rest.length===3&&rest[0]==='METHOD')){
   const [declKind,name,type,params='']=rest;
   if(!['METHOD','PARAMETER','LOCAL_VARIABLE'].includes(declKind)||!/^[_A-Za-z][_A-Za-z0-9]*$/.test(name)||!scalar(type)||!text(r).includes(name))throw Error('Invalid declaration');
   const parameters=declKind==='METHOD'?(params?params.split(','):[]):null;
   if(parameters?.some(t=>!scalar(t)||t==='void')||declKind!=='METHOD'&&(params!=='-'||type==='void'))throw Error('Invalid parameter information');
   const d={id:id(r),kind:declKind,name,type,range:r,parameters};
   if(byId.has(d.id))throw Error('Duplicate declaration');
   declarations.push(d);byId.set(d.id,d);
  }else if(kind==='REF'&&rest.length===4){
   const [tp,ta,tb,type]=rest,target=range(tp,ta,tb);
   if(!scalar(type)||type==='void')throw Error('Invalid reference type');
   references.push({declarationId:id(target),type,range:r});
  }else if(kind==='CALL'&&(rest.length===9||rest.length===8)){
   const [cp,ca,cb,tp,ta,tb,name,returnType,args='']=rest;
   if(!/^[_A-Za-z][_A-Za-z0-9]*$/.test(name)||!scalar(returnType))throw Error('Invalid call');
   const argumentsList=args?args.split(',').map(arg=>{const [type,parameterType,...extra]=arg.split(':');if(extra.length||!scalar(type)||!scalar(parameterType)||type==='void'||parameterType==='void')throw Error('Invalid argument');return {type,parameterType};}):[];
   calls.push({callerId:id(range(cp,ca,cb)),targetId:id(range(tp,ta,tb)),name,returnType,range:r,arguments:argumentsList});
  }else throw Error('Unknown observation');
 }
 if(!declarations.length||declarations.length>512||references.length>512||calls.length>256)throw Error('Observation budget');
 for(const r of references){
  const d=byId.get(r.declarationId);if(!d||d.kind==='METHOD'||d.type!==r.type||text(r.range)!==d.name)throw Error('Unbound reference');
 }
 const deps=new Map();
 for(const c of calls){
  const caller=byId.get(c.callerId),target=byId.get(c.targetId);
  if(caller?.kind!=='METHOD'||target?.kind!=='METHOD'||target.name!==c.name||target.type!==c.returnType||
      c.range.path!==caller.range.path||c.range.startByte<caller.range.startByte||c.range.endByte>caller.range.endByte||
      c.arguments.length!==target.parameters.length||c.arguments.some((arg,i)=>arg.parameterType!==target.parameters[i]))throw Error('Unbound call');
  if(target.range.path!==caller.range.path)deps.set(caller.range.path+'\0'+target.range.path,{from:caller.range.path,to:target.range.path});
 }
 const order=(a,b)=>a.range.path.localeCompare(b.range.path)||a.range.startByte-b.range.startByte;
 return {status:'SEMANTICS_OBSERVED',declarations:declarations.sort(order),references:references.sort(order),calls:calls.sort(order),dependencies:[...deps.values()].sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)))};
}
export async function observeClosedJavaSemantics(input={},options={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {revisionSha256,expectedToolchainSha256,signal}=input,files=admitted(input.files);
 if(!files)return blocked('SOURCE_ADMISSION_REJECTED');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerJavaClosedToolchain({...options,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const manifest=files.map(f=>({path:f.path,sourceSha256:hash(f.source),bytes:f.source.length}));
 const scope={revisionSha256,manifest,manifestSha256:hash(JSON.stringify(manifest)),toolchainSha256:expectedToolchainSha256,
  configurationSha256:hash(JSON.stringify({sourceLevel:17,annotationProcessing:false,emit:false,externalImports:false,classpath:[],sourcepath:[]}))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-java-closed-'));
 try{
  const probe=await readFile(helper);if(hash(probe)!==tool.components.helper.sha256)return blocked('HELPER_CHANGED');
  await writeFile(join(cwd,'JavaClosedBindingProbe.java'),probe,{mode:0o600,flag:'wx'});
  for(const f of files){const path=join(cwd,f.path);await mkdir(dirname(path),{recursive:true,mode:0o700});await writeFile(path,f.source,{mode:0o600,flag:'wx'});}
  const r=await runBoundedProcess({binary:tool.components.launcher.path,args:['-Xmx128m','-XX:ActiveProcessorCount=2','JavaClosedBindingProbe.java',...files.map(f=>f.path)],cwd,signal,timeoutMs:30000,outputLimit:262144});
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r))return blocked('OBSERVATION_UNCONFIRMED');
  for(const f of files)if(hash(await readFile(join(cwd,f.path)))!==hash(f.source))return blocked('EVIDENCE_CHANGED');
  if(hash(await readFile(join(cwd,'JavaClosedBindingProbe.java')))!==hash(probe)||(await registerJavaClosedToolchain({...options,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation=parseReport(r.output,files);
  if(observation.status==='UNSUPPORTED_SOURCE')return blocked('UNSUPPORTED_SOURCE');
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Closed submitted scalar static methods; compiler attribution only; no imports, class generation, annotation processing or customer execution','Not arbitrary Java semantics or production qualification']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
