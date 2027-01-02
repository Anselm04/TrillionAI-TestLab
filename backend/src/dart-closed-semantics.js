import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join,posix} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['files','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const helper=fileURLToPath(new URL('../tools/dart-closed-analysis.mjs',import.meta.url));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.dart$/;
const forbidden=new Set(['export','part','library','deferred','as','show','hide','class','enum','mixin','extension','typedef','external','native','async','await','yield','dynamic','Function','Object','Never','throw','rethrow','new','assert','try','catch','augment','macro','factory','late']);
const asyncOptions='linter:\n  rules:\n    - unawaited_futures\n    - discarded_futures\n';
const configuration={schemaVersion:1,profile:'closed-ascii-dart-scalar-functions',imports:'relative-submitted-only',runtimeExecution:false,protocol:'analyzer',packages:[],allowExternalMembers:false};

async function pin(path,max=128*1024*1024){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled tool required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>max)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const data of createReadStream(resolved)){size+=data.length;if(size>max)throw Error('Artifact budget');h.update(data);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>after[k]!==before[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerDartSemanticToolchain({signal,asyncProfile=false,dartPath=process.env.TESTLAB_DART_BIN}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Toolchain unavailable');
 const binary=await pin(dartPath),sdk=dirname(dirname(binary.path));
 if(!binary.path.endsWith('/bin/dart'))throw Error('Expected enrolled SDK');
 const snapshotDir=join(sdk,'bin','snapshots'),entries=await readdir(snapshotDir);
 const aot=entries.includes('analysis_server_aot.dart.snapshot');
 const runner=aot?await pin(join(sdk,'bin','dartaotruntime')):binary;
 const snapshot=await pin(join(snapshotDir,aot?'analysis_server_aot.dart.snapshot':'analysis_server.dart.snapshot'));
 const coreDir=join(sdk,'lib','core'),coreNames=(await readdir(coreDir)).filter(n=>n.endsWith('.dart')).sort();
 if(!coreNames.length||coreNames.length>128)throw Error('SDK core inventory');
 const core=[];
 for(const name of coreNames)core.push({name,sha256:(await pin(join(coreDir,name),2*1024*1024)).sha256});
 const components={binary,runner,snapshot,helper:await pin(helper),node:await pin(process.execPath),libraryIndex:await pin(join(sdk,'lib','libraries.json'))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-dart-register-'));
 try{
  const version=await runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'DART_SUPPRESS_ANALYTICS=1',binary.path,'--version'],cwd,signal,timeoutMs:5000,outputLimit:4000});
  if(!good(version)||!/^Dart SDK version: 3\.[0-9]+\.[0-9]+\b/.test(version.output))throw Error('Dart version mismatch');
  let asyncManifestSha256;
  if(asyncProfile){
   const asyncDir=join(sdk,'lib','async'),names=(await readdir(asyncDir)).filter(n=>n.endsWith('.dart')).sort();
   if(!names.length||names.length>128)throw Error('SDK async inventory');
   const entries=[];
   for(const name of names)entries.push({name,sha256:(await pin(join(asyncDir,name),2*1024*1024)).sha256});
   asyncManifestSha256=hash(JSON.stringify(entries));
  }
  const identity={schemaVersion:1,compiler:'Dart analysis server',version:version.output.trim(),sdk,components,coreManifestSha256:hash(JSON.stringify(core)),...(asyncProfile?{asyncManifestSha256}:{})};
  return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
// Lexical admission controls where the analyzer is permitted to look. This
// is not the semantic parser: all accepted type/reference claims are native
// analysis-server results. Only literal, plain relative import directives
// are permitted, not strings, conditional imports, URI schemes or parts.
function tokens(source,asyncProfile=false){
 const out=[];let i=0,depth=0;
 while(i<source.length){
  if(/\s/.test(source[i])){i++;continue;}
  if(source.startsWith('//',i)){const n=source.indexOf('\n',i);i=n<0?source.length:n+1;continue;}
  if(source.startsWith('/*',i)){const end=source.indexOf('*/',i+2);if(end<0||source.slice(i+2,end).includes('/*'))return null;i=end+2;continue;}
  const at=i,c=source[i];
  if(c==="'"||c==='"'){
   const end=source.indexOf(c,i+1);if(end<0||!pathPattern.test(source.slice(i+1,end)))return null;
   i=end+1;out.push({kind:'string',text:source.slice(at+1,end),startByte:at,endByte:i});
  }else if(/[A-Za-z_]/.test(c)){
   i++;while(i<source.length&&/[A-Za-z0-9_]/.test(source[i]))i++;
   const text=source.slice(at,i);if(forbidden.has(text)&&!(asyncProfile&&['async','await'].includes(text)))return null;out.push({kind:'word',text,startByte:at,endByte:i});
  }else if(/[0-9]/.test(c)){
   i++;while(i<source.length&&/[0-9.]/.test(source[i]))i++;
   out.push({kind:'number',text:source.slice(at,i),startByte:at,endByte:i});
  }else if(/[(){};,=+\-*/%<>!&|.~]/.test(c)){
   if(c==='('||c==='{'){if(++depth>64)return null;}else if(c===')'||c==='}')depth=Math.max(0,depth-1);
   i++;out.push({kind:'symbol',text:c,startByte:at,endByte:i});
  }else return null;
  if(out.length>4096)return null;
 }
 return out;
}
function admitted(input,asyncProfile=false){
 if(!Array.isArray(input)||!input.length||input.length>8)return null;
 const paths=new Set(),files=[];let total=0;
 for(const file of input){
  if(!file||Object.keys(file).length!==2||typeof file.path!=='string'||typeof file.source!=='string'||file.path.length>200||!pathPattern.test(file.path)||paths.has(file.path.toLowerCase())||
    file.source.length<1||file.source.length>8192||!/^[\x09\x0a\x0d\x20-\x7e]*$/.test(file.source))return null;
  total+=file.source.length;if(total>32768)return null;
  if(asyncProfile&&/\/\/\s*(?:ignore(?:_for_file)?\s*:|@dart\s*=)/i.test(file.source))return null;
  const t=tokens(file.source,asyncProfile);if(!t)return null;
  const imports=[];let i=0;
  while(t[i]?.text==='import'&&t[i]?.kind==='word'){
   const literal=t[i+1];if(literal?.kind!=='string'||t[i+2]?.text!==';')return null;
   const path=posix.join(posix.dirname(file.path),literal.text);
   if(path===file.path||imports.some(x=>x.path===path))return null;
   imports.push({path,startByte:literal.startByte,endByte:literal.endByte});i+=3;
  }
  if(t.slice(i).some(x=>x.kind==='string'||x.text==='import'))return null;
  paths.add(file.path.toLowerCase());files.push({path:file.path,source:file.source,imports});
 }
 const names=new Set(files.map(f=>f.path));
 if(files.some(f=>f.imports.some(i=>!names.has(i.path))))return null;
 return files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
}
function validated(report,files){
 const byPath=new Map(files.map(f=>[f.path,f]));
 const range=r=>r&&byPath.has(r.path)&&Number.isInteger(r.startByte)&&Number.isInteger(r.endByte)&&r.startByte>=0&&r.endByte>=r.startByte&&r.endByte<=byPath.get(r.path).source.length;
 const text=r=>byPath.get(r.path).source.slice(r.startByte,r.endByte);
 if(report.status==='UNSUPPORTED_SOURCE')return report;
 if(report.status==='COMPILER_REJECTED'&&Array.isArray(report.diagnostics)&&report.diagnostics.length>0&&report.diagnostics.length<=128&&report.diagnostics.every(d=>/^[A-Z_][A-Z0-9_]*$/.test(d.code)&&range(d.range)))return report;
 if(report.status!=='SEMANTICS_OBSERVED'||!Array.isArray(report.declarations)||!Array.isArray(report.references)||!Array.isArray(report.dependencies)||
   report.declarations.length>512||report.references.length>1024||report.dependencies.length>256)throw Error('Invalid semantic report');
 const scalar=s=>['int','double','num','bool','String'].includes(s),byId=new Map();
 for(const d of report.declarations){
  if(!range(d.range)||!['FUNCTION','PARAMETER','LOCAL_VARIABLE'].includes(d.kind)||d.id!==d.range.path+':'+d.range.startByte+':'+d.range.endByte||byId.has(d.id)||text(d.range)!==d.name||
    (d.kind==='FUNCTION'?!(Array.isArray(d.parameters)&&d.parameters.every(scalar)&&(scalar(d.type)||d.type==='void')&&d.staticType===d.type+' Function('+d.parameters.join(', ')+')'):!(d.parameters===null&&scalar(d.type)&&d.staticType===d.type)))throw Error('Invalid declaration');
  byId.set(d.id,d);
 }
 const expected=new Set();
 for(const file of files)for(const i of file.imports)expected.add(JSON.stringify({from:file.path,to:i.path,kind:'IMPORT'}));
 for(const ref of report.references){
  const d=byId.get(ref.declarationId);
  if(!d||!range(ref.range)||text(ref.range)!==d.name||ref.staticType!==d.staticType||ref.kind!==(d.kind==='FUNCTION'?'DIRECT_CALL':'REFERENCE'))throw Error('Invalid reference');
  if(ref.kind==='DIRECT_CALL'&&ref.range.path!==d.range.path)expected.add(JSON.stringify({from:ref.range.path,to:d.range.path,kind:'CALL'}));
 }
 const edges=new Set(report.dependencies.map(e=>JSON.stringify({from:e.from,to:e.to,kind:e.kind})));
 if(edges.size!==report.dependencies.length||edges.size!==expected.size||[...expected].some(e=>!edges.has(e)))throw Error('Invalid dependency projection');
 return report;
}
function validatedFuture(report,files){
 if(['COMPILER_REJECTED','UNSUPPORTED_SOURCE'].includes(report.status))return validated(report,files);
 const byPath=new Map(files.map(f=>[f.path,f.source]));
 const range=r=>r&&byPath.has(r.path)&&Number.isSafeInteger(r.startByte)&&Number.isSafeInteger(r.endByte)&&r.startByte>=0&&r.endByte>r.startByte&&r.endByte<=byPath.get(r.path).length;
 if(!['FUTURES_OBSERVED','FUTURES_PARTIAL'].includes(report.status)||!Array.isArray(report.futureCalls)||report.futureCalls.length>256||!Array.isArray(report.findings)||report.findings.length>128)throw Error('Invalid future report');
 for(const c of report.futureCalls){
  if(!range(c.range)||!range(c.targetRange)||byPath.get(c.range.path).slice(c.range.startByte,c.range.endByte)!==byPath.get(c.targetRange.path).slice(c.targetRange.startByte,c.targetRange.endByte)||
     !/^Future<(?:int|bool|double|num|String|void)> Function\((?:(?:int|bool|double|num|String)(?:, (?:int|bool|double|num|String))*)?\)$/.test(c.staticType)||
     !['UNAWAITED_FUTURES','DISCARDED_FUTURES','NO_LINT_REPORTED'].includes(c.disposition))throw Error('Invalid future call');
 }
 for(const f of report.findings)if(!range(f.range)||!['UNAWAITED_FUTURES','DISCARDED_FUTURES'].includes(f.code))throw Error('Invalid future finding');
 for(const c of report.futureCalls){
  const lint=report.findings.find(f=>f.range.path===c.range.path&&f.range.startByte===c.range.startByte&&f.range.endByte===c.range.endByte);
  if((lint?.code??'NO_LINT_REPORTED')!==c.disposition)throw Error('Future lint scope mismatch');
 }
 if(report.status==='FUTURES_OBSERVED'&&(!report.futureCalls.length||report.findings.some(f=>!report.futureCalls.some(c=>c.range.path===f.range.path&&c.range.startByte===f.range.startByte&&c.range.endByte===f.range.endByte&&c.disposition===f.code))))throw Error('Unmatched future observation');
 return report;
}
export async function observeClosedDartSemantics(input={},options={}){return observeClosed(input,false,options);}
export async function observeClosedDartFutureSemantics(input={}){return observeClosed(input,true);}
async function observeClosed(input,asyncProfile,{dartPath}={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {revisionSha256,expectedToolchainSha256,signal}=input,files=admitted(input.files,asyncProfile);
 if(!files)return blocked('SOURCE_ADMISSION_REJECTED');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerDartSemanticToolchain({signal,asyncProfile,dartPath});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const manifest=files.map(f=>({path:f.path,sourceSha256:hash(f.source),bytes:f.source.length})),serialized=JSON.stringify(files);
 const scope={revisionSha256,manifest,manifestSha256:hash(JSON.stringify(manifest)),configurationSha256:hash(JSON.stringify(asyncProfile?{...configuration,profile:"closed-dart-future-lints",analysisOptionsSha256:hash(asyncOptions)}:configuration)),toolchainSha256:expectedToolchainSha256};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-dart-closed-'));
 try{
  const workspace=join(cwd,'workspace'),home=join(cwd,'private'),requestPath=join(cwd,'request.json');
  await mkdir(join(workspace,'.dart_tool'),{recursive:true,mode:0o700});
  await mkdir(home,{mode:0o700});
  await writeFile(join(workspace,'.dart_tool','package_config.json'),JSON.stringify({configVersion:2,packages:[]}),{mode:0o600,flag:'wx'});
  if(asyncProfile)await writeFile(join(workspace,'analysis_options.yaml'),asyncOptions,{mode:0o600,flag:'wx'});
  await writeFile(requestPath,serialized,{mode:0o600,flag:'wx'});
  for(const file of files){const path=join(workspace,file.path);await mkdir(dirname(path),{recursive:true,mode:0o700});await writeFile(path,file.source,{mode:0o600,flag:'wx'});}
  const r=await runBoundedProcess({binary:tool.components.node.path,args:[helper,tool.components.runner.path,tool.components.snapshot.path,tool.sdk,workspace,requestPath,home,...(asyncProfile?['--future']:[])],cwd,signal,timeoutMs:60000,outputLimit:262144});
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r))return blocked('OBSERVATION_UNCONFIRMED');
  for(const file of files)if(hash(await readFile(join(workspace,file.path)))!==hash(file.source))return blocked('EVIDENCE_CHANGED');
  if(hash(await readFile(requestPath))!==hash(serialized)||(asyncProfile&&hash(await readFile(join(workspace,'analysis_options.yaml')))!==hash(asyncOptions))||(await registerDartSemanticToolchain({signal,asyncProfile,dartPath})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observation=(asyncProfile?validatedFuture:validated)(JSON.parse(r.output),files);
  if(observation.status==='UNSUPPORTED_SOURCE')return blocked('UNSUPPORTED_SOURCE');
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:[asyncProfile?'Actual Dart Future type and analyzer lint observations; no lint absence, concurrency safety or runtime proof':'Bounded ASCII closed Dart scalar function source; literal relative imports only; implicit primitive core operators, no outside members or package resolution',
    'Native analysis-server navigation and hover attribution only, no customer compile/build/execute, proof or independent host qualification']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
