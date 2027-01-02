import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';

const hash=v=>createHash('sha256').update(v).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const prefix='#![no_std]\n';
const config={profile:'closed-rust-ownership-metadata',edition:'2021',sourcePrefix:prefix,emit:'metadata',remapPrivateSource:'/testlab/submitted',externalCrates:false,macros:false,runtimeExecution:false};
const ownershipCodes=new Map(Object.entries({
 E0382:'USE_AFTER_MOVE',E0502:'CONFLICTING_BORROW',E0499:'MULTIPLE_MUTABLE_BORROWS',E0505:'MOVE_WHILE_BORROWED',
 E0506:'ASSIGN_WHILE_BORROWED',E0596:'IMMUTABLE_MUTABLE_BORROW',E0597:'BORROW_OUTLIVES_OWNER',E0515:'RETURN_LOCAL_REFERENCE',
 E0106:'MISSING_LIFETIME',E0716:'TEMPORARY_DROPPED_WHILE_BORROWED',E0507:'MOVE_OUT_OF_BORROW',E0381:'POSSIBLY_UNINITIALIZED'
}));

async function pin(path){
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let count=0;
 for await(const bytes of createReadStream(resolved)){count+=bytes.length;if(count>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);
 if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerRustOwnershipToolchain({signal,rustcPath=process.env.TESTLAB_RUSTC}={}){
 const candidate=rustcPath;
 if(process.platform!=='linux'||signal?.aborted||typeof candidate!=='string'||!isAbsolute(candidate))throw Error('Toolchain unavailable');
 const binary=await pin(candidate);
 if(!binary.path.endsWith('/bin/rustc'))throw Error('Expected enrolled Rust SDK');
 const version=await runBoundedProcess({binary:binary.path,args:['-vV'],signal,timeoutMs:10000,outputLimit:4000});
 const root=await runBoundedProcess({binary:binary.path,args:['--print','sysroot'],signal,timeoutMs:10000,outputLimit:4000});
 const host=/^host: ([a-zA-Z0-9_-]+)$/m.exec(version.output)?.[1];
 if(!good(version)||!good(root)||!host||!isAbsolute(root.output.trim()))throw Error('Compiler identity unavailable');
 const sysroot=await realpath(root.output.trim()),lib=join(sysroot,'lib'),target=join(lib,'rustlib',host,'lib');
 const candidates=[...(await readdir(lib)).filter(n=>/^(?:librustc_driver-[a-f0-9]+\.so|libLLVM(?:[-.]|\.so)[A-Za-z0-9._-]+)$/.test(n)).sort().map(n=>join(lib,n)),
  ...(await readdir(target)).filter(n=>/^lib(?:core|compiler_builtins)-[a-f0-9]+\.(?:rlib|rmeta)$/.test(n)).sort().map(n=>join(target,n))];
 if(candidates.length<2||candidates.length>16||!candidates.some(n=>n.includes('/libcore-'))||!candidates.some(n=>n.includes('/librustc_driver-')))throw Error('Compiler dependency inventory unavailable');
 const components=[binary];for(const path of candidates){const item=await pin(path);if(!item.path.startsWith(sysroot+'/'))throw Error('Escaped SDK');if(!components.some(c=>c.path===item.path))components.push(item);}
 const identity={schemaVersion:1,version:version.output.trim(),sysroot,host,components};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}

// Closed source admission is intentionally smaller than Rust syntax. Native
// compiler borrow checking is the oracle, not these lexical safety guards.
const denied=new Set(['extern','crate','mod','use','include','include_str','include_bytes','macro_rules','macro','unsafe',
 'impl','trait','dyn','union','static','const','async','await','yield','move','loop','while','for','in','asm','global_asm',
 'std','core','alloc','test','panic','assert','compile_error','env','option_env']);
function admitted(source){
 if(typeof source!=='string'||source.length<1||source.length>8192||!/^[\x09\x0a\x20-\x7e]+$/.test(source))return false;
 let i=0,count=0,depth=0;
 while(i<source.length){
  if(/\s/.test(source[i])){i++;continue;}
  if(source.startsWith('//',i)){const end=source.indexOf('\n',i);i=end<0?source.length:end+1;continue;}
  if(source.startsWith('/*',i)){const end=source.indexOf('*/',i+2);if(end<0||source.slice(i+2,end).includes('/*'))return false;i=end+2;continue;}
  const c=source[i];
  if(/[A-Za-z_]/.test(c)){
   const start=i++;while(i<source.length&&/[A-Za-z0-9_]/.test(source[i]))i++;
   if(denied.has(source.slice(start,i)))return false;
  }else if(/[0-9]/.test(c)){i++;while(i<source.length&&/[0-9]/.test(source[i]))i++;}
  else if(c==="'"){i++;if(!/[a-z]/.test(source[i]??''))return false;while(i<source.length&&/[A-Za-z0-9_]/.test(source[i]))i++;if(source[i]==="'")return false;}
  else if(/[{}()\[\]:;,.=+\-*/%&|<>?]/.test(c)){
   if(source.startsWith('::',i)||source.startsWith('..',i))return false;
   if('{(['.includes(c)&&++depth>48)return false;
   if('})]'.includes(c)&&--depth<0)return false;
   i++;
  }else return false;
  if(++count>2048)return false;
 }
 return depth===0;
}

function projectDiagnostics(output,source){
 const diagnostics=[];
 for(const line of output.trim().split(/\r?\n/)){
  if(!line)continue;
  const d=JSON.parse(line);
  if(d.$message_type!=='diagnostic')throw Error('Unexpected compiler output');
  if(d.level!=='error')continue;
  // rustc also emits a spanless summary after real diagnostics.
  if(!d.code&&Array.isArray(d.spans)&&d.spans.length===0&&/^aborting due to /.test(d.message))continue;
  if(!Array.isArray(d.spans)||!d.spans.some(s=>s.is_primary))throw Error('Diagnostic attribution absent');
  const code=d.code?.code??null;
  if(code!==null&&!/^E[0-9]{4}$/.test(code))throw Error('Invalid diagnostic code');
  const spans=d.spans.map(s=>{
   const startByte=s.byte_start-prefix.length,endByte=s.byte_end-prefix.length;
   if(s.file_name!=='fixture.rs'||s.expansion!=null||!Number.isInteger(startByte)||!Number.isInteger(endByte)||startByte<0||endByte<startByte||endByte>source.length||typeof s.is_primary!=='boolean')throw Error('Diagnostic outside admitted source');
   return {startByte,endByte,primary:s.is_primary};
  });
  diagnostics.push({code,category:ownershipCodes.get(code)??'COMPILER_ERROR',spans});
  if(diagnostics.length>64||spans.length>64)throw Error('Diagnostic budget');
 }
 return diagnostics;
}
export async function observeClosedRustOwnership(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {source,revisionSha256,expectedToolchainSha256,signal}=input;
 if(!admitted(source))return blocked('SOURCE_ADMISSION_REJECTED');
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerRustOwnershipToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-rust-ownership-'));
 try{
  const staged=prefix+source,file=join(cwd,'fixture.rs'),artifact=join(cwd,'fixture.rmeta');
  const args=['--crate-type','lib','--crate-name','testlab_ownership','--edition=2021','--target',tool.host,'--sysroot',tool.sysroot,'--emit=metadata','--error-format=json','-Awarnings','--remap-path-prefix='+cwd+'=/testlab/submitted','-o','fixture.rmeta','fixture.rs'];
  const scope={revisionSha256,sourceSha256:hash(source),stagedSourceSha256:hash(staged),toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({config,args:args.map(arg=>arg.replaceAll(cwd,'<private-fixture-directory>'))}))};
  await writeFile(file,staged,{flag:'wx',mode:0o600});
  const r=await runBoundedProcess({binary:tool.components[0].path,args,cwd,signal,timeoutMs:30000,outputLimit:128000});
  if(signal?.aborted)return blocked('CANCELLED');
  if(!r.terminationConfirmed||r.outputTruncated||!['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(r.status)||!Number.isInteger(r.exitCode))return blocked('COMPILER_UNCONFIRMED');
  if(hash(await readFile(file))!==scope.stagedSourceSha256||(await registerRustOwnershipToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const diagnostics=projectDiagnostics(r.output,source);
  let artifactSha256=null,status;
  if(good(r)){
   if(diagnostics.length)return blocked('DIAGNOSTIC_MISMATCH');
   const a=await pin(artifact);if(!a.path.startsWith(cwd+'/'))return blocked('ARTIFACT_CHANGED');
   artifactSha256=a.sha256;status='COMPILER_ACCEPTED';
  }else{
   if(r.exitCode===0||!diagnostics.length)return blocked('COMPILER_UNCONFIRMED');
   status=diagnostics.every(d=>d.category!=='COMPILER_ERROR')?'OWNERSHIP_REJECTED':'COMPILER_REJECTED';
  }
  const observation={diagnostics,artifactSha256};
  return {status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Bounded single-file closed Rust subset, native compiler metadata and borrow-check diagnostics only; no macros, dependencies or customer execution','No universal ownership proof, resource-leak guarantee, runtime enforcement or independent host qualification']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
