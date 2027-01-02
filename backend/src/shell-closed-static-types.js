import {createHash} from 'node:crypto';
import {readFile,realpath,lstat,mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Native shell artifact required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>64*1024*1024)throw Error('Tool budget');
 const bytes=await readFile(resolved),after=await lstat(resolved);
 if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Tool changed');
 return {path:resolved,sha256:hash(bytes)};
}
export async function registerShellStaticTypeToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native tool unavailable');
 const bash=await pin(process.env.TESTLAB_SHELL_BASH_BIN??'/usr/bin/bash'),shellcheck=await pin(process.env.TESTLAB_SHELLCHECK_BIN??'/usr/bin/shellcheck');
 const bv=await runBoundedProcess({binary:bash.path,args:['--version'],signal,outputLimit:8192});
 const sv=await runBoundedProcess({binary:shellcheck.path,args:['--version'],signal,outputLimit:8192});
 if(!good(bv)||!good(sv)||!/^GNU bash, version 5\.[12]\.\d+/.test(bv.output)||!/^version: 0\.(?:9|10)\.\d+$/m.test(sv.output))throw Error('Unsupported native versions');
 const identity={schemaVersion:1,bash,shellcheck,bashVersion:bv.output.split('\n')[0],shellcheckVersion:sv.output.split('\n').find(x=>x.startsWith('version:'))};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
const identifier='[a-z][a-z0-9_]{0,31}';
function admit(source){
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows[0]!=='#!/bin/bash'||rows.length<3||rows.length>24||rows.some(x=>x.length>180||!x))return null;
 const offsets=[];let at=0;for(const row of rows){offsets.push(at);at+=row.length+1;}
 const range=(line,a,b)=>({path:'fixture.sh',startByte:offsets[line]+a,endByte:offsets[line]+b});
 const declarations=[],assignments=[],references=[],known=new Map();
 for(let i=1;i<rows.length-1;i++){
  let m=new RegExp('^declare -a ('+identifier+')=\\(([A-Za-z0-9_-]+(?: [A-Za-z0-9_-]+){0,7})\\)$','d').exec(rows[i]);
  const type=m?'ARRAY':null;
  if(!m)m=new RegExp('^declare -i ('+identifier+')=([0-9]{1,6})$','d').exec(rows[i]);
  const int=!type&&m?'INTEGER':null;
  if(!m)m=new RegExp('^declare ('+identifier+')=([A-Za-z0-9_-]{1,32})$','d').exec(rows[i]);
  if(m){
   if(known.has(m[1]))return null;const declaredType=type??int??'SCALAR',d={name:m[1],declaredType,range:range(i,...m.indices[1]),valueRange:range(i,...m.indices[2])};known.set(m[1],d);declarations.push(d);continue;
  }
  m=new RegExp('^('+identifier+')=([A-Za-z0-9_-]{1,32})$','d').exec(rows[i]);
  if(!m||!known.has(m[1]))return null;
  assignments.push({name:m[1],declaredType:known.get(m[1]).declaredType,range:range(i,...m.indices[1])});
 }
 const last=rows.length-1,pattern=new RegExp('^printf \'%s\\\\n\'((?: "\\$(?:'+identifier+'|\\{'+identifier+'\\[[0-7]\\]\\})"){1,8})$');
 if(!pattern.test(rows[last]))return null;
 for(const m of rows[last].matchAll(new RegExp('\\$(?:('+identifier+')|\\{('+identifier+')\\[([0-7])\\]\\})','g'))){
  const name=m[1]??m[2];references.push({name,declaredType:known.get(name)?.declaredType??null,index:m[3]===undefined?null:Number(m[3]),range:range(last,m.index,m.index+m[0].length)});
 }
 return {rows,offsets,declarations,assignments,references};
}
export async function observeShellClosedStaticTypes(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.sh'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let pin;try{pin=await registerShellStaticTypeToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(pin.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-shell-static-'));
 const bashArgs=['--noprofile','--norc','-n',path],checkArgs=['--norc','--shell=bash','--format=json1',path];
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({bashArgs,checkArgs}))};
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const syntax=await runBoundedProcess({binary:pin.bash.path,args:bashArgs,cwd,signal,outputLimit:8192});
  if(!good(syntax))return blocked('NATIVE_BASH_SYNTAX_UNCONFIRMED');
  const check=await runBoundedProcess({binary:pin.shellcheck.path,args:checkArgs,cwd,signal,outputLimit:65536});
  if(signal?.aborted||!check.terminationConfirmed||check.outputTruncated||![0,1].includes(check.exitCode)||hash(await readFile(join(cwd,path)))!==sourceSha256||
     (await registerShellStaticTypeToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const doc=JSON.parse(check.output),comments=doc?.comments;
  if(!Array.isArray(comments)||comments.length>32||Boolean(comments.length)!==(check.exitCode===1))return blocked('NATIVE_REPORT_MISMATCH');
  const diagnostics=[];
  for(const d of comments){
   if(d.file!==path||!Number.isInteger(d.line)||d.line!==d.endLine||d.line<1||d.line>a.rows.length||!Number.isInteger(d.column)||!Number.isInteger(d.endColumn)||d.column<1||d.endColumn<=d.column||d.endColumn>a.rows[d.line-1].length+1||!Number.isInteger(d.code))return blocked('NATIVE_DIAGNOSTIC_RANGE');
   const range={path,startByte:a.offsets[d.line-1]+d.column-1,endByte:a.offsets[d.line-1]+d.endColumn-1};
   const supported={2178:'ARRAY_ASSIGNED_SCALAR',2128:'ARRAY_EXPANDED_WITHOUT_INDEX',2154:'UNASSIGNED_REFERENCE'};
   if(!supported[d.code]||d.level!=='warning')return blocked('OUTSIDE_CLOSED_DIAGNOSTICS');
   const expected=d.code===2178?a.assignments.find(x=>x.declaredType==='ARRAY'&&x.range.startByte===range.startByte):a.references.find(x=>x.range.startByte===range.startByte&&(d.code===2128?x.declaredType==='ARRAY'&&x.index===null:x.declaredType===null));
   if(!expected||expected.range.endByte!==range.endByte)return blocked('NATIVE_TYPE_SHAPE_MISMATCH');
   diagnostics.push({code:d.code,kind:supported[d.code],range,name:expected.name});
  }
  const observation={declarations:a.declarations,assignments:a.assignments,references:a.references,nativeDiagnostics:diagnostics,bashSyntaxConfirmed:true};
  return {status:diagnostics.length?'STATIC_TYPE_DIAGNOSTICS':'STATIC_TYPES_OBSERVED',scope,observation,diagnostics,observationSha256:hash(JSON.stringify(observation)),...flags,
   limitations:['Native Bash syntax only, ShellCheck array/scalar assignment, expansion and unresolved-reference diagnostics for closed declaration/reference syntax','No shell execution, arbitrary commands, general shell evaluation or universal type safety']};
 }catch{return blocked('SOURCE_OR_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
