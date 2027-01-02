import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const namePattern=/^[a-z][a-z0-9_]*$/;
const scalar={integer:'INTEGER 4',real:'REAL 4'};
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected native tool');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerFortranClosedToolchain({signal,compilerPath=process.env.TESTLAB_FORTRAN_BIN??'/usr/bin/gfortran'}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const driver=await pin(compilerPath);
 const ask=async args=>{const r=await runBoundedProcess({binary:driver.path,args,signal,timeoutMs:5000,outputLimit:8000});if(!good(r))throw Error('Compiler query failed');return r.output.trim();};
 const version=await ask(['--version']),target=await ask(['-dumpmachine']);
 if(!/^GNU Fortran/.test(version)||target!=='x86_64-linux-gnu')throw Error('Unregistered compiler');
 const frontend=await pin(await ask(['-print-prog-name=f951']));
 const identity={schemaVersion:1,version:version.split('\n')[0],target,driver,frontend};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// Explicit closed module grammar, no use/import/include, foreign calls,
// arbitrary preprocessor input, loops, IO or executable main program.
function admit(source){
 if(!/^[a-z0-9_\s()=:,+\-*/.]+$/.test(source)||source.includes('**')||source.includes('//'))return null;
 const lines=source.split('\n').map(l=>l.trim()).filter(Boolean);
 if(lines[0]!=='module fixture'||lines[1]!=='implicit none'||lines[2]!=='contains'||lines.at(-1)!=='end module fixture')return null;
 const functions=[];let current=null;
 try{
  for(const l of lines.slice(3,-1)){
   if(!current){
    const m=/^(integer|real) function ([a-z][a-z0-9_]*)\(([a-z0-9_, ]*)\) result\(([a-z][a-z0-9_]*)\)$/.exec(l);
    if(!m||functions.length>=32||functions.some(f=>f.name===m[2]))return null;
    const args=m[3]?m[3].split(',').map(x=>x.trim()):[];
    if(args.length>16||new Set(args).size!==args.length||args.some(a=>!namePattern.test(a)||a===m[4]))return null;
    current={name:m[2],returnType:scalar[m[1]],args,result:m[4],variables:new Map([[m[4],scalar[m[1]]]]),calls:[],assignments:0};continue;
   }
   const end=/^end function ([a-z][a-z0-9_]*)$/.exec(l);
   if(end){
    if(end[1]!==current.name||!current.assignments||current.args.some(a=>!current.variables.has(a)))return null;
    functions.push(current);current=null;continue;
   }
   const declaration=/^(integer|real)(?:,\s*intent\(in\))?\s*::\s*([a-z][a-z0-9_, ]*)$/.exec(l);
   if(declaration){
    if(current.assignments)return null;
    const names=declaration[2].split(',').map(x=>x.trim());
    for(const n of names){
     if(!namePattern.test(n)||current.variables.has(n)||current.variables.size>=64||current.args.includes(n)!==l.includes('intent(in)'))return null;
     current.variables.set(n,scalar[declaration[1]]);
    }
    continue;
   }
   const assignment=/^([a-z][a-z0-9_]*)\s*=\s*(.+)$/.exec(l);if(!assignment||!current.variables.has(assignment[1])||current.args.includes(assignment[1]))return null;
   const tokens=assignment[2].match(/[a-z][a-z0-9_]*|\d+(?:\.\d+)?|[^\s]/g)??[];
   let i=0,depth=0;
   function factor(){
    if(++depth>32)throw Error('Depth');
    try{
     const t=tokens[i++];
     if(t==='('){expr();if(tokens[i++]!==')')throw Error('Paren');return;}
     if(t==='-'){factor();return;}
     if(/^\d+(?:\.\d+)?$/.test(t??'')){if(t.length>18)throw Error('Literal');return;}
     if(!namePattern.test(t??''))throw Error('Expression');
     if(tokens[i]==='('){
      i++;let count=0;
      if(tokens[i]!==')'){expr();count++;while(tokens[i]===','){i++;expr();count++;if(count>16)throw Error('Arguments');}}
      if(tokens[i++]!==')')throw Error('Paren');current.calls.push({name:t,count});
     }else if(!current.variables.has(t))throw Error('Variable');
    }finally{depth--;}
   }
   function expr(){factor();while(['+','-','*','/'].includes(tokens[i])){i++;factor();}}
   expr();if(i!==tokens.length||tokens.length>256)return null;current.assignments++;
  }
  if(current||!functions.length)return null;
  if(functions.some(f=>f.calls.some(c=>!functions.some(t=>t.name===c.name&&t.args.length===c.count))))return null;
  const active=new Set(),done=new Set();
  function acyclic(f){if(active.has(f.name))return false;if(done.has(f.name))return true;active.add(f.name);for(const c of f.calls)if(!acyclic(functions.find(x=>x.name===c.name)))return false;active.delete(f.name);done.add(f.name);return true;}
  return functions.every(acyclic)?functions:null;
 }catch{return null;}
}
function parseSymbols(raw,declared){
 const functions=declared.map(f=>({name:f.name,returnType:f.returnType,parameters:f.args.map(a=>({name:a,type:f.variables.get(a)})),
   locals:[],result:{name:f.result,type:f.returnType}}));
 const found=new Map(),moduleSymbols=new Map(),calls=[],references=[];
 let scope=null,symbol=null,code=false;
 function commit(){
  if(!symbol)return;
  const map=scope==='fixture'?moduleSymbols:found.get(scope);
  if(!map||map.has(symbol.name))throw Error('Duplicate native symbol');
  map.set(symbol.name,symbol);symbol=null;
 }
 const lines=raw.split('\n');if(lines.length>4096)throw Error('Dump budget');
 for(const line of lines){
  const trimmed=line.trim();if(!trimmed)continue;
  if(/^Namespace: A-Z: \(UNKNOWN 0\)$/.test(trimmed)){commit();scope=null;code=false;continue;}
  const proc=/^procedure name = ([a-z][a-z0-9_]*)$/.exec(trimmed);
  if(proc){
   commit();scope=proc[1];code=false;
   if(scope!=='fixture'){if(found.has(scope)||!declared.some(f=>f.name===scope))throw Error('Unknown namespace');found.set(scope,new Map());}
   continue;
  }
  const sym=/^symtree: '([a-z][a-z0-9_]*)'\s+\|\| symbol: '([a-z][a-z0-9_]*)'(?: from namespace 'fixture')?$/.exec(trimmed);
  if(sym){commit();if(sym[1]!==sym[2]||!scope)throw Error('Symbol alias');symbol={name:sym[1],type:null,attributes:null,args:null,result:null};continue;}
  const type=/^type spec : \((UNKNOWN 0|INTEGER 4|REAL 4)\)$/.exec(trimmed);
  if(type&&symbol){symbol.type=type[1];continue;}
  const attrs=/^attributes: \(([A-Z ()-]+)\)$/.exec(trimmed);
  if(attrs&&symbol){symbol.attributes=attrs[1];continue;}
  const args=/^Formal arglist:\s*([a-z0-9_ ]*)$/.exec(trimmed);
  if(args&&symbol){symbol.args=args[1].trim().split(/\s+/).filter(Boolean);continue;}
  const result=/^result: ([a-z][a-z0-9_]*)$/.exec(trimmed);
  if(result&&symbol){symbol.result=result[1];continue;}
  if(trimmed==='code:'){commit();code=true;continue;}
  if(trimmed==='CONTAINS'){commit();code=false;continue;}
  if(code&&scope&&scope!=='fixture'&&trimmed.startsWith('ASSIGN ')){
   const f=declared.find(x=>x.name===scope),refs=[...trimmed.matchAll(/\b([a-z][a-z0-9_]*):([a-z][a-z0-9_]*)\b/g)];
   if(!refs.length||refs.some(r=>r[1]!==scope||!f.variables.has(r[2])))throw Error('Unbound native reference');
   refs.forEach((r,i)=>references.push({function:scope,name:r[2],type:f.variables.get(r[2]),role:i===0?'WRITE':'READ'}));
   for(const m of trimmed.matchAll(/\b([a-z][a-z0-9_]*)\[\[/g)){
    if(!f.calls.some(c=>c.name===m[1])||!declared.some(d=>d.name===m[1]))throw Error('Unbound direct procedure');
    calls.push({caller:scope,target:m[1]});
   }
   continue;
  }
  throw Error('Unsupported native namespace shape');
 }
 commit();
 if(found.size!==declared.length||moduleSymbols.size!==declared.length+1||!moduleSymbols.get('fixture')?.attributes?.includes('MODULE'))throw Error('Incomplete symbol table');
 let incomplete=false;
 for(const f of declared){
  const native=moduleSymbols.get(f.name),vars=found.get(f.name),out=functions.find(x=>x.name===f.name);
  if(native?.type!==f.returnType||!native.attributes?.includes('FUNCTION')||native.result!==f.result||JSON.stringify(native.args??[])!==JSON.stringify(f.args)||!vars)throw Error('Native signature mismatch');
  for(const [name,type] of f.variables){
   const v=vars.get(name);
   if(v?.type!==type||!v.attributes?.includes('VARIABLE'))throw Error('Native type missing');
   if(f.args.includes(name)){if(!v.attributes.includes('DUMMY(IN)'))throw Error('Native parameter mismatch');}
   else if(name===f.result){if(!v.attributes.includes('RESULT'))throw Error('Native result mismatch');}
   else out.locals.push({name,type});
  }
  if(f.calls.some(c=>!calls.some(o=>o.caller===f.name&&o.target===c.name)))incomplete=true;
 }
 if(references.length>512||calls.length>256)throw Error('Native observation budget');
 return {status:incomplete?'SYMBOLS_PARTIAL':'SYMBOLS_OBSERVED',functions,references,calls};
}
function parseDiagnostics(raw,source,path){
 const lines=source.split('\n'),result=[];
 const regex=/^fixture\.f90:(\d+):(\d+):\s*$\n(?:[^\n]*\n){0,8}?(?:Fatal )?Error: (.+)$/gm;
 for(const m of raw.matchAll(regex)){
  const line=Number(m[1]),column=Number(m[2]);if(line<1||line>lines.length||column<1||column>lines[line-1].length+1||m[3].length>1024)throw Error('Bad native diagnostic');
  result.push({path,line,column,message:m[3]});
 }
 if(!result.length||result.length>64)throw Error('Unconfirmed native compiler rejection');
 return result;
}
export async function observeClosedFortranSymbols(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.f90'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||
    !/^[\x0a\x20-\x7e]*$/.test(input.source)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerFortranClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-fno-use-linker-plugin','-std=f2018','-fsyntax-only','-fdump-fortran-original',path];
 const scope={revisionSha256,sourceSha256,path,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fortran-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.driver.path,args,cwd,signal,timeoutMs:15000,outputLimit:262144});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerFortranClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:parseDiagnostics(r.output,source,path),...flags};
  if(!good(r))return blocked('COMPILER_UNCONFIRMED');
  const observation=parseSymbols(r.output,admitted);
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),nativeDumpSha256:hash(r.output),...flags,
   limitations:['Native gfortran namespace scalar symbol table and direct procedure observations, no source AST span reconstruction','Syntax-only compiler and temporary module metadata discarded; no object linking or execution']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
