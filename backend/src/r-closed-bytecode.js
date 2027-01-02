import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executedCustomerSource:false,invokedCustomerFunctions:false,productionReady:false,deploymentAuthorized:false};
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const helper=fileURLToPath(new URL('../tools/r-closed-bytecode.R',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(tool,args,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:['R_HOME='+tool.home,'LD_LIBRARY_PATH='+join(tool.home,'lib'),'R_DEFAULT_PACKAGES=NULL',tool.launcher.path,'--vanilla','--slave',...args],cwd,signal,timeoutMs:20000,outputLimit});
export async function registerRClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const home=await realpath(process.env.TESTLAB_R_HOME??'/usr/lib/R'),launcher=await pin(process.env.TESTLAB_R_BIN??join(home,'bin/exec/R')),worker=await pin(helper);
 const q=await run({launcher,home},['-e','cat(as.character(getRversion()),"\n",system.file(package="compiler"),"\n",system.file(package="codetools"),"\n",sep="")'],undefined,signal,8192);
 if(!good(q))throw Error('Native query');
 const [version,compiler,codetools]=q.output.trim().split('\n');
 if(!/^4\.[2345]\.\d+$/.test(version)||!isAbsolute(compiler)||!isAbsolute(codetools))throw Error('Native package identity');
 const artifacts=await Promise.all([join(home,'lib/libR.so'),join(compiler,'R/compiler.rdb'),join(compiler,'R/compiler.rdx'),join(codetools,'R/codetools.rdb'),join(codetools,'R/codetools.rdx')].map(pin));
 const identity={schemaVersion:1,launcher,home,worker,artifacts,version};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows.length<3||rows.length>64||rows.some(r=>r.length>160||!r.trim()))return null;
 const declared=[],refs=[],literals=[],functions=new Map();
 const range=(line,a,b)=>({path:'fixture.R',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{
  if(['if','else','repeat','while','function','for','in','next','break','return','eval','assign','get','source','library','require','system'].includes(name)||declared.length>=128)throw Error('Reserved name');
  const r=range(line,a,b),d={id:'fixture.R:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declared.push(d);return d;
 };
 const variable=(name,offset,line,scope,owner)=>{
  const nativeType=/^\d{1,6}L$/.test(name)?'integer':/^\d{1,6}(?:\.\d{1,4})?$/.test(name)?'double':/^(TRUE|FALSE)$/.test(name)?'logical':/^"[A-Za-z0-9 ]{1,32}"$/.test(name)?'character':null;
  if(nativeType){literals.push({owner,nativeType,range:range(line,offset,offset+name.length),text:name});return;}
  if(!/^[a-z][a-z0-9]*$/.test(name))throw Error('Outside scalar');
  refs.push({kind:'VALUE',name,owner,targetId:scope.get(name)?.id??null,range:range(line,offset,offset+name.length)});
 };
 const expr=(raw,offset,line,scope,owner)=>{
  const bin=/^([a-z][a-z0-9]*|\d{1,6}) ([+-]) ([a-z][a-z0-9]*|\d{1,6})$/d.exec(raw);
  if(bin){for(const g of [1,3])variable(bin[g],offset+bin.indices[g][0],line,scope,owner);return;}
  const call=/^([a-z][a-z0-9]*)\(([a-z][a-z0-9]*|\d{1,6})((?:, (?:[a-z][a-z0-9]*|\d{1,6}))*)\)$/d.exec(raw);
  if(call){
   const f=functions.get(call[1]),args=[...raw.slice(call[1].length+1,-1).matchAll(/[^, ]+/g)];if(!f||f.arity!==args.length)throw Error('Unknown call');
   refs.push({kind:'CALL',name:f.name,owner,arity:f.arity,targetId:f.id,range:range(line,offset,offset+f.name.length)});
   for(const p of args)variable(p[0],offset+call[1].length+1+p.index,line,scope,owner);return;
  }
  variable(raw,offset,line,scope,owner);
 };
 try{
  for(let i=0;i<rows.length;){
   const m=/^([a-z][a-z0-9]*) <- function\(([a-z][a-z0-9]*(?:, [a-z][a-z0-9]*){0,3})\) \{$/d.exec(rows[i]);
   if(!m||functions.has(m[1]))return null;
   const args=[...m[2].matchAll(/[a-z][a-z0-9]*/g)],f=add('FUNCTION',m[1],i,...m.indices[1],m[1],{arity:args.length}),scope=new Map();
   for(const p of args){if(scope.has(p[0])||functions.has(p[0])||p[0]===f.name)return null;const a=m.indices[2][0]+p.index;scope.set(p[0],add('PARAMETER',p[0],i,a,a+p[0].length,f.name));}
   i++;
   const local=/^  ([a-z][a-z0-9]*) <- (.+)$/d.exec(rows[i]??'');
   if(local){
    if(scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;
    expr(local[2],local.indices[2][0],i,scope,f.name);
    scope.set(local[1],add('LOCAL',local[1],i,...local.indices[1],f.name));i++;
   }
   const tail=/^  (.+)$/d.exec(rows[i]??'');if(!tail||rows[i+1]!=='}')return null;
   expr(tail[1],tail.indices[1][0],i,scope,f.name);i+=2;
   functions.set(f.name,f);
  }
  return functions.size?{rows,starts,declared,refs,literals,functions}:null;
 }catch{return null;}
}
const index=(owner,name)=>owner+':'+name;
function parse(raw,a,source){
 const lines=raw.trim().split('\n');if(lines.shift()!=='BEGIN'||lines.pop()!=='END')throw Error('Native report shape');
 const tokens=new Set(),literalTokens=new Set(),nativeTypes=[],fnSeen=new Set(),free=[],globalCalls=[],ops=[];
 for(const line of lines){
  let literal=/^LITERAL_TOKEN\t(NUM_CONST|STR_CONST)\t([^\t]+)\t(\d+)\t(\d+)\t(\d+)\t(\d+)$/.exec(line);
  if(literal){const l=Number(literal[3]),c=Number(literal[4]),ll=Number(literal[5]),cc=Number(literal[6]);if(l!==ll||l<1||l>a.rows.length||c<1||cc<c||cc>a.rows[l-1].length)throw Error('Native literal range');const start=a.starts[l-1]+c-1,end=a.starts[l-1]+cc,d=a.literals.find(x=>x.range.startByte===start&&x.range.endByte===end&&x.text===literal[2]);if(!d||literalTokens.has(start)||(literal[1]==='STR_CONST')!==(d.nativeType==='character')||source.slice(start,end)!==d.text)throw Error('Native literal token mismatch');literalTokens.add(start);continue;}
  literal=/^LITERAL_TYPE\t([a-z][a-z0-9]*)\t(integer|double|logical|character)$/.exec(line);
  if(literal){nativeTypes.push({owner:literal[1],nativeType:literal[2]});continue;}
  let m=/^TOKEN\t(SYMBOL|SYMBOL_FORMALS|SYMBOL_FUNCTION_CALL)\t([a-z][a-z0-9]*)\t(\d+)\t(\d+)\t(\d+)\t(\d+)$/.exec(line);
  if(m){
   const l=Number(m[3]),c=Number(m[4]),ll=Number(m[5]),cc=Number(m[6]);
   if(l!==ll||l<1||l>a.rows.length||c<1||cc<c||cc>a.rows[l-1].length)throw Error('Native token range');
   const start=a.starts[l-1]+c-1,end=a.starts[l-1]+cc;
   const d=[...a.declared,...a.refs].find(x=>x.range.startByte===start&&x.range.endByte===end&&x.name===m[2]);
   const token=d?.kind==='PARAMETER'?'SYMBOL_FORMALS':d?.kind==='CALL'?'SYMBOL_FUNCTION_CALL':'SYMBOL';
   if(!d||token!==m[1]||tokens.has(start)||source.slice(start,end)!==m[2])throw Error('Native symbol mismatch');
   tokens.add(start);continue;
  }
  m=/^FUNCTION\t([a-z][a-z0-9]*)\t([1-4])$/.exec(line);
  if(m){if(a.functions.get(m[1])?.arity!==Number(m[2])||fnSeen.has(m[1]))throw Error('Native function mismatch');fnSeen.add(m[1]);continue;}
  m=/^(FREE|GLOBALCALL)\t([a-z][a-z0-9]*)\t([a-z][a-z0-9]*)$/.exec(line);
  if(m){if(!a.functions.has(m[2]))throw Error('Native owner missing');(m[1]==='FREE'?free:globalCalls).push(index(m[2],m[3]));continue;}
  m=/^BC\t([a-z][a-z0-9]*)\t(GETVAR\.OP|SETVAR\.OP|GETFUN\.OP)\t([a-z][a-z0-9]*)$/.exec(line);
  if(!m||!a.functions.has(m[1]))throw Error('Native bytecode record');ops.push(m[1]+':'+m[2]+':'+m[3]);
 }
 if(tokens.size!==a.declared.length+a.refs.length||fnSeen.size!==a.functions.size||literalTokens.size!==a.literals.length||JSON.stringify(nativeTypes)!==JSON.stringify(a.literals.map(({owner,nativeType})=>({owner,nativeType}))))throw Error('Incomplete native tokens');
 const unknown=a.refs.filter(x=>!x.targetId),unique=x=>[...new Set(x)].sort(),same=(x,y)=>JSON.stringify(x.sort())===JSON.stringify(y.sort());
 if(!same(unique(unknown.map(x=>index(x.owner,x.name))),unique(free)))throw Error('Native lexical free-variable mismatch');
 if(free.length)return {status:'UNBOUND_VARIABLE_OBSERVED',diagnostics:unknown.map(x=>({path:'fixture.R',range:x.range,name:x.name,kind:'FREE_VARIABLE_IN_CLOSED_SCOPE'}))};
 const calls=a.refs.filter(x=>x.kind==='CALL');
 if(!same(unique(calls.map(x=>index(x.owner,x.name))),unique(globalCalls)))throw Error('Native global function mismatch');
 const expected=[...a.refs.map(x=>x.owner+':'+(x.kind==='CALL'?'GETFUN.OP':'GETVAR.OP')+':'+x.name),...a.declared.filter(x=>x.kind==='LOCAL').map(x=>x.owner+':SETVAR.OP:'+x.name)];
 if(!same(expected,ops))throw Error('Native bytecode symbol operations mismatch');
 return {status:'BINDINGS_OBSERVED',observation:{declarations:a.declared,references:a.refs,bytecodeOperations:ops,literalTypes:a.literals}};
}
export async function observeClosedRBytecode(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.R'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerRClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('native-r-parse-codetools-bytecode-v2')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-r-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool,['-f',tool.worker.path],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerRClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=parse(r.output,a,source);
  if(report.status==='UNBOUND_VARIABLE_OBSERVED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),...flags,limitations:['Actual native R parser source ranges, lexical free-variable checks, and compiled bytecode GETVAR/SETVAR/GETFUN symbol counts in admitted function closures','Native scalar literal kinds only, dynamic R variable types not proved, no admitted function body invoked, no arbitrary runtime or external code']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
