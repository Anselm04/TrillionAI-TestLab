import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const keys=new Set(['path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const types=new Set(['integer','long_integer']);
const namePattern=/^[a-z][a-z0-9_]*$/;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected enrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerAdaClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Toolchain unavailable');
 const driver=await pin('/usr/bin/gcc');
 const ask=async args=>{const r=await runBoundedProcess({binary:driver.path,args,signal,timeoutMs:5000,outputLimit:8000});if(!good(r))throw Error('Compiler query failed');return r.output.trim();};
 const version=await ask(['--version']),target=await ask(['-dumpmachine']);
 if(target!=='x86_64-linux-gnu'||!/gcc/.test(version))throw Error('Unregistered compiler');
 const frontend=await pin(process.env.TESTLAB_ADA_FRONTEND??await ask(['-print-prog-name=gnat1']));
 const include=await realpath(process.env.TESTLAB_ADA_INCLUDE??await ask(['-print-file-name=adainclude']));
 const library=await realpath(process.env.TESTLAB_ADA_LIBRARY??await ask(['-print-file-name=adalib']));
 if(!isAbsolute(include)||!isAbsolute(library))throw Error('Runtime paths unregistered');
 const systemSource=await pin(join(include,'system.ads')),systemAli=await pin(join(library,'system.ali'));
 const identity={schemaVersion:1,compiler:'GNAT',version:version.split('\n')[0],target,driver,frontend,include,library,systemSource,systemAli};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 if(!/^[A-Za-z0-9_\s()=:;, +\-*/]+$/.test(source)||source.includes('--')||source.includes('**'))return null;
 const lines=source.split('\n').map((l,i)=>({text:l.trim().toLowerCase(),line:i+1})).filter(l=>l.text);
 if(lines[0]?.text!=='procedure fixture is'||lines.at(-1)?.text!=='end fixture;'||
    lines.at(-2)?.text!=='null;'||lines.at(-3)?.text!=='begin')return null;
 const functions=[],root={name:'fixture',start:lines[0].line,end:lines.at(-1).line,parameters:[],locals:[],calls:[]};
 let current=null,phase='decl';
 function expression(text,owner){
  const tokens=text.match(/[a-z][a-z0-9_]*|\d+|[^\s]/g)??[];
  let i=0,depth=0;
  function factor(){
   if(++depth>32)throw Error('Depth');
   try{
    const t=tokens[i++];
    if(t==='('){expr();if(tokens[i++]!==')')throw Error('Paren');return;}
    if(t==='-'){factor();return;}
    if(/^\d+$/.test(t??'')){if(t.length>18)throw Error('Literal');return;}
    if(!namePattern.test(t??''))throw Error('Expression');
    if(tokens[i]==='('){
     i++;let count=0;if(tokens[i]!==')'){expr();count++;while(tokens[i]===','){i++;expr();count++;if(count>16)throw Error('Arity');}}
     if(tokens[i++]!==')')throw Error('Paren');owner.calls.push({name:t,count});
    }else if(![...owner.parameters,...owner.locals].some(v=>v.name===t))throw Error('Unbound local');
   }finally{depth--;}
  }
  function expr(){factor();while(['+','-','*','/'].includes(tokens[i])){i++;factor();}}
  expr();if(i!==tokens.length||tokens.length>256)throw Error('Expression tail');
 }
 try{
  for(const l of lines.slice(1,-3)){
   if(!current){
    const f=/^function ([a-z][a-z0-9_]*)\s*\(([^()]*)\) return (integer|long_integer) is$/.exec(l.text);
    if(f){
     if(functions.length>=32||functions.some(x=>x.name===f[1]))return null;
     const params=f[2].split(';').map(p=>{const m=/^([a-z][a-z0-9_]*)\s*:\s*(integer|long_integer)$/.exec(p.trim());if(!m)throw Error('Parameter');return {name:m[1],type:m[2],line:l.line};});
     if(params.length>16||new Set(params.map(p=>p.name)).size!==params.length)return null;
     current={name:f[1],start:l.line,end:null,returnType:f[3],parameters:params,locals:[],calls:[]};phase='decl';continue;
    }
   }
   const owner=current??root;
   const local=/^([a-z][a-z0-9_]*)\s*:\s*(integer|long_integer)\s*:=\s*(.+);$/.exec(l.text);
   if(local&&phase==='decl'){
    if([...owner.parameters,...owner.locals].some(v=>v.name===local[1])||owner.locals.length>=32)return null;
    expression(local[3],owner);owner.locals.push({name:local[1],type:local[2],line:l.line});continue;
   }
   if(!current)return null;
   if(l.text==='begin'&&phase==='decl'){phase='return';continue;}
   const ret=/^return (.+);$/.exec(l.text);
   if(ret&&phase==='return'){expression(ret[1],current);phase='end';continue;}
   const end=/^end ([a-z][a-z0-9_]*);$/.exec(l.text);
   if(end&&phase==='end'&&end[1]===current.name){current.end=l.line;functions.push(current);current=null;phase='decl';continue;}
   return null;
  }
  if(current||!functions.length)return null;
  if([...functions,root].some(f=>f.calls.some(c=>!functions.some(t=>t.name===c.name&&t.parameters.length===c.count))))return null;
  const visiting=new Set(),done=new Set();
  function acyclic(f){if(visiting.has(f.name))return false;if(done.has(f.name))return true;visiting.add(f.name);for(const c of f.calls)if(!acyclic(functions.find(x=>x.name===c.name)))return false;visiting.delete(f.name);done.add(f.name);return true;}
  if(!functions.every(acyclic))return null;
  return {functions,root};
 }catch{return null;}
}
function parseAli(raw,admitted,source){
 const lines=raw.split('\n'),index=lines.findIndex(l=>/^X \d+ fixture\.adb$/.test(l));
 if(index<0||lines.filter(l=>l.startsWith('X ')).length!==1)throw Error('Unknown xref inventory');
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 function range(line,column,name){
  if(line<1||line>rows.length||column<1||column-1+name.length>rows[line-1].length)throw Error('Invalid xref location');
  const rawName=rows[line-1].slice(column-1,column-1+name.length);if(rawName.toLowerCase()!==name.toLowerCase())throw Error('Unbound xref token');
  const startByte=starts[line-1]+column-1;return {path:'fixture.adb',startByte,endByte:startByte+name.length,line,column};
 }
 const owner=line=>admitted.functions.find(f=>line>=f.start&&line<=f.end)??admitted.root;
 const declarations=[],calls=[],references=[];
 const entries=lines.slice(index+1).filter(l=>l.trim());
 if(entries.length>512)throw Error('Xref budget');
 for(const entry of entries){
  const m=/^(\d+)([A-Za-z])(\d+)\*?\s*([A-Za-z][A-Za-z0-9_]*)(?:\{([^}]+)\})?(?:\s+(.*))?$/.exec(entry);
  if(!m)throw Error('Unsupported xref shape');
  const line=Number(m[1]),column=Number(m[3]),name=m[4],lower=name.toLowerCase(),type=m[5]??null;
  const scope=owner(line),r=range(line,column,name);
  let kind;
  if(m[2]==='U'&&lower==='fixture'&&line===admitted.root.start){kind='PROCEDURE';}
  else if(m[2]==='V'&&scope!==admitted.root&&scope.name===lower&&scope.start===line&&scope.returnType===type){kind='FUNCTION';}
  else {
   const param=scope.parameters.find(x=>x.name===lower&&x.line===line),local=scope.locals.find(x=>x.name===lower&&x.line===line);
   if(![...types].includes(type)||m[2]!=='i'||!(param||local)||(param??local).type!==type)throw Error('Unbound native variable type');
   kind=param?'PARAMETER':scope===admitted.root?'ROOT_VALUE':'LOCAL';
  }
  declarations.push({kind,name,type,scope:scope.name,range:r});
  const refs=m[6]?.trim()?m[6].trim().split(/\s+/):[];
  if(refs.length>128)throw Error('Xref reference budget');
  for(const ref of refs){
   const q=/^(\d+)([A-Za-z<>])(\d+)$/.exec(ref);
   if(!q)throw Error('Unsupported native reference code');
   const ln=Number(q[1]),col=Number(q[3]),tag=q[2];
   if(tag==='s'&&kind==='FUNCTION'){
    const outer=owner(ln);
    if(!outer.calls.some(c=>c.name===lower))throw Error('Unbound native invocation');
    calls.push({caller:outer.name,target:name,range:range(ln,col,name)});
   }else if(['r','m'].includes(tag)&&['PARAMETER','LOCAL','ROOT_VALUE'].includes(kind)){
    references.push({scope:owner(ln).name,name,type,role:tag==='r'?'READ':'WRITE',range:range(ln,col,name)});
   }else if(!['b','l','t','>','<','r','m'].includes(tag))throw Error('Unknown native xref role');
  }
 }
 // Function calls can reference a caller whose declaration appears later in
 // the ALI inventory; use the native declaration spelling after full scan.
 const nameMap=new Map(declarations.filter(d=>['FUNCTION','PROCEDURE'].includes(d.kind)).map(d=>[d.name.toLowerCase(),d.name]));
 for(const c of calls)c.caller=nameMap.get(c.caller.toLowerCase())??c.caller;
 let partial=false;
 for(const f of [admitted.root,...admitted.functions]){
  if(!nameMap.has(f.name)||[...f.parameters,...f.locals].some(v=>!declarations.some(d=>d.scope===f.name&&d.name.toLowerCase()===v.name&&d.type===v.type)))partial=true;
  if(f.calls.some(x=>!calls.some(c=>c.caller.toLowerCase()===f.name&&c.target.toLowerCase()===x.name)))partial=true;
 }
 const order=(a,b)=>a.range.startByte-b.range.startByte;
 return {status:partial?'XREF_PARTIAL':'XREF_OBSERVED',declarations:declarations.sort(order),references:references.sort(order),calls:calls.sort(order),nativeXrefSha256:hash(entries.join('\n'))};
}
function diagnostics(raw,source){
 const rows=source.split('\n'),out=[];
 for(const line of raw.split('\n')){
  const m=/^fixture\.adb:(\d+):(\d+): error: (.+)$/.exec(line);if(!m)continue;
  const l=Number(m[1]),c=Number(m[2]);if(l<1||l>rows.length||c<1||c>rows[l-1].length+1||m[3].length>1024)throw Error('Unbound diagnostic');
  out.push({path:'fixture.adb',line:l,column:c,message:m[3]});
 }
 if(!out.length||out.length>64)throw Error('Unconfirmed compiler rejection');
 return out;
}
export async function observeClosedAdaXref(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.adb'||typeof input.source!=='string'||input.source.length<1||input.source.length>8192||
    !/^[\x0a\x20-\x7e]*$/.test(input.source)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,admitted=admit(source);
 if(!admitted)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerAdaClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-B'+dirname(tool.frontend.path)+'/', '-c','-gnatc','-gnat2022','-fno-use-linker-plugin','-I'+tool.include,'-I'+tool.library,path];
 const scope={revisionSha256,sourceSha256,path,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-ada-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.driver.path,args,cwd,signal,timeoutMs:15000,outputLimit:65536});
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerAdaClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,source),...flags};
  if(!good(r))return blocked('COMPILER_UNCONFIRMED');
  const file=join(cwd,'fixture.ali'),stat=await lstat(file);if(!stat.isFile()||stat.size<1||stat.size>262144)return blocked('XREF_BUDGET');
  const observation=parseAli(await readFile(file,'utf8'),admitted,source);
  return {status:observation.status,scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,
    limitations:['Actual GNAT compiler ALI cross references and exact ASCII source spans for closed scalar procedure/functions only','Syntax/semantic check only; temporary ALI metadata discarded, no object or customer execution']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
