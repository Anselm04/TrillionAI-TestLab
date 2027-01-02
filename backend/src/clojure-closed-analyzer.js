import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const helper=fileURLToPath(new URL('../tools/clojure-closed-analyzer.clj',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return {path:resolved,sha256:h.digest('hex')};
}
export async function registerClojureClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const java=await pin(process.env.TESTLAB_CLOJURE_ANALYZER_JAVA??'/usr/bin/java'),worker=await pin(helper),dir=await realpath(process.env.TESTLAB_CLOJURE_ANALYZER_JARS??'/usr/share/java'),files=await readdir(dir);
 const families=['clojure','spec.alpha','core.specs.alpha','tools.reader','tools.analyzer','tools.analyzer.jvm','core.memoize','core.cache','data.priority-map','asm-all','jsr166y'];
 const jars=[];
 for(const family of families){
  let name=family+'.jar';
  if(!files.includes(name)){
   const matches=files.filter(f=>f.startsWith(family+'-')&&/^\d+(?:\.\d+)+\.jar$/.test(f.slice(family.length+1)));
   const resolved=await Promise.all(matches.map(f=>realpath(join(dir,f))));const unique=[...new Set(resolved)];if(unique.length!==1)throw Error('Jar inventory '+family);
   jars.push(await pin(unique[0]));continue;
  }
  jars.push(await pin(join(dir,name)));
 }
 const cp=jars.map(j=>j.path).join(':');
 const r=await runBoundedProcess({binary:java.path,args:['-Xmx256m','-cp',cp,'clojure.main','-e','(require (quote clojure.tools.analyzer.jvm) (quote clojure.tools.reader))(println (clojure-version))'],signal,timeoutMs:15000,outputLimit:8192});
 if(!good(r)||!/^1\.(?:10|11|12)\.\d+\s*$/.test(r.output))throw Error('Native analyzer version');
 const identity={schemaVersion:1,java,worker,jars,version:r.output.trim()};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const tokens=[...source.matchAll(/\^long|[()\[\]]|[+-]|[a-z][a-z0-9]*|\d{1,6}|[^\s]/g)].map(m=>({text:m[0],start:m.index,end:m.index+m[0].length}));
 if(tokens.length<10||tokens.length>256)return null;
 let i=0;const declared=[],refs=[],ops=[],scope=new Map(),locals=new Set();
 const range=(a,b)=>({path:'fixture.clj',startByte:a,endByte:b});
 const expect=t=>{const x=tokens[i++];if(x?.text!==t)throw Error('Grammar');return x;};
 const name=()=>{const t=tokens[i++];if(!/^[a-z][a-z0-9]*$/.test(t?.text??'')||['fn','let','eval','load','require','import','def','do'].includes(t.text))throw Error('Name');return t;};
 const declare=(kind,t)=>{const r=range(t.start,t.end),d={id:'fixture.clj:'+r.startByte+':'+r.endByte,kind,name:t.text,range:r};declared.push(d);scope.set(t.text,d);return d;};
 function expression(depth=0){
  if(depth>12)throw Error('Expression depth');
  const t=tokens[i];if(!t)throw Error('Expected expression');
  if(t.text==='('){
   const start=expect('(').start,op=tokens[i++];if(!['+','-'].includes(op?.text))throw Error('Foreign call');
   expression(depth+1);expression(depth+1);const end=expect(')').end;
   ops.push({name:op.text==='+'?'add':'minus',range:range(start,end)});return;
  }
  if(/^\d{1,6}$/.test(t.text)){i++;return;}
  const x=name(),target=scope.get(x.text);
  refs.push({name:x.text,targetId:target?.id??null,range:range(x.start,x.end)});
 }
 try{
  const start=expect('(').start;expect('fn');expect('[');
  let count=0;while(tokens[i]?.text!==']'){expect('^long');const t=name();if(scope.has(t.text)||++count>4)return null;declare('PARAMETER',t);}
  if(!count)return null;expect(']');
  if(tokens[i]?.text==='('&&tokens[i+1]?.text==='let'){
   expect('(');expect('let');expect('[');
   let n=0;while(tokens[i]?.text!==']'){const t=name();if(locals.has(t.text)||++n>8)return null;expression();locals.add(t.text);declare('LOCAL',t);}
   if(!n)return null;expect(']');expression();expect(')');
  }else expression();
  const end=expect(')').end;if(i!==tokens.length)return null;
  const rows=source.split('\n'),starts=[0];for(let n=0;n<rows.length-1;n++)starts.push(starts[n]+rows[n].length+1);
  return {declared,refs,ops,methodRange:range(start,end),rows,starts};
 }catch{return null;}
}
function interpret(raw,a,source){
 const lines=raw.trim().split('\n'),r=(l,c,ll,cc)=>{
  if(l<1||ll<l||ll>a.rows.length||c<1||cc<1||c>a.rows[l-1].length+1||cc>a.rows[ll-1].length+1)throw Error('Native position');
  return {path:'fixture.clj',startByte:a.starts[l-1]+c-1,endByte:a.starts[ll-1]+cc-1};
 };
 const same=(x,y)=>x?.startByte===y?.startByte&&x?.endByte===y?.endByte;
 if(lines.length===1&&lines[0].startsWith('REJECTED\t')){
  const m=/^REJECTED\t([a-z][a-z0-9]*)\t(\d+)\t(\d+)\t(\d+)\t(\d+)$/.exec(lines[0]);if(!m)throw Error('Native rejection shape');
  const range=r(...m.slice(2).map(Number));if(!a.refs.some(x=>x.targetId===null&&x.name===m[1]&&same(x.range,range)))throw Error('Native rejection mismatch');
  return {status:'COMPILER_REJECTED',diagnostics:[{kind:'UNRESOLVED_VAR',name:m[1],range}]};
 }
 if(lines.shift()!=='BEGIN'||lines.pop()!=='END'||a.refs.some(x=>!x.targetId))throw Error('Native report shape');
 const stamps=new Map(),declarations=[],references=[],expressions=[];let method=null;
 for(const line of lines){
  const m=/^(METHOD|PARAM|LOCAL|REF|OP)\t([a-z][a-z0-9]*)\t([^\t]+)\t(long)\t(\d+)\t(\d+)\t(\d+)\t(\d+)$/.exec(line);if(!m)throw Error('Native analyzer record');
  const [,kind,name,stamp,tag,l,c,ll,cc]=m,range=r(...[l,c,ll,cc].map(Number));
  if(kind==='METHOD'){if(method||name!=='fn'||stamp!=='-'||!same(range,a.methodRange))throw Error('Native method range/type');method={range,nativeReturnType:tag};continue;}
  if(kind==='PARAM'||kind==='LOCAL'){
   const d=a.declared.find(x=>x.name===name&&x.kind===(kind==='PARAM'?'PARAMETER':'LOCAL')&&same(x.range,range));
   if(!d||stamp==='-'||stamps.has(stamp)||source.slice(range.startByte,range.endByte)!==name||declarations.some(x=>x.id===d.id))throw Error('Native declaration mismatch');
   stamps.set(stamp,d.id);declarations.push({...d,nativeType:tag});continue;
  }
  if(kind==='REF'){
   const e=a.refs.find(x=>x.name===name&&same(x.range,range)&&x.targetId===stamps.get(stamp));
   if(!e||source.slice(range.startByte,range.endByte)!==name||references.some(x=>same(x.range,range)))throw Error('Native reference mismatch');
   references.push({...e,nativeType:tag});continue;
  }
  const op=a.ops.find(x=>x.name===name&&same(x.range,range));if(!op||stamp!=='-'||expressions.some(x=>same(x.range,range)))throw Error('Native arithmetic mismatch');expressions.push({...op,nativeType:tag});
 }
 if(!method||declarations.length!==a.declared.length||references.length!==a.refs.length||expressions.length!==a.ops.length)throw Error('Incomplete native evidence');
 return {status:'TYPED_BINDINGS_OBSERVED',observation:{method,declarations,references,expressions}};
}
export async function observeClosedClojureAnalyzer(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.clj'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerClojureClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-Xmx256m','-cp',tool.jars.map(j=>j.path).join(':'),'clojure.main',tool.worker.path],scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-clojure-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.java.path,args,cwd,signal,timeoutMs:20000,outputLimit:262144});
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerClojureClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=interpret(r.output,a,source);
  if(report.status==='COMPILER_REJECTED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),...flags,limitations:['Actual JVM Clojure analyzer binding identity, native primitive long type tags and actual arithmetic resolution; exact tools.reader source ranges','Only closed fn/let and primitive arithmetic; no arbitrary macros, user function execution, interop or universal proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
