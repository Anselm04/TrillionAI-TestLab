import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');return {path:resolved,sha256:h.digest('hex')};
}
const run=(binary,args,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),binary,...args],cwd,signal,timeoutMs:30000,outputLimit});
export async function registerSwiftClosedToolchain({signal,swiftPath=process.env.TESTLAB_SWIFT_BIN??'/usr/bin/swiftc'}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native unavailable');
 const launcher=swiftPath,driver=await pin(launcher);
 if(!launcher.endsWith('/swiftc'))throw Error('Swift driver invocation required');
 const frontend=await pin(join(dirname(driver.path),'swift-frontend')),root=dirname(dirname(driver.path));
 const std=await pin(join(root,'lib/swift/linux/Swift.swiftmodule/x86_64-unknown-linux-gnu.swiftmodule'));
 const cwd=await mkdtemp(join(tmpdir(),'testlab-swift-enrol-'));
 try{
  const q=await run(launcher,['--version'],cwd,signal,8192);if(!good(q)||!/^Swift version (?:(?:5\.(?:9|10)|6\.[0-3])\.\d+|6\.4\.3)(?:\s|$)/.test(q.output)||!q.output.includes('Target: x86_64-unknown-linux-gnu'))throw Error('Native Swift version');
  const identity={schemaVersion:1,launcher,driver,frontend,std,version:q.output.split('\n')[0]};return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows.length<3||rows.length>64||rows.some(r=>r.length>180||!r.trim()))return null;
 const declarations=[],references=[],operators=[],functions=new Map();
 const range=(line,a,b)=>({path:'fixture.swift',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{
  if(['func','let','var','return','import','class','struct','if','else','while','for','in','do','throw','try'].includes(name)||declarations.length>=128)throw Error('Reserved name');
  const r=range(line,a,b),d={id:'fixture.swift:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declarations.push(d);return d;
 };
 const variable=(raw,offset,line,scope,owner)=>{
  if(/^(?:\d{1,6}|"bad")$/.test(raw))return;
  if(!/^[a-z][a-z0-9]*$/.test(raw))throw Error('Outside scalar');
  const target=scope.get(raw);references.push({kind:'VALUE',name:raw,owner,targetId:target?.id??null,range:range(line,offset,offset+raw.length)});
 };
 const expr=(raw,offset,line,scope,owner)=>{
  const bin=/^([a-z][a-z0-9]*|\d{1,6}|"bad") ([+-]) ([a-z][a-z0-9]*|\d{1,6}|"bad")$/d.exec(raw);
  if(bin){for(const g of [1,3])variable(bin[g],offset+bin.indices[g][0],line,scope,owner);operators.push({name:bin[2],owner,range:range(line,offset+bin.indices[2][0],offset+bin.indices[2][1])});return;}
  const call=/^([a-z][a-z0-9]*)\(([a-z][a-z0-9]*|\d{1,6}|"bad")((?:, (?:[a-z][a-z0-9]*|\d{1,6}|"bad"))*)\)$/d.exec(raw);
  if(call){
   const f=functions.get(call[1]),args=[...raw.slice(call[1].length+1,-1).matchAll(/[^, ]+/g)];if(!f||f.arity!==args.length)throw Error('Unknown call');
   references.push({kind:'CALL',name:f.name,owner,arity:f.arity,targetId:f.id,range:range(line,offset,offset+f.name.length)});
   for(const p of args)variable(p[0],offset+call[1].length+1+p.index,line,scope,owner);return;
  }
  variable(raw,offset,line,scope,owner);
 };
 try{
  for(let i=0;i<rows.length;){
   const m=/^func ([a-z][a-z0-9]*)\((_ [a-z][a-z0-9]*: Int(?:, _ [a-z][a-z0-9]*: Int){0,3})\) -> Int \{$/d.exec(rows[i]);
   if(!m||functions.has(m[1]))return null;
   const params=[...m[2].matchAll(/_ ([a-z][a-z0-9]*): Int/dg)],f=add('FUNCTION',m[1],i,...m.indices[1],m[1],{arity:params.length,declaredReturn:'Int'}),scope=new Map();
   for(const p of params){if(scope.has(p[1])||functions.has(p[1])||p[1]===f.name)return null;const a=m.indices[2][0]+p.indices[1][0],b=m.indices[2][0]+p.indices[1][1];scope.set(p[1],add('PARAMETER',p[1],i,a,b,f.name,{type:'Int'}));}
   i++;
   const local=/^    let ([a-z][a-z0-9]*) = (.+)$/d.exec(rows[i]??'');
   if(local){if(scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;expr(local[2],local.indices[2][0],i,scope,f.name);scope.set(local[1],add('LOCAL',local[1],i,...local.indices[1],f.name));i++;}
   const ret=/^    return (.+)$/d.exec(rows[i]??'');if(!ret||rows[i+1]!=='}')return null;expr(ret[1],ret.indices[1][0],i,scope,f.name);i+=2;
   functions.set(f.name,f);
  }
  return functions.size?{rows,starts,declarations,references,operators,functions}:null;
 }catch{return null;}
}
function interpret(raw,a,source){
 if(!raw.includes('(source_file "fixture.swift"'))throw Error('Native AST missing');
 const declarations=[],references=[],operators=[],nativeFns=new Set(),nativeParams=new Map(),nativeLocals=new Set(),seenRefs=new Set();
 let owner=null;
 const position=(l,c)=>{
  const line=Number(l),column=Number(c);if(line<1||line>a.rows.length||column<1||column>a.rows[line-1].length)throw Error('Native source position');
  return a.starts[line-1]+column-1;
 };
 for(const row of raw.split('\n')){
  let m=/^\s*\(func_decl\b.*?range=\[fixture\.swift:(\d+):(\d+) - line:\d+:\d+\] "([a-z][a-z0-9]*)\((?:(?:_:)+)\)" interface_type="([^"]+)"[^\n]* result="Int"/.exec(row);
  if(m){
   const f=a.functions.get(m[3]);if(!f||nativeFns.has(f.name)||position(m[1],m[2])!==f.range.startByte-'func '.length||m[4]!==('('+Array(f.arity).fill('Int').join(', ')+') -> Int'))throw Error('Native function mismatch');
   owner=f.name;nativeFns.add(owner);nativeParams.set(owner,0);declarations.push({...f,nativeSignature:m[4]});continue;
  }
  m=/^\s*\(parameter "([a-z][a-z0-9]*)"[^\n]*interface_type="Int"/.exec(row);
  if(m){
   const ds=a.declarations.filter(x=>x.owner===owner&&x.kind==='PARAMETER'),count=nativeParams.get(owner);
   if(!ds[count]||ds[count].name!==m[1])throw Error('Native parameter signature mismatch');
   declarations.push({...ds[count],nativeType:'Int'});nativeParams.set(owner,count+1);continue;
  }
  m=/^\s*\(var_decl\b.*?range=\[fixture\.swift:(\d+):(\d+) - line:\d+:\d+\] "([a-z][a-z0-9]*)" interface_type="Int"/.exec(row);
  if(m){
   const d=a.declarations.find(x=>x.kind==='LOCAL'&&x.owner===owner&&x.name===m[3]&&x.range.startByte===position(m[1],m[2]));
   if(!d||nativeLocals.has(d.id))throw Error('Native local mismatch');nativeLocals.add(d.id);declarations.push({...d,nativeType:'Int'});continue;
  }
  m=/^\s*\(declref_expr\b[^\n]*?type="([^"]+)" location=fixture\.swift:(\d+):(\d+)[^\n]*? decl="([^"]+)"/.exec(row);
  if(m){
   const start=position(m[2],m[3]),op=/^Swift\.\(file\)\.Int extension\.([+-])$/.exec(m[4]);
   if(op){
    const e=a.operators.find(x=>x.owner===owner&&x.name===op[1]&&x.range.startByte===start);
    if(!e||m[1]!=='(Int.Type) -> (Int, Int) -> Int')throw Error('Native operator mismatch');
    if(!operators.some(x=>x.range.startByte===start))operators.push({...e,nativeType:'(Int, Int) -> Int'});continue;
   }
   const target=/^Fixture\.\(file\)\.([a-z][a-z0-9]*)(?:\((?:_:)+\)\.([a-z][a-z0-9]*))?@fixture\.swift:(\d+):(\d+)$/.exec(m[4]);
   if(!target)throw Error('Outside native reference');
   const d=a.declarations.find(x=>x.owner===target[1]&&x.name===(target[2]??target[1])&&x.range.startByte===position(target[3],target[4]));
   const e=a.references.find(x=>x.owner===owner&&x.targetId===d?.id&&x.range.startByte===start);
   if(!e||source.slice(e.range.startByte,e.range.endByte)!==e.name||m[1]!==(e.kind==='CALL'?'('+Array(e.arity).fill('Int').join(', ')+') -> Int':'Int'))throw Error('Native reference target mismatch');
   if(!seenRefs.has(start)){seenRefs.add(start);references.push({...e,nativeType:m[1]});}
  }
 }
 if(nativeFns.size!==a.functions.size||declarations.length!==a.declarations.length||references.length!==a.references.length||operators.length!==a.operators.length||a.references.some(x=>x.targetId===null))throw Error('Incomplete native evidence');
 return {declarations:declarations.sort((x,y)=>x.range.startByte-y.range.startByte),references:references.sort((x,y)=>x.range.startByte-y.range.startByte),operators:operators.sort((x,y)=>x.range.startByte-y.range.startByte)};
}
function diagnostics(raw,a){
 const ds=[];
 for(const m of raw.matchAll(/fixture\.swift:(\d+):(\d+): error: ([^\r\n]+)/g)){
  const line=Number(m[1]),column=Number(m[2]);if(line<1||line>a.rows.length||column<1||column>a.rows[line-1].length||m[3].length>2048)continue;ds.push({path:'fixture.swift',line,column,message:m[3]});
 }
 if(!ds.length||ds.length>32)throw Error('Native rejection unconfirmed');return ds;
}
export async function observeClosedSwiftAst(input={}, {swiftPath}={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.swift'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerSwiftClosedToolchain({signal,swiftPath});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('native-swift-fixed-module-typecheck-dump-ast-v1')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-swift-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool.launcher,['-typecheck','-dump-ast','-module-name','Fixture','-module-cache-path',join(cwd,'module-cache'),'-no-color-diagnostics',path],cwd,signal,524288);
  if(signal?.aborted)return blocked('CANCELLED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerSwiftClosedToolchain({signal,swiftPath})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode!==null&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:diagnostics(r.output,a),...flags};
  if(!good(r))return blocked('NATIVE_UNCONFIRMED');
  const observation=interpret(r.output,a,source);
  return {status:'TYPED_BINDINGS_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),...flags,limitations:['Actual native Swift typechecked AST function signatures, typed scoped declaration references with native target coordinates and direct calls; duplicated original/processed AST references normalized','No executable output, external imports, dynamic execution or universal language proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
