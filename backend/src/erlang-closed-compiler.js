import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const keys=new Set(['source','path','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags}),good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const helper=fileURLToPath(new URL('../tools/erlang-closed-core.eval',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const run=(tool,code,cwd,signal,outputLimit=262144)=>runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.root?['ROOTDIR='+tool.root,'BINDIR='+tool.bindir,'EMU=beam','PROGNAME=erl']:[]),tool.launcher.path,'+S','1:1','+A','1','-noshell','-noinput','-eval',code],cwd,signal,timeoutMs:20000,outputLimit});
export async function registerErlangClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native tool unavailable');
 const root=process.env.TESTLAB_ERLANG_ROOT?await realpath(process.env.TESTLAB_ERLANG_ROOT):null,bindir=root?await realpath(process.env.TESTLAB_ERLANG_BINDIR):null,launcher=await pin(process.env.TESTLAB_ERLANG_ERLEXEC??'/usr/bin/erl'),worker=await pin(helper);
 const r=await run({launcher,root,bindir},'io:format("~s~n",[erlang:system_info(otp_release)]),io:format("~s~n",[code:root_dir()]),lists:foreach(fun(M)->io:format("~s~n",[code:which(M)]) end,[erl_scan,erl_parse,erl_lint,compile,v3_core]),halt().',undefined,signal,8192);
 if(!good(r))throw Error('Native query failed');
 const [version,nativeRoot,...paths]=r.output.trim().split('\n');
 if(!/^(?:25|26|27|28)$/.test(version)||!isAbsolute(nativeRoot)||paths.length!==5||paths.some(x=>!isAbsolute(x)))throw Error('Native version or location');
 const nativeBindir=root?bindir:await realpath(join(nativeRoot,'erts-'+(await run({launcher,root,bindir},'io:format("~s~n",[erlang:system_info(version)]),halt().',undefined,signal,8192)).output.trim(),'bin'));
 const native=await pin(join(nativeBindir,'beam.smp')),artifacts=await Promise.all(paths.map(pin));
 const identity={schemaVersion:1,launcher,root,bindir,worker,version,native,artifacts};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows[0]!=='-module(fixture).'||rows.length<4||rows.length>34||rows.some(r=>r.length>200||!r.trim()))return null;
 const exportLine=/^-export\(\[([a-z][a-z0-9]*\/[0-4](?:, [a-z][a-z0-9]*\/[0-4])*)\]\)\.$/.exec(rows[1]);if(!exportLine)return null;
 const exported=exportLine[1].split(', '),declared=[],refs=[],specs=[],literals=[],functions=new Map();
 const range=(line,a,b)=>({path:'fixture.erl',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{const r=range(line,a,b),d={id:'fixture.erl:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declared.push(d);return d;};
 const variable=(name,offset,line,scope,owner)=>{
  const nativeType=/^\d{1,6}$/.test(name)?'integer':/^\d{1,6}\.\d{1,4}$/.test(name)?'float':/^(true|false)$/.test(name)?'boolean':null;
  if(nativeType){literals.push({owner,nativeType,text:name,value:nativeType==='boolean'?name:Number(name),range:range(line,offset,offset+name.length)});return;}
  if(!/^[A-Z][A-Za-z0-9]*$/.test(name))throw Error('Unsupported atom');
  refs.push({kind:'VALUE',name,owner,targetId:scope.get(name)?.id??null,range:range(line,offset,offset+name.length)});
 };
 const expression=(raw,offset,line,scope,owner)=>{
  const binary=/^([A-Z][A-Za-z0-9]*|\d{1,6}) ([+-]) ([A-Z][A-Za-z0-9]*|\d{1,6})$/d.exec(raw);
  if(binary){for(const g of [1,3])variable(binary[g],offset+binary.indices[g][0],line,scope,owner);return;}
  const call=/^([a-z][a-z0-9]*)\(([A-Z][A-Za-z0-9]*|\d{1,6})((?:, (?:[A-Z][A-Za-z0-9]*|\d{1,6}))*)\)$/d.exec(raw);
  if(call){const f=functions.get(call[1]),args=[...raw.slice(call[1].length+1,-1).matchAll(/[^, ]+/g)];if(!f||f.arity!==args.length)throw Error('Unknown local call');
   refs.push({kind:'CALL',name:f.name,owner,targetId:f.id,arity:f.arity,range:range(line,offset,offset+f.name.length)});
   for(const p of args)variable(p[0],offset+call[1].length+1+p.index,line,scope,owner);return;
  }
  variable(raw,offset,line,scope,owner);
 };
 try{
  for(let i=2;i<rows.length;i+=2){
   const sig=/^-spec ([a-z][a-z0-9]*)\(((?:(?:integer|float|boolean)\(\)(?:, (?:integer|float|boolean)\(\)){0,3})?)\) -> (integer|float|boolean)\(\)\.$/d.exec(rows[i]);
   const m=/^([a-z][a-z0-9]*)\(((?:[A-Z][A-Za-z0-9]*(?:, [A-Z][A-Za-z0-9]*){0,3})?)\) -> (.+)\.$/d.exec(rows[i+1]??'');
   if(!sig||!m||sig[1]!==m[1]||functions.has(m[1]))return null;
   const args=[...m[2].matchAll(/[A-Z][A-Za-z0-9]*/g)],arity=args.length;
   const types=sig[2]?sig[2].split(', ').map(x=>x.slice(0,-2)):[];if(types.length!==arity)return null;
   const returnType=sig[3];
   const f=add('FUNCTION',m[1],i+1,...m.indices[1],m[1],{arity,declaredSignature:[...types,returnType].join(' -> ')});
   specs.push({owner:f.name,name:f.name,arity,line:i+1,types,returnType});
   const scope=new Map();
   for(const p of args){if(scope.has(p[0]))return null;const a=m.indices[2][0]+p.index;scope.set(p[0],add('PARAMETER',p[0],i+1,a,a+p[0].length,f.name));}
   const local=/^([A-Z][A-Za-z0-9]*) = (.+), (.+)$/d.exec(m[3]),offset=m.indices[3][0];
   if(local){
    if(scope.has(local[1]))return null;
    expression(local[2],offset+local.indices[2][0],i+1,scope,f.name);
    const [a,b]=local.indices[1];scope.set(local[1],add('LOCAL',local[1],i+1,offset+a,offset+b,f.name));
    expression(local[3],offset+local.indices[3][0],i+1,scope,f.name);
   }else expression(m[3],offset,i+1,scope,f.name);
   functions.set(f.name,f);
  }
  if(!functions.size||exported.length!==functions.size||new Set(exported).size!==exported.length||exported.some(x=>!functions.has(x.split('/')[0])||functions.get(x.split('/')[0]).arity!==Number(x.split('/')[1])))return null;
  return {rows,starts,declared,refs,specs,literals,functions};
 }catch{return null;}
}
function parse(raw,a,source){
 const rows=raw.trim().split('\n'),diagnostics=[];
 const rs=(line,column,name)=>{
  if(line<1||line>a.rows.length||column<1||column+name.length-1>a.rows[line-1].length)throw Error('Native range');
  const start=a.starts[line-1]+column-1,end=start+name.length;
  if(source.slice(start,end)!==name)throw Error('Native token mismatch');return {path:'fixture.erl',startByte:start,endByte:end};
 };
 if(rows[0]==='REJECTED'){
  for(const l of rows.slice(1)){const m=/^ERROR\t(\d+)\t(\d+)\t([A-Z][A-Za-z0-9]*)\tUNBOUND_VARIABLE$/.exec(l);if(!m)throw Error('Native rejected report');const range=rs(Number(m[1]),Number(m[2]),m[3]);if(!a.refs.some(r=>r.targetId===null&&r.range.startByte===range.startByte&&r.name===m[3]))throw Error('Native rejection mismatch');diagnostics.push({path:'fixture.erl',range,kind:'UNBOUND_VARIABLE',name:m[3]});}
  if(!diagnostics.length)return null;return {status:'COMPILER_REJECTED',diagnostics};
 }
 if(rows.shift()!=='OBSERVED'||rows.pop()!=='END'||a.refs.some(r=>r.targetId===null))throw Error('Native report shape');
 const declSeen=new Set(),refSeen=new Set(),specSeen=new Set(),coreFns=new Set(),coreCalls=new Set(),parsedLiterals=new Set(),coreLiterals=[],specTypes=new Set();
 for(const line of rows){
  const t=/^SPEC_TYPES\t([a-z][a-z0-9]*)\t([a-z,]*)\t(integer|float|boolean)$/.exec(line);
  if(t){const expected=a.specs.find(x=>x.owner===t[1]);if(!expected||specTypes.has(t[1])||expected.types.join(',')!==t[2]||expected.returnType!==t[3])throw Error('Native spec type mismatch');specTypes.add(t[1]);continue;}
  const literal=/^LITERAL\t([a-z][a-z0-9]*)\t(integer|float|boolean)\t([0-9.]+|true|false)\t(\d+)\t(\d+)$/.exec(line);
  if(literal){const [,owner,nativeType,value,l,c]=literal,offset=a.starts[Number(l)-1]+Number(c)-1;
   const expected=a.literals.find(x=>x.owner===owner&&x.range.startByte===offset&&x.nativeType===nativeType&&x.value===(nativeType==='boolean'?value:Number(value)));
   if(!expected||parsedLiterals.has(offset))throw Error('Native literal/source mismatch');parsedLiterals.add(offset);continue;
  }
  const coreLiteral=/^CORE_LITERAL\t([a-z][a-z0-9]*)\t(integer|float|boolean)\t([0-9.]+|true|false)$/.exec(line);
  if(coreLiteral){const [,owner,nativeType,value]=coreLiteral;coreLiterals.push({owner,nativeType,value:nativeType==='boolean'?value:Number(value)});continue;}
  const cf=/^COREFUNCTION\t([a-z][a-z0-9]*)\t([0-4])$/.exec(line);
  if(cf){if(a.functions.get(cf[1])?.arity!==Number(cf[2])||coreFns.has(cf[1]))throw Error('Native core function mismatch');coreFns.add(cf[1]);continue;}
  const m=/^(SPEC|FUNCTION|PARAM|LOCAL|REF|CALL|CORECALL)\t([a-z][a-z0-9]*)\t([A-Za-z][A-Za-z0-9]*)\t([0-4])\t(\d+)\t(\d+)$/.exec(line);
  if(!m)throw Error('Native record');
  const [,tag,owner,name,arity,l,c]=m,lineNo=Number(l),column=Number(c),n=Number(arity);
  if(tag==='SPEC'){const expected=a.specs.find(x=>x.owner===owner&&x.name===name&&x.arity===n&&x.line===lineNo);if(!expected||column!==2||specSeen.has(owner))throw Error('Native spec mismatch');specSeen.add(owner);continue;}
  const r=rs(lineNo,column,name),same=x=>x.owner===owner&&x.name===name&&x.range.startByte===r.startByte&&x.range.endByte===r.endByte;
  if(['FUNCTION','PARAM','LOCAL'].includes(tag)){
   const expected=a.declared.find(x=>same(x)&&x.kind===(tag==='PARAM'?'PARAMETER':tag)&&(x.arity??0)===n);
   if(!expected||declSeen.has(expected.id))throw Error('Native declaration mismatch');declSeen.add(expected.id);
  }else{
   const expected=a.refs.find(x=>same(x)&&x.kind===(tag==='REF'?'VALUE':'CALL')&&(x.arity??0)===n);
   const seen=tag==='CORECALL'?coreCalls:refSeen;
   if(!expected||seen.has(r.startByte))throw Error('Native reference/core mismatch');seen.add(r.startByte);
  }
 }
 const sorted=xs=>JSON.stringify(xs.map(x=>JSON.stringify(x)).sort());const expectedLiterals=a.literals.map(({owner,nativeType,value})=>({owner,nativeType,value}));
 if(parsedLiterals.size!==a.literals.length||specTypes.size!==a.specs.length||sorted(coreLiterals)!==sorted(expectedLiterals)||declSeen.size!==a.declared.length||refSeen.size!==a.refs.length||specSeen.size!==a.specs.length||coreFns.size!==a.functions.size||coreCalls.size!==a.refs.filter(x=>x.kind==='CALL').length)throw Error('Incomplete native evidence');
 return {status:'BINDINGS_OBSERVED',observation:{declarations:a.declared,references:a.refs,coreCalls:a.refs.filter(x=>x.kind==='CALL'),declaredSpecs:a.specs,literalTypes:a.literals}};
}
export async function observeClosedErlangCompiler(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.erl'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerErlangClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('native-parse-lint-compile-to-core-v2')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-erlang-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const code=await readFile(tool.worker.path,'utf8');if(hash(code)!==tool.worker.sha256)return blocked('EVIDENCE_CHANGED');
  const r=await run(tool,code,cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerErlangClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=parse(r.output,a,source);if(!report)return blocked('OBSERVATION_UNCONFIRMED');
  if(report.status==='COMPILER_REJECTED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),...flags,limitations:['Actual Erlang scanner/parser, native lint and compiler Core local calls, source-bound scoped variables and declared integer specs; no general inferred type guarantee','No BEAM/customer execution, external calls, parse transforms or universal proof']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
