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
const helper=fileURLToPath(new URL('../tools/elixir-closed-compiler.exs',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Unenrolled artifact');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>128*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>128*1024*1024)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','ctimeMs','mtimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
function run(tool,args,cwd,signal,outputLimit=262144){
 const prefix=tool.root?['ROOTDIR='+tool.root,'BINDIR='+tool.bindir,'EMU=beam','PROGNAME=erl',tool.launcher.path,'+S','1:1','+A','1','-noshell','-pa',join(tool.elixirLib,'elixir/ebin'),'-pa',join(tool.elixirLib,'logger/ebin'),'-s','elixir','start_cli','-extra']:[tool.launcher.path,'--erl','+S 1:1 +A 1'];
 return runBoundedProcess({binary:'/usr/bin/env',args:[...prefix,...args],cwd,signal,timeoutMs:20000,outputLimit});
}
export async function registerElixirClosedToolchain({signal}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Native unavailable');
 const root=process.env.TESTLAB_ELIXIR_OTP_ROOT?await realpath(process.env.TESTLAB_ELIXIR_OTP_ROOT):null,bindir=root?await realpath(process.env.TESTLAB_ELIXIR_OTP_BINDIR):null,elixirLib=root?await realpath(process.env.TESTLAB_ELIXIR_LIB):null;
 const launcher=await pin(process.env.TESTLAB_ELIXIR_BIN??'/usr/bin/elixir'),worker=await pin(helper);
 const probe=await run({launcher,root,bindir,elixirLib},['-e','IO.puts(System.version()); IO.puts(:erlang.system_info(:otp_release)); IO.puts(:code.root_dir()); IO.puts(:erlang.system_info(:version)); Enum.each([Code,:elixir,:elixir_compiler,:beam_lib], fn m -> IO.puts(:code.which(m)) end)'],undefined,signal,8192);
 if(!good(probe))throw Error('Native query failed');
 const [version,otp,nativeRoot,erts,...paths]=probe.output.trim().split('\n');
 if(!/^1\.(?:14|15|16|17|18)\.\d+$/.test(version)||! /^(?:25|26|27|28)$/.test(otp)||!isAbsolute(nativeRoot)||!/^\d+\.\d+(?:\.\d+)*$/.test(erts)||paths.length!==4||paths.some(x=>!isAbsolute(x)))throw Error('Native identity');
 const native=await pin(join(root?bindir:join(nativeRoot,'erts-'+erts,'bin'),'beam.smp')),artifacts=await Promise.all(paths.map(pin));
 const identity={schemaVersion:1,launcher,root,bindir,elixirLib,worker,native,artifacts,version,otp};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admit(source){
 const rows=source.split('\n'),starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 if(rows.at(-1)==='')rows.pop();if(rows[0]!=='defmodule Fixture do'||rows.at(-1)!=='end'||rows.length<4||rows.length>64||rows.some(x=>x.length>180||!x.trim()))return null;
 const declared=[],refs=[],specs=[],literals=[],functions=new Map();
 const range=(line,a,b)=>({path:'fixture.ex',startByte:starts[line]+a,endByte:starts[line]+b});
 const add=(kind,name,line,a,b,owner,extra={})=>{
  if(declared.length>=128||['def','defmodule','do','end','case','fn','if','else','receive','quote','unquote'].includes(name))throw Error('Reserved name');
  const r=range(line,a,b),d={id:'fixture.ex:'+r.startByte+':'+r.endByte,kind,name,owner,range:r,...extra};declared.push(d);return d;
 };
 const varRef=(raw,offset,line,scope,owner)=>{
  const nativeType=/^\d{1,6}$/.test(raw)?'integer':/^\d{1,6}\.\d{1,4}$/.test(raw)?'float':/^(true|false)$/.test(raw)?'boolean':null;
  if(nativeType){literals.push({owner,nativeType,text:raw,value:nativeType==='boolean'?raw:Number(raw),range:range(line,offset,offset+raw.length)});return;}
  if(!/^[a-z][a-z0-9]*$/.test(raw))throw Error('Outside variable');
  refs.push({kind:'VALUE',name:raw,owner,targetId:scope.get(raw)?.id??null,range:range(line,offset,offset+raw.length)});
 };
 const expression=(raw,offset,line,scope,owner)=>{
  const bin=/^([a-z][a-z0-9]*|\d{1,6}) ([+-]) ([a-z][a-z0-9]*|\d{1,6})$/d.exec(raw);
  if(bin){for(const g of [1,3])varRef(bin[g],offset+bin.indices[g][0],line,scope,owner);return;}
  const call=/^([a-z][a-z0-9]*)\(([a-z][a-z0-9]*|\d{1,6})((?:, (?:[a-z][a-z0-9]*|\d{1,6}))*)\)$/d.exec(raw);
  if(call){
   const f=functions.get(call[1]),args=[...raw.slice(call[1].length+1,-1).matchAll(/[^, ]+/g)];if(!f||f.arity!==args.length)throw Error('Unknown local call');
   refs.push({kind:'CALL',name:f.name,owner,targetId:f.id,arity:f.arity,range:range(line,offset,offset+f.name.length)});
   for(const p of args)varRef(p[0],offset+call[1].length+1+p.index,line,scope,owner);return;
  }
  varRef(raw,offset,line,scope,owner);
 };
 try{
  for(let i=1;i<rows.length-1;){
   const sig=/^  @spec ([a-z][a-z0-9]*)\(((?:(?:integer|float|boolean)\(\)(?:, (?:integer|float|boolean)\(\)){0,3})?)\) :: (integer|float|boolean)\(\)$/d.exec(rows[i]);
   const m=/^  def ([a-z][a-z0-9]*)\(((?:[a-z][a-z0-9]*(?:, [a-z][a-z0-9]*){0,3})?)\)(?:, do: (.+)| do)$/d.exec(rows[i+1]??'');
   if(!sig||!m||sig[1]!==m[1]||functions.has(m[1]))return null;
   const params=[...m[2].matchAll(/[a-z][a-z0-9]*/g)],arity=params.length;
   const types=sig[2]?sig[2].split(', ').map(x=>x.slice(0,-2)):[];if(types.length!==arity)return null;
   const returnType=sig[3];specs.push({owner:m[1],name:m[1],arity,types,returnType,range:range(i,...sig.indices[1])});
   const f=add('FUNCTION',m[1],i+1,...m.indices[1],m[1],{arity,declaredSignature:[...types,returnType].join(' -> ')});
   const scope=new Map();for(const p of params){if(scope.has(p[0])||functions.has(p[0])||p[0]===f.name)return null;const a=m.indices[2][0]+p.index;scope.set(p[0],add('PARAMETER',p[0],i+1,a,a+p[0].length,f.name));}
   if(m[3]){expression(m[3],m.indices[3][0],i+1,scope,f.name);i+=2;}
   else{
    const local=/^    ([a-z][a-z0-9]*) = (.+)$/d.exec(rows[i+2]??''),tail=/^    (.+)$/d.exec(rows[i+3]??'');
    if(!local||!tail||rows[i+4]!=='  end'||scope.has(local[1])||functions.has(local[1])||local[1]===f.name)return null;
    expression(local[2],local.indices[2][0],i+2,scope,f.name);
    scope.set(local[1],add('LOCAL',local[1],i+2,...local.indices[1],f.name));
    expression(tail[1],tail.indices[1][0],i+3,scope,f.name);i+=5;
   }
   functions.set(f.name,f);
  }
  return functions.size?{rows,starts,declared,refs,specs,literals,functions}:null;
 }catch{return null;}
}
function parse(raw,a,source){
 const begin=raw.indexOf('BEGIN\n');
 if(begin<0)throw Error('Native report missing');
 const lines=raw.slice(begin+6).trimEnd().split('\n');
 const rejected=lines.find(x=>x.startsWith('REJECTED\t'));
 if(rejected){
  const unknown=a.refs.filter(x=>x.targetId===null);
  if(!unknown.length||unknown.length>16)throw Error('Unexpected compiler rejection');
  const matching=unknown.filter(x=>raw.includes('undefined variable "'+x.name+'"')||raw.includes('undefined function '+x.name+'/0'));
  if(!matching.length)throw Error('Native undefined variable diagnostic missing');
  return {status:'COMPILER_REJECTED',diagnostics:matching.map(x=>({path:'fixture.ex',name:x.name,range:x.range,kind:'UNDEFINED_VARIABLE_OR_LOCAL_CALL'}))};
 }
 if(lines.pop()!=='END'||a.refs.some(x=>!x.targetId))throw Error('Native report shape');
 const parsed=new Set(),compiled=new Set(),native=new Map(),parsedLiterals=[],compiledLiterals=[],specTypes=new Set();
 const pos=r=>{let line=0;while(line+1<a.starts.length&&a.starts[line+1]<=r.startByte)line++;return {line:line+1,column:r.startByte-a.starts[line]+1};};
 const expected=(tag,owner,name,arity)=>{
  if(tag==='SPEC')return a.specs.filter(x=>x.owner===owner&&x.name===name&&x.arity===arity);
  if(['FUNCTION','PARAM','LOCAL'].includes(tag))return a.declared.filter(x=>x.owner===owner&&x.name===name&&x.kind===(tag==='PARAM'?'PARAMETER':tag)&&(x.arity??0)===arity);
  return a.refs.filter(x=>x.owner===owner&&x.name===name&&x.kind===(tag==='REF'?'VALUE':'CALL')&&(x.arity??0)===arity);
 };
 for(const line of lines){
  const t=/^SPEC_TYPES\t([a-z][a-z0-9]*)\t([a-z,]*)\t(integer|float|boolean)$/.exec(line);
  if(t){const expected=a.specs.find(x=>x.owner===t[1]);if(!expected||specTypes.has(t[1])||expected.types.join(',')!==t[2]||expected.returnType!==t[3])throw Error('Native spec type mismatch');specTypes.add(t[1]);continue;}
  const literal=/^LITERAL\t(P|B)\t([a-z][a-z0-9]*)\t(integer|float|boolean)\t([0-9.]+|true|false)$/.exec(line);
  if(literal){const [,layer,owner,nativeType,value]=literal;(layer==='P'?parsedLiterals:compiledLiterals).push({owner,nativeType,value:nativeType==='boolean'?value:Number(value)});continue;}
  const m=/^(P|B)\t(SPEC|FUNCTION|PARAM|LOCAL|REF|CALL)\t([a-z][a-z0-9]*)\t([a-z][a-z0-9]*|_[a-z][a-z0-9]*@\d+)\t([0-4])\t(\d+)\t(\d+)$/.exec(line);
  if(!m)throw Error('Unexpected native event');
  const [,layer,tag,owner,stamp,arity,l,c]=m,n=Number(arity),lineNo=Number(l),column=Number(c);
  const v=/^_([a-z][a-z0-9]*)@\d+$/.exec(stamp),name=v?v[1]:stamp;
  if(layer==='P'&&v||layer==='B'&&['PARAM','LOCAL','REF'].includes(tag)!==Boolean(v)||layer==='B'&&tag==='SPEC')throw Error('Native layer mismatch');
  const seen=layer==='P'?parsed:compiled;
  const candidates=expected(tag,owner,name,n).filter(x=>{const p=pos(x.range);return p.line===lineNo&&(column===0&&layer==='B'||p.column===column)&&!seen.has(x.range.startByte);});
  if(candidates.length!==1)throw Error('Missing or ambiguous native source event');
  const d=candidates[0];if(source.slice(d.range.startByte,d.range.endByte)!==name)throw Error('Source token mismatch');
  seen.add(d.range.startByte);
  if(layer==='B'){
   if(tag==='PARAM'||tag==='LOCAL'){
    const key=owner+':'+stamp;if(native.has(key))throw Error('Duplicate backend variable');native.set(key,d.id);
   }else if(tag==='REF'&&native.get(owner+':'+stamp)!==d.targetId)throw Error('Backend variable stamp mismatch');
  }
 }
 const sorted=xs=>JSON.stringify(xs.map(x=>JSON.stringify(x)).sort());const wanted=a.literals.map(({owner,nativeType,value})=>({owner,nativeType,value}));
 if(specTypes.size!==a.specs.length||sorted(parsedLiterals)!==sorted(wanted)||sorted(compiledLiterals)!==sorted(wanted)||parsed.size!==a.declared.length+a.refs.length+a.specs.length||compiled.size!==a.declared.length+a.refs.length)throw Error('Native report incomplete');
 return {status:'BINDINGS_OBSERVED',observation:{declarations:a.declared,references:a.refs,declaredSpecs:a.specs,literalTypes:a.literals}};
}
export async function observeClosedElixirCompiler(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||input.path!=='fixture.ex'||typeof input.source!=='string'||input.source.length<1||input.source.length>4096||!/^([\x0a\x20-\x7e])*$/.test(input.source)||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input,a=admit(source);
 if(!a)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerElixirClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const scope={path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,configurationSha256:hash('closed-native-quoted-and-backend-abstract-v2')};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-elixir-closed-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const r=await run(tool,[tool.worker.path],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  if(!good(r)||hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerElixirClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('NATIVE_UNCONFIRMED');
  const report=parse(r.output,a,source);
  if(report.status==='COMPILER_REJECTED')return {...report,scope,...flags};
  return {...report,scope,observationSha256:hash(JSON.stringify(report.observation)),compiledModuleInDisposableVm:true,...flags,limitations:['Actual native quoted AST positions and compiler backend abstract variable stamps; legacy compiler backend supplies lines only, source columns from native parser','Closed module compiled in transient VM; no customer function invocation, arbitrary code, imports, macros, resource effects or inferred type guarantee']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
