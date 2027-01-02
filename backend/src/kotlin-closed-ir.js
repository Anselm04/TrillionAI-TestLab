import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname,isAbsolute,join,relative} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.kt$/;
const keys=new Set(['files','revisionSha256','expectedToolchainSha256','signal']);
const typePattern='(?:Int|Long|Boolean)\\??';
const phase='JvmValidateIrBeforeLowering';
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Expected enrolled tool');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const launch=(tool,args,cwd,signal,timeoutMs=30000)=>runBoundedProcess({binary:tool.java.path,args:['-Xmx256m','-XX:ActiveProcessorCount=2','-cp',tool.compiler.path,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-kotlin-home',tool.kotlinRoot,...args],cwd,signal,timeoutMs,outputLimit:65536});
export async function registerKotlinClosedToolchain({signal,kotlinPath=process.env.TESTLAB_KOTLIN_BIN,javaPath=process.env.TESTLAB_KOTLIN_JAVA}={}){
 if(process.platform!=='linux'||signal?.aborted)throw Error('Toolchain unavailable');
 const script=await pin(kotlinPath),java=await pin(javaPath);
 if(!script.path.endsWith('/kotlinc/bin/kotlinc')||!java.path.endsWith('/bin/java'))throw Error('Expected enrolled distribution');
 const kotlinRoot=dirname(dirname(script.path)),jdk=dirname(dirname(java.path)),lib=join(kotlinRoot,'lib');
 const compiler=await pin(join(lib,'kotlin-compiler.jar')),stdlib=await pin(join(lib,'kotlin-stdlib.jar'));
 // Actual compiler JAR manifest Class-Path; additional plugins are not loaded.
 const dependencies=[];
 for(const name of ['annotations-13.0.jar','kotlin-reflect.jar','kotlin-script-runtime.jar','kotlinx-coroutines-core-jvm.jar'])dependencies.push({name,...await pin(join(lib,name))});
 const modules=await pin(join(jdk,'lib','modules')),jvm=await pin(join(jdk,'lib','server','libjvm.so'));
 const tool={script,java,kotlinRoot,compiler,stdlib,dependencies,modules,jvm};
 const v=await launch(tool,['-version'],undefined,signal,10000);
 if(!good(v)||!/kotlinc-jvm 2\.2\.21\b/.test(v.output))throw Error('Compiler version mismatch');
 const identity={schemaVersion:1,version:v.output.trim(),...tool};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
function admitted(input){
 if(!Array.isArray(input)||!input.length||input.length>8)return null;
 const seen=new Set(),files=[];let total=0;
 for(const f of input){
  if(!f||Object.keys(f).length!==2||typeof f.path!=='string'||!pathPattern.test(f.path)||f.path.length>200||seen.has(f.path.toLowerCase())||
     typeof f.source!=='string'||f.source.length<1||f.source.length>8192||!/^\s*package fixture\s*[\r\n;]/.test(f.source)||
     !/^[A-Za-z0-9_\s(){}:;,=+\-*/%<>!?&|]*$/.test(f.source)||
     /\b(?:import|class|object|interface|annotation|typealias|enum|external|expect|actual|inline|reified|suspend|operator|infix|dynamic|var|throw|try|catch|while|for|when|init|constructor|companion)\b/.test(f.source))return null;
  total+=f.source.length;if(total>32768)return null;
  let depth=0;for(const c of f.source){if(c==='('||c==='{'){if(++depth>64)return null;}else if(c===')'||c==='}')depth=Math.max(0,depth-1);}
  seen.add(f.path.toLowerCase());files.push({path:f.path,source:f.source});
 }
 return files.sort((a,b)=>a.path.localeCompare(b.path));
}
const sig=(name,parameters,returnType)=>name+'('+parameters.join(',')+')->'+returnType;
function parseIr(raw,files,cwd){
 const paths=new Set(files.map(f=>f.path)),seen=new Set(),functions=[],locals=[],references=[],calls=[];
 const lines=raw.trimEnd().split('\n');if(lines.length>4096||lines.shift()!=='// --- IR for <main> before '+phase||lines.shift()!=='MODULE_FRAGMENT name:<main>')throw Error('Invalid IR inventory');
 let path=null,current=null;
 const requireCurrent=()=>{if(!current)throw Error('Missing IR owner');return current;};
 const finalize=()=>{if(current){current.id=path+'::'+sig(current.name,current.parameters.map(p=>p.type),current.returnType);functions.push(current);current=null;}};
 const paramType=new RegExp('^[A-Za-z_][A-Za-z0-9_]*: kotlin\\.('+typePattern+')$');
 for(const line of lines){
  const f=/^  FILE fqName:fixture fileName:(.+)$/.exec(line);
  if(f){
   finalize();path=relative(cwd,f[1]);if(!paths.has(path)||seen.has(path))throw Error('IR file inventory mismatch');seen.add(path);continue;
  }
  const fun=new RegExp('^    FUN name:([A-Za-z_][A-Za-z0-9_]*) visibility:(?:public|private|internal) modality:FINAL returnType:kotlin\\.('+typePattern+')$').exec(line);
  if(fun){finalize();if(!path||functions.length>=128)throw Error('Function budget');current={path,name:fun[1],returnType:fun[2],parameters:[],locals:[],refs:[],calls:[]};continue;}
  const p=new RegExp('^      VALUE_PARAMETER kind:Regular name:([A-Za-z_][A-Za-z0-9_]*) index:(\\d+) type:kotlin\\.('+typePattern+')$').exec(line);
  if(p){const d=requireCurrent();if(Number(p[2])!==d.parameters.length||d.parameters.length>=16||d.parameters.some(x=>x.name===p[1]))throw Error('Parameter scope');d.parameters.push({name:p[1],type:p[3]});continue;}
  const v=new RegExp('^\\s+VAR name:([A-Za-z_][A-Za-z0-9_]*) type:kotlin\\.('+typePattern+') \\[val\\]$').exec(line);
  if(v){const d=requireCurrent();if([...d.parameters,...d.locals].some(x=>x.name===v[1]))throw Error('Shadowed local');d.locals.push({name:v[1],type:v[2]});continue;}
  const call=new RegExp("^\\s+(?:ARG [^:]+: )?CALL 'public final fun ([A-Za-z_][A-Za-z0-9_]*) \\(([^()]*)\\): kotlin\\.("+typePattern+") (?:\\[operator\\] )?declared in (fixture|kotlin\\.(?:Int|Long|Boolean))' type=kotlin\\.("+typePattern+") origin=([A-Z_]+|null)$").exec(line);
  if(call){
   const d=requireCurrent(),params=call[2]?call[2].split(', ').map(x=>{const m=paramType.exec(x);if(!m)throw Error('Unknown IR parameter');return m[1];}):[];
   if(call[3]!==call[5])throw Error('Call result mismatch');
   if(call[4]==='fixture'){if(d.calls.length>=128)throw Error('Call budget');d.calls.push({name:call[1],parameterTypes:params,returnType:call[3]});}
   else if(!['plus','minus','times','div','rem','compareTo','not','equals','unaryMinus'].includes(call[1]))throw Error('External IR call');
   continue;
  }
  const ref=new RegExp("^\\s+(?:ARG [^:]+: )?GET_VAR '(?:val )?([A-Za-z_][A-Za-z0-9_]*): kotlin\\.("+typePattern+")(?: \\[val\\])? declared in fixture\\.([A-Za-z_][A-Za-z0-9_]*)' type=kotlin\\.("+typePattern+") origin=([A-Z_]+|null)$").exec(line);
  if(ref){
   const d=requireCurrent(),variable=[...d.parameters,...d.locals].find(x=>x.name===ref[1]);
   if(!variable||ref[3]!==d.name||variable.type!==ref[2]||ref[2]!==ref[4])throw Error('Unbound IR variable');
   d.refs.push({name:ref[1],type:ref[2]});continue;
  }
  if(/^      BLOCK_BODY$/.test(line)||/^\s+RETURN type=kotlin.Nothing from='public final fun [^']+ declared in fixture'$/.test(line)||
     /^\s+(?:ARG [^:]+: )?CONST (?:Int|Long|Boolean|Null) type=kotlin\.(?:Int|Long|Boolean|Nothing)\?? value=(?:-?\d+|true|false|null)$/.test(line))continue;
  throw Error('Unsupported compiler IR shape');
 }
 finalize();if(seen.size!==paths.size||!functions.length)throw Error('Incomplete IR inventory');
 const bySig=new Map();
 for(const fn of functions){const key=sig(fn.name,fn.parameters.map(p=>p.type),fn.returnType);if(bySig.has(key))throw Error('Ambiguous submitted signature');bySig.set(key,fn);}
 const deps=new Map();
 for(const fn of functions){
  for(const l of fn.locals)locals.push({functionId:fn.id,...l});
  for(const ref of fn.refs)references.push({functionId:fn.id,...ref});
  for(const c of fn.calls){
   const target=bySig.get(sig(c.name,c.parameterTypes,c.returnType));if(!target)throw Error('IR call target absent');
   calls.push({callerId:fn.id,targetId:target.id,...c});
   if(fn.path!==target.path)deps.set(fn.path+'\0'+target.path,{from:fn.path,to:target.path});
  }
 }
 if(locals.length>256||references.length>512||calls.length>256)throw Error('Observation budget');
 return {functions:functions.map(({locals,refs,calls,...f})=>f),locals,references,calls,dependencies:[...deps.values()].sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)))};
}
function compilerDiagnostics(output,files,cwd){
 const paths=new Map(files.map(f=>[f.path,f.source]));const diagnostics=[];
 for(const line of output.split('\n')){
  const m=/^(.+\.kt):(\d+):(\d+): error: \[([A-Z0-9_]+)\]/.exec(line.replace(/^e: /,''));
  if(!m)continue;
  const path=m[1].startsWith('file://')?relative(cwd,new URL(m[1]).pathname):isAbsolute(m[1])?relative(cwd,m[1]):m[1];
  const source=paths.get(path);if(!source)throw Error('Unknown diagnostic source');
  const row=Number(m[2]),column=Number(m[3]),rows=source.split('\n');
  if(row<1||row>rows.length||column<1||column>rows[row-1].length+1)throw Error('Diagnostic range');
  diagnostics.push({path,line:row,column,code:m[4]});
 }
 if(!diagnostics.length||diagnostics.length>64)throw Error('Unconfirmed compiler rejection');
 return diagnostics;
}
export async function observeClosedKotlinIr(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {revisionSha256,expectedToolchainSha256,signal}=input,files=admitted(input.files);
 if(!files)return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerKotlinClosedToolchain({signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const manifest=files.map(f=>({path:f.path,sourceSha256:hash(f.source),bytes:f.source.length}));
 const scope={revisionSha256,manifest,manifestSha256:hash(JSON.stringify(manifest)),toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify({phase,classpath:'pinned-stdlib-only',execute:false}))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-kotlin-closed-ir-'));
 try{
  for(const f of files){const p=join(cwd,f.path);await mkdir(dirname(p),{recursive:true,mode:0o700});await writeFile(p,f.source,{mode:0o600,flag:'wx'});}
  const r=await launch(tool,['-no-reflect','-no-stdlib','-classpath',tool.stdlib.path,'-Xphases-to-dump-before='+phase,'-Xdump-directory=dumps','-Xrender-internal-diagnostic-names','-d','output.jar',...files.map(f=>f.path)],cwd,signal);
  if(signal?.aborted)return blocked('CANCELLED');
  for(const f of files)if(hash(await readFile(join(cwd,f.path)))!==hash(f.source))return blocked('EVIDENCE_CHANGED');
  if((await registerKotlinClosedToolchain({signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  if(r.status==='COMMAND_FAILED'&&r.exitCode===1&&r.terminationConfirmed&&!r.outputTruncated)return {status:'COMPILER_REJECTED',scope,diagnostics:compilerDiagnostics(r.output,files,cwd),...flags};
  if(!good(r))return blocked('COMPILER_UNCONFIRMED');
  const dir=join(cwd,'dumps','main'),names=await readdir(dir);
  if(names.length!==1||!names[0].endsWith('BEFORE.'+phase+'.ir'))return blocked('IR_INVENTORY_UNCONFIRMED');
  const dump=join(dir,names[0]),stat=await lstat(dump);if(!stat.isFile()||stat.size<1||stat.size>262144)return blocked('IR_BUDGET');
  const raw=await readFile(dump,'utf8');
  const observation=parseIr(raw,files,cwd);
  const normalizedIrSha256=hash(raw.replaceAll(cwd+'/', '<submitted>/'));
  return {status:'IR_OBSERVED',scope,observation,observationSha256:hash(JSON.stringify(observation)),normalizedIrSha256,...flags,
    limitations:['Native pre-lowering IR attributed scalar closed functions, not exact source AST spans or general Kotlin semantics','Temporary compiler output is discarded, never loaded or executed']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
