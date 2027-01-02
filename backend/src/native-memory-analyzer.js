import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {isAbsolute,join} from 'node:path';
import {tmpdir} from 'node:os';
import {runBoundedProcess} from './bounded-process.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,memorySafetyProved:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const keys=new Set(['language','path','source','sourceSha256','revisionSha256','expectedToolchainSha256','signal']);
const languages={c:{driver:'/usr/bin/gcc',backend:'cc1',standard:'c17',extension:'c'},cpp:{driver:'/usr/bin/g++',backend:'cc1plus',standard:'c++17',extension:'cpp'}};
const codes=new Map([
 ['-Wanalyzer-use-after-free','USE_AFTER_FREE'],['-Wanalyzer-double-free','DOUBLE_FREE'],
 ['-Wanalyzer-malloc-leak','MALLOC_LEAK'],['-Wanalyzer-null-dereference','NULL_DEREFERENCE'],
 ['-Wanalyzer-possible-null-dereference','POSSIBLE_NULL_DEREFERENCE'],
 ['-Wanalyzer-free-of-non-heap','FREE_NON_HEAP'],['-Wanalyzer-use-of-uninitialized-value','UNINITIALIZED_VALUE'],
 ['-Wanalyzer-out-of-bounds','OUT_OF_BOUNDS'],['-Wanalyzer-possible-null-argument','POSSIBLE_NULL_ARGUMENT'],
 ['-Wanalyzer-null-argument','NULL_ARGUMENT'],
]);
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute compiler artifact required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerNativeMemoryAnalyzer({language,signal}={}){
 if(!Object.hasOwn(languages,language)||process.platform!=='linux'||signal?.aborted)throw Error('Unsupported toolchain');
 const config=languages[language],driver=await pin(config.driver);
 const command=async args=>{
  const r=await runBoundedProcess({binary:driver.path,args,signal,timeoutMs:5000,outputLimit:8000});if(!good(r))throw Error('Compiler query failed');return r.output.trim();
 };
 const version=await command(['--version']),target=await command(['-dumpmachine']);
 if(!/^(?:gcc|g\+\+|x86_64-linux-gnu-gcc|x86_64-linux-gnu-g\+\+)(?:[-\s]|$)/.test(version)||!/^x86_64-linux-gnu$/.test(target))throw Error('Unregistered compiler');
 const backend=await pin(await command(['-print-prog-name='+config.backend])),assemblerName=await command(['-print-prog-name=as']);
 const assembler=await pin(assemblerName==='as'?'/usr/bin/as':assemblerName);
 const identity={schemaVersion:1,language,standard:config.standard,target,version:version.split('\n')[0],driver,backend,assembler};
 return {...identity,toolchainSha256:hash(JSON.stringify(identity))};
}
// No includes, macros, assembly, imports, system calls, compiler plugins or
// arbitrary function-pointer calls. Only simple local scalar/pointer
// functions and the enrolled malloc/free declarations may be attributed.
function admitted(source,language){
 const prefix=language==='c'?'extern void *malloc(unsigned long);\nextern void free(void *);\n':'extern "C" void *malloc(unsigned long);\nextern "C" void free(void *);\n';
 if(!source.startsWith(prefix))return false;
 const body=source.slice(prefix.length);
 if(!body||!/^[A-Za-z0-9_\s(){}:;,=+\-*/%<>!&|\[\]]+$/.test(body)||/\/\/|\/\*/.test(body)||
    /\b(?:extern|asm|__asm|__asm__|__attribute__|__builtin|__extension__|template|class|struct|union|namespace|goto|while|for|switch|do|new|delete|volatile|register|static|operator|throw|try|catch|typedef|using|include|pragma|system|fork|exec)\b/.test(body)||/\b__[A-Za-z0-9_]+/.test(body))return false;
 let depth=0;for(const c of body){if(c==='('||c==='{'){if(++depth>32)return false;}else if(c===')'||c==='}')depth=Math.max(0,depth-1);}
 const declared=new Set([...body.matchAll(/(?:^|[;}\n])\s*(?:int|void|long|bool)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{/g)].map(m=>m[1]));
 if(!declared.size||declared.size>32)return false;
 const allowed=new Set(['if','sizeof','malloc','free','return',...declared]);
 if(language==='cpp')allowed.add('static_cast');
 for(const m of body.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g))if(!allowed.has(m[1]))return false;
 if(/\(\s*\*\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*\(/.test(body))return false;
 return (body.match(/[A-Za-z0-9_]+|[^\s]/g)?.length??0)<=2048;
}
function diagnosticReport(raw,source,path){
 const diagnostics=JSON.parse(raw.trim());
 if(!Array.isArray(diagnostics)||diagnostics.length>64)throw Error('Diagnostic budget');
 const lines=source.split('\n'),starts=[0];for(let i=0;i<lines.length-1;i++)starts.push(starts[i]+lines[i].length+1);
 function point(loc,allowEnd=false){
  if(!loc||loc.file!==path||!Number.isSafeInteger(loc.line)||!Number.isSafeInteger(loc['byte-column'])||
    loc.line<1||loc.line>lines.length||loc['byte-column']<1||loc['byte-column']>lines[loc.line-1].length+(allowEnd?1:0))throw Error('Unbound diagnostic location');
  return {offset:starts[loc.line-1]+loc['byte-column']-1,line:loc.line,column:loc['byte-column']};
 }
 function range(location){
  const caret=point(location?.caret),end=location.finish?point(location.finish):caret;if(end.offset<caret.offset)throw Error('Invalid diagnostic span');
  return {path,startByte:caret.offset,endByte:end.offset+1,line:caret.line,column:caret.column};
 }
 const findings=[],compilerDiagnostics=[],unclassified=[];
 for(const diagnostic of diagnostics){
  if(!diagnostic||typeof diagnostic.kind!=='string'||typeof diagnostic.message!=='string'||diagnostic.message.length>1024||
     !Array.isArray(diagnostic.locations)||!diagnostic.locations.length||diagnostic.locations.length>16)throw Error('Unbound diagnostic');
  const r=range(diagnostic.locations[0]);
  if(diagnostic.kind==='error'||diagnostic.kind==='fatal error'){compilerDiagnostics.push({kind:diagnostic.kind,message:diagnostic.message,range:r});continue;}
  if(!codes.has(diagnostic.option)){
   unclassified.push({kind:diagnostic.kind,option:diagnostic.option??null,range:r});continue;
  }
  if(diagnostic.kind!=='warning'||!Array.isArray(diagnostic.path)||!diagnostic.path.length||diagnostic.path.length>128)throw Error('Missing analyzer path');
  const events=diagnostic.path.map(e=>{
   if(typeof e.description!=='string'||e.description.length>512||e.function!==undefined&&e.function!==null&&typeof e.function!=='string')throw Error('Invalid analyzer event');
   const p=e.location?point(e.location):null;
   return {function:e.function??null,description:e.description,range:p?{path,startByte:p.offset,endByte:p.offset+1,line:p.line,column:p.column}:null};
  });
  findings.push({code:codes.get(diagnostic.option),option:diagnostic.option,range:r,events});
 }
 return {findings,compilerDiagnostics,unclassified};
}
export async function observeNativeMemoryAnalyzer(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!Object.hasOwn(languages,input.language)||
    typeof input.path!=='string'||input.path!=='fixture.'+languages[input.language].extension||
    typeof input.source!=='string'||input.source.length<1||input.source.length>8192||!/^[\x0a\x20-\x7e]*$/.test(input.source)||
    typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||
    typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('INVALID_SOURCE_REQUEST');
 const {language,path,source,sourceSha256,revisionSha256,expectedToolchainSha256,signal}=input;
 if(!admitted(source,language))return blocked('SOURCE_ADMISSION_REJECTED');
 let tool;try{tool=await registerNativeMemoryAnalyzer({language,signal});}catch{return blocked(signal?.aborted?'CANCELLED':'TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const args=['-std='+tool.standard,'-O0','-fanalyzer','-Wanalyzer-too-complex','-fdiagnostics-format=json','-c',path,'-o','analysis.o'];
 const scope={revisionSha256,sourceSha256,path,toolchainSha256:expectedToolchainSha256,configurationSha256:hash(JSON.stringify(args))};
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-memory-'));
 try{
  await writeFile(join(cwd,path),source,{mode:0o600,flag:'wx'});
  const result=await runBoundedProcess({binary:tool.driver.path,args,cwd,signal,timeoutMs:15000,outputLimit:262144});
  if(signal?.aborted)return blocked('CANCELLED');
  if(!['COMMAND_SUCCEEDED','COMMAND_FAILED'].includes(result.status)||!result.terminationConfirmed||result.outputTruncated)return blocked('ANALYZER_UNCONFIRMED');
  if(hash(await readFile(join(cwd,path)))!==sourceSha256||(await registerNativeMemoryAnalyzer({language,signal})).toolchainSha256!==expectedToolchainSha256)return blocked('EVIDENCE_CHANGED');
  const observed=diagnosticReport(result.output,source,path);
  if(result.exitCode!==0){
   if(!observed.compilerDiagnostics.length)return blocked('ANALYZER_UNCONFIRMED');
   return {status:'COMPILER_REJECTED',scope,diagnostics:observed.compilerDiagnostics,...flags};
  }
  if(observed.compilerDiagnostics.length)return blocked('INCONSISTENT_COMPILER_RESULT');
  const status=observed.unclassified.length?'PARTIAL':observed.findings.length?'FINDINGS_OBSERVED':'NO_FINDINGS_OBSERVED';
  return {status,scope,findings:observed.findings,unclassified:observed.unclassified,
   observationSha256:hash(JSON.stringify(observed)),...flags,
   limitations:['Actual GCC analyzer paths for bounded closed C/C++ malloc/free operations; no absence-of-warning safety claim','Object output is not linked, loaded or executed and is discarded']};
 }catch{return blocked(signal?.aborted?'CANCELLED':'OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
