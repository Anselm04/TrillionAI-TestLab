import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm,writeFile,readFile,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {fixedNativeTranslationOracle} from './fixed-native-translation-validation.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_COMPILER_CORRECTNESS_PROOF'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const variants=['jitless','optimized','mutant'];
function source(mutant){return `function transform(x,y){
 let v=(x*17+y*13)^((x+y)<<3);
 if((x+y)%2===0)v+=x*3;else v+=y*5;
 for(let i=0;i<4;i++)v=(v+((x+y+i)&15))*3;
 ${mutant?'if(x===7&&y===11)v+=1;':''}
 return v;
}
`;}
const warmup=`%PrepareFunctionForOptimization(transform);
for(let round=0;round<2;round++)for(let x=0;x<16;x++)for(let y=0;y<16;y++)transform(x,y);
%OptimizeFunctionOnNextCall(transform);transform(2,3);
`,runner=`const observed=[];for(let x=0;x<16;x++)for(let y=0;y<16;y++)observed.push('TRACE:'+x+','+y+','+transform(x,y));
writeFileSync('trace.txt',observed.join('\\n')+'\\n',{flag:'wx',mode:0o400});\n`;
// Native compiler diagnostics and runtime values must use distinct channels.
// The process supervisor combines stdout/stderr chunks; neither scheduling
// nor a VM warning may interrupt an individual finite-domain data row.
const script=id=>"import {writeFileSync} from 'node:fs';\n"+source(id==='mutant')+(id==='jitless'?'':warmup)+runner;
const args=id=>id==='jitless'?['--jitless','fixture.mjs']:['--allow-natives-syntax','--trace-opt','--trace-deopt','--no-concurrent-recompilation','fixture.mjs'];
const domain=fixedNativeTranslationOracle(),oracleSha256=hash(JSON.stringify(domain)),sourceSha256=hash(JSON.stringify(variants.map(script))),configurationSha256=hash(JSON.stringify({oracleSha256,flags:variants.map(args),warmupSha256:hash(warmup)}));
export async function registerV8JitTranslationToolchain({signal}={}){
 const native=await registerFixedDependencyToolchain({language:'javascript',signal}),body={native,sourceSha256,configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
async function readTrace(path){
 const before=await lstat(path,{bigint:true});
 if(!before.isFile()||before.nlink!==1n||before.size<1n||before.size>32768n||(before.mode&0o377n)!==0n)throw Error('Finite trace file budget');
 const data=await readFile(path),after=await lstat(path,{bigint:true});
 if(BigInt(data.length)!==before.size||['dev','ino','size','mtimeNs','ctimeNs'].some(k=>before[k]!==after[k]))throw Error('Finite trace file changed');
 return data.toString('utf8');
}
export function parseFixedV8JitEvidence(output,id,trace){
 if(!variants.includes(id)||typeof output!=='string'||typeof trace!=='string'||Buffer.byteLength(output)>131072||Buffer.byteLength(trace)>32768)throw Error('Finite trace input budget');
 const rows=[],complete=[];let deopt=false;
 for(const line of trace.trim().split('\n')){
  const m=/^TRACE:(\d{1,2}),(\d{1,2}),(\d{1,10})$/.exec(line),d=domain[rows.length];
  if(!m||!d||Number(m[1])!==d.x||Number(m[2])!==d.y)throw Error('Finite domain mismatch');
  rows.push({...d,actual:Number(m[3])});
 }
 for(const line of output.trim().split('\n')){
  if(/deoptimiz.*<JSFunction transform \(/i.test(line))deopt=true;
  if(/\[completed (?:compiling|optimizing).*<JSFunction transform \(.*\)>.*\(target TURBOFAN(?:_JS)?\)/.test(line))complete.push(line);
 }
 if(rows.length!==domain.length||deopt||id==='jitless'&&complete.length||id!=='jitless'&&!complete.length)throw Error('Unconfirmed V8 optimizer mode');
 return {rows,compiled:id!=='jitless'};
}
function expect(id){return domain.map(r=>({...r,actual:r.expected+(id==='mutant'&&r.x===7&&r.y===11?1:0)}));}
function summary(id,observed){
 const mismatches=observed.filter(r=>r.actual!==r.expected);
 return {id,scriptSha256:hash(script(id)),functionSha256:hash(source(id==='mutant')),turboFanConfirmed:id!=='jitless',observationsSha256:hash(JSON.stringify(observed)),mismatchCount:mismatches.length,firstMismatch:mismatches[0]??null};
}
export async function observeV8JitTranslation(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return blocked('INVALID_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerV8JitTranslationToolchain({signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const root=await mkdtemp(join(tmpdir(),'testlab-v8-jit-'));
 try{
  const records=[];
  for(const id of variants){
   const cwd=join(root,id),file=join(cwd,'fixture.mjs');await mkdir(cwd,{mode:0o700});await writeFile(file,script(id),{mode:0o600,flag:'wx'});
   const r=await runBoundedProcess({binary:tool.native.binary.path,args:args(id),cwd,signal,timeoutMs:15000,outputLimit:131072});
   if(!good(r)||hash(await readFile(file))!==hash(script(id)))return blocked('NATIVE_OPTIMIZER_UNCONFIRMED');
   const parsed=parseFixedV8JitEvidence(r.output,id,await readTrace(join(cwd,'trace.txt')));records.push(summary(id,parsed.rows));
  }
  if(records.some((r,i)=>r.observationsSha256!==hash(JSON.stringify(expect(variants[i]))))||(await registerV8JitTranslationToolchain({signal})).toolchainSha256!==expectedToolchainSha256||signal?.aborted)return blocked('JIT_CONTROLS_UNCONFIRMED');
  return {status:'FIXED_V8_JIT_MATCHED',language:'javascript',scope:{fixtureId:'fixed-v8-jit-translation',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256,configurationSha256},inputCount:256,oracleSha256,variants:records,...flags};
 }catch{return blocked('JIT_OBSERVATION_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
export function validateV8JitTranslationReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_V8_JIT_MATCHED'||r.language!=='javascript'||r.scope?.fixtureId!=='fixed-v8-jit-translation'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.inputCount!==256||r.oracleSha256!==oracleSha256||!Array.isArray(r.variants)||r.variants.length!==3||Object.entries(flags).some(([k,v])=>r[k]!==v))return false;
 return r.variants.every((v,i)=>JSON.stringify(v)===JSON.stringify(summary(variants[i],expect(variants[i]))));
}
