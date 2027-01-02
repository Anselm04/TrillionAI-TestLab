import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerNativeCIntervalToolchain} from './native-c-interval-analysis.js';
import {registerJavaIntervalToolchain} from './java-interval-analysis.js';
import {registerRustIntervalToolchain} from './rust-interval-analysis.js';
import {verifyClosedIntegerPipeline} from './closed-integer-pipeline.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,sourceProved:false,proof:'FIXED_MODEL_AND_NATIVE_RUNTIME_WITNESS_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const order=['c','cpp','java','rust'],files={c:'step.c',cpp:'step.cpp',java:'Fixture.java',rust:'step.rs'},ids={c:'first',cpp:'scale',java:'offset',rust:'last'};
const source={c:'long long f(long long x){return x+2LL;}',cpp:'long long f(long long x){return x*3LL;}',java:'class Fixture {static long f(long x){return x-1L;}}',rust:'pub fn f(x:i64)->i64 {return x+4;}'};
const domain=[-3,0,2,7],bounds=[{min:-3,max:7},{min:-1,max:9},{min:-3,max:27},{min:-4,max:26}];
const oracle=x=>{const a=x+2,b=3*x+6,c=3*x+5,d=3*x+9;return [a,b,c,d];};
function model(revisionSha256){return {revisionSha256,components:order.map((language,i)=>({id:ids[language],language,path:files[language],source:source[language],sourceSha256:hash(source[language]),inputs:{x:bounds[i]},...(i?{from:{component:ids[order[i-1]],parameter:'x'}}:{})}))};}
const cDriver='\n#include <stdio.h>\n#include <stdlib.h>\n#include <errno.h>\nint main(int argc,char **argv){if(argc!=2)return 2;char *end=0;errno=0;long long x=strtoll(argv[1],&end,10);if(errno||end==argv[1]||*end)return 3;return printf("%lld\\n",f(x))<0?4:0;}\n';
const javaDriver='\nclass Driver {public static void main(String[] args){if(args.length!=1)System.exit(2);System.out.println(Fixture.f(Long.parseLong(args[0])));}}\n';
const rustDriver='\nfn main(){let mut args=std::env::args();args.next();let x=args.next().expect("fixed arg").parse::<i64>().expect("fixed integer");assert!(args.next().is_none());println!("{}",f(x));}\n';
const trusted={c:source.c+cDriver,cpp:source.cpp+cDriver,java:source.java+javaDriver,rust:source.rust+rustDriver};
const mutant=source.rust.replace('x+4','x+5')+rustDriver;
const sourceSha256=hash(JSON.stringify([trusted,mutant]));
const configurationSha256=hash(JSON.stringify({model:model('0'.repeat(64)),domain,expected:domain.map(oracle),transport:'EXACT_CANONICAL_JSON_INTEGER',variants:['baseline','mutant'],compile:'GNU_O0_JAVAC21_RUSTC_O0_NO_BUILD_ID',sourceSha256}));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const solverConfig=()=>({library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION});
async function pin(path,{artifact=false}={}){
 const resolved=await realpath(path),before=await lstat(resolved),cap=artifact?32*1024*1024:512*1024*1024;
 if(!before.isFile()||artifact&&before.nlink!==1||before.size<1||before.size>cap)throw Error('Artifact budget');
 const h=createHash('sha256');let size=0;for await(const bytes of createReadStream(resolved)){size+=bytes.length;if(size>cap)throw Error('Artifact budget');h.update(bytes);}
 const after=await lstat(resolved);if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export async function registerNativeSystemsPipeline({signal}={}){
 if(process.platform!=='linux'||process.arch!=='x64'||signal?.aborted)throw Error('Native fixture unavailable');
 const [gnu,c,cpp,java,rust]=await Promise.all([registerNativeInterfaceToolchain({signal}),registerNativeCIntervalToolchain({language:'c',signal}),registerNativeCIntervalToolchain({language:'cpp',signal}),registerJavaIntervalToolchain({signal}),registerRustIntervalToolchain({signal})]);
 const rustLib=join(rust.native.sysroot,'lib','rustlib',rust.native.host,'lib'),rlibNames=(await readdir(rustLib)).filter(n=>/^lib[A-Za-z0-9_]+-[a-f0-9]+\.rlib$/.test(n)).sort();
 if(!rlibNames.some(n=>n.startsWith('libstd-'))||rlibNames.length>96)throw Error('Rust runtime inventory');
 const rustRuntime=[];for(const name of rlibNames)rustRuntime.push({name,sha256:(await pin(join(rustLib,name))).sha256});
 const solver=solverConfig();if(!solver.library||!sha.test(solver.librarySha256??'')||!solver.version)throw Error('Pinned solver required');
 const libc=await pin('/lib/x86_64-linux-gnu/libc.so.6'),loader=await pin('/lib64/ld-linux-x86-64.so.2');
 const body={gnu,c,cpp,java,rust,rustRuntimeSha256:hash(JSON.stringify(rustRuntime)),libc,loader,solver,sourceSha256,configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function decode(output){
 if(typeof output!=='string'||!(/^-?(?:0|[1-9][0-9]{0,15})\n?$/.test(output)))throw Error('Invalid interface transport');
 const value=JSON.parse(output);if(!Number.isSafeInteger(value)||String(value)!==output.trim())throw Error('Invalid interface value');return value;
}
export async function observeNativeSystemsPipeline(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return block('INVALID_NATIVE_PIPELINE_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool,cwd;
 try{tool=await registerNativeSystemsPipeline({signal});}catch{return block('NATIVE_PIPELINE_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('NATIVE_PIPELINE_TOOLCHAIN_MISMATCH');
 const nativePin=t=>({binary:t.native.compiler.path,toolchainSha256:t.toolchainSha256,...(t.native.library?{library:t.native.library}:{})});
 const proof=await verifyClosedIntegerPipeline(model(revisionSha256),{solver:tool.solver,toolchains:{c:nativePin(tool.c),cpp:nativePin(tool.cpp),java:{binary:tool.java.native.components.launcher.path,toolchainSha256:tool.java.toolchainSha256},rust:{binary:tool.rust.native.components[0].path,toolchainSha256:tool.rust.toolchainSha256}},signal});
 if(proof.status!=='CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED')return block('NATIVE_PIPELINE_MODEL_UNCONFIRMED');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-native-systems-chain-'));
  const compiler=language=>tool.gnu.compilers.find(c=>c.language===language).components[0].path;
  const run=(binary,args,timeoutMs=30000,outputLimit=8192)=>runBoundedProcess({binary,args,cwd,signal,timeoutMs,outputLimit});
  const compile=async(binary,args)=>{const r=await run(binary,args);if(!good(r))throw Error('Native build unconfirmed');};
  for(const l of order)await writeFile(join(cwd,files[l]),trusted[l],{mode:0o600,flag:'wx'});
  for(const l of ['c','cpp'])await compile(compiler(l),[l==='c'?'-std=c11':'-std=c++17','-O0','-g0','-fno-ident','-Wl,--build-id=none','-o',l+'-step',files[l]]);
  await compile(tool.java.native.components.javac.path,['-proc:none','-g:none','--release','21',files.java]);
  const artifact=async name=>(await pin(join(cwd,name),{artifact:true})).sha256;
  const stableArtifacts={c:await artifact('c-step'),cpp:await artifact('cpp-step'),java:hash(JSON.stringify([await artifact('Fixture.class'),await artifact('Driver.class')]))};
  const records=[];
  for(const variant of ['baseline','mutant']){
   const text=variant==='baseline'?trusted.rust:mutant;await writeFile(join(cwd,files.rust),text,{mode:0o600});
   await compile(tool.rust.native.components[0].path,['--edition=2021','--crate-name','testlab_native_chain','--sysroot',tool.rust.native.sysroot,'--target',tool.rust.native.host,'-C','opt-level=0','-C','panic=abort','-C','overflow-checks=yes','-C','strip=debuginfo','-C','linker='+compiler('c'),'-C','link-arg=-Wl,--build-id=none','--remap-path-prefix='+cwd+'=/testlab/fixed','-o','rust-step',files.rust]);
   const rustArtifact=await artifact('rust-step'),cases=[];
   for(const initial of domain){
    let v=initial;const stages=[];
    for(const l of order){
     const json=JSON.stringify(v),binary=l==='java'?tool.java.native.components.launcher.path:join(cwd,l+'-step'),args=l==='java'?['-Xmx128m','-XX:ActiveProcessorCount=2','-cp',cwd,'Driver',json]:[json];
     const r=await run(binary,args,5000,1024);if(!good(r))throw Error('Native execution unconfirmed');
     const output=decode(r.output);stages.push({language:l,input:v,output,inputSha256:hash(json),outputSha256:hash(JSON.stringify(output))});v=output;
    }
    cases.push({initial,stages,matches:stages.every((s,i)=>s.output===oracle(initial)[i])});
   }
   if(await artifact('rust-step')!==rustArtifact||hash(await readFile(join(cwd,files.rust)))!==hash(text))throw Error('Native variant changed');
   records.push({variant,rustArtifactSha256:rustArtifact,cases,mismatches:cases.filter(c=>!c.matches).length});
  }
  for(const l of ['c','cpp','java'])if(hash(await readFile(join(cwd,files[l])))!==hash(trusted[l]))throw Error('Native fixed source changed');
  if(await artifact('c-step')!==stableArtifacts.c||await artifact('cpp-step')!==stableArtifacts.cpp||hash(JSON.stringify([await artifact('Fixture.class'),await artifact('Driver.class')]))!==stableArtifacts.java||
    signal?.aborted||(await registerNativeSystemsPipeline({signal})).toolchainSha256!==expectedToolchainSha256)return block('NATIVE_PIPELINE_EVIDENCE_CHANGED');
  const matched=records[0].mismatches===0&&records[1].mismatches===domain.length&&records[0].rustArtifactSha256!==records[1].rustArtifactSha256&&records[1].cases.every(c=>c.stages.every((s,i)=>s.output===oracle(c.initial)[i]+(i===3?1:0)));
  return {status:matched?'FIXED_NATIVE_SYSTEMS_PIPELINE_MATCHED':'FIXED_NATIVE_SYSTEMS_PIPELINE_MISMATCH',scope:{fixtureId:'fixed-native-systems-pipeline',revisionSha256,sourceSha256,configurationSha256,toolchainSha256:expectedToolchainSha256},modelSha256:proof.modelSha256,modelProofIdentitySha256:proof.proofIdentitySha256,proofQueryDigests:proof.observations.map(x=>x.querySha256),returnInterval:proof.returnInterval,artifacts:stableArtifacts,records,...flags};
 }catch{return block('NATIVE_PIPELINE_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function validateNativeSystemsPipelineReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_NATIVE_SYSTEMS_PIPELINE_MATCHED'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.fixtureId!=='fixed-native-systems-pipeline'||r.scope.revisionSha256!==revisionSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.scope.toolchainSha256!==toolchainSha256||!sha.test(r.modelSha256??'')||!sha.test(r.modelProofIdentitySha256??'')||!Array.isArray(r.proofQueryDigests)||r.proofQueryDigests.length!==4||r.proofQueryDigests.some(x=>!sha.test(x))||r.returnInterval?.min!==0||r.returnInterval?.max!==30||Object.keys(r.artifacts??{}).sort().join(',')!=='c,cpp,java'||Object.values(r.artifacts).some(x=>!sha.test(x))||!Array.isArray(r.records)||r.records.length!==2||r.records[0].rustArtifactSha256===r.records[1].rustArtifactSha256)return false;
 for(const [vi,row] of r.records.entries()){
  if(row.variant!==['baseline','mutant'][vi]||!sha.test(row.rustArtifactSha256??'')||row.mismatches!==(vi?4:0)||!Array.isArray(row.cases)||row.cases.length!==4)return false;
  for(const [ci,c] of row.cases.entries()){
   if(c.initial!==domain[ci]||c.matches!==!vi||!Array.isArray(c.stages)||c.stages.length!==4)return false;
   let v=c.initial;for(const [si,s] of c.stages.entries()){
    const expected=oracle(c.initial)[si]+(vi&&si===3?1:0);
    if(s.language!==order[si]||s.input!==v||s.output!==expected||s.inputSha256!==hash(JSON.stringify(v))||s.outputSha256!==hash(JSON.stringify(expected)))return false;
    v=expected;
   }
  }
 }
 return true;
}
