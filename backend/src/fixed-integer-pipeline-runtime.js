import {createHash} from 'node:crypto';
import {mkdtemp,writeFile,mkdir,readFile,rm,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerGoCrossImageToolchain} from './fixed-go-cross-image.js';
import {registerGoIntervalToolchain} from './go-interval-analysis.js';
import {registerPythonIntervalToolchain} from './python-interval-analysis.js';
import {verifyClosedIntegerPipeline} from './closed-integer-pipeline.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,sourceProved:false,proof:'FIXED_MODEL_AND_RUNTIME_WITNESS_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const source={
 javascript:'function increment(x){return x+2;}',
 typescript:'function scale(x:number):number{return x*2;}',
 python:'def offset(x: int) -> int:\n    return x-3\n',
 go:'package main\nfunc finish(x int64) int64 { return x*3 }\n',
};
const names={javascript:'increment.mjs',typescript:'scale.mjs',python:'offset.py',go:'finish.go'};
const fixtureDomain=[0,1,2,3],expected=fixtureDomain.map(x=>[x+2,(x+2)*2,(x+2)*2-3,((x+2)*2-3)*3]);
function model(revisionSha256){
 const component=(id,language,path,inputs,from)=>({id,language,path,source:source[language],sourceSha256:hash(source[language]),inputs:{x:inputs},...(from?{from:{component:from,parameter:'x'}}:{})});
 return {revisionSha256,components:[component('increment','javascript','increment.js',{min:0,max:3}),component('scale','typescript','scale.ts',{min:2,max:5},'increment'),component('offset','python','offset.py',{min:4,max:10},'scale'),component('finish','go','finish.go',{min:1,max:7},'offset')]};
}
const sourceSha256=hash(JSON.stringify(source));
const configurationSha256=hash(JSON.stringify({fixtureDomain,expected,model:model('0'.repeat(64)),variants:['baseline','mutant'],transport:'EXACT_BOUNDED_JSON_INTEGER'}));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const solverConfig=()=>({library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION});
export async function registerFixedIntegerPipelineRuntime({signal}={}){
 const [node,python,go,goParser]=await Promise.all([registerFixedDependencyToolchain({language:'javascript',signal}),registerPythonIntervalToolchain({signal}),registerGoCrossImageToolchain({signal}),registerGoIntervalToolchain({signal})]);
 const solver=solverConfig();
 if(typeof solver.library!=='string'||typeof solver.librarySha256!=='string'||!sha.test(solver.librarySha256)||typeof solver.version!=='string')throw Error('Pinned solver unavailable');
 const body={node,python,go,goParser,solver,typescript:{version:PINNED_TYPESCRIPT_VERSION,sha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256},sourceSha256,configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const jsDriver=name=>'\nconst value=JSON.parse(process.argv[2]);if(!Number.isSafeInteger(value))throw Error("Invalid fixed input");const result='+name+'(value);console.log(JSON.stringify(result));\n';
const pyDriver='\nimport sys,json\nx=json.loads(sys.argv[1])\nif type(x) is not int: raise ValueError("Invalid fixed input")\nprint(json.dumps(offset(x)))\n';
const goDriver='import ("os";"strconv";"fmt")\nfunc main(){if len(os.Args)!=2{panic("fixed input")};x,err:=strconv.ParseInt(os.Args[1],10,64);if err!=nil{panic("fixed input")};fmt.Println(finish(x))}\n';
const goModule='module testlab.local/closed-pipeline\n\ngo 1.27.5\n';
async function artifact(path){
 const before=await lstat(path);if(!before.isFile()||before.size<1||before.size>32*1024*1024)throw Error('Pipeline artifact budget');
 const bytes=await readFile(path),after=await lstat(path);if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Pipeline artifact changed');
 return hash(bytes);
}
function scalar(output){
 if(typeof output!=='string'||!(/^-?(?:0|[1-9][0-9]{0,15})\n?$/.test(output)))throw Error('Unconfirmed integer interface transport');
 const value=JSON.parse(output);if(!Number.isSafeInteger(value))throw Error('Unconfirmed integer interface value');return value;
}
export async function observeFixedIntegerPipelineRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return block('INVALID_PIPELINE_RUNTIME_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerFixedIntegerPipelineRuntime({signal});}catch{return block('PIPELINE_RUNTIME_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('PIPELINE_RUNTIME_TOOLCHAIN_MISMATCH');
 const proof=await verifyClosedIntegerPipeline(model(revisionSha256),{solver:tool.solver,toolchains:{go:{binary:tool.goParser.worker.path,toolchainSha256:tool.goParser.toolchainSha256},python:{binary:tool.python.python.path,toolchainSha256:tool.python.toolchainSha256}},signal});
 if(proof.status!=='CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED')return block('PIPELINE_RUNTIME_MODEL_UNCONFIRMED');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-pipeline-'));
 try{
  const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});
  const js=source.javascript+jsDriver('increment'),py=source.python+pyDriver,
   go=source.go.replace('package main\n','package main\n'+goDriver);
  const tsSource=source.typescript+jsDriver('scale'),emitted=ts.transpileModule(tsSource,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext,strict:true},reportDiagnostics:true});
  if(ts.version!==PINNED_TYPESCRIPT_VERSION||emitted.diagnostics?.length)return block('PIPELINE_TYPESCRIPT_EMIT_UNCONFIRMED');
  const content={javascript:js,typescript:emitted.outputText,python:py,go};
  for(const l of Object.keys(content))await writeFile(join(cwd,names[l]),content[l],{mode:0o600,flag:'wx'});
  const bin=join(cwd,'finish'),compile=async text=>{
   await writeFile(join(cwd,names.go),text,{mode:0o600});
   const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','CGO_ENABLED=0','GOCACHE='+cache,tool.go.go.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',bin,'.'],cwd,signal,timeoutMs:120000});
   if(!good(r))throw Error('Pipeline compilation unconfirmed');return artifact(bin);
  };
  const records=[];
  for(const variant of ['baseline','mutant']){
   const compiled=await compile(variant==='baseline'?go:go.replace('return x*3','return x*3+1')),cases=[];
   for(const [i,initial] of fixtureDomain.entries()){
    const stages=[];let v=initial;
    for(const l of ['javascript','typescript','python','go']){
     if(signal?.aborted)throw Error('Cancelled pipeline');
     const inputJson=JSON.stringify(v),binary=l==='go'?bin:l==='python'?tool.python.python.path:tool.node.binary.path;
     const args=l==='go'?[inputJson]:l==='python'?['-I','-B',join(cwd,names[l]),inputJson]:[join(cwd,names[l]),inputJson];
     const result=await runBoundedProcess({binary,args,cwd,signal,timeoutMs:5000,outputLimit:1024});if(!good(result))throw Error('Pipeline runtime unconfirmed');
     const out=scalar(result.output);stages.push({language:l,input:v,output:out,inputSha256:hash(inputJson),outputSha256:hash(JSON.stringify(out))});v=out;
    }
    const desired=expected[i],observed=stages.map(s=>s.output),matches=observed.every((v,j)=>v===desired[j]);
    cases.push({initial,stages,matches});
   }
   if(await artifact(bin)!==compiled)throw Error('Pipeline executable changed');
   records.push({variant,artifactSha256:compiled,cases,mismatches:cases.filter(c=>!c.matches).length});
  }
  for(const l of ['javascript','typescript','python'])if(hash(await readFile(join(cwd,names[l])))!==hash(content[l]))throw Error('Pipeline source changed');
  if(signal?.aborted||hash(await readFile(join(cwd,'go.mod')))!==hash(goModule)||(await registerFixedIntegerPipelineRuntime({signal})).toolchainSha256!==expectedToolchainSha256)return block('PIPELINE_RUNTIME_EVIDENCE_CHANGED');
  const matched=records[0].mismatches===0&&records[1].mismatches===fixtureDomain.length&&records[0].artifactSha256!==records[1].artifactSha256&&records[1].cases.every((c,i)=>c.stages.every((s,j)=>s.output===expected[i][j]+(j===3?1:0)));
  return {status:matched?'FIXED_INTEGER_PIPELINE_RUNTIME_MATCHED':'FIXED_INTEGER_PIPELINE_RUNTIME_MISMATCH',scope:{fixtureId:'fixed-integer-pipeline-runtime',revisionSha256,sourceSha256,configurationSha256,toolchainSha256:expectedToolchainSha256},modelSha256:proof.modelSha256,modelProofIdentitySha256:proof.proofIdentitySha256,proofQueryDigests:proof.observations.map(c=>c.querySha256),returnInterval:proof.returnInterval,artifacts:{javascript:hash(js),typescript:hash(emitted.outputText),python:hash(py)},records,...flags};
 }catch{return block('PIPELINE_RUNTIME_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateFixedIntegerPipelineRuntimeReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_INTEGER_PIPELINE_RUNTIME_MATCHED'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.fixtureId!=='fixed-integer-pipeline-runtime'||r.scope.revisionSha256!==revisionSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.scope.toolchainSha256!==toolchainSha256||
 !sha.test(r.modelSha256??'')||!sha.test(r.modelProofIdentitySha256??'')||!Array.isArray(r.proofQueryDigests)||r.proofQueryDigests.length!==4||r.proofQueryDigests.some(x=>!sha.test(x))||JSON.stringify(r.returnInterval)!==JSON.stringify({min:3,max:21})||
 !r.artifacts||Object.keys(r.artifacts).sort().join(',')!=='javascript,python,typescript'||Object.values(r.artifacts).some(x=>!sha.test(x))||!Array.isArray(r.records)||r.records.length!==2||r.records[0].artifactSha256===r.records[1].artifactSha256)return false;
 return r.records.every((row,i)=>row?.variant===(i?'mutant':'baseline')&&sha.test(row.artifactSha256??'')&&row.mismatches===(i?4:0)&&Array.isArray(row.cases)&&row.cases.length===4&&row.cases.every((c,j)=>c.initial===fixtureDomain[j]&&c.matches===!i&&Array.isArray(c.stages)&&c.stages.length===4&&c.stages.every((s,k)=>s.language===['javascript','typescript','python','go'][k]&&s.input===(k?expected[j][k-1]:fixtureDomain[j])&&s.output===expected[j][k]+(i&&k===3?1:0)&&s.inputSha256===hash(JSON.stringify(s.input))&&s.outputSha256===hash(JSON.stringify(s.output)))));
}
