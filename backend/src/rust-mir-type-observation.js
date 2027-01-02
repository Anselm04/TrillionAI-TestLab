import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
import {registerCompiledRuntime} from './registered-compiled-runtime.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
const keys=new Set(['fixtureId','revisionSha256','expectedToolchainSha256','binary','signal']);
const ids=new Set(['i32','i64','type-error']);
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const scalar=/^i(?:32|64)$/;

// Strictly bounded observation of one enrolled compiler artifact shape. MIR
// is not a stable public IR format; unknown syntax never becomes evidence.
export function parseRegisteredRustMir(text){
 if(typeof text!=='string'||Buffer.byteLength(text)>65536)throw Error('MIR budget');
 const functions=new Map();
 for(const m of text.matchAll(/^fn (probe|caller)\(([^\n]*)\) -> (i32|i64) \{\r?\n([\s\S]*?)^\}/gm)){
  const [,name,args,result,body]=m;
  if(functions.has(name))throw Error('Duplicate function');
  const params=args.split(', ').map(value=>{
   const p=/^(_[1-9][0-9]*): (i32|i64)$/.exec(value);if(!p)throw Error('Unknown parameter shape');return [p[1],p[2]];
  });
  if(params.length!==(name==='probe'?2:1)||new Set(params.map(p=>p[0])).size!==params.length)throw Error('Parameter count');
  const locals=new Map(params),returns=[...body.matchAll(/^\s*let mut _0: (i32|i64);\s*$/gm)];
  if(returns.length!==1||returns[0][1]!==result)throw Error('Result local mismatch');
  locals.set('_0',result);
  for(const entry of body.matchAll(/^\s*let (?:mut )?(_[1-9][0-9]*): (i32|i64);\s*$/gm)){
   if(locals.has(entry[1]))throw Error('Duplicate local');locals.set(entry[1],entry[2]);
  }
  functions.set(name,{parameters:params.map(p=>p[1]),result,body,locals});
 }
 if(functions.size!==2||[...text.matchAll(/^fn /gm)].length!==2)throw Error('Missing or unexpected function');
 const probe=functions.get('probe'),caller=functions.get('caller');
 const calls=[...caller.body.matchAll(/^\s*(_\d+) = probe\(([^\n]*)\) -> \[return: bb\d+, unwind (?:continue|unreachable)\];\s*$/gm)];
 if(calls.length!==1||!scalar.test(caller.locals.get(calls[0][1])??''))throw Error('Direct call not observed');
 const arguments_=calls[0][2].split(', ').map(value=>{
  const local=/^(?:copy|move) (_\d+)$/.exec(value);
  if(local)return caller.locals.get(local[1]);
  return /^const -?\d+_(i32|i64)$/.exec(value)?.[1];
 });
 const resultType=caller.locals.get(calls[0][1]);
 if(arguments_.length!==probe.parameters.length||arguments_.some((type,i)=>type!==probe.parameters[i])||resultType!==probe.result||caller.result!==resultType)throw Error('Call type mismatch');
 const projection=f=>({parameters:f.parameters,result:f.result});
 return {probe:projection(probe),caller:projection(caller),calls:[{caller:'caller',callee:'probe',argumentTypes:arguments_,resultType}]};
}
function fixture(id){
 const type=id==='i64'?'i64':'i32',bad=id==='type-error';
 return 'pub fn probe(a: '+type+', b: '+type+') -> '+type+' { a + b }\npub fn caller(a: '+type+') -> '+type+' { probe(a, '+(bad?'true':'3')+') }\n';
}
export async function observeRegisteredRustMir(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!ids.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {fixtureId,revisionSha256,expectedToolchainSha256,binary,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerCompiledRuntime({language:'rust',binary,signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const source=fixture(fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-rust-mir-'));
 const args=['--crate-type','lib','--edition','2021','--crate-name','testlab_mir','-C','opt-level=0','--emit=mir','--error-format=json','-o','fixture.mir','fixture.rs'];
 const scope={revisionSha256,sourceSha256:digest(source),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify(args))};
 try{
  await writeFile(join(cwd,'fixture.rs'),source,{mode:0o600,flag:'wx'});
  const r=await runBoundedProcess({binary:tool.components[0].path,args,cwd,timeoutMs:30000,outputLimit:32000,signal});
  if((await registerCompiledRuntime({language:'rust',binary,signal})).toolchainSha256!==expectedToolchainSha256||digest(await readFile(join(cwd,'fixture.rs')))!==scope.sourceSha256)return blocked('ENROLLED_INPUT_CHANGED');
  if(!good(r)){
   if(fixtureId==='type-error'&&r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated){
    const diagnostics=r.output.trim().split(/\r?\n/).map(line=>JSON.parse(line));
    const expected=diagnostics.find(d=>d.level==='error'&&d.code?.code==='E0308'&&d.spans?.some(s=>s.is_primary&&s.file_name==='fixture.rs'));
    if(expected)return {status:'COMPILER_TYPE_REJECTED',scope,diagnosticCode:'E0308',...flags};
   }
   return blocked('COMPILER_UNCONFIRMED');
  }
  if(fixtureId==='type-error')return blocked('NEGATIVE_ACCEPTED');
  const file=join(cwd,'fixture.mir'),before=await lstat(file);
  if(!before.isFile()||before.nlink!==1||before.size<1||before.size>65536)return blocked('ARTIFACT_BUDGET');
  const bytes=await readFile(file),after=await lstat(file);
  if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))return blocked('ARTIFACT_CHANGED');
  const observation=parseRegisteredRustMir(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  const expected=fixtureId;
  if(observation.probe.parameters.some(type=>type!==expected)||observation.probe.result!==expected||observation.caller.parameters[0]!==expected||observation.caller.result!==expected)return blocked('TYPE_ORACLE_MISMATCH');
  return {status:'TYPES_OBSERVED',scope,artifactSha256:digest(bytes),observation,...flags,limitations:['Fixed enrolled two-function MIR artifact; compiler format can change','No submitted source, arbitrary generic/type resolution, proof or execution']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED');}
 finally{await rm(cwd,{recursive:true,force:true});}
}
