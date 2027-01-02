import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerRustOwnershipToolchain} from './rust-closed-ownership.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const fail=()=>{throw Error('OUTSIDE_CLOSED_RUST_INTEGER_GRAMMAR');};
const config={profile:'CLOSED_RUST_I64_MIR_TYPED_GRAMMAR',edition:'2021',emit:'mir',prefix:'#![no_std]\n',overflowChecks:true,externalCrates:false,macros:false,execution:false};
export async function registerRustIntervalToolchain({signal,rustcPath}={}){
 const native=await registerRustOwnershipToolchain({signal,rustcPath});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),registerSha256:hash(await readFile(new URL('./rust-closed-ownership.js',import.meta.url))),configurationSha256:hash(JSON.stringify(config))};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function tokenize(source){
 if(!/^[\x09\x0a\x20-\x7e]{1,8192}$/.test(source))fail();
 let i=0;const tokens=[];
 while(i<source.length){
  const rest=source.slice(i),ignored=/^(?:\s+|\/\/[^\n]*|\/\*(?:[^*]|\*(?!\/))*\*\/)/.exec(rest);
  if(ignored){if(ignored[0].slice(2,-2).includes('/*'))fail();i+=ignored[0].length;continue;}
  const m=/^(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|->|<=|>=|==|!=|[{}();,:+*\-<>=])/.exec(rest);
  if(!m||tokens.length>=2048)fail();tokens.push({text:m[0],start:i,end:i+m[0].length});i+=m[0].length;
 }
 return tokens;
}
// Restricted source grammar is admitted before rustc sees any user bytes.
// Native MIR confirms the actual signature and every named typed binding;
// the source ranges belong to this grammar, not purported MIR source maps.
function normalize(source,path){
 const tokens=tokenize(source),symbols=new Map(),parameterMap=Object.create(null),symbolMap=Object.create(null),lines=[],ranges=[];
 let i=0,depth=0;
 const peek=()=>tokens[i]?.text,take=expected=>{const t=tokens[i++];if(!t||expected!==undefined&&t.text!==expected)fail();return t;};
 const id=()=>{const t=take();if(!/^[a-z][a-z0-9_]{0,63}$/.test(t.text)||['fn','let','mut','pub','return','if','else','while','i64','true','false','use','mod','extern','crate','unsafe','std','core','as','match','loop'].includes(t.text))fail();return t;};
 const bind=(t,mutable)=>{if(symbols.has(t.text)||symbols.size>=32)fail();const v='v'+symbols.size;symbols.set(t.text,{v,mutable});symbolMap[t.text]=v;return v;};
 const ref=(t,assignment=false)=>{const d=symbols.get(t.text);if(!d||assignment&&!d.mutable)fail();return d.v;};
 const mutable=()=>peek()==='mut'?(take('mut'),true):false;
 const literal=()=>{const sign=peek()==='-'?(take('-'),'-'):'',t=take();if(!/^(?:0|[1-9][0-9]{0,15})$/.test(t.text)||!Number.isSafeInteger(Number(t.text)))fail();return sign+t.text;};
 const atom=()=>{if(++depth>32)fail();let v;if(peek()==='('){take('(');v='('+expression()+')';take(')');}else if(peek()==='-'||/^[0-9]+$/.test(peek()??''))v=literal();else v=ref(id());depth--;return v;};
 const product=()=>{let v=atom();while(peek()==='*'){take('*');v+=' * '+atom();}return v;};
 const expression=()=>{let v=product();while(['+','-'].includes(peek()))v+=' '+take().text+' '+product();return v;};
 const emit=(line,start,end)=>{const generatedLine=lines.length;lines.push(line);if(start!==undefined)ranges.push({generatedLine,sourceStatementRange:{path,startByte:start,endByte:end}});return generatedLine;};
 const condition=()=>{const a=ref(id()),op=take().text;if(!['<','<=','>','>=','==','!='].includes(op))fail();return a+' '+({'==':'===','!=':'!==' }[op]??op)+' '+literal();};
 const body=level=>{take('{');while(peek()!=='}'){if(i>=tokens.length)fail();statement(level);}return take('}');};
 const statement=level=>{
  if(level>16)fail();const start=tokens[i]?.start;
  if(['if','while'].includes(peek())){
   const kind=take().text,cond=condition(),n=emit(kind+' ('+cond+') {',start,tokens[i-1].end);let end=body(level+1).end;
   if(kind==='if'&&peek()==='else'){take('else');emit('} else {');end=body(level+1).end;}
   emit('}');ranges.find(r=>r.generatedLine===n).sourceStatementRange.endByte=end;return;
  }
  if(peek()==='let'){if(level!==0)fail();take('let');const isMutable=mutable(),t=id();take(':');take('i64');take('=');const rhs=expression(),v=bind(t,isMutable),end=take(';').end;emit('let '+v+' = '+rhs+';',start,end);return;}
  const v=ref(id(),true);take('=');const rhs=expression(),end=take(';').end;emit(v+' = '+rhs+';',start,end);
 };
 if(peek()==='pub')take('pub');take('fn');const functionName=id().text;take('(');const params=[];
 if(peek()!==')')while(true){const m=mutable(),t=id();take(':');take('i64');const v=bind(t,m);parameterMap[t.text]=v;params.push(v);if(peek()!==',')break;take(',');}
 take(')');take('->');take('i64');if(!params.length||params.length>16)fail();
 emit('function f('+params.join(', ')+') {');take('{');while(peek()!=='return'){if(i>=tokens.length)fail();statement(0);}
 const start=take('return').start,rhs=expression(),end=take(';').end;emit('return '+rhs+';',start,end);take('}');emit('}');
 if(i!==tokens.length)fail();
 return {functionName,normalized:lines.join('\n'),parameterMap,symbolMap,ranges};
}
function verifyMir(raw,n){
 const functions=[...raw.matchAll(/^fn ([a-z][a-z0-9_]*)\(([^\n]*)\) -> i64 \{$/gm)];
 if(functions.length!==1||[...raw.matchAll(/^fn /gm)].length!==1||functions[0][1]!==n.functionName)fail();
 const args=functions[0][2].split(', ').map(s=>/^(_[1-9][0-9]*): i64$/.exec(s)?.[1]);
 if(args.length!==Object.keys(n.parameterMap).length||args.some(a=>!a)||new Set(args).size!==args.length)fail();
 const locals=new Set(args);
 for(const m of raw.matchAll(/^\s*let (?:mut )?(_\d+): i64;$/gm)){if(locals.has(m[1]))fail();locals.add(m[1]);}
 if(!locals.has('_0'))fail();
 const debug=new Map();
 for(const m of raw.matchAll(/^\s*debug ([a-z][a-z0-9_]*) => (_\d+);$/gm)){if(debug.has(m[1])||!locals.has(m[2])||m[2]==='_0')fail();debug.set(m[1],m[2]);}
 if(debug.size!==Object.keys(n.symbolMap).length||new Set(debug.values()).size!==debug.size||Object.keys(n.symbolMap).some(k=>!debug.has(k))||Object.keys(n.parameterMap).some((k,i)=>debug.get(k)!==args[i]))fail();
 // Admit no unknown debug-variable shape from a changed compiler.
 if([...raw.matchAll(/^\s*debug /gm)].length!==debug.size)fail();
}
export function analyzeRustIntegerIntervals(input={},options={}){return observe(input,undefined,undefined,undefined,options);}
export function verifyRustIntegerInterval(input={},solver,{claimedInterval,rustcPath}={}){return observe(input,solver,'interval',claimedInterval,{rustcPath});}
export function proveRustIntegerLoopProgress(input={},solver,options={}){return observe(input,solver,'progress',undefined,options);}
async function observe(input,solver,mode,claimedInterval,{rustcPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>8192||
 typeof input.path!=='string'||input.path.length>200||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.rs$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_RUST_INTEGER_GRAMMAR');}
 try{tool=await registerRustIntervalToolchain({signal,rustcPath});}catch{return block('RUST_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('RUST_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-rust-interval-'));const submitted=join(cwd,'fixture.rs'),artifact=join(cwd,'fixture.mir'),staged=config.prefix+source;
  await writeFile(submitted,staged,{mode:0o600,flag:'wx'});
  const args=['--crate-type','lib','--crate-name','testlab_interval','--edition=2021','--target',tool.native.host,'--sysroot',tool.native.sysroot,'--emit=mir','-C','opt-level=0','-C','overflow-checks=yes','-Awarnings','--error-format=json','--remap-path-prefix='+cwd+'=/testlab/submitted','-o','fixture.mir','fixture.rs'];
  const r=await runBoundedProcess({binary:tool.native.components[0].path,args,cwd,signal,timeoutMs:30000,outputLimit:32000});
  if(r.status!=='COMMAND_SUCCEEDED'||r.exitCode!==0||!r.terminationConfirmed||r.outputTruncated)return block('RUST_NATIVE_TYPES_UNCONFIRMED');
  const before=await lstat(artifact);if(!before.isFile()||before.nlink!==1||before.size<1||before.size>131072)return block('RUST_MIR_ARTIFACT_UNCONFIRMED');
  const bytes=await readFile(artifact),after=await lstat(artifact);if(bytes.length!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))return block('RUST_MIR_ARTIFACT_CHANGED');
  verifyMir(new TextDecoder('utf-8',{fatal:true}).decode(bytes),n);
  if(signal?.aborted||hash(await readFile(submitted))!==hash(staged)||(await registerRustIntervalToolchain({signal,rustcPath})).toolchainSha256!==expectedToolchainSha256)return block('RUST_INTERVAL_TOOLCHAIN_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'RUST');
  if(!mode||observed.status!=='INTERVALS_OBSERVED')return observed;
  let answer;
  if(mode==='progress')answer=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
  else{
   const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
   const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
   answer=formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'RUST_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_RUST_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
  }
  if(signal?.aborted||(await registerRustIntervalToolchain({signal,rustcPath})).toolchainSha256!==expectedToolchainSha256)return block('RUST_INTERVAL_TOOLCHAIN_CHANGED');
  return answer;
 }catch{return block('RUST_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
