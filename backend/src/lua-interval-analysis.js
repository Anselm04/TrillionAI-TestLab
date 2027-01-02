import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerDynamicNativeStaticToolchain} from './dynamic-native-static.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags}),good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
export async function registerLuaIntervalToolchain({signal,binary}={}){
 const native=await registerDynamicNativeStaticToolchain({language:'lua',signal,binaryPath:binary});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:'LUA54_CLOSED_SINGLE_INTEGER_OPCODE_MODEL'};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function normalize(source,path){
 if(!/^[\x0a\x20-\x7e]{1,4096}$/.test(source))throw Error('Unsupported source');
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length!==4||rows[2]!=='end')throw Error('Unsupported source');
 const h=/^local function ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63})\)$/.exec(rows[0]),m=/^    return ([a-z][a-z0-9_]{0,63}) ([+*-]) ([1-9][0-9]?)$/.exec(rows[1]);
 if(!h||!m||h[1]===h[2]||h[2]!==m[1]||rows[3]!=='return '+h[1]||h.slice(1).some(x=>['end','return','local','function','if','for','while','repeat','until','do','and','or','not','nil','true','false','break','goto','in','then','else','elseif'].includes(x)))throw Error('Unsupported source');
 const start=rows[0].length+1+4;
 return {fn:h[1],param:h[2],op:m[2],value:Number(m[3]),normalized:'function f(v0) {\nreturn v0 '+m[2]+' '+m[3]+';\n}',parameterMap:{[h[2]]:'v0'},symbolMap:{[h[2]]:'v0'},ranges:[{generatedLine:1,sourceStatementRange:{path,startByte:start,endByte:start+rows[1].trimStart().length}}]};
}
function bytecodeHeader(b){
 if(!Buffer.isBuffer(b)||b.length<32||b.length>65536||b.subarray(0,15).toString('hex')!=='1b4c7561540019930d0a1a0a040808'||b.readBigInt64LE(15)!==0x5678n||b.readDoubleLE(23)!==370.5)throw Error('Lua bytecode integer/number representation unconfirmed');
}
function nativeProjection(output,n){
 const rows=output.trim().split('\n').map(s=>s.trim());
 const main=/^main <fixture\.lua:0,0> \(4 instructions at 0x[0-9a-f]+\)$/;
 const fn=/^function <fixture\.lua:1,3> \(4 instructions at 0x[0-9a-f]+\)$/;
 if(!main.test(rows[0])||rows[1]!=='0+ params, 2 slots, 1 upvalue, 1 local, 0 constants, 1 function'||rows.filter(x=>x.startsWith('function <')).length!==1)throw Error('Chunk inventory');
 const at=rows.findIndex(x=>fn.test(x));if(at<0)throw Error('Fixed function inventory');
 const ins=row=>{const m=/^(\d+)\s+\[(\d+)\]\s+([A-Z0-9]+)(?:\s+(.*?))?(?:\s*;\s*(.*))?$/.exec(row);if(!m)throw Error('Instruction format');return {index:Number(m[1]),line:Number(m[2]),op:m[3],args:(m[4]??'').trim().split(/\s+/).filter(Boolean).map(Number),comment:m[5]??''};};
 const top=rows.slice(2,6).map(ins);
 if(top[0].op!=='VARARGPREP'||top[1].op!=='CLOSURE'||top[2].op!=='RETURN'||top[3].op!=='RETURN'||JSON.stringify(top[1].args)!=='[0,0]'||!rows.slice(6,at).some(l=>new RegExp('^0\\s+'+n.fn+'\\s+3\\s+5$').test(l)))throw Error('Unexpected top-level code');
 const header=rows[at+1],count=n.op==='*'?1:0;
 if(header!=='1 param, 2 slots, 0 upvalues, 1 local, '+count+' constant'+(count===1?'':'s')+', 0 functions')throw Error('Function scope');
 const [op,meta,ret,end]=rows.slice(at+2,at+6).map(ins);
 const args=n.op==='*'?[1,0,0]:[1,0,n.op==='-'?-n.value:n.value],metaArgs=n.op==='*'?[0,0,8,0]:[0,n.value,n.op==='-'?7:6,0],metaName=n.op==='+'?'__add':n.op==='-'?'__sub':'__mul';
 if(op.index!==1||op.line!==2||op.op!==(n.op==='*'?'MULK':'ADDI')||JSON.stringify(op.args)!==JSON.stringify(args)||meta.index!==2||meta.line!==2||meta.op!==(n.op==='*'?'MMBINK':'MMBINI')||JSON.stringify(meta.args)!==JSON.stringify(metaArgs)||meta.comment!==(metaName+(n.op==='*'?' '+n.value:''))||ret.index!==3||ret.line!==2||ret.op!=='RETURN1'||JSON.stringify(ret.args)!=='[1]'||end.index!==4||end.op!=='RETURN0'||end.line!==3)throw Error('Native numerical opcode mismatch');
 const tail=rows.slice(at+6);
 if(!new RegExp('^constants \\('+count+'\\) for 0x[0-9a-f]+:$').test(tail[0])||n.op==='*'&&!new RegExp('^0\\s+I\\s+'+n.value+'$').test(tail[1])||!new RegExp('^0\\s+'+n.param+'\\s+1\\s+5$').test(tail[count+2])||!/^upvalues \(0\) for 0x[0-9a-f]+:$/.test(tail[count+3])||tail.length!==count+4)throw Error('Native operand inventory');
}
export function analyzeLuaIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyLuaIntegerInterval(input={},solver,{claimedInterval,binary}={}){return observe(input,solver,claimedInterval,{binary});}
async function observe(input,solver,claimedInterval,{binary}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.lua$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||signalAborted(input))return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_LUA_INTEGER_GRAMMAR');}
 try{tool=await registerLuaIntervalToolchain({signal,binary});}catch{return block('LUA_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('LUA_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-lua-interval-'));const file=join(cwd,'fixture.lua');await writeFile(file,source,{mode:0o600,flag:'wx'});
  const env=tool.native.environment.map(x=>x.replaceAll('<private-fixture>',cwd));
  const r=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,tool.native.binary.path,'-l','-l','-o','fixture.luac','fixture.lua'],cwd,signal,timeoutMs:15000,outputLimit:32768});
  if(!good(r))return block('LUA_NATIVE_BYTECODE_UNCONFIRMED');
  const artifact=join(cwd,'fixture.luac'),st=await lstat(artifact);if(!st.isFile()||st.size<32||st.size>65536)return block('LUA_NATIVE_BYTECODE_BUDGET');
  bytecodeHeader(await readFile(artifact));nativeProjection(r.output,n);
  if(signal?.aborted||hash(await readFile(file))!==input.sourceSha256||(await registerLuaIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('LUA_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'LUA');if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:{v0:input.inputs[n.param]}};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerLuaIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('LUA_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'LUA_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_LUA_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block('LUA_NATIVE_BYTECODE_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
const signalAborted=input=>input.signal?.aborted;
