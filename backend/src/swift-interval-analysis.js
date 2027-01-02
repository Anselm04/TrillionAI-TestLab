import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {registerSwiftClosedToolchain,observeClosedSwiftAst} from './swift-closed-ast.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
export async function registerSwiftIntervalToolchain({signal,swiftPath}={}){
 const native=await registerSwiftClosedToolchain({signal,swiftPath});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),semanticAdapterSha256:hash(await readFile(new URL('./swift-closed-ast.js',import.meta.url))),configuration:'SWIFT_NATIVE_INT_SINGLE_FUNCTION_STRAIGHT_LINE'};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// Reuse the actual restricted native Swift AST observation. This normalizer
// admits a single immutable Int function, at most one local and return;
// every value or operator must match native source-coordinate attribution.
function normalize(source,path,observation){
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length<3||rows.length>4||rows.at(-1)!=='}')throw Error('OUTSIDE_CLOSED_SWIFT_INTEGER_GRAMMAR');
 const starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 const f=observation.declarations.filter(d=>d.kind==='FUNCTION');
 if(f.length!==1||observation.references.some(r=>r.kind!=='VALUE'))throw Error('OUTSIDE_CLOSED_SWIFT_INTEGER_GRAMMAR');
 const params=observation.declarations.filter(d=>d.kind==='PARAMETER'),locals=observation.declarations.filter(d=>d.kind==='LOCAL');
 if(!params.length||params.length>4||locals.length!==rows.length-3||params.some(d=>d.nativeType!=='Int')||locals.some(d=>d.nativeType!=='Int'))throw Error('OUTSIDE_CLOSED_SWIFT_INTEGER_GRAMMAR');
 const symbols=new Map(),parameterMap=Object.create(null),symbolMap=Object.create(null),refs=new Map(observation.references.map(r=>[r.range.startByte,r])),ops=new Map(observation.operators.map(r=>[r.range.startByte,r])),lines=[],ranges=[];
 const bind=d=>{if(symbols.has(d.name))throw Error('DUPLICATE_SWIFT_INTEGER_BINDING');const v='v'+symbols.size;symbols.set(d.name,{v,d});symbolMap[d.name]=v;return v;};
 for(const d of params)parameterMap[d.name]=bind(d);
 const atom=(value,at)=>{
  if(/^(?:0|[1-9][0-9]{0,5})$/.test(value))return value;
  const d=symbols.get(value),r=refs.get(at);if(!d||!r||r.name!==value||r.targetId!==d.d.id||r.nativeType!=='Int'||r.range.endByte!==at+value.length)throw Error('SWIFT_INTEGER_REFERENCE_UNCONFIRMED');
  refs.delete(at);return d.v;
 };
 const expr=(raw,at)=>{
  const m=/^([a-z][a-z0-9]*|[0-9]{1,6}) ([+-]) ([a-z][a-z0-9]*|[0-9]{1,6})$/d.exec(raw);
  if(!m)return atom(raw,at);
  const op=ops.get(at+m.indices[2][0]);if(!op||op.name!==m[2]||op.nativeType!=='(Int, Int) -> Int')throw Error('SWIFT_INTEGER_OPERATOR_UNCONFIRMED');
  ops.delete(at+m.indices[2][0]);return atom(m[1],at+m.indices[1][0])+' '+m[2]+' '+atom(m[3],at+m.indices[3][0]);
 };
 const emit=(s,row)=>{const generatedLine=lines.length;lines.push(s);if(row!==undefined)ranges.push({generatedLine,sourceStatementRange:{path,startByte:starts[row]+4,endByte:starts[row]+rows[row].length}});};
 emit('function f('+Object.values(parameterMap).join(', ')+') {');
 if(locals.length){
  const m=/^    let ([a-z][a-z0-9]*) = (.+)$/d.exec(rows[1]),d=locals[0];
  if(!m||m[1]!==d.name||starts[1]+m.indices[1][0]!==d.range.startByte)throw Error('SWIFT_INTEGER_LOCAL_UNCONFIRMED');
  const rhs=expr(m[2],starts[1]+m.indices[2][0]);emit('let '+bind(d)+' = '+rhs+';',1);
 }
 const row=rows.length-2,m=/^    return (.+)$/d.exec(rows[row]);if(!m)throw Error('OUTSIDE_CLOSED_SWIFT_INTEGER_GRAMMAR');
 emit('return '+expr(m[1],starts[row]+m.indices[1][0])+';',row);emit('}');
 if(refs.size||ops.size)throw Error('SWIFT_INTEGER_NATIVE_SCOPE_UNCONFIRMED');
 return {normalized:lines.join('\n'),parameterMap,symbolMap,ranges};
}
export function analyzeSwiftIntegerIntervals(input={},options={}){return observe(input,undefined,false,undefined,options);}
export function verifySwiftIntegerInterval(input={},solver,{claimedInterval,swiftPath}={}){return observe(input,solver,true,claimedInterval,{swiftPath});}
async function observe(input,solver,verify,claimedInterval,{swiftPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>200||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.swift$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerSwiftIntervalToolchain({signal,swiftPath});}catch{return block('SWIFT_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('SWIFT_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  const r=await observeClosedSwiftAst({source,path:'fixture.swift',sourceSha256:input.sourceSha256,revisionSha256,expectedToolchainSha256:tool.native.toolchainSha256,signal},{swiftPath});
  if(r.status!=='TYPED_BINDINGS_OBSERVED'||r.scope.sourceSha256!==input.sourceSha256||r.scope.revisionSha256!==revisionSha256)return block('SWIFT_NATIVE_SEMANTICS_UNCONFIRMED');
  const n=normalize(source,path,r.observation),observed=analyzeNormalizedIntegerEvidence(n,input,'SWIFT');
  if(signal?.aborted||(await registerSwiftIntervalToolchain({signal,swiftPath})).toolchainSha256!==expectedToolchainSha256)return block('SWIFT_INTERVAL_TOOLCHAIN_CHANGED');
  if(!verify||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerSwiftIntervalToolchain({signal,swiftPath})).toolchainSha256!==expectedToolchainSha256)return block('SWIFT_INTERVAL_TOOLCHAIN_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'SWIFT_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_SWIFT_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch(e){return block(/^(?:OUTSIDE_CLOSED_SWIFT_INTEGER_GRAMMAR|SWIFT_INTEGER_[A-Z_]+|DUPLICATE_SWIFT_INTEGER_BINDING)$/.test(e.message)?e.message:'SWIFT_INTERVAL_OBSERVATION_UNCONFIRMED');}
}
