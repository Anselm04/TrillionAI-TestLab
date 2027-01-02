import {createHash} from 'node:crypto';
import {analyzeClosedIntegerIntervals} from './closed-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
// Internal-only normalized AST boundary. Native callers verify the worker
// identity and source-bound response before invoking the shared interpreter.
export function analyzeNormalizedIntegerEvidence(n,input,prefix){
 const {source,path,sourceSha256,revisionSha256,expectedToolchainSha256}=input;
  const keys=Object.keys(n.parameterMap);if(keys.length!==Object.keys(input.inputs).length||keys.some(k=>!Object.hasOwn(input.inputs,k)))return block('INPUT_SCOPE_MISMATCH');
  const seen=new Set();for(const r of n.ranges){const v=r.sourceStatementRange;if(!Number.isSafeInteger(r.generatedLine)||r.generatedLine<0||r.generatedLine>=n.normalized.split('\n').length||seen.has(r.generatedLine)||v?.path!==path||!Number.isSafeInteger(v.startByte)||!Number.isSafeInteger(v.endByte)||v.startByte<0||v.endByte<=v.startByte||v.endByte>Buffer.byteLength(source))return block(prefix+'_INTERVAL_RANGE_INVALID');seen.add(r.generatedLine);}
  const transformed=Object.fromEntries(keys.map(k=>[n.parameterMap[k],input.inputs[k]]));
  const inverse=new Map(Object.entries(n.symbolMap).map(([original,generated])=>[generated,original]));
  if(inverse.size!==Object.keys(n.symbolMap).length||inverse.size>256||[...inverse].some(([generated,original])=>!/^v[0-9]{1,3}$/.test(generated)||!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(original))||keys.some(k=>n.symbolMap[k]!==n.parameterMap[k]))return block(prefix+'_INTERVAL_SYMBOL_MAP_INVALID');
  if(new Set(Object.values(n.parameterMap)).size!==keys.length||Object.values(n.parameterMap).some(v=>!/^v[0-9]{1,3}$/.test(v)))return block(prefix+'_INTERVAL_PARAMETER_MAP_INVALID');
  const generatedSourceSha256=hash(n.normalized);
  const result=analyzeClosedIntegerIntervals({source:n.normalized,sourceSha256:generatedSourceSha256,revisionSha256,path:'generated.js',inputs:transformed});
  const bytes=Buffer.from(n.normalized),rangeMap=new Map(n.ranges.map(r=>[r.generatedLine,r.sourceStatementRange])),mappedRange=range=>{
   if(!range)return null;const line=bytes.subarray(0,range.startByte).toString('utf8').split('\n').length-1;return rangeMap.get(line)??null;
  };
  if(result.status!=='INTERVALS_OBSERVED')return {status:result.status,reason:result.reason,sourceStatementRange:mappedRange(result.range),...flags};
  const trace=result.trace.map(({range,...entry})=>({...entry,...(entry.name?{name:inverse.get(entry.name)}:{}),sourceStatementRange:mappedRange(range)}));
  if(trace.some(t=>!t.sourceStatementRange||t.kind==='ASSIGN'&&!t.name))return block(prefix+'_INTERVAL_ORIGIN_UNCONFIRMED');
  return {status:result.status,scope:{path,sourceSha256,revisionSha256,toolchainSha256:expectedToolchainSha256,generatedSourceSha256,inputIntervals:structuredClone(input.inputs),sourceAttribution:'EXACT_'+prefix+'_STATEMENT_RANGE',inputDomain:'DECLARED_SAFE_INTEGER_VALUES'},returnInterval:result.returnInterval,trace,...flags};
}
