import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {registerDartSemanticToolchain,observeClosedDartSemantics} from './dart-closed-semantics.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
export async function registerDartIntervalToolchain({signal,dartPath}={}){
 const native=await registerDartSemanticToolchain({signal,dartPath});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),semanticAdapterSha256:hash(await readFile(new URL('./dart-closed-semantics.js',import.meta.url))),configuration:'DART_ANALYZER_BOUND_CLOSED_INTEGER_GRAMMAR'};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
const reject=()=>{throw Error('OUTSIDE_CLOSED_DART_INTEGER_GRAMMAR');};
function tokenize(source){
 if(!/^[\x09\x0a\x0d\x20-\x7e]{1,8192}$/.test(source)||/\/\/\s*(?:ignore(?:_for_file)?\s*:|@dart\s*=)/i.test(source))reject();
 const out=[];let i=0;
 while(i<source.length){
  const s=source.slice(i);
  const ignored=/^(?:\s+|\/\/[^\n]*|\/\*(?:[^*]|\*(?!\/))*\*\/)/.exec(s);
  if(ignored){if(ignored[0].slice(2,-2).includes('/*'))reject();i+=ignored[0].length;continue;}
  const match=/^(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|<=|>=|==|!=|[{}();,+*\-<>=])/.exec(s);
  if(!match||out.length>=2048)reject();
  const text=match[0];out.push({text,start:i,end:i+text.length});i+=text.length;
 }
 return out;
}
// This deliberately small grammar is not a general Dart parser. Every
// variable and declaration must agree with exact native analyzer evidence.
function normalize(path,tokens,report){
 if(report.dependencies.length)reject();
 const key=r=>r.path+':'+r.startByte+':'+r.endByte;
 const decl=new Map(report.declarations.map(d=>[key(d.range),d])),refs=new Map(report.references.map(r=>[key(r.range),r]));
 if(decl.size!==report.declarations.length||refs.size!==report.references.length)reject();
 const names=new Map(),parameterMap=Object.create(null),symbolMap=Object.create(null),lines=[],ranges=[];
 let i=0,depth=0;
 const peek=()=>tokens[i]?.text;
 const take=(expected)=>{const t=tokens[i++];if(!t||expected!==undefined&&t.text!==expected)reject();return t;};
 const id=()=>{const t=take();if(!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(t.text))reject();return t;};
 const tokenKey=t=>path+':'+t.start+':'+t.end;
 const declaration=(t,kind)=>{
  const k=tokenKey(t),d=decl.get(k);
  if(!d||d.name!==t.text||d.kind!==kind||d.type!=='int')reject();decl.delete(k);return d;
 };
 const bind=(t,kind)=>{
  const d=declaration(t,kind);if(names.has(t.text)||names.size>=32)reject();
  const v='v'+names.size;names.set(t.text,{id:d.id,v});symbolMap[t.text]=v;return v;
 };
 const reference=t=>{
  const d=names.get(t.text),k=tokenKey(t),r=refs.get(k);
  if(!d||!r||r.declarationId!==d.id||r.kind!=='REFERENCE'||r.staticType!=='int')reject();refs.delete(k);return d.v;
 };
 const literal=()=>{const sign=peek()==='-'?(take('-'),'-'):'',t=take();if(!/^(?:0|[1-9][0-9]{0,15})$/.test(t.text)||!Number.isSafeInteger(Number(t.text)))reject();return sign+t.text;};
 const atom=()=>{
  if(++depth>32)reject();let v;
  if(peek()==='('){take('(');v='('+expression()+')';take(')');}
  else if(peek()==='-'||/^[0-9]+$/.test(peek()??''))v=literal();
  else v=reference(id());
  depth--;return v;
 };
 const product=()=>{let v=atom();while(peek()==='*'){take('*');v+=' * '+atom();}return v;};
 const expression=()=>{let v=product();while(['+','-'].includes(peek()))v+=' '+take().text+' '+product();return v;};
 const emit=(line,start,end)=>{const n=lines.length;lines.push(line);if(start!==undefined)ranges.push({generatedLine:n,sourceStatementRange:{path,startByte:start,endByte:end}});return n;};
 const condition=()=>{take('(');const a=reference(id()),op=take().text;if(!['<','<=','>','>=','==','!='].includes(op))reject();const b=literal();take(')');return a+' '+({ '==':'===','!=':'!==' }[op]??op)+' '+b;};
 const body=level=>{take('{');while(peek()!=='}'){if(i>=tokens.length)reject();statement(level);}return take('}');};
 const statement=level=>{
  if(level>16)reject();const start=tokens[i]?.start;
  if(['if','while'].includes(peek())){
   const kind=take().text,cond=condition(),line=emit(kind+' ('+cond+') {',start,tokens[i-1].end);
   let end=body(level+1).end;
   if(kind==='if'&&peek()==='else'){take('else');emit('} else {');end=body(level+1).end;}
   emit('}');ranges.find(r=>r.generatedLine===line).sourceStatementRange.endByte=end;return;
  }
  if(['int','var'].includes(peek())){
   if(level!==0)reject();take();const t=id();take('=');const rhs=expression(),v=bind(t,'LOCAL_VARIABLE');const end=take(';').end;emit('let '+v+' = '+rhs+';',start,end);return;
  }
  const name=reference(id());take('=');const rhs=expression(),end=take(';').end;emit(name+' = '+rhs+';',start,end);
 };
 take('int');const f=declaration(id(),'FUNCTION');take('(');const params=[];
 if(peek()!==')')while(true){take('int');const t=id(),v=bind(t,'PARAMETER');parameterMap[t.text]=v;params.push(v);if(peek()!==',')break;take(',');}
 take(')');if(!params.length||params.length>16||f.parameters.length!==params.length||f.parameters.some(t=>t!=='int'))reject();
 emit('function f('+params.join(', ')+') {');take('{');
 while(peek()!=='return'){if(i>=tokens.length)reject();statement(0);}
 const start=take('return').start,rhs=expression(),end=take(';').end;emit('return '+rhs+';',start,end);take('}');emit('}');
 if(i!==tokens.length||decl.size||refs.size)reject();
 return {normalized:lines.join('\n'),parameterMap,symbolMap,ranges};
}
export function analyzeDartIntegerIntervals(input={},options={}){return observe(input,undefined,undefined,undefined,options);}
export function verifyDartIntegerInterval(input={},solver,{claimedInterval,dartPath}={}){return observe(input,solver,'interval',claimedInterval,{dartPath});}
export function proveDartIntegerLoopProgress(input={},solver,options={}){return observe(input,solver,'progress',undefined,options);}
async function observe(input,solver,mode,claimedInterval,{dartPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>8192||
 typeof input.path!=='string'||input.path.length>200||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.dart$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let tokens,tool;
 try{tokens=tokenize(source);}catch{return block('OUTSIDE_CLOSED_DART_INTEGER_GRAMMAR');}
 try{tool=await registerDartIntervalToolchain({signal,dartPath});}catch{return block('DART_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('DART_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  const r=await observeClosedDartSemantics({files:[{path,source}],revisionSha256,expectedToolchainSha256:tool.native.toolchainSha256,signal},{dartPath});
  if(r.status!=='SEMANTICS_OBSERVED'||r.scope.manifest.length!==1||r.scope.manifest[0].sourceSha256!==input.sourceSha256||r.scope.revisionSha256!==revisionSha256)return block('DART_NATIVE_SEMANTICS_UNCONFIRMED');
  const n=normalize(path,tokens,r.observation),observed=analyzeNormalizedIntegerEvidence(n,input,'DART');
  if(!mode||observed.status!=='INTERVALS_OBSERVED'){if(signal?.aborted||(await registerDartIntervalToolchain({signal,dartPath})).toolchainSha256!==expectedToolchainSha256)return block('DART_INTERVAL_TOOLCHAIN_CHANGED');return observed;}
  let answer;
  if(mode==='progress')answer=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
  else{
   const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
   const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
   answer=formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'DART_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_DART_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
  }
  if(signal?.aborted||(await registerDartIntervalToolchain({signal,dartPath})).toolchainSha256!==expectedToolchainSha256)return block('DART_INTERVAL_TOOLCHAIN_CHANGED');
  return answer;
 }catch(e){return block(e.message==='OUTSIDE_CLOSED_DART_INTEGER_GRAMMAR'?e.message:'DART_INTERVAL_OBSERVATION_UNCONFIRMED');}
}
