import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,delimiter} from 'node:path';
import {registerScalaCompilerToolchain} from './scala-compiler-toolchain.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags}),good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
const fail=()=>{throw Error('OUTSIDE_CLOSED_SCALA_LONG_GRAMMAR');};
export async function registerScalaIntervalToolchain({signal,javaPath,distribution}={}){
 const native=await registerScalaCompilerToolchain({signal,javaPath,distribution}),body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:'SCALA3_NATIVE_TYPED_LONG_IMMUTABLE_STRAIGHT_LINE',phase:'typer'};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// Scala typed output must contain exactly the one fixed-file package
// module and the declared Long function with typed immutable locals.
// The admitted grammar permits only primitive value operations; there is
// no user-defined implicit conversion, macro, import, class or call.
function normalize(source,path){
 if(!/^[\x09\x0a\x20-\x7e]{1,4096}$/.test(source))fail();
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length<4||rows.length>8||rows[0]!=='package fixture'||rows.at(-1)!=='}')fail();
 const header=/^def ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63}: Long(?:, [a-z][a-z0-9_]{0,63}: Long){0,3})\): Long = \{$/.exec(rows[1]);
 if(!header)fail();const fn=header[1],params=header[2].split(', ').map(x=>x.split(':')[0]),symbols=new Map(),symbolMap=Object.create(null),parameterMap=Object.create(null),lines=[],ranges=[],typed=[];
 if(new Set(params).size!==params.length)fail();
 const starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 const bind=name=>{if(symbols.has(name)||['def','return','val','var','if','else','while','for','match','package','import','class','object','given','using'].includes(name))fail();const v='v'+symbols.size;symbols.set(name,v);symbolMap[name]=v;return v;};
 for(const p of params)parameterMap[p]=bind(p);
 const atom=token=>{
  if(/^-?(?:0|[1-9][0-9]{0,5})L$/.test(token)){const value=Number(token.slice(0,-1));if(Object.is(value,-0))fail();return {generated:String(value),typed:String(value)+'L'};}
  if(!/^[a-z][a-z0-9_]{0,63}$/.test(token)||!symbols.has(token))fail();
  return {generated:symbols.get(token),typed:token};
 };
 const operand='(?:[a-z][a-z0-9_]{0,63}|-?(?:0|[1-9][0-9]{0,5})L)';
 const expression=raw=>{
  const m=new RegExp('^('+operand+') ([+*-]) ('+operand+')$').exec(raw);
  if(!m)return atom(raw);if(!symbols.has(m[1])&&!symbols.has(m[3]))fail();
  const a=atom(m[1]),b=atom(m[3]);return {generated:a.generated+' '+m[2]+' '+b.generated,typed:a.typed+'.'+m[2]+'('+b.typed+')'};
 };
 const emit=(s,row)=>{const generatedLine=lines.length;lines.push(s);if(row!==undefined)ranges.push({generatedLine,sourceStatementRange:{path,startByte:starts[row]+1,endByte:starts[row]+rows[row].length}});};
 typed.push('package fixture {','  final lazy module val Fixture$package: fixture.Fixture$package =','    new fixture.Fixture$package()','  final module class Fixture$package() extends Object() {','    this: fixture.Fixture$package.type =>','    def '+fn+'('+params.map(p=>p+': Long').join(', ')+'): Long =','      {');
 emit('function f('+params.map(p=>parameterMap[p]).join(', ')+') {');
 for(let row=2;row<rows.length-2;row++){
  const m=/^ val ([a-z][a-z0-9_]{0,63}): Long = (.+)$/.exec(rows[row]);if(!m)fail();
  const e=expression(m[2]);typed.push('        val '+m[1]+': Long = '+e.typed);emit('let '+bind(m[1])+' = '+e.generated+';',row);
 }
 const row=rows.length-2;if(!rows[row].startsWith(' '))fail();const e=expression(rows[row].slice(1));typed.push('        '+e.typed,'      }','  }','}');
 emit('return '+e.generated+';',row);emit('}');
 return {normalized:lines.join('\n'),parameterMap,symbolMap,ranges,typed};
}
export function analyzeScalaIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyScalaIntegerInterval(input={},solver,{claimedInterval,javaPath,distribution}={}){return observe(input,solver,claimedInterval,{javaPath,distribution});}
async function observe(input,solver,claimedInterval,{javaPath,distribution}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.scala$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_SCALA_LONG_GRAMMAR');}
 try{tool=await registerScalaIntervalToolchain({signal,javaPath,distribution});}catch{return block('SCALA_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('SCALA_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-scala-interval-'));const staged=join(cwd,'Fixture.scala');await writeFile(staged,source,{mode:0o600,flag:'wx'});
  const k=tool.native,r=await runBoundedProcess({binary:k.java.path,args:['-Xmx256m','-XX:ActiveProcessorCount=2',...k.compiler,'-color:never','-classpath',k.runtimes.join(delimiter),'-Xprint:typer','-Ystop-after:typer','Fixture.scala'],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(r))return block('SCALA_NATIVE_TYPER_UNCONFIRMED');
  const output=r.output.trimEnd().split('\n'),header=output.shift();
  if(!/^\[\[syntax trees at end of\s+typer\]\] \/\/ Fixture\.scala$/.test(header??'')||JSON.stringify(output)!==JSON.stringify(n.typed))return block('SCALA_NATIVE_TYPED_TREE_UNCONFIRMED');
  if(hash(await readFile(staged))!==input.sourceSha256||signal?.aborted||(await registerScalaIntervalToolchain({signal,javaPath,distribution})).toolchainSha256!==expectedToolchainSha256)return block('SCALA_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'SCALA');if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerScalaIntervalToolchain({signal,javaPath,distribution})).toolchainSha256!==expectedToolchainSha256)return block('SCALA_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'SCALA_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_SCALA_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block('SCALA_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
