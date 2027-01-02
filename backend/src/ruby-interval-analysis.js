import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerDynamicNativeStaticToolchain} from './dynamic-native-static.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags}),good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
const worker=`def visit(n,d=0)
  return unless n.is_a?(RubyVM::AbstractSyntaxTree::Node)
  puts ([d,n.type.to_s,n.first_lineno,n.first_column,n.last_lineno,n.last_column]+n.children.map{|x|x.is_a?(RubyVM::AbstractSyntaxTree::Node) ? "<node>" : x.inspect}).join("\t")
  n.children.each{|x|visit(x,d+1)}
end
visit(RubyVM::AbstractSyntaxTree.parse_file("fixture.rb"))`;
export async function registerRubyIntervalToolchain({signal,binary}={}){
 const native=await registerDynamicNativeStaticToolchain({language:'ruby',signal,binaryPath:binary});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:'RUBY_NATIVE_AST_PRIMITIVE_INTEGER_MODEL',workerSha256:hash(worker)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function normalize(source,path){
 if(!/^[\x0a\x20-\x7e]{1,4096}$/.test(source))throw Error('Unsupported source');
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length!==3||rows[2]!=='end')throw Error('Unsupported source');
 const h=/^def ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63})\)$/.exec(rows[0]),m=/^  ([a-z][a-z0-9_]{0,63}) ([+*-]) ([1-9][0-9]{0,5})$/.exec(rows[1]);
 if(!h||!m||h[1]===h[2]||h[2]!==m[1]||h.slice(1).some(x=>['def','end','return','if','else','elsif','unless','for','while','class','module','begin','rescue','ensure','yield','super','self','nil','true','false','and','or','not','in','do','then','case','when','until','break','next','redo','retry','alias','undef'].includes(x)))throw Error('Unsupported source');
 const start=rows[0].length+3;
 return {fn:h[1],param:h[2],op:m[2],value:Number(m[3]),expressionWidth:rows[1].length,normalized:'function f(v0) {\nreturn v0 '+m[2]+' '+m[3]+';\n}',parameterMap:{[h[2]]:'v0'},symbolMap:{[h[2]]:'v0'},ranges:[{generatedLine:1,sourceStatementRange:{path,startByte:start,endByte:start+rows[1].trimStart().length}}]};
}
function nativeProjection(output,n){
 const paramStart=n.fn.length+5, paramEnd=paramStart+n.param.length,literalStart=n.param.length+5;
 const expected=[
 [0,'SCOPE',1,0,3,3,'[]','nil','<node>'],
 [1,'DEFN',1,0,3,3,':'+n.fn,'<node>'],
 [2,'SCOPE',1,0,3,3,'[:'+n.param+']','<node>','<node>'],
 [3,'ARGS',1,paramStart,1,paramEnd,1,'nil','nil','nil',0,'nil','nil','nil','nil','nil'],
 [3,'OPCALL',2,2,2,n.expressionWidth,'<node>',':'+n.op,'<node>'],
 [4,'LVAR',2,2,2,2+n.param.length,':'+n.param],
 [4,'LIST',2,literalStart,2,n.expressionWidth,'<node>','nil'],
 [5,'LIT',2,literalStart,2,n.expressionWidth,n.value]
 ].map(row=>row.join('\t')).join('\n');
 if(output.trim()!==expected)throw Error('Native AST structure or coordinates mismatch');
}
export function analyzeRubyIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyRubyIntegerInterval(input={},solver,{claimedInterval,binary}={}){return observe(input,solver,claimedInterval,{binary});}
async function observe(input,solver,claimedInterval,{binary}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.rb$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_RUBY_INTEGER_GRAMMAR');}
 try{tool=await registerRubyIntervalToolchain({signal,binary});}catch{return block('RUBY_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('RUBY_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-ruby-interval-'));const file=join(cwd,'fixture.rb');await writeFile(file,source,{mode:0o600,flag:'wx'});
  const env=tool.native.environment.map(x=>x.replaceAll('<private-fixture>',cwd)),r=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,tool.native.binary.path,'--disable-gems','-e',worker],cwd,signal,timeoutMs:15000,outputLimit:65536});
  if(!good(r))return block('RUBY_NATIVE_AST_UNCONFIRMED');
  nativeProjection(r.output,n);
  if(signal?.aborted||hash(await readFile(file))!==input.sourceSha256||(await registerRubyIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('RUBY_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'RUBY');if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:{v0:input.inputs[n.param]}};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerRubyIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('RUBY_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'RUBY_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_RUBY_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block('RUBY_NATIVE_AST_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
