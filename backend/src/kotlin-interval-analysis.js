import {createHash} from 'node:crypto';
import {lstat,mkdtemp,readFile,readdir,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerKotlinClosedToolchain} from './kotlin-closed-ir.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const phase='JvmValidateIrBeforeLowering',good=x=>x.status==='COMMAND_SUCCEEDED'&&x.exitCode===0&&x.terminationConfirmed&&!x.outputTruncated;
const fail=()=>{throw Error('OUTSIDE_CLOSED_KOTLIN_LONG_GRAMMAR');};
export async function registerKotlinIntervalToolchain({signal,kotlinPath,javaPath}={}){
 const native=await registerKotlinClosedToolchain({signal,kotlinPath,javaPath}),body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:'KOTLIN_NATIVE_LONG_IMMUTABLE_STRAIGHT_LINE_IR',phase};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// Exact narrow grammar; native pre-lowering IR must reproduce each
// declaration, operand, literal and operator in source statement order.
// This does not admit user-controlled imports, classes, compiler plugins,
// macro/inline functions, calls, loops, mutable variables or other types.
function normalize(source,path){
 if(!/^[\x09\x0a\x20-\x7e]{1,4096}$/.test(source))fail();
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length<4||rows.length>8||rows[0]!=='package fixture'||rows.at(-1)!=='}')fail();
 const header=/^fun ([a-z][a-z0-9_]{0,63})\(([a-z][a-z0-9_]{0,63}: Long(?:, [a-z][a-z0-9_]{0,63}: Long){0,3})\): Long \{$/.exec(rows[1]);
 if(!header)fail();const fn=header[1],params=header[2].split(', ').map(x=>x.split(':')[0]),symbolMap=Object.create(null),parameterMap=Object.create(null),symbols=new Map(),lines=[],ranges=[],ir=[];
 if(new Set(params).size!==params.length)fail();
 const starts=[0];for(let i=0;i<rows.length-1;i++)starts.push(starts[i]+rows[i].length+1);
 const bind=(name,local)=>{if(symbols.has(name)||['fun','return','val','var','if','else','while','for','when','package','import','class'].includes(name))fail();const v='v'+symbols.size;symbols.set(name,{v,local});symbolMap[name]=v;return v;};
 for(const p of params)parameterMap[p]=bind(p,false);
 const showRef=(name,indent,label)=>{
  const d=symbols.get(name);if(!d)fail();return indent+label+"GET_VAR '"+(d.local?'val ':'')+name+": kotlin.Long"+(d.local?' [val]':'')+" declared in fixture."+fn+"' type=kotlin.Long origin=null";
 };
 const atom=(token,indent,label='')=>{
  if(/^-?(?:0|[1-9][0-9]{0,5})L$/.test(token)){const value=Number(token.slice(0,-1));if(Object.is(value,-0))fail();return {generated:String(value),rows:[indent+label+'CONST Long type=kotlin.Long value='+value]};}
  if(!/^[a-z][a-z0-9_]{0,63}$/.test(token)||!symbols.has(token))fail();
  return {generated:symbols.get(token).v,rows:[showRef(token,indent,label)]};
 };
 const operand='(?:[a-z][a-z0-9_]{0,63}|-?(?:0|[1-9][0-9]{0,5})L)';
 const expression=(raw,indent)=>{
  const m=new RegExp('^('+operand+') ([+*-]) ('+operand+')$').exec(raw);
  if(!m)return atom(raw,indent);
  if(!symbols.has(m[1])&&!symbols.has(m[3]))fail();
  const [name,origin]=m[2]==='+'?['plus','PLUS']:m[2]==='-'?['minus','MINUS']:['times','MUL'];
  const a=atom(m[1],indent+'  ','ARG <this>: '),b=atom(m[3],indent+'  ','ARG other: ');
  return {generated:a.generated+' '+m[2]+' '+b.generated,rows:[indent+"CALL 'public final fun "+name+" (other: kotlin.Long): kotlin.Long [operator] declared in kotlin.Long' type=kotlin.Long origin="+origin,...a.rows,...b.rows]};
 };
 const indent='          ',emit=(s,row)=>{const generatedLine=lines.length;lines.push(s);if(row!==undefined)ranges.push({generatedLine,sourceStatementRange:{path,startByte:starts[row]+1,endByte:starts[row]+rows[row].length}});};
 ir.push('    FUN name:'+fn+' visibility:public modality:FINAL returnType:kotlin.Long',...params.map((p,i)=>'      VALUE_PARAMETER kind:Regular name:'+p+' index:'+i+' type:kotlin.Long'),'      BLOCK_BODY');
 emit('function f('+params.map(x=>parameterMap[x]).join(', ')+') {');
 for(let row=2;row<rows.length-2;row++){
  const m=/^ val ([a-z][a-z0-9_]{0,63}): Long = (.+)$/.exec(rows[row]);if(!m)fail();
  const expr=expression(m[2],indent);ir.push('        VAR name:'+m[1]+' type:kotlin.Long [val]',...expr.rows);emit('let '+bind(m[1],true)+' = '+expr.generated+';',row);
 }
 const row=rows.length-2,m=/^ return (.+)$/.exec(rows[row]);if(!m)fail();const expr=expression(m[1],indent);
 ir.push("        RETURN type=kotlin.Nothing from='public final fun "+fn+" ("+params.map(p=>p+': kotlin.Long').join(', ')+"): kotlin.Long declared in fixture'",...expr.rows);
 emit('return '+expr.generated+';',row);emit('}');
 return {normalized:lines.join('\n'),parameterMap,symbolMap,ranges,ir};
}
export function analyzeKotlinIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyKotlinIntegerInterval(input={},solver,{claimedInterval,kotlinPath,javaPath}={}){return observe(input,solver,claimedInterval,{kotlinPath,javaPath});}
async function observe(input,solver,claimedInterval,{kotlinPath,javaPath}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.kt$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_KOTLIN_LONG_GRAMMAR');}
 try{tool=await registerKotlinIntervalToolchain({signal,kotlinPath,javaPath});}catch{return block('KOTLIN_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('KOTLIN_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-kotlin-interval-'));const staged=join(cwd,'fixture.kt');await writeFile(staged,source,{mode:0o600,flag:'wx'});
  const k=tool.native,r=await runBoundedProcess({binary:k.java.path,args:['-Xmx256m','-XX:ActiveProcessorCount=2','-cp',k.compiler.path,'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-kotlin-home',k.kotlinRoot,'-no-stdlib','-no-reflect','-classpath',k.stdlib.path,'-Xphases-to-dump-before='+phase,'-Xdump-directory=dumps','-d','output.jar','fixture.kt'],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(r))return block('KOTLIN_NATIVE_COMPILATION_UNCONFIRMED');
  const dir=join(cwd,'dumps','main'),files=await readdir(dir);
  if(files.length!==1||!files[0].endsWith('BEFORE.'+phase+'.ir'))return block('KOTLIN_IR_INVENTORY_UNCONFIRMED');
  const dump=join(dir,files[0]),st=await lstat(dump);if(!st.isFile()||st.size>32768||st.size<1)return block('KOTLIN_IR_BUDGET');
  const raw=(await readFile(dump,'utf8')).trimEnd().split('\n'),expected=['// --- IR for <main> before '+phase,'MODULE_FRAGMENT name:<main>','  FILE fqName:fixture fileName:'+staged,...n.ir];
  if(JSON.stringify(raw)!==JSON.stringify(expected))return block('KOTLIN_NATIVE_IR_UNCONFIRMED');
  if(hash(await readFile(staged))!==input.sourceSha256||signal?.aborted||(await registerKotlinIntervalToolchain({signal,kotlinPath,javaPath})).toolchainSha256!==expectedToolchainSha256)return block('KOTLIN_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'KOTLIN');if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerKotlinIntervalToolchain({signal,kotlinPath,javaPath})).toolchainSha256!==expectedToolchainSha256)return block('KOTLIN_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'KOTLIN_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_KOTLIN_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block('KOTLIN_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
