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
const worker='if (PHP_INT_SIZE !== 8 || !opcache_compile_file("fixture.php")) exit(1); echo "COMPILE_OK\\n";';
export async function registerPhpIntervalToolchain({signal,binary}={}){
 const native=await registerDynamicNativeStaticToolchain({language:'php',signal,binaryPath:binary});
 const body={native,normalizerSha256:hash(await readFile(new URL(import.meta.url))),configuration:'PHP_NATIVE_INT8_STRICT_OPCACHE_COMPILE_ONLY',workerSha256:hash(worker)};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function normalize(source,path){
 if(!/^[\x0a\x20-\x7e]{1,4096}$/.test(source))throw Error('Unsupported source');
 const rows=source.split('\n');if(rows.at(-1)==='')rows.pop();
 if(rows.length!==5||rows[0]!=='<?php'||rows[1]!=='declare(strict_types=1);'||rows[4]!=='}')throw Error('Unsupported source');
 const h=/^function ([a-z][a-z0-9_]{0,63})\(int \$([a-z][a-z0-9_]{0,63})\): int \{$/.exec(rows[2]),m=/^    return \$([a-z][a-z0-9_]{0,63}) ([+*-]) ([1-9][0-9]{0,5});$/.exec(rows[3]);
 if(!h||!m||h[2]!==m[1]||h.slice(1).some(x=>['function','return','if','else','for','while','class','new','declare','include','require','eval','exit','die','globals','this'].includes(x)))throw Error('Unsupported source');
 const start=rows.slice(0,3).reduce((n,s)=>n+s.length+1,0)+4;
 return {fn:h[1],param:h[2],op:m[2],value:Number(m[3]),normalized:'function f(v0) {\nreturn v0 '+m[2]+' '+m[3]+';\n}',parameterMap:{[h[2]]:'v0'},symbolMap:{[h[2]]:'v0'},ranges:[{generatedLine:1,sourceStatementRange:{path,startByte:start,endByte:start+rows[3].trimStart().length}}]};
}
function nativeProjection(output,n,cwd){
 const rows=output.split('\n').map(x=>x.trim()).filter(Boolean),at=rows.indexOf(n.fn+':');
 if(!rows.includes('COMPILE_OK')||rows[0]!=='$_main:'||at<0||rows.filter(l=>/^[A-Za-z_][A-Za-z0-9_]*:$/.test(l)).length!==1||!rows.includes('; '+cwd+'/fixture.php:3-5'))throw Error('Native fixed function identity');
 const main=rows.slice(0,at).filter(l=>/^\d{4} /.test(l));
 if(main.length!==1||main[0]!=='0000 RETURN int(1)')throw Error('Unexpected executable top level');
 const ops=rows.slice(at).filter(l=>/^\d{4} /.test(l)).map(l=>l.slice(5));
 const recv=new RegExp('^CV0\\(\\$'+n.param+'\\) = RECV 1$'),operation=n.op==='+'?'ADD':n.op==='-'?'SUB':'MUL',arithmetic=new RegExp('^(T\\d+) = '+operation+' CV0\\(\\$'+n.param+'\\) int\\('+n.value+'\\)$');
 if(ops.length!==6||!recv.test(ops[0]))throw Error('Native argument and opcode inventory');
 const result=arithmetic.exec(ops[1]);if(!result||ops[2]!=='VERIFY_RETURN_TYPE '+result[1]||ops[3]!=='RETURN '+result[1]||ops[4]!=='VERIFY_RETURN_TYPE'||ops[5]!=='RETURN null')throw Error('Native arithmetic/return type mismatch');
}
export function analyzePhpIntegerIntervals(input={},options={}){return observe(input,null,undefined,options);}
export function verifyPhpIntegerInterval(input={},solver,{claimedInterval,binary}={}){return observe(input,solver,claimedInterval,{binary});}
async function observe(input,solver,claimedInterval,{binary}={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||typeof input.source!=='string'||input.source.length>4096||
 typeof input.path!=='string'||input.path.length>256||!/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.php$/.test(input.path)||![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(x=>typeof x==='string'&&sha.test(x))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 const {source,path,revisionSha256,expectedToolchainSha256,signal}=input;let n,tool,cwd;
 try{n=normalize(source,path);}catch{return block('OUTSIDE_CLOSED_PHP_INTEGER_GRAMMAR');}
 try{tool=await registerPhpIntervalToolchain({signal,binary});}catch{return block('PHP_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('PHP_INTERVAL_TOOLCHAIN_MISMATCH');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-php-interval-'));const file=join(cwd,'fixture.php');await writeFile(file,source,{mode:0o600,flag:'wx'});
  const env=tool.native.environment.map(x=>x.replaceAll('<private-fixture>',cwd)),r=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,tool.native.binary.path,'-n','-d','zend_extension='+tool.native.opcache.path,'-d','opcache.enable_cli=1','-d','opcache.opt_debug_level=0x10000','-d','opcache.file_update_protection=0','-d','opcache.jit=0','-r',worker],cwd,signal,timeoutMs:15000,outputLimit:65536});
  if(!good(r))return block('PHP_NATIVE_OPCODE_UNCONFIRMED');
  nativeProjection(r.output,n,cwd);
  if(signal?.aborted||hash(await readFile(file))!==input.sourceSha256||(await registerPhpIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('PHP_INTERVAL_EVIDENCE_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,'PHP');if(!solver||observed.status!=='INTERVALS_OBSERVED')return observed;
  const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:{v0:input.inputs[n.param]}};
  const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
  if(signal?.aborted||(await registerPhpIntervalToolchain({signal,binary})).toolchainSha256!==expectedToolchainSha256)return block('PHP_INTERVAL_EVIDENCE_CHANGED');
  return formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'PHP_INTERVAL_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_PHP_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
 }catch{return block('PHP_NATIVE_OPCODE_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
