import {createHash} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile,lstat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerPhpIntervalToolchain} from './php-interval-analysis.js';
import {registerRubyIntervalToolchain} from './ruby-interval-analysis.js';
import {registerLuaIntervalToolchain} from './lua-interval-analysis.js';
import {registerDynamicNativeStaticToolchain} from './dynamic-native-static.js';
import {verifyClosedIntegerPipeline} from './closed-integer-pipeline.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const order=['php','ruby','lua'],names={php:'step.php',ruby:'step.rb',lua:'step.lua'};
const source={
 php:'<?php\ndeclare(strict_types=1);\nfunction f(int $x): int {\n    return $x + 2;\n}\n',
 ruby:'def f(x)\n  x * 3\nend\n',
 lua:'local function f(x)\n    return x - 1\nend\nreturn f\n',
};
const domain=[-3,0,2,7],bounds=[{min:-3,max:7},{min:-1,max:9},{min:-3,max:27}];
const oracle=x=>[x+2,3*x+6,3*x+5];
const drivers={
 php:'if ($argc !== 2 || PHP_INT_SIZE !== 8) exit(2); $arg = filter_var($argv[1], FILTER_VALIDATE_INT); if ($arg === false) exit(3); $result=f($arg); if (!is_int($result)) exit(4); echo $result, "\\n";\n',
 ruby:'exit(2) unless ARGV.length==1\nresult=f(Integer(ARGV[0],10))\nexit(3) unless result.is_a?(Integer)\nputs result\n',
 lua:'local x=tonumber(arg[1]); if #arg~=1 or math.type(x)~="integer" then os.exit(2) end\nlocal v=f(x); if math.type(v)~="integer" then os.exit(3) end\nio.write(tostring(v),"\\n")\n',
};
const trusted={php:source.php+drivers.php,ruby:source.ruby+drivers.ruby,lua:source.lua.replace(/return f\n$/,'')+drivers.lua};
const mutant=trusted.lua.replace('return x - 1','return x - 2');
const sourceSha256=hash(JSON.stringify([source,trusted,mutant]));
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,sourceProved:false,proof:'FIXED_MODEL_AND_SCRIPT_RUNTIME_WITNESS_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const model=revisionSha256=>({revisionSha256,components:order.map((language,i)=>({id:language,language,path:names[language],source:source[language],sourceSha256:hash(source[language]),inputs:{x:bounds[i]},...(i?{from:{component:order[i-1],parameter:'x'}}:{})}))});
const configurationSha256=hash(JSON.stringify({model:model('0'.repeat(64)),sourceSha256,domain,expected:domain.map(oracle),transport:'EXACT_CANONICAL_JSON_INTEGER',variants:['baseline','mutant']}));
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const solverConfig=()=>({library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION});
export async function registerFixedScriptIntegerPipeline({signal}={}){
 const [php,ruby,lua,luaRuntime]=await Promise.all([registerPhpIntervalToolchain({signal}),registerRubyIntervalToolchain({signal}),registerLuaIntervalToolchain({signal}),registerDynamicNativeStaticToolchain({language:'lua',binaryPath:process.env.TESTLAB_LUA_RUNTIME_BIN??'/usr/bin/lua5.4',signal})]);
 if(luaRuntime.binary.path===lua.native.binary.path||luaRuntime.version!==lua.native.version)throw Error('Lua compiler and interpreter identity mismatch');
 const solver=solverConfig();if(!solver.library||!sha.test(solver.librarySha256??'')||!solver.version)throw Error('Pinned solver required');
 const body={php,ruby,lua,luaRuntime,solver,sourceSha256,configurationSha256};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function decode(output){
 if(typeof output!=='string'||! /^-?(?:0|[1-9][0-9]{0,15})\n$/.test(output))throw Error('Invalid interface transport');
 const value=JSON.parse(output);if(!Number.isSafeInteger(value)||String(value)!==output.trim())throw Error('Invalid interface value');return value;
}
async function exactFile(path,expected){
 const before=await lstat(path);if(!before.isFile()||before.nlink!==1||before.size!==Buffer.byteLength(expected))throw Error('Fixture changed');
 const bytes=await readFile(path),after=await lstat(path);
 if(hash(bytes)!==hash(expected)||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Fixture changed');
 return hash(bytes);
}
export async function observeFixedScriptIntegerPipeline(input={}){
 if(!input||Object.keys(input).some(k=>!['revisionSha256','expectedToolchainSha256','signal'].includes(k))||!sha.test(input.revisionSha256??'')||!sha.test(input.expectedToolchainSha256??'')||input.signal?.aborted)return block('INVALID_SCRIPT_PIPELINE_REQUEST');
 const {revisionSha256,expectedToolchainSha256,signal}=input;let tool,cwd;
 try{tool=await registerFixedScriptIntegerPipeline({signal});}catch{return block('SCRIPT_PIPELINE_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('SCRIPT_PIPELINE_TOOLCHAIN_MISMATCH');
 const toolchains=Object.fromEntries(order.map(l=>[l,{binary:tool[l].native.binary.path,toolchainSha256:tool[l].toolchainSha256}]));
 const proof=await verifyClosedIntegerPipeline(model(revisionSha256),{solver:tool.solver,toolchains,signal});
 if(proof.status!=='CLOSED_INTEGER_PIPELINE_MODELS_COMPOSED')return block('SCRIPT_PIPELINE_MODEL_UNCONFIRMED');
 try{
  cwd=await mkdtemp(join(tmpdir(),'testlab-fixed-script-chain-'));
  for(const l of order)await writeFile(join(cwd,names[l]),trusted[l],{mode:0o600,flag:'wx'});
  const scripts={php:await exactFile(join(cwd,names.php),trusted.php),ruby:await exactFile(join(cwd,names.ruby),trusted.ruby)};
  const records=[];
  for(const variant of ['baseline','mutant']){
   const text=variant==='baseline'?trusted.lua:mutant;await writeFile(join(cwd,names.lua),text,{mode:0o600});
   const luaSourceSha256=await exactFile(join(cwd,names.lua),text),cases=[];
   for(const initial of domain){
    let v=initial;const stages=[];
    for(const l of order){
     const pin=l==='lua'?tool.luaRuntime:tool[l].native,env=pin.environment.map(x=>x.replaceAll('<private-fixture>',cwd));
     const args=l==='php'?['-n']:l==='ruby'?['--disable-gems']:['-E'];
     const json=JSON.stringify(v),r=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,pin.binary.path,...args,names[l],json],cwd,signal,timeoutMs:5000,outputLimit:1024});
     if(!good(r))throw Error('Native execution unconfirmed');
     const output=decode(r.output);stages.push({language:l,input:v,output,inputSha256:hash(json),outputSha256:hash(JSON.stringify(output))});v=output;
    }
    cases.push({initial,stages,matches:stages.every((s,i)=>s.output===oracle(initial)[i])});
   }
   if(await exactFile(join(cwd,names.lua),text)!==luaSourceSha256)throw Error('Lua script changed');
   records.push({variant,luaSourceSha256,cases,mismatches:cases.filter(c=>!c.matches).length});
  }
  for(const l of ['php','ruby'])if(await exactFile(join(cwd,names[l]),trusted[l])!==scripts[l])throw Error('Fixed script changed');
  if(signal?.aborted||(await registerFixedScriptIntegerPipeline({signal})).toolchainSha256!==expectedToolchainSha256)return block('SCRIPT_PIPELINE_EVIDENCE_CHANGED');
  const report={status:'FIXED_SCRIPT_INTEGER_PIPELINE_MATCHED',scope:{fixtureId:'fixed-script-integer-pipeline',revisionSha256,sourceSha256,configurationSha256,toolchainSha256:expectedToolchainSha256},modelSha256:proof.modelSha256,modelProofIdentitySha256:proof.proofIdentitySha256,proofQueryDigests:proof.observations.map(x=>x.querySha256),returnInterval:proof.returnInterval,scripts,records,...flags};
  if(!validateFixedScriptIntegerPipelineReport(report,revisionSha256,expectedToolchainSha256))return {...report,status:'FIXED_SCRIPT_INTEGER_PIPELINE_MISMATCH'};
  return report;
 }catch{return block('SCRIPT_PIPELINE_OBSERVATION_UNCONFIRMED');}finally{if(cwd)await rm(cwd,{recursive:true,force:true});}
}
export function validateFixedScriptIntegerPipelineReport(r,revisionSha256,toolchainSha256){
 if(!r||r.status!=='FIXED_SCRIPT_INTEGER_PIPELINE_MATCHED'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.fixtureId!=='fixed-script-integer-pipeline'||r.scope.revisionSha256!==revisionSha256||r.scope.sourceSha256!==sourceSha256||r.scope.configurationSha256!==configurationSha256||r.scope.toolchainSha256!==toolchainSha256||!sha.test(r.modelSha256??'')||!sha.test(r.modelProofIdentitySha256??'')||!Array.isArray(r.proofQueryDigests)||r.proofQueryDigests.length!==3||r.proofQueryDigests.some(x=>!sha.test(x))||r.returnInterval?.min!==-4||r.returnInterval?.max!==26||Object.keys(r.scripts??{}).sort().join(',')!=='php,ruby'||r.scripts.php!==hash(trusted.php)||r.scripts.ruby!==hash(trusted.ruby)||!Array.isArray(r.records)||r.records.length!==2)return false;
 for(const [vi,row] of r.records.entries()){
  if(row.variant!==['baseline','mutant'][vi]||row.luaSourceSha256!==hash(vi?mutant:trusted.lua)||row.mismatches!==(vi?4:0)||!Array.isArray(row.cases)||row.cases.length!==4)return false;
  for(const [ci,c] of row.cases.entries()){
   if(c.initial!==domain[ci]||c.matches!==!vi||!Array.isArray(c.stages)||c.stages.length!==3)return false;
   let v=c.initial;for(const [si,s] of c.stages.entries()){
    const expected=oracle(c.initial)[si]-(vi&&si===2?1:0);
    if(s.language!==order[si]||s.input!==v||s.output!==expected||s.inputSha256!==hash(JSON.stringify(v))||s.outputSha256!==hash(JSON.stringify(expected)))return false;
    v=expected;
   }
  }
 }
 return true;
}
