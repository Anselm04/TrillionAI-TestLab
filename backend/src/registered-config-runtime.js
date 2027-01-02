import {createHash,randomUUID} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdtemp,readFile,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from './bounded-process.js';
import {validateYamlAgainstDeclaredSchema} from './yaml-declared-schema.js';
import {validateDockerfileDeclaredContext} from './dockerfile-declared-context.js';
const require=createRequire(import.meta.url),yaml=require('yaml');
const digest=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
export const configRuntimeLanguages=Object.freeze(['terraform','yaml','dockerfile','solidity','vyper']);
export const configTypeLanguages=Object.freeze(['terraform','yaml','solidity','vyper']);
const fixtures=new Set(['positive','alternate','wrong-oracle','invalid-source','type-error']);
const acceptedKeys=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,executed:false,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const rejected=r=>r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated&&r.output.trim();
const helper=fileURLToPath(new URL('../tools/fixed-evm-call.py',import.meta.url));
async function pin(path){
 if(typeof path!=='string'||!isAbsolute(path))throw Error('Absolute enrolled tool required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Artifact budget');
 const hash=createHash('sha256');let size=0;
 for await(const chunk of createReadStream(resolved)){size+=chunk.length;if(size>512*1024*1024)throw Error('Artifact budget');hash.update(chunk);}
 const after=await lstat(resolved);
 if(size!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Artifact changed');
 return {path:resolved,sha256:hash.digest('hex')};
}
const run=(binary,args,cwd,signal,timeoutMs=45000)=>runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache'),'TF_DATA_DIR='+join(cwd,'tfdata'),'TF_IN_AUTOMATION=1','CHECKPOINT_DISABLE=1','PYTHONNOUSERSITE=1','PYTHONDONTWRITEBYTECODE=1',binary,...args],cwd,signal,timeoutMs,outputLimit:128000});
async function output(binary,args,cwd,signal){
 const r=await run(binary,args,cwd,signal);if(!good(r))throw Error('Tool identification failed');return r.output.trim();
}
export async function registerConfigRuntime(language,{signal}={}){
 if(!configRuntimeLanguages.includes(language)||process.platform!=='linux')throw Error('Unregistered configuration runtime');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-config-enrol-'));
 try{
  let components=[{role:'env',...await pin('/usr/bin/env')}],version,launcher,python;
  if(language==='yaml'){
   components.push({role:'yaml-parser',...await pin(require.resolve('yaml'))},{role:'node',...await pin(process.execPath)});
   version=require('yaml/package.json').version;
  }else if(language==='terraform'){
   launcher=process.env.TESTLAB_TERRAFORM_BIN;
   const tool=await pin(launcher);if(tool.sha256!==process.env.TESTLAB_TERRAFORM_BINARY_SHA256)throw Error('Terraform binary pin mismatch');
   components.push({role:'terraform',...tool});version=JSON.parse(await output(launcher,['version','-json'],cwd,signal)).terraform_version;
   if(version!=='1.13.5')throw Error('Terraform version mismatch');
  }else if(language==='dockerfile'){
   launcher='/usr/bin/docker';components.push({role:'docker',...await pin(launcher)});
   version=await output(launcher,['version','--format','{{.Client.Version}}/{{.Server.Version}}'],cwd,signal);
  }else{
   python=process.env.TESTLAB_EVM_PYTHON;
   components.push({role:'python',...await pin(python)},{role:'evm-helper',...await pin(helper)});
   const versions=await output(python,['-m','pip','freeze','--all'],cwd,signal);
   if(!/^eth-tester==0\.13\.0b1$/m.test(versions)||!/^py-evm==0\.12\.1b1$/m.test(versions))throw Error('EVM package mismatch');
   components.push({role:'observed-python-distributions',sha256:digest(versions)});
   launcher=language==='solidity'?process.env.TESTLAB_SOLC_BIN:process.env.TESTLAB_VYPER_BIN;
   const compiler=await pin(launcher);components.push({role:'compiler',...compiler});
   if(language==='solidity'&&compiler.sha256!=='f3e987dc6ecebd4bd350c48edcbc320b46cf9e3109bd3fc3d88f1acaf4c428f7')throw Error('Solidity binary pin mismatch');
   version=await output(launcher,['--version'],cwd,signal);
   if(!(language==='solidity'?/0\.8\.30\+commit\.73712a01/:/0\.4\.3/).test(version))throw Error('Compiler version mismatch');
  }
  const body={language,components,version,launcher,python};
  return {...body,toolchainSha256:digest(JSON.stringify(body))};
 }finally{await rm(cwd,{recursive:true,force:true});}
}
const schema={kind:'mapping',properties:{base:{kind:'integer'},delta:{kind:'integer'},mode:{kind:'string',maxLength:8,enum:['add','subtract']}},required:['base','delta','mode']};
function fixed(language,id){
 const alt=id==='alternate',op=alt?'-':'+',expected=id==='wrong-oracle'?11:alt?4:10,bad=id==='type-error',invalid=id==='invalid-source';
 let name,source,content;
 if(language==='yaml'){
  name='fixture.yaml';source=invalid?'base: [\n':`base: ${bad?'"bad"':7}\ndelta: 3\nmode: ${alt?'subtract':'add'}\n`;
 }else if(language==='terraform'){
  name='main.tf';source=invalid?'locals { @@@ }\n':`locals {\n  result = ${bad?'"bad"':7} ${op} 3\n}\noutput "result" { value = local.result }\n`;
 }else if(language==='dockerfile'){
  name='Dockerfile';source=invalid?'FROM scratch\nCOPY missing.txt /fixture.txt\n':'FROM scratch\nCOPY fixture.txt /fixture.txt\n';content=alt?'4\n':'10\n';
 }else if(language==='solidity'){
  name='Fixture.sol';source=invalid?'@@@ invalid\n':`// SPDX-License-Identifier: MIT\npragma solidity 0.8.30; contract Fixture { function probe(uint256 a,uint256 b) external pure returns(uint256) { return ${bad?'true':'a '+op+' b'}; } }\n`;
 }else{
  name='fixture.vy';source=invalid?'@@@ invalid\n':`@external\n@pure\ndef probe(a: uint256, b: uint256) -> uint256:\n    return ${bad?'True':'a '+op+' b'}\n`;
 }
 return {name,source,content,expected};
}
export async function observeConfigRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!acceptedKeys.has(k))||!configRuntimeLanguages.includes(input.language)||!fixtures.has(input.fixtureId)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.fixtureId==='type-error'&&!configTypeLanguages.includes(input.language))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(signal?.aborted)return blocked('CANCELLED');
 let tool;try{tool=await registerConfigRuntime(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const f=fixed(language,fixtureId),cwd=await mkdtemp(join(tmpdir(),'testlab-config-fixture-'));
 const negative=['invalid-source','type-error'].includes(fixtureId);
 const scope={revisionSha256,sourceSha256:digest(f.source),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify({expected:f.expected,content:f.content,scope:language}))};
 const deny=()=>({status:'SOURCE_REJECTED',scope,executed:false,...flags});
 let cleanup=null,result;
 try{
  await writeFile(join(cwd,f.name),f.source,{flag:'wx',mode:0o600});
  let observed,artifactSha256=null,details={};
  if(language==='yaml'){
   const validation=validateYamlAgainstDeclaredSchema({source:f.source,path:f.name,schema,revisionSha256});
   if(validation.status!=='VALIDATED')return negative?deny():blocked('SCHEMA_REJECTED');
   if(negative)return blocked('NEGATIVE_ACCEPTED');
   const value=yaml.parseDocument(f.source,{version:'1.2',schema:'core',uniqueKeys:true}).toJS({maxAliasCount:0});
   observed=value.mode==='add'?value.base+value.delta:value.base-value.delta;
   details={interpretation:'CLOSED_TYPED_CONFIGURATION',executed:false};
  }else if(language==='terraform'){
   const validate=await run(tool.launcher,['validate','-json'],cwd,signal);
   if(!good(validate)){
    if(negative&&rejected(validate)){
     const report=JSON.parse(validate.output);
     if(report.valid===false&&report.error_count>0&&report.diagnostics?.some(d=>d.severity==='error'&&d.range?.filename===f.name))return deny();
    }
    return blocked('VALIDATION_UNCONFIRMED');
   }
   const init=await run(tool.launcher,['init','-backend=false','-get=false','-input=false','-no-color'],cwd,signal);
   if(!good(init))return blocked('INIT_UNCONFIRMED');
   const plan=await run(tool.launcher,['plan','-input=false','-refresh=false','-no-color','-out=fixture.plan'],cwd,signal);
   if(!good(plan))return blocked('PLAN_UNCONFIRMED');
   if(negative)return blocked('NEGATIVE_ACCEPTED');
   const shown=await run(tool.launcher,['show','-json','fixture.plan'],cwd,signal);
   if(!good(shown))return blocked('PLAN_READ_UNCONFIRMED');
   const parsed=JSON.parse(shown.output);
   if(parsed.resource_changes?.length||parsed.planned_values?.root_module?.resources?.length)return blocked('UNEXPECTED_RESOURCE');
   observed=parsed.planned_values?.outputs?.result?.value;
   artifactSha256=(await pin(join(cwd,'fixture.plan'))).sha256;
   details={interpretation:'LOCAL_PROVIDER_FREE_PLAN',applied:false,executed:false};
  }else if(language==='dockerfile'){
   const bytes=Buffer.from(f.content);
   const validation=validateDockerfileDeclaredContext({source:f.source,path:f.name,revisionSha256,files:[{path:'fixture.txt',sha256:digest(bytes)}]});
   if(validation.status!=='DECLARED_SOURCES_VALIDATED')return negative?deny():blocked('CONTEXT_REJECTED');
   if(negative)return blocked('NEGATIVE_ACCEPTED');
   await writeFile(join(cwd,'fixture.txt'),bytes,{mode:0o600,flag:'wx'});
   const tag='testlab-fixed-'+randomUUID(),name=tag;
   cleanup={tag,name};
   const build=await run(tool.launcher,['build','--network=none','--pull=false','--no-cache','--tag',tag,'.'],cwd,signal,90000);
   if(!good(build))throw Error('Build unconfirmed');
   const create=await run(tool.launcher,['create','--network','none','--name',name,tag,'/never-executed'],cwd,signal);
   if(!good(create))throw Error('Create unconfirmed');
   const cp=await run(tool.launcher,['cp',name+':/fixture.txt','observed.txt'],cwd,signal);
   if(!good(cp))throw Error('Copy unconfirmed');
   const read=await readFile(join(cwd,'observed.txt'));if(!/^[0-9]+\n$/.test(read.toString()))throw Error('Unexpected bytes');
   observed=Number(read.toString().trim());artifactSha256=digest(read);
   details={interpretation:'SCRATCH_IMAGE_COPY',containerStarted:false,executed:false};
  }else{
   const args=language==='solidity'?['--combined-json','bin','--evm-version','paris',f.name]:['-f','bytecode',f.name];
   const compile=await run(tool.launcher,args,cwd,signal,60000);
   if(!good(compile))return negative&&rejected(compile)?deny():blocked('COMPILATION_UNCONFIRMED');
   if(negative)return blocked('NEGATIVE_ACCEPTED');
   const bytecode=language==='solidity'?JSON.parse(compile.output).contracts['Fixture.sol:Fixture'].bin:compile.output.trim().replace(/^0x/,'');
   if(!/^(?:[a-fA-F0-9]{2}){1,24576}$/.test(bytecode))return blocked('INVALID_BYTECODE');
   await writeFile(join(cwd,'bytecode.hex'),bytecode,{mode:0o600,flag:'wx'});
   artifactSha256=digest(Buffer.from(bytecode,'hex'));
   const simulation=await run(tool.python,[helper,join(cwd,'bytecode.hex')],cwd,signal,60000);
   if(!good(simulation))return blocked('SIMULATION_UNCONFIRMED');
   const parsed=JSON.parse(simulation.output);
   if(parsed.realChainUsed!==false||parsed.receiptStatus!==1)return blocked('SIMULATION_UNCONFIRMED');
   observed=parsed.observed;details={interpretation:'IN_MEMORY_EVM',realChainUsed:false,executed:true};
  }
  if(!Number.isSafeInteger(observed)||digest(await readFile(join(cwd,f.name)))!==scope.sourceSha256||(await registerConfigRuntime(language,{signal})).toolchainSha256!==expectedToolchainSha256)throw Error('Evidence changed');
  result={status:observed===f.expected?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,artifactSha256,observed,expected:f.expected,...details,...flags,proof:'NOT_A_PROOF',limitations:['Fixed trusted fixture only; no arbitrary customer source or external deployment','Toolchain observation is not full dependency custody or independent-host qualification']};
 }catch{result=blocked('OBSERVATION_UNCONFIRMED');}
 finally{
  if(cleanup){
   await run(tool.launcher,['rm','-f',cleanup.name],cwd,undefined);
   await run(tool.launcher,['image','rm',cleanup.tag],cwd,undefined);
   const containers=await run(tool.launcher,['ps','-a','--filter','name=^/'+cleanup.name+'$','--format','{{.Names}}'],cwd,undefined);
   const images=await run(tool.launcher,['image','ls','--filter','reference='+cleanup.tag,'--format','{{.Repository}}'],cwd,undefined);
   if(!good(containers)||!good(images)||containers.output.trim()||images.output.trim())result=blocked('CLEANUP_UNCONFIRMED');
   else if(result)result.cleanupConfirmed=true;
  }
  await rm(cwd,{recursive:true,force:true});
 }
 return result;
}
