import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,mkdir,mkdtemp,readFile,readdir,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {delimiter,dirname,isAbsolute,join} from 'node:path';
import {runBoundedProcess} from './bounded-process.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const sha=/^[a-f0-9]{64}$/;
export const managedRuntimeLanguages=Object.freeze(['scala','dart','csharp','fsharp','powershell','clojure']);
export const managedRuntimeTypeLanguages=Object.freeze(['scala','dart','csharp','fsharp']);
const ids=new Set(['positive','alternate','wrong-oracle','invalid-source','type-error']);
const keys=new Set(['language','fixtureId','revisionSha256','expectedToolchainSha256','signal']);
const completed=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const rejected=r=>r.status==='COMMAND_FAILED'&&Number.isInteger(r.exitCode)&&r.exitCode!==0&&r.terminationConfirmed&&!r.outputTruncated&&r.output.trim().length>0;
const blocked=(reason,executionAttempted=false)=>({status:'BLOCKED',reason,executionAttempted,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false});
async function pin(path){
 if(!isAbsolute(path))throw Error('Absolute registered tool required');
 const resolved=await realpath(path),before=await lstat(resolved);
 if(!before.isFile()||before.size<1||before.size>512*1024*1024)throw Error('Toolchain artifact budget');
 const h=createHash('sha256');let bytes=0;
 for await(const chunk of createReadStream(resolved)){bytes+=chunk.length;if(bytes>512*1024*1024)throw Error('Toolchain artifact budget');h.update(chunk);}
 const after=await lstat(resolved);
 if(bytes!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Toolchain artifact changed');
 return {path:resolved,sha256:h.digest('hex')};
}
const systemPath=path=>/^\/(usr\/(bin|lib|share|local)|opt\/hostedtoolcache|opt\/microsoft|home\/runner\/\.dotnet)\//.test(path);
const fixedSdk='8.0.408';
const globalJson=JSON.stringify({sdk:{version:fixedSdk,rollForward:'disable'}});
const nugetConfig='<?xml version="1.0" encoding="utf-8"?><configuration><packageSources><clear /></packageSources></configuration>';
const projectXml='<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework><ImplicitUsings>disable</ImplicitUsings><UseSharedCompilation>false</UseSharedCompilation><NuGetAudit>false</NuGetAudit></PropertyGroup></Project>';
// Restrict tool subprocess homes to the fixture directory. These are fixed
// environment names and paths; the user cannot provide args, environment or source.
function command(tool,args,cwd,signal,timeoutMs=30000){
 return runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'DOTNET_CLI_HOME='+cwd,'DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','NUGET_PACKAGES='+join(cwd,'packages'),'POWERSHELL_TELEMETRY_OPTOUT=1','DART_SUPPRESS_ANALYTICS=true',tool,...args],cwd,timeoutMs,outputLimit:32000,signal});
}
async function toolVersion(tool,args,signal,files={}){
 const root=await mkdtemp(join(tmpdir(),'testlab-managed-version-'));
 try{
  for(const [name,content] of Object.entries(files))await writeFile(join(root,name),content,{mode:0o600,flag:'wx'});
  const r=await command(tool,args,root,signal,20000);
  if(!completed(r)||!r.output.trim())throw Error('Toolchain version unavailable');
  return r.output.trim();
 }finally{await rm(root,{recursive:true,force:true});}
}
// Dart SDKs switched the DartDev launcher from JIT to AOT (e.g. SDK 3.10+).
// Recognize only specific installed launcher names and pin them, rather than
// treating an absent historical JIT filename as missing toolchain evidence.
export function selectDartSnapshots(names){
 if(!Array.isArray(names)||names.some(name=>typeof name!=='string'))throw Error('Invalid Dart SDK snapshot inventory');
 const launchers=['dartdev.dart.snapshot','dartdev_aot.dart.snapshot','dartdev.aot.dart.snapshot'].filter(name=>names.includes(name));
 if(!launchers.length)throw Error('DartDev launcher snapshot unavailable');
 const associated=['kernel-service.dart.snapshot','kernel-service_aot.dart.snapshot','frontend_server_aot.dart.snapshot'].filter(name=>names.includes(name));
 return {names:[...launchers,...associated].sort(),aot:launchers.some(name=>name.includes('aot'))};
}
export async function registerManagedRuntime(language,{signal}={}){
 if(!managedRuntimeLanguages.includes(language)||process.platform!=='linux')throw Error('Unregistered managed runtime');
 const components=[{role:'environment-wrapper',...await pin('/usr/bin/env')}];let version,tool,metadata={};
 if(language==='scala'){
  const java=process.env.TESTLAB_SCALA_JAVA,distribution=process.env.TESTLAB_SCALA_DISTRIBUTION;
  if(!java||!distribution||!isAbsolute(distribution)||!distribution.endsWith('/scala3-3.3.8'))throw Error('Registered Scala distribution required');
  tool=await pin(java);if(!systemPath(tool.path)||!tool.path.endsWith('/bin/java'))throw Error('Unregistered Java launcher');
  const lib=join(distribution,'lib'),names=(await readdir(lib)).filter(n=>n.endsWith('.jar')).sort();
  if(names.length>128||!names.includes('scala3-compiler_3-3.3.8.jar'))throw Error('Pinned compiler JAR unavailable');
  const runtimes=names.filter(n=>/^scala(?:3-library_3|\-library)-[0-9.]+\.jar$/.test(n));if(runtimes.length!==2)throw Error('Scala runtime inventory mismatch');
  for(const name of names){const component=await pin(join(lib,name));if(!component.path.startsWith(distribution+'/'))throw Error('Scala dependency outside registered distribution');components.push({role:'scala-jar',...component});}
  metadata={compiler:['-cp',join(lib,'*'),'dotty.tools.dotc.Main'],runtime:runtimes.map(n=>join(lib,n)).join(delimiter)};
  version=await toolVersion(tool.path,[...metadata.compiler,'-version'],signal);if(!/Scala compiler version 3\.3\.8\b/.test(version))throw Error('Scala compiler version mismatch');
 }else if(language==='dart'){
  tool=await pin(process.env.TESTLAB_DART_BIN??'/usr/bin/dart');
  if(!systemPath(tool.path)||!tool.path.endsWith('/bin/dart'))throw Error('Unregistered Dart SDK');
  const bin=dirname(tool.path),snapshots=join(bin,'snapshots');
  const inventory=selectDartSnapshots(await readdir(snapshots));
  for(const name of inventory.names){
   const snapshot=await pin(join(snapshots,name));if(!snapshot.path.startsWith(snapshots+'/'))throw Error('Dart snapshot outside installed SDK');
   components.push({role:'dart-snapshot:'+name,...snapshot});
  }
  if(inventory.aot)components.push({role:'dart-aot-runtime',...await pin(join(bin,'dartaotruntime'))});
  version=await toolVersion(tool.path,['--version'],signal);
 }else if(language==='csharp'||language==='fsharp'){
  tool=await pin(process.env.TESTLAB_DOTNET_BIN??'/usr/bin/dotnet');
  if(!systemPath(tool.path)||!tool.path.endsWith('/dotnet'))throw Error('Unregistered dotnet SDK');
  const root=join(dirname(tool.path),'sdk',fixedSdk);
  const compiler=language==='csharp'?join(root,'Roslyn','bincore','csc.dll'):join(root,'FSharp','fsi.dll');
  components.push({role:'compiler',...await pin(compiler)});
  version=await toolVersion(tool.path,['--version'],signal,{'global.json':globalJson});
  if(version!==fixedSdk)throw Error('Pinned dotnet SDK mismatch');
 }else if(language==='powershell'){
  tool=await pin(process.env.TESTLAB_PWSH_BIN??'/usr/bin/pwsh');
  if(!systemPath(tool.path)||!tool.path.endsWith('/pwsh'))throw Error('Unregistered PowerShell');
  components.push({role:'automation',...await pin(join(dirname(tool.path),'System.Management.Automation.dll'))});
  version=await toolVersion(tool.path,['-NoLogo','-NoProfile','-NonInteractive','-Command','$PSVersionTable.PSVersion.ToString()'],signal);
 }else{
  tool=await pin('/usr/bin/clojure');if(!systemPath(tool.path))throw Error('Unregistered Clojure launcher');
  components.push({role:'clojure-jar',...await pin('/usr/share/java/clojure.jar')});
  version=await toolVersion(tool.path,['-e','(clojure-version)'],signal);
 }
 components.unshift({role:'launcher',...tool});
 const enrollment={schemaVersion:1,language,components,version,metadata};
 return {...enrollment,toolchainSha256:digest(JSON.stringify(enrollment))};
}
function sourceFixture(language,id){
 const alt=id==='alternate',op=alt?'-':'+',expected=id==='wrong-oracle'?11:alt?4:10;
 const invalid=id==='invalid-source',bad=id==='type-error';
 let name,source;
 if(language==='scala'){
  name='Fixture.scala';source='object Fixture { def probe(a:Int,b:Int):Int = '+(bad?'"bad"':'a '+op+' b')+'; def main(args:Array[String]):Unit = println("TESTLAB_INT="+probe(7,3)) }\n';
 }else if(language==='dart'){
  name='fixture.dart';source='int probe(int a,int b) { return '+(bad?'"bad"':'a '+op+' b')+'; }\nvoid main(){print("TESTLAB_INT="+probe(7,3).toString());}\n';
 }else if(language==='csharp'){
  name='Program.cs';source='using System; class Program { static int Probe(int a,int b) { return '+(bad?'"bad"':'a '+op+' b')+'; } static void Main(){Console.WriteLine("TESTLAB_INT="+Probe(7,3));} }\n';
 }else if(language==='fsharp'){
  name='fixture.fsx';source='let probe (a:int) (b:int) : int = '+(bad?'"bad"':'a '+op+' b')+'\nprintfn "TESTLAB_INT=%d" (probe 7 3)\n';
 }else if(language==='powershell'){
  name='fixture.ps1';source='$ErrorActionPreference = "Stop"\nfunction Probe([int]$a,[int]$b){ $a '+op+' $b }\n$result=Probe 7 3\nWrite-Output ("TESTLAB_INT="+$result)\n';
 }else{
  name='fixture.clj';source='(defn probe [a b] ('+op+' a b))\n(println (str "TESTLAB_INT=" (probe 7 3)))\n';
 }
 if(invalid)source='@@@ invalid fixture syntax @@@\n';
 const files={[name]:source};
 if(['csharp','fsharp'].includes(language))files['global.json']=globalJson;
 if(language==='csharp'){files['Fixture.csproj']=projectXml;files['NuGet.Config']=nugetConfig;}
 return {name,files,expected};
}

export async function observeManagedRuntime(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||!managedRuntimeLanguages.includes(input.language)||!ids.has(input.fixtureId)||
    typeof input.revisionSha256!=='string'||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.revisionSha256)||!sha.test(input.expectedToolchainSha256))return blocked('UNREGISTERED_INPUT');
 const {language,fixtureId,revisionSha256,expectedToolchainSha256,signal}=input;
 if(fixtureId==='type-error'&&!managedRuntimeTypeLanguages.includes(language))return blocked('UNREGISTERED_INPUT');
 if(signal?.aborted)return blocked('CANCELLED');
 let enrollment;try{enrollment=await registerManagedRuntime(language,{signal});}catch{return blocked('TOOLCHAIN_UNAVAILABLE');}
 if(enrollment.toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_MISMATCH');
 const fixture=sourceFixture(language,fixtureId),tool=enrollment.components[0].path,inputs=Object.entries(fixture.files).map(([name,text])=>[name,digest(text)]);
 const directory=await mkdtemp(join(tmpdir(),'testlab-managed-runtime-'));let executionAttempted=false;
 try{
  for(const [name,text] of Object.entries(fixture.files))await writeFile(join(directory,name),text,{mode:0o600,flag:'wx'});
  let compile=[],run=[];
  if(language==='scala'){
   await mkdir(join(directory,'classes'),{mode:0o700});
   compile=[[...enrollment.metadata.compiler,'-color:never','-classpath',enrollment.metadata.runtime,'-d','classes',fixture.name]];
   run=['-cp',join(directory,'classes')+delimiter+enrollment.metadata.runtime,'Fixture'];
  }else if(language==='csharp'){
   const restore=await command(tool,['restore','Fixture.csproj','--configfile','NuGet.Config'],directory,signal,60000);
   if(!completed(restore))return blocked('OFFLINE_RESTORE_UNCONFIRMED');
   compile=[['build','Fixture.csproj','--no-restore','--nologo','-o','out']];run=['out/Fixture.dll'];
  }else if(language==='dart')run=['run',fixture.name];
  else if(language==='fsharp')run=['fsi','--nologo','--exec',fixture.name];
  else if(language==='powershell')run=['-NoLogo','-NoProfile','-NonInteractive','-File',fixture.name];
  else run=[fixture.name];
  const scope={revisionSha256,inputsSha256:digest(JSON.stringify(inputs)),toolchainSha256:expectedToolchainSha256,configurationSha256:digest(JSON.stringify({compile,run:run.map(arg=>arg.replaceAll(directory,'<private>')),expected:fixture.expected}))};
  for(const args of compile){
   const r=await command(tool,args,directory,signal,60000);
   if(!completed(r)){
    if(['invalid-source','type-error'].includes(fixtureId)&&rejected(r))return {status:'COMPILER_REJECTED',scope,executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
    return blocked('COMPILATION_UNCONFIRMED');
   }
  }
  if((await registerManagedRuntime(language,{signal})).toolchainSha256!==expectedToolchainSha256)return blocked('TOOLCHAIN_CHANGED');
  for(const [name,hash] of inputs)if(digest(await readFile(join(directory,name)))!==hash)return blocked('SOURCE_CHANGED');
  if(signal?.aborted)return blocked('CANCELLED');
  executionAttempted=true;
  const r=await command(tool,run,directory,signal,30000);
  if(['invalid-source','type-error'].includes(fixtureId)){
   if(!compile.length&&rejected(r))return {status:'SOURCE_REJECTED',scope,executed:false,interpreterInvoked:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
   return blocked('INVALID_SOURCE_ACCEPTED_OR_UNCONFIRMED',true);
  }
  if(!completed(r))return blocked('RUNTIME_UNCONFIRMED',true);
  for(const [name,hash] of inputs)if(digest(await readFile(join(directory,name)))!==hash)return blocked('SOURCE_CHANGED',true);
  const match=/^TESTLAB_INT=([0-9]+)\r?\n$/.exec(r.output),observed=match?Number(match[1]):NaN;
  if(!Number.isSafeInteger(observed))return blocked('RESULT_PROTOCOL_MISMATCH',true);
  return {status:observed===fixture.expected?'FIXTURE_MATCHED':'FIXTURE_MISMATCHED',language,fixtureId,scope,observed,expected:fixture.expected,executed:true,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF',limitations:['Fixed trusted local fixture only','Observed SDK and selected compiler artifacts, not full runtime dependency custody or customer sandbox']};
 }catch{return blocked('OBSERVATION_UNCONFIRMED',executionAttempted);}
 finally{await rm(directory,{recursive:true,force:true});}
}
