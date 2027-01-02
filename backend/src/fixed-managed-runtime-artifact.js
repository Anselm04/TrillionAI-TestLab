import {createHash} from 'node:crypto';
import {lstat,readFile,writeFile} from 'node:fs/promises';
import {dirname,join} from 'node:path';
import {registerFixedDartAotToolchain,inspectFixedDartKernel,inspectFixedDartAot} from './fixed-dart-aot-provenance.js';
import {registerCSharpIntervalToolchain} from './csharp-interval-analysis.js';
import {inspectFixedManagedPe} from './fixed-csharp-il-provenance.js';
import {runBoundedProcess} from './bounded-process.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
export const fixedManagedLanguages=Object.freeze(['dart','csharp']);
const packages='{"configVersion":2,"packages":[]}';
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const runtimeConfig=version=>JSON.stringify({runtimeOptions:{tfm:'net8.0',framework:{name:'Microsoft.NETCore.App',version},rollForward:'Disable'}});
const env=(binary,cwd)=>['DOTNET_CLI_TELEMETRY_OPTOUT=1','DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1','DOTNET_NOLOGO=1','DOTNET_MULTILEVEL_LOOKUP=0','DOTNET_ROOT='+dirname(binary),'DOTNET_CLI_HOME='+cwd,'HOME='+cwd,'TMPDIR='+cwd,'TMP='+cwd,'TEMP='+cwd,'XDG_CACHE_HOME='+join(cwd,'cache')];
async function bytes(path,max=32*1024*1024){
 const a=await lstat(path);if(!a.isFile()||a.nlink!==1||a.size<1||a.size>max)throw Error('Managed artifact budget');
 const b=await readFile(path),z=await lstat(path);if(b.length!==a.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>a[k]!==z[k]))throw Error('Managed artifact changed');return b;
}
export async function registerFixedManagedArtifact(language,signal){
 if(language==='dart')return {language,toolchain:await registerFixedDartAotToolchain({signal}),configuration:'DART_CLOSED_VIRTUAL_ROOT_AOT_NATIVE_EXECUTION',packagesSha256:hash(packages)};
 if(language==='csharp'){const toolchain=await registerCSharpIntervalToolchain({signal});return {language,toolchain,configuration:'DIRECT_PINNED_ROSLYN_DETERMINISTIC_IL_NET8_RUNTIME',runtimeConfigSha256:hash(runtimeConfig(toolchain.native.referencePack))};}
 throw Error('Unknown fixed managed language');
}
// This internal primitive is called only by repository-owned fixed fixture
// suites. The public observation contracts accept no supplied source.
export async function runFixedManagedArtifact({language,source,tool,cwd,signal,outputLimit=16384}){
 if(!fixedManagedLanguages.includes(language)||tool?.language!==language||typeof source!=='string'||Buffer.byteLength(source)>32768)throw Error('Fixed managed source budget');
 let original,artifact,r,artifactSha256;
 if(language==='dart'){
  original=join(cwd,'fixture.dart');const pkg=join(cwd,'packages.json'),kernel=join(cwd,'fixture.dill');artifact=join(cwd,'fixture.aot');
  await writeFile(original,source,{mode:0o400,flag:'wx'});await writeFile(pkg,packages,{mode:0o400,flag:'wx'});
  const native=tool.toolchain.components;
  const build=await runBoundedProcess({binary:'/usr/bin/env',args:['HOME='+cwd,'DART_SUPPRESS_ANALYTICS=1',native.runtime.path,native.kernel.path,'--platform',native.platform.path,'--aot','--no-support-mirrors','--target-os','linux','--filesystem-root',cwd,'--filesystem-scheme','testlab','--packages','testlab:///packages.json','--depfile=fixture.d','--output=fixture.dill','testlab:///fixture.dart'],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(build))throw Error('Fixed Dart kernel build failed');
  const dependencies=(await bytes(join(cwd,'fixture.d'),32768)).toString('utf8').trim();
  if(!['fixture.dill: '+pkg+' '+original,'fixture.dill: '+original+' '+pkg].includes(dependencies))throw Error('Unregistered Dart dependency');
  const kernelSha256=inspectFixedDartKernel(await bytes(kernel)).artifactSha256;
  const snapshot=await runBoundedProcess({binary:native.snapshot.path,args:['--snapshot_kind=app-aot-elf','--elf=fixture.aot','fixture.dill'],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(snapshot))throw Error('Fixed Dart AOT build failed');
  artifactSha256=inspectFixedDartAot(await bytes(artifact)).artifactSha256;
  r=await runBoundedProcess({binary:native.runtime.path,args:[artifact],cwd,signal,timeoutMs:10000,outputLimit});
  if(hash(await bytes(kernel))!==kernelSha256||hash(await bytes(pkg))!==tool.packagesSha256)throw Error('Dart evidence changed');
 }else{
  original=join(cwd,'Fixture.cs');artifact=join(cwd,'Fixture.dll');const config=join(cwd,'Fixture.runtimeconfig.json'),native=tool.toolchain.native,binary=native.binary.path,environment=env(binary,cwd);
  await writeFile(original,source,{mode:0o400,flag:'wx'});await writeFile(config,runtimeConfig(native.referencePack),{mode:0o400,flag:'wx'});
  const build=await runBoundedProcess({binary:'/usr/bin/env',args:[...environment,binary,'exec','--runtimeconfig',config,'--depsfile',native.cscDeps.path,native.csc.path,'-nologo','-target:exe','-nostdlib+','-deterministic+','-nullable:enable','-langversion:12','-pathmap:'+cwd+'=/testlab/fixed','-out:Fixture.dll',...native.references.map(ref=>'-reference:'+ref.path),'Fixture.cs'],cwd,signal,timeoutMs:30000,outputLimit:65536});
  if(!good(build))throw Error('Fixed C# direct compile failed');
  artifactSha256=inspectFixedManagedPe(await bytes(artifact,4*1024*1024),{managedEntryPoint:true}).artifactSha256;
  r=await runBoundedProcess({binary:'/usr/bin/env',args:[...environment,binary,'exec','--runtimeconfig',config,artifact],cwd,signal,timeoutMs:10000,outputLimit});
  if(hash(await bytes(config))!==tool.runtimeConfigSha256)throw Error('Managed runtime configuration changed');
 }
 if(!good(r)||hash(await bytes(original,32768))!==hash(source)||hash(await bytes(artifact))!==artifactSha256||signal?.aborted)throw Error('Fixed managed artifact execution unconfirmed');
 return {artifactSha256,output:r.output};
}
