import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readFile,mkdtemp,writeFile,rm,realpath,lstat,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerFixedDependencyToolchain} from './fixed-dependency-simulation.js';
import {registerGoCrossImageToolchain} from './fixed-go-cross-image.js';
import {registerNativeInterfaceToolchain} from './native-object-replay.js';
import {registerFixedNodeArtifact,emitFixedNodeArtifact} from './fixed-node-runtime-artifact.js';
import {runBoundedProcess} from './bounded-process.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex');
const flags={executedCustomerSource:false,externalServiceCalled:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const names={javascript:'fixture.mjs',typescript:'fixture.ts',python:'fixture.py',c:'fixture.c',cpp:'fixture.cpp',go:'fixture.go',java:'Fixture.java'};
export const nativeCoverageFuzzLanguages=Object.freeze(Object.keys(names).sort());
const seeds=[[],[81,1,0,82],[81,1,1,5,88],[81,2,2,3,4,92],[81,2,1,6,90],
 [81,2,2,0,7,92],[0,1,0,1],[81,3,0,84],[81,1,13,95],[81,1,2,5,89],[81,1,1,5,0]];
const configurations=[{seed:123456,maxCases:96,seeds},{seed:987654,maxCases:96,seeds}];
const configurationSha256=hash(JSON.stringify(configurations));
const isCompiled=l=>['c','cpp'].includes(l);
const worker=language=>new URL('../tools/fixed-native-fuzz/'+names[language==='cpp'?'c':language],import.meta.url);
const coverageTool=l=>l==='javascript'||l==='typescript'?'V8_PRECISE_BLOCK':l==='python'?'CPYTHON_LINE_TRACE':l==='go'?'GO_NATIVE_COVDATA':l==='java'?'JVM_EXPLICIT_BRANCH_HITS':'GCC_GCOV_BRANCH_AND_LINE';
// Execute the typed decoder's actual emitted CommonJS in the existing
// exact fixed V8 campaign supervisor, not in an emulated coverage engine.
async function typedHarness(){
 const source=await readFile(worker('javascript'),'utf8'),start=source.indexOf('function decode(a) {'),end=source.indexOf('const {seed,maxCases,seeds}=');
 if(start<0||end<=start||!source.includes("new URL(import.meta.url),'utf8'")||!source.includes('s.url===import.meta.url'))throw Error('Registered V8 harness shape changed');
 return source.slice(0,start)+"import decode from './decoder.cjs';\nconst decoderUrl=new URL('./decoder.cjs',import.meta.url);\n"+source.slice(end).replace("new URL(import.meta.url),'utf8'","decoderUrl,'utf8'").replace('s.url===import.meta.url','s.url===decoderUrl.href');
}
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
export async function registerNativeCoverageFuzzToolchain({language,signal}={}){
 if(!Object.hasOwn(names,language)||signal?.aborted)throw Error('Unregistered native fuzz toolchain');
 const native=isCompiled(language)?await registerNativeInterfaceToolchain({signal}):language==='go'?await registerGoCrossImageToolchain({signal}):language==='typescript'?await registerFixedNodeArtifact(language,signal):await registerFixedDependencyToolchain({language,signal}),source=await readFile(worker(language));
 if(source.length>32768)throw Error('Fuzz fixture budget');
 let gcov=null;
 if(isCompiled(language)){
  const path=await realpath('/usr/bin/gcov'),meta=await lstat(path);
  if(!path.startsWith('/usr/bin/')||!meta.isFile()||meta.size<1||meta.size>64*1024*1024)throw Error('Unregistered gcov tool');
  const v=await runBoundedProcess({binary:path,args:['--version'],signal,timeoutMs:5000});
  if(!good(v))throw Error('gcov version unconfirmed');
  gcov={path,sha256:hash(await readFile(path)),version:v.output.trim()};
 }
 let goCover=null;
 if(language==='go'){
  const compilerDir=native.components.find(x=>x.path.endsWith('/compile')).path.replace(/\/compile$/,'');
  const path=await realpath(join(compilerDir,'cover')),meta=await lstat(path);
  if(!path.startsWith(compilerDir+'/')||!meta.isFile()||meta.size<1||meta.size>64*1024*1024)throw Error('Unregistered Go cover instrumenter');
  goCover={path,sha256:hash(await readFile(path))};
 }
 const body={language,native,gcov,goCover,sourceSha256:hash(source),configurationSha256,coverageTool:coverageTool(language),...(language==='typescript'?{emittedSha256:hash(emitFixedNodeArtifact(language,source.toString('utf8'))),harnessSha256:hash(await typedHarness())}:{})};
 return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
// The independent oracle uses a declarative ordered rejection table and
// direct reductions; it does not invoke or import either native fixture.
function reference(a){
 const header=a[0]===81,version=[1,2].includes(a[1]),payload=a.slice(3,-1),sum=a.slice(0,-1).reduce((x,y)=>x+y,0);
 const errors=[[a.length<4,'SHORT'],[!header,'MAGIC'],[!version,'VERSION'],[a[2]>12,'SIZE'],
 [a.length!==a[2]+4,'LENGTH'],[(sum%256)!==a.at(-1),'CHECKSUM'],[a[1]===1&&payload.length===0,'EMPTY'],
 [a[1]===2&&payload.length%2!==0,'PAIR_LENGTH'],[a[1]===2&&payload.some((v,i)=>i%2===0&&v===0),'ZERO_WEIGHT']];
 const failed=errors.find(e=>e[0]);if(failed)return [failed[1]];
 return a[1]===1?['TOTAL',payload.reduce((x,y)=>x+y,0)]:['WEIGHTED',payload.reduce((x,v,i)=>i%2===0?x+v*payload[i+1]:x,0)];
}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
function summarize(raw,config,language){
 if(!raw||Object.keys(raw).sort().join(',')!=='corpus,covered,rows'||!Array.isArray(raw.rows)||raw.rows.length<64||raw.rows.length>config.maxCases)throw Error('Unconfirmed native fuzz campaign');
 const covered=new Set(),seen=new Set(),statuses=new Set();let corpus=0,mismatch=0,positive=0,negative=0,mutated=0,mutationGains=0;
 const rows=raw.rows.map((row,index)=>{
  if(!row||Object.keys(row).sort().join(',')!=='gain,hex,ranges,value'||typeof row.hex!=='string'||!(/^(?:[0-9a-f]{2}){0,24}$/.test(row.hex))||seen.has(row.hex)||!Array.isArray(row.ranges)||row.ranges.length<1||row.ranges.length>128)throw Error('Invalid native fuzz row');
  if(index<config.seeds.length&&row.hex!==Buffer.from(config.seeds[index]).toString('hex'))throw Error('Fixed control changed');
  seen.add(row.hex);
  const validRange=language==='javascript'||language==='typescript'?/^\d{1,5}:\d{1,5}$/:isCompiled(language)?/^(?:L:\d{1,4}|B:\d{1,4}:\d{1,3})$/:language==='go'?/^G:\d{1,4}\.\d{1,4},\d{1,4}\.\d{1,4}$/:language==='java'?/^J:(?:0[1-9]|1[0-9]|2[0-3])$/:/^\d{1,4}$/;
  if(row.ranges.some((r,i)=>typeof r!=='string'||!validRange.test(r)||(i>0&&row.ranges[i-1]>=r)))throw Error('Native range mismatch');
  const diff=row.ranges.filter(r=>!covered.has(r));if(row.gain!==diff.length)throw Error('Unconfirmed coverage gain');
  if(diff.length||!corpus){corpus++;for(const r of diff)covered.add(r);}
  if(index>=config.seeds.length){mutated++;if(diff.length)mutationGains++;}
  const expected=reference([...Buffer.from(row.hex,'hex')]);if(!same(row.value,expected))mismatch++;
  statuses.add(expected[0]);if(['TOTAL','WEIGHTED'].includes(expected[0]))positive++;else negative++;
  return {...row,inputSha256:hash(Buffer.from(row.hex,'hex')),expected};
 });
 if(raw.covered!==covered.size||raw.corpus!==corpus||covered.size<12||corpus<5||statuses.size!==11||!positive||!negative||mutated<50)throw Error('Insufficient actual fuzz coverage');
 return {seed:config.seed,maxCases:config.maxCases,cases:rows.length,mutated,mutationGains,coveredRanges:covered.size,corpusCount:corpus,positive,negative,mismatch,observedStatuses:[...statuses].sort(),rows};
}
async function driveNativeCampaign(config,signal,observe){
 const covered=new Set(),seen=new Set(),corpus=[],rows=[];
 let state=config.seed>>>0;const next=()=>{state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;};
 const mutate=a=>{
  const b=[...a],mode=next()%5,i=next()%Math.max(1,b.length),v=next()%256;
  if(mode===0&&b.length)b[i]^=1<<(next()%8);else if(mode===1&&b.length)b.splice(i,1);else if(mode===2&&b.length<24)b.splice(i,0,v);else if(mode===3&&b.length)b[i]=v;else if(b.length<24)b.push(v);
  if(b.length>=4&&next()%2===0)b[b.length-1]=b.slice(0,-1).reduce((x,y)=>(x+y)&255,0);
  return b;
 };
 for(let i=0;i<config.maxCases;i++){
  if(signal?.aborted)throw Error('Cancelled native coverage campaign');
  let a=i<config.seeds.length?[...config.seeds[i]]:null;
  if(!a)for(let k=0;k<32;k++){a=mutate(corpus[next()%corpus.length]);if(!seen.has(Buffer.from(a).toString('hex')))break;}
  const hex=Buffer.from(a).toString('hex');if(seen.has(hex))continue;seen.add(hex);
  const {ranges,value}=await observe(hex);
  const observed=[...ranges].sort(),gain=observed.filter(r=>!covered.has(r));
  if(gain.length||!corpus.length){corpus.push(a);for(const r of gain)covered.add(r);}
  rows.push({hex,value,ranges:observed,gain:gain.length});
 }
 return {rows,covered:covered.size,corpus:corpus.length};
}
async function cCampaign(cwd,tool,source,config,signal,language){
 const stop=source.toString('utf8').split('\n').findIndex(l=>l.includes('END_FIXED_DECODER'))+1;
 if(stop<6)throw Error('Fixed decoder line boundary absent');
 return driveNativeCampaign(config,signal,async hex=>{
  for(const f of ['fixture.gcda',names[language]+'.gcov'])await rm(join(cwd,f),{force:true});
  const run=await runBoundedProcess({binary:join(cwd,'fixture'),args:[hex],cwd,signal,timeoutMs:3000,outputLimit:1024});
  if(!good(run))throw Error('Native coverage execution unconfirmed');
  const gcov=await runBoundedProcess({binary:tool.gcov.path,args:['-b','-c',names[language]],cwd,signal,timeoutMs:5000,outputLimit:4096});
  if(!good(gcov))throw Error('Native coverage tool unconfirmed');
  const p=join(cwd,names[language]+'.gcov'),meta=await lstat(p);if(!meta.isFile()||meta.size>32768)throw Error('Native coverage result budget');
  const text=(await readFile(p,'utf8')).split('\n'),ranges=new Set();let line=0;
  if(!text.some(l=>l.trim()==='-:    0:Runs:1'))throw Error('Native coverage was not reset');
  for(const entry of text){
   const row=entry.match(/^\s*(\d+|#####|=====|-)\s*:\s*(\d+):/);if(row){line=Number(row[2]);if(line>=5&&line<stop&&/^\d+$/.test(row[1])&&Number(row[1])>0)ranges.add('L:'+line);continue;}
   const branch=entry.match(/^branch\s+(\d+) taken (\d+)/);if(branch&&line>=5&&line<stop&&Number(branch[2])>0)ranges.add('B:'+line+':'+branch[1]);
  }

  return {ranges,value:JSON.parse(run.output)};
 });
}
const goModule='module testlab.local/coverage\n\ngo 1.27.5\n';
async function goCampaign(cwd,source,config,signal){
 const lines=source.toString('utf8').split('\n'),start=lines.findIndex(l=>l.startsWith('func decode'))+1,stop=lines.findIndex(l=>l.includes('END_FIXED_DECODER'))+1;
 if(start<1||stop<=start)throw Error('Fixed Go decoder range absent');
 const cov=join(cwd,'case-coverage'),resultPath=join(cwd,'coverage.txt');
 return driveNativeCampaign(config,signal,async hex=>{
  await rm(cov,{recursive:true,force:true});await mkdir(cov,{mode:0o700});await rm(resultPath,{force:true});
  const r=await runBoundedProcess({binary:'/usr/bin/env',args:['GOCOVERDIR='+cov,join(cwd,'fixture'),hex],cwd,signal,timeoutMs:5000,outputLimit:1024});
  if(!good(r))throw Error('Go native coverage execution unconfirmed');
  const report=await runBoundedProcess({binary:join(cwd,'covdata'),args:['textfmt','-i='+cov,'-o='+resultPath],cwd,signal,timeoutMs:5000,outputLimit:4096});
  if(!good(report))throw Error('Go native coverage tool unconfirmed');
  const meta=await lstat(resultPath);if(!meta.isFile()||meta.size>32768)throw Error('Go native coverage result budget');
  const rows=(await readFile(resultPath,'utf8')).trim().split('\n'),ranges=new Set();if(rows.shift()!=='mode: count')throw Error('Wrong Go coverage mode');
  for(const row of rows){
   const m=row.match(/^testlab\.local\/coverage\/fixture\.go:(\d+)\.(\d+),(\d+)\.(\d+) (\d+) (\d+)$/);
   if(!m)throw Error('Unexpected Go coverage row');
   if(Number(m[1])>=start&&Number(m[3])<stop&&Number(m[6])>0)ranges.add('G:'+m[1]+'.'+m[2]+','+m[3]+'.'+m[4]);
  }
  return {ranges,value:JSON.parse(r.output)};
 });
}
async function javaCampaign(cwd,tool,config,signal){
 return driveNativeCampaign(config,signal,async hex=>{
  const r=await runBoundedProcess({binary:tool.native.binary.path,args:['-Xmx32m','-XX:ActiveProcessorCount=1','-classpath',cwd,'Fixture',hex],cwd,signal,timeoutMs:5000,outputLimit:2048});
  if(!good(r))throw Error('JVM branch instrumentation unconfirmed');
  const parsed=JSON.parse(r.output);
  if(!parsed||Object.keys(parsed).sort().join(',')!=='ranges,value'||!Array.isArray(parsed.ranges)||new Set(parsed.ranges).size!==parsed.ranges.length||!parsed.ranges.every(x=>/^J:(?:0[1-9]|1[0-9]|2[0-3])$/.test(x)))throw Error('Invalid JVM branch hits');
  return parsed;
 });
}
export async function observeFixedNativeCoverageFuzz(input={}){
 if(!input||Object.keys(input).some(k=>!['language','revisionSha256','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(names,input.language)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.expectedToolchainSha256!=='string'||!sha.test(input.expectedToolchainSha256)||input.signal?.aborted)return block('INVALID_NATIVE_FUZZ_REQUEST');
 const {language,revisionSha256,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeCoverageFuzzToolchain({language,signal});}catch{return block('NATIVE_FUZZ_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('NATIVE_FUZZ_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-fixed-native-fuzz-'));
 try{
  const path=join(cwd,names[language]),cfg=join(cwd,'config.json'),campaigns=[];
  const source=await readFile(worker(language));if(hash(source)!==tool.sourceSha256)return block('NATIVE_FUZZ_SOURCE_CHANGED');
  await writeFile(path,source,{mode:0o600,flag:'wx'});
  let compiledDigest=null,coverageDigest=null,compiledFile='fixture';
  if(isCompiled(language)){
   const driver=tool.native.compilers.find(c=>c.language===language).components[0].path;
   const build=await runBoundedProcess({binary:driver,args:['--coverage',language==='c'?'-std=c11':'-std=c++17','-Wall','-Wextra','-Werror','-O0','-g0','-fprofile-prefix-map='+cwd+'=.','-Wl,--build-id=none','-o','fixture',names[language]],cwd,signal,timeoutMs:30000,outputLimit:8192});
   if(!good(build))return block('NATIVE_FUZZ_BUILD_UNCONFIRMED');
   compiledDigest=hash(await readFile(join(cwd,'fixture')));
  }
  if(language==='typescript'){
   compiledFile='decoder.cjs';const emitted=emitFixedNodeArtifact(language,source.toString('utf8')),harness=await typedHarness();
   if(hash(emitted)!==tool.emittedSha256||hash(harness)!==tool.harnessSha256)return block('NATIVE_FUZZ_EVIDENCE_CHANGED');
   await writeFile(join(cwd,compiledFile),emitted,{mode:0o400,flag:'wx'});await writeFile(join(cwd,'harness.mjs'),harness,{mode:0o400,flag:'wx'});
   compiledDigest=hash(emitted);
   if(!good(await runBoundedProcess({binary:tool.native.node.binary.path,args:['--check',join(cwd,compiledFile)],cwd,signal,timeoutMs:5000})))return block('NATIVE_FUZZ_BUILD_UNCONFIRMED');
  }
  if(language==='java'){
   const r=await runBoundedProcess({binary:tool.native.extra[0].path,args:['-g:none','-d',cwd,path],cwd,signal,timeoutMs:30000,outputLimit:8192});
   if(!good(r))return block('NATIVE_FUZZ_BUILD_UNCONFIRMED');
   compiledFile='Fixture.class';compiledDigest=hash(await readFile(join(cwd,compiledFile)));
  }
  if(language==='go'){
   await writeFile(join(cwd,'go.mod'),goModule,{mode:0o600,flag:'wx'});const cache=join(cwd,'cache');await mkdir(cache,{mode:0o700});
   const env=['GO111MODULE=on','GOWORK=off','GOTOOLCHAIN=local','GOENV=off','GOFLAGS=','GOPROXY=off','GOSUMDB=off','CGO_ENABLED=0','GOCACHE='+cache];
   for(const [out,args] of [['fixture',['-cover','-covermode=count','.']],['covdata',['cmd/covdata']]]){
    const r=await runBoundedProcess({binary:'/usr/bin/env',args:[...env,tool.native.go.binary.path,'build','-trimpath','-buildvcs=false','-ldflags=-buildid=','-o',out,...args],cwd,signal,timeoutMs:120000,outputLimit:8192});
    if(!good(r))return block('NATIVE_FUZZ_BUILD_UNCONFIRMED');
   }
   compiledDigest=hash(await readFile(join(cwd,'fixture')));coverageDigest=hash(await readFile(join(cwd,'covdata')));
  }
  for(const config of configurations){
   if(language==='java'){campaigns.push(summarize(await javaCampaign(cwd,tool,config,signal),config,language));continue;}
   if(language==='go'){campaigns.push(summarize(await goCampaign(cwd,source,config,signal),config,language));continue;}
   if(isCompiled(language)){
    campaigns.push(summarize(await cCampaign(cwd,tool,source,config,signal,language),config,language));continue;
   }
   await writeFile(cfg,JSON.stringify(config),{mode:0o600});
   const r=await runBoundedProcess({binary:language==='typescript'?tool.native.node.binary.path:tool.native.binary.path,args:language==='python'?['-I','-B',path,cfg]:[language==='typescript'?join(cwd,'harness.mjs'):path,cfg],cwd,signal,timeoutMs:15000,outputLimit:160000});
   if(!good(r))return block('NATIVE_FUZZ_EXECUTION_UNCONFIRMED');
   campaigns.push(summarize(JSON.parse(r.output),config,language));
  }
  if(signal?.aborted||hash(await readFile(path))!==tool.sourceSha256||(compiledDigest&&compiledDigest!==hash(await readFile(join(cwd,compiledFile))))||(language==='typescript'&&hash(await readFile(join(cwd,'harness.mjs')))!==tool.harnessSha256)||(coverageDigest&&(coverageDigest!==hash(await readFile(join(cwd,'covdata')))||hash(await readFile(join(cwd,'go.mod')))!==hash(goModule)))||(await registerNativeCoverageFuzzToolchain({language,signal})).toolchainSha256!==expectedToolchainSha256)return block('NATIVE_FUZZ_EVIDENCE_CHANGED');
  return {status:campaigns.some(c=>c.mismatch)?'FIXED_NATIVE_FUZZ_MISMATCH':'FIXED_NATIVE_FUZZ_MATCHED',language,scope:{fixtureId:'fixed-native-coverage-fuzz',revisionSha256,toolchainSha256:expectedToolchainSha256,sourceSha256:tool.sourceSha256,configurationSha256},coverageTool:tool.coverageTool,...(['java','typescript'].includes(language)?{instrumentedArtifactSha256:compiledDigest}:{}),campaigns,...flags};
 }catch{return block('NATIVE_FUZZ_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
export function validateNativeCoverageFuzzReport(r,language,revisionSha256,toolchainSha256){
 if(!r||!Object.hasOwn(names,language)||r.language!==language||r.status!=='FIXED_NATIVE_FUZZ_MATCHED'||Object.entries(flags).some(([k,v])=>r[k]!==v)||r.scope?.fixtureId!=='fixed-native-coverage-fuzz'||r.scope.revisionSha256!==revisionSha256||r.scope.toolchainSha256!==toolchainSha256||!sha.test(r.scope.sourceSha256??'')||r.scope.configurationSha256!==configurationSha256||r.coverageTool!==coverageTool(language)||(['java','typescript'].includes(language)?!sha.test(r.instrumentedArtifactSha256??''):r.instrumentedArtifactSha256!==undefined)||!Array.isArray(r.campaigns)||r.campaigns.length!==configurations.length)return false;
 try{if(language==='typescript'){const source=readFileSync(worker(language),'utf8');if(hash(source)!==r.scope.sourceSha256||hash(emitFixedNodeArtifact(language,source))!==r.instrumentedArtifactSha256)return false;}return r.campaigns.every((c,i)=>{
  const raw={rows:c.rows.map(({hex,value,ranges,gain})=>({hex,value,ranges,gain})),covered:c.coveredRanges,corpus:c.corpusCount};
  return c.mismatch===0&&same(c,summarize(raw,configurations[i],language));
 });}catch{return false;}
}
