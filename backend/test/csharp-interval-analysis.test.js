import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerCSharpIntervalToolchain,analyzeCSharpIntegerIntervals,verifyCSharpIntegerInterval,proveCSharpIntegerLoopProgress} from '../src/csharp-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
test('actual pinned Roslyn submitted signed long syntax, type binding, original range and model verification',{skip:!process.env.TESTLAB_DOTNET_BIN,timeout:240000},async()=>{
 const tool=await registerCSharpIntervalToolchain(),req=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path:'Fixture.cs',inputs,expectedToolchainSha256:tool.toolchainSha256});
 const source='// Māori\nstatic class Fixture { static long F(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;} }';
 const r=await analyzeCSharpIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.scope.sourceAttribution,'EXACT_CSHARP_STATEMENT_RANGE');
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(Buffer.from(source).subarray(ret.startByte,ret.endByte).toString(),'return y;');
 for(const bad of ['static class Fixture {static long F(long x){return Unknown(x);}}','static class Fixture {static long F(long x){return x/2;}}','static class Fixture {static long F(long x){if(x<1){long y=x;x=y;}return x;}}','static class Fixture {static int F(int x){return x;}}']){
  assert.notEqual((await analyzeCSharpIntegerIntervals(req(bad))).status,'INTERVALS_OBSERVED');
 }
 if(config.library){
  const proof=await verifyCSharpIntegerInterval(req(source),config);assert.equal(proof.status,'CLOSED_CSHARP_INTERVAL_MODEL_VERIFIED',JSON.stringify(proof));assert.equal(proof.sourceProved,false);
  assert.equal((await verifyCSharpIntegerInterval(req(source),config,{claimedInterval:{min:0,max:7}})).status,'INCONCLUSIVE');
  const loop='static class Fixture {static long F(long x){while(x<5){x=x+2L;}return x;}}';
  const progress=await proveCSharpIntegerLoopProgress(req(loop,{x:{min:-3,max:7}}),config);assert.equal(progress.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(progress));assert.equal(progress.proof.bound,4);
 }
});

test('actual C# interval and monotone progress registered sample role options bind approved bounds',{skip:!process.env.TESTLAB_DOTNET_BIN,timeout:120000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{sampleDefinition}=await import('../src/isolated-sample-assurance.js');
 const tool=await registerCSharpIntervalToolchain(),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.binary.path};
 const adapter=sampleAssuranceAdapter('csharp-closed-integer-interval',{...options,expectedInterval:{min:-2,max:8}}),sample={path:'Fixture.cs',revisionSha256:'a'.repeat(64),source:Buffer.from('static class Fixture { static long F(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;} }')};
 const bound=sampleDefinition(adapter,sample).bound,r=await adapter.observe(bound);assert.equal(r.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(r));assert.equal(r.executed,false);assert.deepEqual(adapter.canonicalize(r,bound),r);
 if(config.library){
  const loop=sampleAssuranceAdapter('csharp-closed-loop-progress',{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver:config}),s={...sample,source:Buffer.from('static class Fixture {static long F(long x){while(x<5){x=x+2L;}return x;}}')};
  const b=sampleDefinition(loop,s).bound,o=await loop.observe(b);assert.equal(o.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(o));assert.equal(o.observation.proof.bound,4);
 }
});

test('direct trusted Roslyn helper works under the minimal isolated role environment without SDK restore or build servers',{skip:!process.env.TESTLAB_DOTNET_BIN,timeout:60000},async()=>{
 const {spawnSync}=await import('node:child_process'),{mkdtemp,rm}=await import('node:fs/promises'),{tmpdir}=await import('node:os'),{join}=await import('node:path');
 const tool=await registerCSharpIntervalToolchain(),cwd=await mkdtemp(join(tmpdir(),'testlab-csharp-role-test-'));
 try{
  const script=`import {createHash} from 'node:crypto';import {analyzeCSharpIntegerIntervals} from ${JSON.stringify(new URL('../src/csharp-interval-analysis.js',import.meta.url).href)};
process.umask(0o077);const [binary,pin]=process.argv.slice(1);const source='static class Fixture {static long F(long x){return x+1L;}}';
const result=await analyzeCSharpIntegerIntervals({source,sourceSha256:createHash('sha256').update(source).digest('hex'),path:'Fixture.cs',revisionSha256:'a'.repeat(64),expectedToolchainSha256:pin,inputs:{x:{min:0,max:3}}},{dotnetPath:binary});console.log(JSON.stringify(result));`;
  const observed=spawnSync(process.execPath,['--input-type=module','-e',script,tool.native.binary.path,tool.toolchainSha256],{cwd,env:{PATH:'/usr/bin:/bin',LANG:'C.UTF-8'},encoding:'utf8',timeout:30000});
  assert.equal(observed.status,0,observed.stderr);const r=JSON.parse(observed.stdout);assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:1,max:4});
 }finally{await rm(cwd,{recursive:true,force:true});}
});
