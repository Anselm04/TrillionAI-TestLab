import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerJavaIntervalToolchain,analyzeJavaIntegerIntervals,verifyJavaIntegerInterval,proveJavaIntegerLoopProgress} from '../src/java-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
test('actual javac 21 submitted long integer syntax and symbol analysis, exact byte attribution and native-normalized proof',{skip:!process.env.TESTLAB_JAVA_BIN,timeout:180000},async()=>{
 const tool=await registerJavaIntervalToolchain(),req=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path:'Fixture.java',inputs,expectedToolchainSha256:tool.toolchainSha256});
 const source='// Māori\nclass Fixture { static long f(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;} }';
 const r=await analyzeJavaIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.scope.sourceAttribution,'EXACT_JAVA_STATEMENT_RANGE');
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(Buffer.from(source).subarray(ret.startByte,ret.endByte).toString(),'return y;');
 for(const bad of ['class Fixture {static long f(long x){return unknown(x);}}','class Fixture {static long f(long x){return x/2;}}','class Fixture {static long f(long x){if(x<1){long y=x;x=y;}return x;}}','class Fixture {static int f(int x){return x;}}']){
  assert.notEqual((await analyzeJavaIntegerIntervals(req(bad))).status,'INTERVALS_OBSERVED');
 }
 if(config.library){
  const proof=await verifyJavaIntegerInterval(req(source),config);assert.equal(proof.status,'CLOSED_JAVA_INTERVAL_MODEL_VERIFIED',JSON.stringify(proof));assert.equal(proof.sourceProved,false);
  assert.equal((await verifyJavaIntegerInterval(req(source),config,{claimedInterval:{min:0,max:7}})).status,'INCONCLUSIVE');
  const loop='class Fixture {static long f(long x){while(x<5){x=x+2L;}return x;}}';
  const progress=await proveJavaIntegerLoopProgress(req(loop,{x:{min:-3,max:7}}),config);assert.equal(progress.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(progress));assert.equal(progress.proof.bound,4);
 }
});

test('actual Java submitted interval and ranking bind registered sample role options and expected bounds',{skip:!process.env.TESTLAB_JAVA_BIN,timeout:120000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{sampleDefinition}=await import('../src/isolated-sample-assurance.js');
 const tool=await registerJavaIntervalToolchain(),options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.components.launcher.path};
 const adapter=sampleAssuranceAdapter('java-closed-integer-interval',{...options,expectedInterval:{min:-2,max:8}}),sample={path:'Fixture.java',revisionSha256:'a'.repeat(64),source:Buffer.from('class Fixture { static long f(long x){long y=x+1;if(y<5){y=y*2L;}else{y=y-1;}return y;} }')};
 const {bound}=sampleDefinition(adapter,sample),r=await adapter.observe(bound);assert.equal(r.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(r));assert.equal(r.executed,false);assert.deepEqual(adapter.canonicalize(r,bound),r);
 if(config.library){
  const loop=sampleAssuranceAdapter('java-closed-loop-progress',{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver:config}),s={...sample,source:Buffer.from('class Fixture {static long f(long x){while(x<5){x=x+2L;}return x;}}')};
  const b=sampleDefinition(loop,s).bound,o=await loop.observe(b);assert.equal(o.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(o));assert.equal(o.observation.proof.bound,4);
 }
});
