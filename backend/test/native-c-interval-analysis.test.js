import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerNativeCIntervalToolchain,analyzeNativeCIntegerIntervals,verifyNativeCIntegerInterval,proveNativeCIntegerLoopProgress} from '../src/native-c-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const enabled=process.env.TESTLAB_OBJC_CLANG_BIN||process.env.TESTLAB_SPECIALIZED_LANGUAGES?.split(',').includes('objective-c');
for(const language of ['c','cpp'])test('actual native Clang '+language+' submitted signed long long intervals and solver ranking',{skip:!enabled,timeout:120000},async()=>{
 const tool=await registerNativeCIntervalToolchain({language}),req=(source,inputs={x:{min:-2,max:7}})=>({language,source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path:'fixture.'+language,inputs,expectedToolchainSha256:tool.toolchainSha256});
 const source='// Māori original\nlong long f(long long x){long long y=x+1;if(y<5){y=y*2LL;}else{y=y-1;}return y;}';
 const r=await analyzeNativeCIntegerIntervals(req(source));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.executedCustomerSource,false);assert.equal(r.scope.sourceAttribution,'EXACT_'+language.toUpperCase()+'_STATEMENT_RANGE');
 const ret=r.trace.at(-1).sourceStatementRange;assert.equal(Buffer.from(source).subarray(ret.startByte,ret.endByte).toString(),'return y');
 for(const bad of ['#include <stdio.h>\nlong long f(long long x){return x;}','long long f(long long x){return x/2;}','long long f(long long x){if(x<0){long long y=x;x=y;}return x;}','unsigned long long f(unsigned long long x){return x;}','long long f(long long x){return x+unknown(x);}','long long f(long long x){return x+1u;}']){
  assert.notEqual((await analyzeNativeCIntegerIntervals(req(bad))).status,'INTERVALS_OBSERVED',bad);
 }
 if(config.library){
  const proof=await verifyNativeCIntegerInterval(req(source),config);assert.equal(proof.status,'CLOSED_NATIVE_C_INTERVAL_MODEL_VERIFIED',JSON.stringify(proof));assert.equal(proof.sourceProved,false);
  assert.equal((await verifyNativeCIntegerInterval(req(source),config,{claimedInterval:{min:0,max:7}})).status,'INCONCLUSIVE');
  const loop='long long f(long long x){while(x<5){x=x+2LL;}return x;}';
  const progress=await proveNativeCIntegerLoopProgress(req(loop,{x:{min:-3,max:7}}),config);assert.equal(progress.status,'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED',JSON.stringify(progress));assert.equal(progress.proof.bound,4);
 }
});

for(const language of ['c','cpp'])test('actual submitted '+language+' interval and monotone progress are registered protected sample profiles',{skip:!enabled,timeout:90000},async()=>{
 const {sampleAssuranceAdapter}=await import('../src/sample-assurance-adapters.js'),{sampleDefinition}=await import('../src/isolated-sample-assurance.js');
 const tool=await registerNativeCIntervalToolchain({language});
 const options={inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256,binary:tool.native.compiler.path,...(tool.native.library?{library:tool.native.library}:{})};
 const adapter=sampleAssuranceAdapter(language+'-closed-integer-interval',{...options,expectedInterval:{min:-2,max:8}}),sample={path:'fixture.'+language,revisionSha256:'a'.repeat(64),source:Buffer.from('long long f(long long x){long long y=x+1;if(y<5){y=y*2LL;}else{y=y-1;}return y;}')};
 const {bound}=sampleDefinition(adapter,sample),r=await adapter.observe(bound);assert.equal(r.status,'INTERVAL_BOUND_CONFIRMED',JSON.stringify(r));assert.equal(r.executed,false);assert.deepEqual(adapter.canonicalize(r,bound),r);
 if(config.library){
  const loop=sampleAssuranceAdapter(language+'-closed-loop-progress',{...options,inputs:{x:{min:-3,max:7}},maxIterations:4,solver:config}),s={...sample,source:Buffer.from('long long f(long long x){while(x<5){x=x+2LL;}return x;}')};
  const b=sampleDefinition(loop,s).bound,o=await loop.observe(b);assert.equal(o.status,'LOOP_BOUND_CONFIRMED',JSON.stringify(o));assert.equal(o.observation.proof.bound,4);
 }
});
