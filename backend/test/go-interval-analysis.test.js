import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerGoIntervalToolchain,analyzeGoIntegerIntervals,verifyGoIntegerInterval} from '../src/go-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const enabled=process.env.TESTLAB_GO_INTERVAL_WORKER||process.env.TESTLAB_GO_SYNTAX;
test('actual pinned Go parser and int64 type checker normalize closed submitted branches and exact source ranges',{skip:!enabled,timeout:60000},async()=>{
 const tool=await registerGoIntervalToolchain(),request=(source,inputs={x:{min:-2,max:7}})=>({source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path:'closed.go',inputs,expectedToolchainSha256:tool.toolchainSha256});
 const source='package probe\n// Māori original source\nfunc probe(x int64) int64 { y := x+int64(1); return y }';
 const blocked=await analyzeGoIntegerIntervals(request(source));assert.equal(blocked.status,'BLOCKED');assert.equal(blocked.reason,'UNSUPPORTED_INTERVAL_EXPRESSION');
 const program='package probe\n// Māori original source\nfunc probe(x int64) int64 { var y int64 = x+1; if y<5 { y=y*2 } else { y=y-1 }; return y }';
 const r=await analyzeGoIntegerIntervals(request(program));assert.equal(r.status,'INTERVALS_OBSERVED',JSON.stringify(r));
 assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.scope.sourceAttribution,'EXACT_GO_STATEMENT_RANGE');assert.equal(r.executedCustomerSource,false);
 assert.ok(r.trace.every(x=>x.sourceStatementRange.path==='closed.go'));const returned=r.trace.find(x=>x.kind==='RETURN').sourceStatementRange;
 assert.equal(Buffer.from(program).subarray(returned.startByte,returned.endByte).toString(),'return y');
 assert.ok(r.trace.some(x=>x.kind==='ASSIGN'&&x.name==='y'));
 const loop='package probe\nfunc probe(x int64) int64 { for x<5 { x=x+1 }; return x }';
 const l=await analyzeGoIntegerIntervals(request(loop,{x:{min:0,max:2}}));assert.equal(l.status,'INTERVALS_OBSERVED',JSON.stringify(l));assert.deepEqual(l.returnInterval,{min:5,max:5});
 for(const bad of ['package probe\nfunc probe(x int64) int64 { return x+unknown }','package probe\nfunc probe(x int64) int64 { if x<0 { panic("bad") }; return x }','package probe\nfunc probe(x int64) int64 { return x/2 }','package probe\nfunc probe(x uint64) uint64 { return x }','package probe\nfunc probe(x int64) int64 { if x<0 { y:=x; x=y }; return x }']){
  assert.notEqual((await analyzeGoIntegerIntervals(request(bad))).status,'INTERVALS_OBSERVED');
 }
 assert.notEqual((await analyzeGoIntegerIntervals(request('package probe\nfunc probe(x int64) int64 { return x+1 }',{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}))).status,'INTERVALS_OBSERVED');
 assert.equal((await analyzeGoIntegerIntervals({...request(program),expectedToolchainSha256:'b'.repeat(64)})).reason,'GO_INTERVAL_TOOLCHAIN_MISMATCH');
});

test('actual pinned Z3 independently checks submitted Go normalized closed integer interval and false narrow bound',{skip:!enabled||!process.env.TESTLAB_Z3_LIBRARY,timeout:60000},async()=>{
 const tool=await registerGoIntervalToolchain(),source='package probe\nfunc probe(x int64) int64 { var y int64 = x+1; if y<5 { y=y*2 } else { y=y-1 }; return y }';
 const input={source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path:'closed.go',inputs:{x:{min:-2,max:7}},expectedToolchainSha256:tool.toolchainSha256};
 const config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const r=await verifyGoIntegerInterval(input,config);assert.equal(r.status,'CLOSED_GO_INTERVAL_MODEL_VERIFIED',JSON.stringify(r));assert.deepEqual(r.returnInterval,{min:-2,max:8});assert.equal(r.sourceProved,false);assert.equal(r.scope.sourceSha256,input.sourceSha256);assert.equal(r.solver.status,'unsat');
 const wrong=await verifyGoIntegerInterval(input,config,{claimedInterval:{min:0,max:7}});assert.equal(wrong.status,'INCONCLUSIVE');assert.equal(wrong.reason,'ABSTRACT_BOUND_OR_SAFE_INTERMEDIATE_VIOLATION');
});
