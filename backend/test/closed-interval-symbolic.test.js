import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyClosedIntegerInterval} from '../src/closed-interval-symbolic.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const request=(source,path='fixture.ts')=>({source,sourceSha256:hash(source),revisionSha256:'a'.repeat(64),path,inputs:{x:{min:-2,max:7}}});
test('pinned Z3 independently checks exact submitted closed JS/TS branch interval and safe intermediate arithmetic',{skip:!config.library,timeout:60000},async()=>{
 const source='function probe(x: number): number { let y=x+1; if(y<5){y=y*2;}else{y=y-1;} return y; }';
 const result=await verifyClosedIntegerInterval(request(source),config);
 assert.equal(result.status,'CLOSED_INTERVAL_MODEL_VERIFIED',JSON.stringify(result));assert.deepEqual(result.returnInterval,{min:-2,max:8});assert.equal(result.sourceProved,false);assert.equal(result.executedCustomerSource,false);assert.equal(result.solver.status,'unsat');
 const js=await verifyClosedIntegerInterval(request(source.replaceAll(': number',''),'fixture.js'),config);assert.equal(js.status,'CLOSED_INTERVAL_MODEL_VERIFIED');
 const narrowed=await verifyClosedIntegerInterval(request(source),config,{claimedInterval:{min:0,max:7}});
 assert.equal(narrowed.status,'INCONCLUSIVE');assert.equal(narrowed.reason,'ABSTRACT_BOUND_OR_SAFE_INTERMEDIATE_VIOLATION');
 const loop=await verifyClosedIntegerInterval(request('function probe(x: number){while(x<5){x=x+1;} return x;}'),config);
 assert.equal(loop.status,'INCONCLUSIVE');assert.equal(loop.reason,'SYMBOLIC_LOOP_UNSUPPORTED');
 const invalid=await verifyClosedIntegerInterval(request('function probe(x: number){return unknown(x); }'),config);assert.notEqual(invalid.status,'CLOSED_INTERVAL_MODEL_VERIFIED');
 assert.equal((await verifyClosedIntegerInterval(request(source),{...config,librarySha256:'a'.repeat(64)})).status,'INCONCLUSIVE');
});
