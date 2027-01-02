import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {analyzeClosedIntegerIntervals} from '../src/closed-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),revisionSha256='a'.repeat(64);
const analyze=(source,inputs,path='fixture.ts')=>analyzeClosedIntegerIntervals({source,sourceSha256:hash(source),revisionSha256,path,inputs});
test('actual pinned TypeScript/JavaScript AST interval transfer joins refined branches and encloses independently enumerated outputs',()=>{
 const src='function probe(x: number): number { let y = x + 1; if (y < 5) { y = y * 2; } else { y = y - 1; } return y; }';
 const result=analyze(src,{x:{min:-2,max:7}});assert.equal(result.status,'INTERVALS_OBSERVED',JSON.stringify(result));assert.deepEqual(result.returnInterval,{min:-2,max:8});
 const concrete=Array.from({length:10},(_,i)=>i-2).map(x=>{let y=x+1;return y<5?y*2:y-1;});assert.ok(concrete.every(v=>v>=result.returnInterval.min&&v<=result.returnInterval.max));
 const simple=analyze(src.replaceAll(': number',''),{x:{min:-2,max:7}},'fixture.js');assert.deepEqual(simple.returnInterval,result.returnInterval);
 assert.equal(result.executedCustomerSource,false);assert.equal(result.terminationProved,false);
 assert.ok(result.trace.some(x=>x.kind==='BRANCH'&&x.trueAbstractReachable&&x.falseAbstractReachable));
});
test('closed loops converge by bounded interval fixed point or guarded widening without claiming termination',()=>{
 const result=analyze('function probe(x: number): number { let y = x; while (y < 5) { y = y + 1; } return y; }',{x:{min:0,max:2}});
 assert.equal(result.status,'INTERVALS_OBSERVED',JSON.stringify(result));assert.deepEqual(result.returnInterval,{min:5,max:5});assert.equal(result.terminationProved,false);
 const large=analyze('function probe(x: number): number { let y = x; while (y < 1000000) { y = y + 1; } return y; }',{x:{min:0,max:0}});
 assert.equal(large.status,'INTERVALS_OBSERVED',JSON.stringify(large));assert.ok(large.returnInterval.min<=1000000&&large.returnInterval.max>=1000000);assert.ok(large.trace.some(x=>x.kind==='LOOP'&&x.widened));
 const stuck=analyze('function probe(x: number): number { while (x < 5) { x = x; } return x; }',{x:{min:1,max:2}});
 assert.equal(stuck.status,'INCONCLUSIVE');assert.equal(stuck.reason,'NO_ABSTRACT_RETURN');
});
test('overflow, unsupported coercion, unbound symbols, side effects and unpinned input cannot create an interval verdict',()=>{
 const wrap=analyze('function probe(x: number): number { return x + 1; }',{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}});
 assert.equal(wrap.status,'INCONCLUSIVE');assert.equal(wrap.reason,'SAFE_INTEGER_RANGE_UNCONFIRMED');assert.equal(wrap.returnInterval,undefined);
 for(const src of ['function probe(x: number) { return x / 2; }','function probe(x: number) { return missing + x; }','function probe(x: number) { return Math.abs(x); }','function probe(x: number) { const y = x; y = 1; return y; }','function probe(x: number) { let y = x; if(y<0){let y=2;}return y; }','import x from "outside"; function probe(a: number){return a;}']){
  assert.notEqual(analyze(src,{x:{min:0,max:5}}).status,'INTERVALS_OBSERVED',src);
 }
 assert.equal(analyze('function probe(x: number){return x;}',{x:{min:5,max:1}}).status,'BLOCKED');
});

test('independent finite exhaustive arithmetic controls check branch comparison boundaries and interval soundness',()=>{
 for(const factor of [-3,-1,0,2,4])for(const offset of [-3,0,5])for(const bound of [-2,0,4]){
  const source='function probe(x: number): number { let y = x * ('+factor+') + ('+offset+'); if(y < ('+bound+')) { y = y * 2; } else { y = y - 1; } return y; }';
  // Use unparenthesized literal bounds, the declared condition profile.
  const fixed=source.replace('y < ('+bound+')','y < '+bound);
  for(const range of [{min:-3,max:3},{min:0,max:0},{min:2,max:5}]){
   const result=analyze(fixed,{x:range});assert.equal(result.status,'INTERVALS_OBSERVED',JSON.stringify(result));
   for(let x=range.min;x<=range.max;x++){
    const y=BigInt(x)*BigInt(factor)+BigInt(offset),actual=Number(y<BigInt(bound)?2n*y:y-1n);
    assert.ok(actual>=result.returnInterval.min&&actual<=result.returnInterval.max,JSON.stringify({factor,offset,bound,range,actual,interval:result.returnInterval}));
   }
  }
 }
 const equality=analyze('function probe(x: number) { let y=x; if(y === 0){y=7;}else{y=y+1;}return y; }',{x:{min:-1,max:1}});
 assert.equal(equality.status,'INTERVALS_OBSERVED');assert.ok(equality.returnInterval.min<=0&&equality.returnInterval.max>=7);
});
