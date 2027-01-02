import {test} from 'node:test';
import assert from 'node:assert/strict';
import {roundBinary64,finiteBinary64Rational,deriveFixedNumericalOracle} from '../src/binary64-rational-oracle.js';
test('independent rational arithmetic confirms selected native binary64 expectations without floating point',()=>{
 assert.deepEqual(deriveFixedNumericalOracle(),{'decimal-sum':'3fd3333333333334',cancellation:'0000000000000000','sqrt-two':'3ff6a09e667f3bcd','one-third':'3fd5555555555555',overflow:'7ff0000000000000',underflow:'0000000000000000','negative-zero':'8000000000000000','integer-as-double':'4340000000000000'});
 assert.equal(roundBinary64(1n,1n<<1075n),'0000000000000000');assert.equal(roundBinary64(3n,1n<<1075n),'0000000000000002');
 assert.equal(roundBinary64((1n<<53n)+1n,1n<<53n),'3ff0000000000000');
 assert.equal(roundBinary64((1n<<53n)+3n,1n<<53n),'3ff0000000000002');
 assert.equal(roundBinary64(-1n,1n<<1075n),'8000000000000000');
 for(const encoding of ['0000000000000000','8000000000000000','0010000000000000','000fffffffffffff','7fefffffffffffff','3fd5555555555555']){
  const r=finiteBinary64Rational(encoding);assert.equal(roundBinary64(r.n,r.d,{negativeZero:r.negativeZero}),encoding);
 }
 assert.throws(()=>roundBinary64(1n,0n));assert.throws(()=>finiteBinary64Rational('7ff0000000000000'));
});
