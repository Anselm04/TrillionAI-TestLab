import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {registerPythonIntervalToolchain,analyzePythonIntegerIntervals} from '../src/python-interval-analysis.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
test('actual pinned CPython AST normalizes closed signed integer branches and loops with exact original statement ranges',{skip:!process.env.TESTLAB_PYTHON_SCALAR_BIN},async()=>{
 const tool=await registerPythonIntervalToolchain(),revisionSha256='a'.repeat(64),request=(source,inputs)=>({source,sourceSha256:hash(source),revisionSha256,path:'fixture.py',inputs,expectedToolchainSha256:tool.toolchainSha256});
 const source='def probe(x: int) -> int:\n    y = x + 1\n    if y < 5:\n        y = y * 2\n    else:\n        y = y - 1\n    return y\n';
 const result=await analyzePythonIntegerIntervals(request(source,{x:{min:-2,max:7}}));assert.equal(result.status,'INTERVALS_OBSERVED',JSON.stringify(result));assert.deepEqual(result.returnInterval,{min:-2,max:8});assert.equal(result.executedCustomerSource,false);
 assert.ok(result.trace.some(t=>t.kind==='ASSIGN'&&t.name==='y'));
 const ret=result.trace.find(t=>t.kind==='RETURN');assert.equal(Buffer.from(source).subarray(ret.sourceStatementRange.startByte,ret.sourceStatementRange.endByte).toString(),'return y');
 const loop='def probe(x):\n    while x < 5:\n        x = x + 1\n    return x\n';
 assert.deepEqual((await analyzePythonIntegerIntervals(request(loop,{x:{min:0,max:2}}))).returnInterval,{min:5,max:5});
 for(const bad of ['def probe(x):\n    return x / 2\n','def probe(x):\n    return eval(x)\n','def probe(x):\n    if x < 0:\n        y = 2\n    return x\n','def probe(x):\n    return missing + x\n'])assert.notEqual((await analyzePythonIntegerIntervals(request(bad,{x:{min:0,max:5}}))).status,'INTERVALS_OBSERVED');
 const overflow=await analyzePythonIntegerIntervals(request('def probe(x):\n    return x + 1\n',{x:{min:Number.MAX_SAFE_INTEGER,max:Number.MAX_SAFE_INTEGER}}));
 assert.equal(overflow.status,'INCONCLUSIVE');assert.equal(overflow.reason,'SAFE_INTEGER_RANGE_UNCONFIRMED');assert.ok(overflow.sourceStatementRange);
});
