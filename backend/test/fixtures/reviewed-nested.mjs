import {test,describe} from 'node:test';
import assert from 'node:assert/strict';

describe('bounded suite',()=>{
 test('named # SKIP marker',async t=>{
  await t.test('first',()=>assert.equal(1,1));
  await t.test('second',()=>assert.equal(process.argv[2]==='failure',false));
 });
 test('third',()=>assert.ok(true));
});
test('another root',()=>assert.ok(true));
