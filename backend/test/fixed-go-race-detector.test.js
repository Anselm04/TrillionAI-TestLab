import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFixedGoRaceToolchain,observeFixedGoRace,validateFixedGoRaceReport} from '../src/fixed-go-race-detector.js';
test('actual Go native race detector distinguishes atomic control from fixed concurrent unsynchronized writes',{skip:!process.env.TESTLAB_GO_DEPENDENCY_BIN,timeout:360000},async()=>{
 const tool=await registerFixedGoRaceToolchain(),revisionSha256='a'.repeat(64),req={revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const a=await observeFixedGoRace(req);assert.equal(a.status,'FIXED_GO_RACE_MATCHED',JSON.stringify(a));
 assert.deepEqual(a.records.map(v=>[v.mode,v.exitCode,v.finalValue,v.raceDetected]),[['safe',0,2,false],['race',66,1,true]]);
 assert.equal(validateFixedGoRaceReport(a,revisionSha256,tool.toolchainSha256),true);assert.equal(a.executedCustomerSource,false);
 const b=await observeFixedGoRace(req);assert.deepEqual(a,b);
});
