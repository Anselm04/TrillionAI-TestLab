import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from '../src/bounded-process.js';
import {runFixedProtobufCoverageFuzz} from '../src/protobuf-coverage-fuzz.js';
test('actual V8 coverage-guided synthetic protobuf mutation campaign checks native independent decode',async()=>{
 for(const seed of [0x12345678,0x7f123456,0x9abc1234]){
 const worker=await runBoundedProcess({binary:process.execPath,args:[fileURLToPath(new URL('../tools/run-fixed-protobuf-fuzz.mjs',import.meta.url)),String(seed),'256'],timeoutMs:15000,outputLimit:128000});
 assert.equal(worker.status,'COMMAND_SUCCEEDED',worker.output);const r=JSON.parse(worker.output);
 assert.equal(r.status,'FIXED_FUZZ_CAMPAIGN_MATCHED',JSON.stringify(r));
 assert.ok(r.cases>=150&&r.cases<=256);assert.equal(r.accepted+r.rejected,r.cases);assert.equal(r.referenceRejected+r.outsideProfile,r.rejected);
 assert.equal(r.mismatch,0);assert.ok(r.coveredRanges>10);assert.ok(r.coverageAdditions>1);assert.ok(r.corpusCount>1);assert.ok(r.accepted>1&&r.rejected>1&&r.referenceRejected>1&&r.outsideProfile>1);
 assert.ok(r.observations.some(x=>x.coverageGain===0));assert.ok(r.observations.some(x=>x.coverageGain>0));
 assert.equal(r.executedCustomerSource,false);assert.equal(r.productionReady,false);
 }
 for(const config of [{seed:0,maxCases:128},{seed:1,maxCases:257},{seed:1,maxCases:128,source:'foreign'}])assert.equal((await runFixedProtobufCoverageFuzz(config)).status,'BLOCKED');
 const abort=new AbortController();abort.abort();assert.equal((await runFixedProtobufCoverageFuzz({seed:1,maxCases:128,signal:abort.signal})).status,'BLOCKED');
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('bounded coverage-guided wire campaign attaches only to actual protobuf differential and fuzz criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(e=>e.profileId==='registered-fixed-protobuf-coverage-fuzz');assert.equal(Boolean(e),l.id==='protobuf'&&['LANG-31','LANG-32'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
