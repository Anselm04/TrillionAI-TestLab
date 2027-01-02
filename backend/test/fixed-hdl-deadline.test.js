import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFixedHdlDeadlineToolchain,observeFixedHdlDeadline,validateHdlDeadlineReport} from '../src/fixed-hdl-deadline.js';
const enabled=language=>Boolean(language==='vhdl'?process.env.TESTLAB_GHDL_BIN:process.env.TESTLAB_IVERILOG_BIN)||process.env.TESTLAB_ADDITIONAL_NATIVE_LANGUAGES?.split(',').includes(language);
for(const language of ['verilog','systemverilog','vhdl'])test('actual '+language+' simulation confirms fixed cycle deadlines and rejects delayed completion',{skip:!enabled(language),timeout:120000},async()=>{
 const tool=await registerFixedHdlDeadlineToolchain({language}),revisionSha256='a'.repeat(64),req={language,revisionSha256,expectedToolchainSha256:tool.toolchainSha256};
 const result=await observeFixedHdlDeadline(req);
 assert.equal(result.status,'FIXED_HDL_DEADLINE_MATCHED',JSON.stringify(result));assert.equal(result.physicalHardwareQualified,false);
 assert.deepEqual(result.variants.map(v=>[v.id,v.latencies,v.missedDeadlines]),[['baseline',[2,2],0],['delayed',[3,3],2]]);
 assert.ok(result.variants.every(v=>v.cycles.length===10&&typeof v.artifactSha256==='string'));
 const repeated=await observeFixedHdlDeadline(req);
 assert.equal(repeated.status,'FIXED_HDL_DEADLINE_MATCHED');assert.deepEqual(result.variants.map(v=>v.cycles),repeated.variants.map(v=>v.cycles));
 assert.equal(validateHdlDeadlineReport(result,language,revisionSha256,tool.toolchainSha256),true);
 const tampered=structuredClone(result);tampered.variants[1].missedDeadlines=0;
 assert.equal(validateHdlDeadlineReport(tampered,language,revisionSha256,tool.toolchainSha256),false);
});
