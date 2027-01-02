import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {observeTypedInformationFlow} from '../src/typed-information-flow.js';
const hash=s=>createHash('sha256').update(s).digest('hex'),revisionSha256='a'.repeat(64);
const policy={entryFunction:'entry',sensitiveParameters:[0],sinks:[{function:'publish',authorized:false},{function:'retain',authorized:true}]};
const source='function publish(value: string): void {}\nfunction retain(value: string): void {}\nfunction transform(value: string): string { return "prefix-" + value; }\nfunction entry(secret: string, label: string): void { const local = transform(secret); publish(local); retain(local); publish(label); }\n';
const run=(s=source,p=policy,path='fixture.ts')=>observeTypedInformationFlow({source:s,path,revisionSha256,sourceSha256:hash(s),policy:p});
test('actual native compiler symbols trace sensitive data through helper, local binding and declared sinks',()=>{
 const r=run();assert.equal(r.status,'LEAK_OBSERVED',JSON.stringify(r));assert.deepEqual(r.counts,{LEAK:1,AUTHORIZED:1,PUBLIC:1,UNRESOLVED:0});assert.equal(r.executed,false);
 assert.deepEqual(r.flows.map(x=>[x.sink,x.origin,x.classification]),[['publish','SENSITIVE','LEAK'],['retain','SENSITIVE','AUTHORIZED'],['publish','PUBLIC','PUBLIC']]);
 const leak=r.flows[0];assert.ok(leak.trail.length>=5);
 for(const range of [leak.argumentRange,leak.callRange,leak.sinkDeclarationRange,...leak.trail])assert.ok(range.endByte>range.startByte&&range.endByte<=Buffer.byteLength(source));
 assert.equal(Buffer.from(source).subarray(leak.argumentRange.startByte,leak.argumentRange.endByte).toString(),'local');assert.deepEqual(run(),r);
 const allowed=run(source,{...policy,sinks:[{function:'publish',authorized:true},{function:'retain',authorized:true}]});assert.equal(allowed.status,'SCOPED_FLOW_RECORDED');assert.equal(allowed.proof,'NOT_A_PROOF');
});
test('branches, indirect targets, wrong policy and compile failures cannot become a scoped privacy pass',()=>{
 const branch=source.replace('const local = transform(secret);','if (label) { publish(secret); } const local = transform(secret);');
 assert.equal(run(branch).status,'PARTIAL_FLOW');
 assert.equal(run(source,{...policy,sensitiveParameters:[3]}).status,'BLOCKED');
 assert.equal(run(source,{...policy,sinks:[{function:'missing',authorized:false}]}).status,'BLOCKED');
 assert.equal(run(source.replace('transform(secret)','transform(7)')).status,'COMPILER_REJECTED');
 const shadow=source.replace('publish(local);','const publish = retain; publish(local);');const result=run(shadow);assert.ok(['PARTIAL_FLOW','COMPILER_REJECTED'].includes(result.status));assert.equal(result.flows.some(f=>f.sink==='publish'&&f.classification==='LEAK'),false);
 const other=run(source,{...policy,sinks:[{function:'publish',authorized:'UNKNOWN'},{function:'retain',authorized:true}]});assert.equal(other.status,'PARTIAL_FLOW');
});
test('actual native JavaScript JSDoc symbol attribution uses the same scoped policy without executing source',()=>{
 const js='/** @param {string} value */\nfunction publish(value) {}\n/** @param {string} value */\nfunction retain(value) {}\n/** @param {string} secret @param {string} label */\nfunction entry(secret,label){const local=secret;publish(local);retain(label);}\n';
 const r=run(js,policy,'fixture.js');assert.equal(r.status,'LEAK_OBSERVED',JSON.stringify(r));assert.equal(r.counts.LEAK,1);assert.equal(r.counts.PUBLIC,1);
});

import {languageRequirementTrace} from '../src/language-requirement-trace.js';
test('native typed flow and actual fixed cross-language boundary remain separately scoped',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){assert.equal(Boolean(row.evidence.some(e=>e.profileId==='registered-typed-information-flow')),['javascript','typescript','python'].includes(l.id)&&['LANG-13','LANG-46'].includes(row.id));assert.equal(Boolean(row.evidence.some(e=>e.profileId==='registered-cross-language-information-flow')),['javascript','python'].includes(l.id)&&['LANG-16','LANG-25','LANG-46'].includes(row.id));}
});
