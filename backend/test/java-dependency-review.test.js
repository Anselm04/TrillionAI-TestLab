import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerJavaDependencyToolchain,observeJavaDependencies,compareJavaDependencyImpact} from '../src/java-dependency-review.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_JAVA_BIN,revisionSha256='a'.repeat(64);
const files=[
 {path:'src/demo/Base.java',source:'package demo; public final class Base { static long leaf(long x){return x+x;} }'},
 {path:'src/demo/Mid.java',source:'package demo; public final class Mid { static long call(int x){return Base.leaf(x);} }'},
 {path:'src/demo/Runner.java',source:'package demo; public final class Runner { static long run(int x){return Mid.call(x);} }'},
 {path:'src/demo/Other.java',source:'package demo; public final class Other { static int unrelated(int x){return x+1;} }'}
];
const req=(files,t,revision=revisionSha256)=>({files,revisionSha256:revision,expectedToolchainSha256:t.toolchainSha256});
test('actual Java source and overload binding changes propagate reverse native dependencies',{skip:!binary,timeout:180000},async()=>{
 const t=await registerJavaDependencyToolchain({javaPath:binary}),opts={javaPath:binary},a=await observeJavaDependencies(req(files,t),opts);
 assert.equal(a.status,'JAVA_DEPENDENCY_RECORDED',JSON.stringify(a));assert.deepEqual(a.graph.edges,[{from:'src/demo/Mid.java',to:'src/demo/Base.java'},{from:'src/demo/Runner.java',to:'src/demo/Mid.java'}]);
 const changed=files.map(f=>f.path.endsWith('Base.java')?{...f,source:f.source.replace('return x+x','return x*x')}:f);
 const impact=await compareJavaDependencyImpact(req(files,t),req(changed,t,'b'.repeat(64)),opts);
 assert.equal(impact.status,'JAVA_DECLARED_IMPACT_RECORDED',JSON.stringify(impact));assert.deepEqual(impact.recheck,['src/demo/Base.java','src/demo/Mid.java','src/demo/Runner.java']);assert.equal(impact.cacheReuseAuthorized,false);
 const overload=files.map(f=>f.path.endsWith('Base.java')?{...f,source:'package demo; public final class Base { static long leaf(long x){return x+x;} static int leaf(int x){return x;} }'}:f);
 const over=await compareJavaDependencyImpact(req(files,t),req(overload,t,'c'.repeat(64)),opts);assert.ok(over.changed.includes('src/demo/Mid.java'),JSON.stringify(over));assert.deepEqual(over.recheck,impact.recheck);
 const removed=files.filter(f=>!f.path.endsWith('Base.java')).map(f=>f.path.endsWith('Mid.java')?{...f,source:'package demo; public final class Mid { static long call(int x){return x;} }'}:f);
 const drop=await compareJavaDependencyImpact(req(files,t),req(removed,t,'d'.repeat(64)),opts);
 assert.equal(drop.status,'JAVA_DECLARED_IMPACT_RECORDED',JSON.stringify(drop));assert.deepEqual(drop.removed,['src/demo/Base.java']);assert.deepEqual(drop.recheck,['src/demo/Mid.java','src/demo/Runner.java']);
 const incomplete=await compareJavaDependencyImpact(req(files,t),req(files.filter(f=>!f.path.endsWith('Base.java')),t,'e'.repeat(64)),opts);assert.equal(incomplete.status,'BLOCKED');
});
test('signed independent native Java dependency sample binds source and reviewer evidence',{skip:!binary,timeout:180000},async()=>{
 const t=await registerJavaDependencyToolchain({javaPath:binary}),adapter=sampleAssuranceAdapter('java-native-dependency-review',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'manifest.json',source:Buffer.from(JSON.stringify({files})),revisionSha256},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'JAVA_DEPENDENCY_RECORDED');assert.equal(adapter.canonicalize({...report,cacheReuseAuthorized:true},bound),null);assert.equal(adapter.canonicalize({...report,manifestSha256:'0'.repeat(64)},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const review=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(review.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:review.decision,independentReport:review.independentReport}),true);
});
test('native Java dependency impact remains scoped to LANG-22',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='submitted-java-native-dependency-impact');assert.equal(Boolean(e),l.id==='java'&&row.id==='LANG-22');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
