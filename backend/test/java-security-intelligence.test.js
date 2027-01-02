import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerJavaSecurityToolchain,observeJavaSecurity} from '../src/java-security-intelligence.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_JAVA_BIN,hash=x=>createHash('sha256').update(x).digest('hex'),rev='a'.repeat(64);
const text='import java.sql.Statement;\nimport java.nio.file.Files;\nimport java.nio.file.Path;\nimport java.security.MessageDigest;\nimport javax.crypto.Cipher;\nclass Fixture {void test(String input,Statement stmt)throws Exception{Runtime.getRuntime().exec(input);new ProcessBuilder("sh","-c",input);stmt.executeQuery(input);Files.readString(Path.of(input));MessageDigest.getInstance("MD5");Cipher.getInstance("AES/ECB/PKCS5Padding");}}';
test('actual Java JDK typed security API observations distinguish dynamic values and exact native source ranges',{skip:!binary,timeout:120000},async()=>{
 const tool=await registerJavaSecurityToolchain({javaPath:binary}),req=source=>({path:'Fixture.java',source,sourceSha256:hash(source),revisionSha256:rev,expectedToolchainSha256:tool.toolchainSha256}),observe=source=>observeJavaSecurity(req(source),{javaPath:binary});
 const r=await observe(text);assert.equal(r.status,'OBSERVED',JSON.stringify(r));assert.deepEqual(r.findings.map(f=>f.rule),['DYNAMIC_RUNTIME_COMMAND_REVIEW','DYNAMIC_SHELL_COMMAND_REVIEW','DYNAMIC_SQL_TEXT_REVIEW','DYNAMIC_FILE_PATH_REVIEW','WEAK_DIGEST_API_REVIEW','WEAK_CIPHER_TRANSFORMATION_REVIEW']);
 assert.equal(text.slice(r.findings[0].startByte,r.findings[0].endByte),'input');assert.equal(r.vulnerabilityFree,'NOT_CLAIMED');assert.equal(r.executedCustomerSource,false);
 const safe='import java.nio.file.Files;import java.nio.file.Path;import java.sql.Connection;import java.security.MessageDigest;import javax.crypto.Cipher;class Fixture {static class Local {void exec(String x){}} void f(String x,Connection c)throws Exception{new Local().exec(x);new ProcessBuilder("echo",x);Files.readString(Path.of("fixed.txt"));c.prepareStatement("select * from t where id=?");MessageDigest.getInstance("SHA-256");Cipher.getInstance("AES/GCM/NoPadding");}}';
 const observed=await observe(safe);assert.equal(observed.status,'OBSERVED',JSON.stringify(observed));assert.deepEqual(observed.findings,[]);assert.equal(observed.vulnerabilityFree,'NOT_CLAIMED');
 const indirect='import java.io.IOException;import java.nio.file.Files;import java.nio.file.Path;class Fixture {interface Reader {String read(Path p)throws IOException;} Reader r=Files::readString;}';
 const ref=await observe(indirect);assert.equal(ref.status,'OBSERVED',JSON.stringify(ref));assert.equal(ref.findings[0].rule,'INDIRECT_ENROLLED_API_REVIEW');
 const rejected=await observe('class Fixture {void f()throws Exception{Runtime.getRuntime().exec(1);}}');assert.equal(rejected.status,'TYPE_ERRORS');
 assert.equal((await observe('import external.NotEnrolled;class Fixture{}')).status,'BLOCKED');
 assert.equal((await observeJavaSecurity({...req(text),expectedToolchainSha256:'f'.repeat(64)},{javaPath:binary})).reason,'JAVA_SECURITY_TOOLCHAIN_MISMATCH');
});
test('actual native Java security report independently signs and rejects altered source ranges without certifying safety',{skip:!binary,timeout:120000},async()=>{
 const tool=await registerJavaSecurityToolchain({javaPath:binary}),adapter=sampleAssuranceAdapter('java-native-security-api-review',{binary,expectedToolchainSha256:tool.toolchainSha256}),sample={path:'Fixture.java',revisionSha256:rev,source:Buffer.from(text)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'OBSERVED',JSON.stringify(report));assert.equal(report.findings.length,6);assert.equal(report.vulnerabilityFree,'NOT_CLAIMED');
 const bad=structuredClone(report);bad.findings[0].endByte=99999;assert.equal(adapter.canonicalize(bad,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('Java typed security API review attaches only scoped language requirement',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='submitted-java-native-security-api-review');assert.equal(Boolean(e),l.id==='java'&&row.id==='LANG-13');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
