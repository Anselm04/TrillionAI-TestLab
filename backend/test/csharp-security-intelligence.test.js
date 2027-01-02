import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerCSharpSecurityToolchain,observeCSharpSecurity} from '../src/csharp-security-intelligence.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_DOTNET_BIN,hash=x=>createHash('sha256').update(x).digest('hex'),rev='a'.repeat(64);
const source='using System.Diagnostics;using System.IO;using System.Security.Cryptography;using System.Net.Http;using System.Reflection;class Fixture {void F(string x){Process.Start(x);Process.Start("sh",x);File.ReadAllText(x);MD5.Create();SHA1.Create();new HttpClient().GetAsync(x);Assembly.LoadFrom(x);}}';
test('actual pinned Roslyn resolves framework APIs, exact spans, constants and spoofed local names',{skip:!binary,timeout:120000},async()=>{
 const tool=await registerCSharpSecurityToolchain({dotnetPath:binary}),request=source=>({source,sourceSha256:hash(source),revisionSha256:rev,path:'Fixture.cs',expectedToolchainSha256:tool.toolchainSha256}),observe=source=>observeCSharpSecurity(request(source),{dotnetPath:binary});
 const r=await observe(source);assert.equal(r.status,'OBSERVED',JSON.stringify(r));
 assert.deepEqual(r.findings.map(f=>f.rule),['DYNAMIC_PROCESS_TARGET_REVIEW','SHELL_PROCESS_REVIEW','DYNAMIC_FILE_PATH_REVIEW','WEAK_DIGEST_API_REVIEW','WEAK_DIGEST_API_REVIEW','OUTBOUND_HTTP_API_REVIEW','DYNAMIC_ASSEMBLY_LOAD_REVIEW']);
 assert.equal(source.slice(r.findings[0].startByte,r.findings[0].endByte),'x');assert.equal(r.vulnerabilityFree,'NOT_CLAIMED');assert.equal(r.executedCustomerSource,false);
 const clean=await observe('using System.Security.Cryptography;using System.IO;class Fixture {class Process {public static void Start(string s){}} void F(string x){Process.Start(x);File.ReadAllText("fixed.txt");SHA256.Create();}}');
 assert.equal(clean.status,'OBSERVED',JSON.stringify(clean));assert.deepEqual(clean.findings,[]);assert.equal(clean.vulnerabilityFree,'NOT_CLAIMED');
 const alias=await observe('using P=System.Diagnostics.Process; class Fixture {void F(string x){P.Start(x);}}');assert.equal(alias.status,'OBSERVED',JSON.stringify(alias));assert.equal(alias.findings[0].api,'System.Diagnostics.Process.Start');
 const indirect=await observe('using System;using System.Diagnostics;class Fixture {Func<string,Process?> f=Process.Start;}');assert.equal(indirect.status,'OBSERVED',JSON.stringify(indirect));assert.equal(indirect.findings[0].rule,'INDIRECT_ENROLLED_API_REVIEW');
 const named=await observe('using System.IO;class Fixture {void F(string x){File.ReadAllText(path:x);}}');assert.equal(named.status,'OBSERVED');assert.equal(named.findings[0].rule,'DYNAMIC_FILE_PATH_REVIEW');
 const spoof=await observe('namespace System.IO {class File {public static void Delete(string path){}}}class Fixture {void F(string x){System.IO.File.Delete(x);}}');assert.equal(spoof.status,'OBSERVED');assert.deepEqual(spoof.findings,[]);
 const dynamic=await observe('class Fixture {void F(dynamic x){x.F();}}');assert.equal(dynamic.status,'BLOCKED');
 const invalid=await observe('class Fixture {void F(){Missing.Call();}}');assert.equal(invalid.status,'TYPE_ERRORS');
 assert.equal((await observeCSharpSecurity({...request(source),expectedToolchainSha256:'b'.repeat(64)},{dotnetPath:binary})).reason,'CSHARP_SECURITY_TOOLCHAIN_MISMATCH');
});
test('native C# signed review independently reproduces exact security API observation',{skip:!binary,timeout:150000},async()=>{
 const tool=await registerCSharpSecurityToolchain({dotnetPath:binary}),adapter=sampleAssuranceAdapter('csharp-native-security-api-review',{binary,expectedToolchainSha256:tool.toolchainSha256});
 const sample={path:'Fixture.cs',revisionSha256:rev,source:Buffer.from(source)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'OBSERVED',JSON.stringify(report));assert.equal(report.findings.length,7);
 const changed=structuredClone(report);changed.findings[0].endByte=999999;assert.equal(adapter.canonicalize(changed,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('C# native security observations extend only scoped LANG-13',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='submitted-csharp-native-security-api-review');assert.equal(Boolean(e),l.id==='csharp'&&row.id==='LANG-13');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
