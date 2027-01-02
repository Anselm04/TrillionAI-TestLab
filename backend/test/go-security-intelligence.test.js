import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {registerGoSecurityToolchain,observeGoSecurity} from '../src/go-security-intelligence.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_GO_SECURITY_WORKER??process.env.TESTLAB_GO_SYNTAX,hash=x=>createHash('sha256').update(x).digest('hex'),rev='a'.repeat(64);
const text='package fixture\nimport (e "os/exec"; "database/sql"; "net/http"; "crypto/md5"; "os")\nfunc f(x string, db *sql.DB){e.Command("sh","-c",x); db.Query("select * from t where id=?",x); db.Query(x); http.Get(x); os.ReadFile(x); md5.Sum([]byte(x))}';
test('actual Go native typed API security review distinguishes exact aliases, dynamic arguments and restricted unsupported scope',{skip:!binary,timeout:60000},async()=>{
 const tool=await registerGoSecurityToolchain({workerPath:binary}),req=source=>({path:'fixture.go',source,sourceSha256:hash(source),revisionSha256:rev,expectedToolchainSha256:tool.toolchainSha256}),observe=source=>observeGoSecurity(req(source),{workerPath:binary});
 const result=await observe(text);assert.equal(result.status,'OBSERVED',JSON.stringify(result));assert.deepEqual(result.findings.map(f=>f.rule),['DYNAMIC_SHELL_COMMAND_REVIEW','DYNAMIC_SQL_TEXT_REVIEW','DYNAMIC_OUTBOUND_URL_REVIEW','DYNAMIC_FILE_PATH_REVIEW','WEAK_DIGEST_API_REVIEW']);
 assert.equal(text.slice(result.findings[0].startByte,result.findings[0].endByte),'x');assert.equal(result.executedCustomerSource,false);assert.equal(result.vulnerabilityFree,'NOT_CLAIMED');
 const shadow='package fixture\nimport e "os/exec"\ntype local struct{}\nfunc (local) Command(x string){}\nfunc f(x string){const name="echo";e.Command(name,x);{e:=local{};e.Command(x)}}';
 const safe=await observe(shadow);assert.equal(safe.status,'OBSERVED',JSON.stringify(safe));assert.deepEqual(safe.findings,[]);assert.equal(safe.vulnerabilityFree,'NOT_CLAIMED');
 const indirect=await observe('package fixture\nimport "os/exec"\nfunc f(x string){c:=exec.Command;c(x)}');assert.equal(indirect.status,'OBSERVED');assert.equal(indirect.findings[0].rule,'INDIRECT_ENROLLED_API_REVIEW');
 const invalid=await observe('package fixture\nimport "os/exec"\nfunc f(){exec.Command(1)}');assert.equal(invalid.status,'TYPE_ERRORS');
 for(const s of ['package fixture\nimport "path/filepath"\nfunc f(){filepath.Abs(".")}','//go:build special\n'+text,'package fixture\nimport . "os/exec"\nfunc f(){Command("echo")}'])assert.equal((await observe(s)).status,'BLOCKED');
 assert.equal((await observeGoSecurity({...req(text),expectedToolchainSha256:'f'.repeat(64)},{workerPath:binary})).reason,'GO_SECURITY_TOOLCHAIN_MISMATCH');
});
test('native Go security findings independently replay and sign as observations, not execution or vulnerability-free claims',{skip:!binary,timeout:60000},async()=>{
 const tool=await registerGoSecurityToolchain({workerPath:binary}),adapter=sampleAssuranceAdapter('go-enrolled-security-api-review',{binary,expectedToolchainSha256:tool.toolchainSha256}),sample={path:'fixture.go',revisionSha256:rev,source:Buffer.from(text)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'OBSERVED');assert.equal(report.findings.length,5);assert.equal(report.vulnerabilityFree,'NOT_CLAIMED');
 const bad=structuredClone(report);bad.findings[0].endByte=99999;assert.equal(adapter.canonicalize(bad,bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('typed API security review advances only scoped Go language security requirement',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(p=>p.profileId==='submitted-go-native-security-api-review');assert.equal(Boolean(e),l.id==='go'&&row.id==='LANG-13');if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
