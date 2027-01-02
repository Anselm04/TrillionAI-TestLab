import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID} from 'node:crypto';
import {mkdtemp,readFile,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {runBoundedProcess} from '../src/bounded-process.js';
import {registerFixedPythonBytecodeToolchain,observeFixedPythonBytecode,inspectFixedPythonPycHeader,FIXED_PYTHON_BYTECODE_SOURCE} from '../src/fixed-python-bytecode.js';
import {sampleAssuranceAdapter} from '../src/sample-assurance-adapters.js';
import {sampleDefinition,attestSample,reviewSample,verifySampleDecision} from '../src/isolated-sample-assurance.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const binary=process.env.TESTLAB_PYTHON_SCALAR_BIN,rev='a'.repeat(64),helper=fileURLToPath(new URL('../tools/python-bytecode-provenance.py',import.meta.url));
test('actual CPython checked-hash fixture reproduces exact bytecode, jumps, exception and source lines',{skip:!binary,timeout:60000},async()=>{
 const t=await registerFixedPythonBytecodeToolchain({pythonPath:binary}),r=await observeFixedPythonBytecode({revisionSha256:rev,expectedToolchainSha256:t.toolchainSha256},{pythonPath:binary});
 assert.equal(r.status,'FIXED_PYTHON_BYTECODE_MATCHED',JSON.stringify(r));assert.equal(r.header.artifactSha256,r.reproducedArtifactSha256);assert.equal(r.header.flags,3);
 assert.deepEqual(r.code.map(c=>c.name),['<module>','branch','loop','safe_div']);assert.ok(r.code[1].branches.length);assert.ok(r.code[2].branches.some(b=>b.target<b.source));assert.ok(r.code[3].exceptions.length);assert.ok(r.code.every(c=>c.lines.length));assert.equal(r.executedCustomerSource,false);
 assert.equal((await observeFixedPythonBytecode({revisionSha256:rev,expectedToolchainSha256:'b'.repeat(64)},{pythonPath:binary})).status,'BLOCKED');
});
test('actual PYC header corruption is rejected and native worker refuses changed fixed source',{skip:!binary,timeout:30000},async()=>{
 const dir=await mkdtemp(join(tmpdir(),'testlab-pyc-fixture-'));try{
  const source=join(dir,'fixture.py'),out=join(dir,'fixture.pyc'),t=await registerFixedPythonBytecodeToolchain({pythonPath:binary});await writeFile(source,FIXED_PYTHON_BYTECODE_SOURCE);
  const execute=()=>runBoundedProcess({binary:t.base.python.path,args:['-I','-S','-B',helper,source,out],cwd:dir,timeoutMs:10000});
  assert.equal((await execute()).status,'COMMAND_SUCCEEDED');const bytes=await readFile(out),h=inspectFixedPythonPycHeader(bytes,t.magic,t.sourceHash);assert.equal(h.sourceHash,t.sourceHash);
  for(const mutation of [b=>b[0]^=1,b=>b[4]=1,b=>b[8]^=1]){const copy=Buffer.from(bytes);mutation(copy);assert.throws(()=>inspectFixedPythonPycHeader(copy,t.magic,t.sourceHash));}
  assert.throws(()=>inspectFixedPythonPycHeader(bytes.subarray(0,16),t.magic,t.sourceHash));
  await rm(out);await writeFile(source,'print("must never run")\n');assert.equal((await execute()).status,'COMMAND_FAILED');
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('exact signed bytecode replay cannot authorize substitute source',{skip:!binary,timeout:60000},async()=>{
 const t=await registerFixedPythonBytecodeToolchain({pythonPath:binary}),adapter=sampleAssuranceAdapter('fixed-python-bytecode-provenance',{binary,expectedToolchainSha256:t.toolchainSha256}),sample={path:'fixture.py',revisionSha256:rev,source:Buffer.from(FIXED_PYTHON_BYTECODE_SOURCE)},{bound,definitionSha256}=sampleDefinition(adapter,sample),report=await adapter.observe(bound);
 assert.equal(report.status,'PYTHON_BYTECODE_MATCHED');assert.throws(()=>sampleDefinition(adapter,{...sample,source:Buffer.from('pass\n')}));assert.equal(adapter.canonicalize({...report,executed:true},bound),null);
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),identities={controllerUid:1001,workerUid:1002,reviewerUid:1003},expected={runId:randomUUID(),profileId:adapter.id,definitionSha256,revisionSha256:rev};
 const attestation=attestSample({adapter,sample:bound,report,expected,workerPrivateKey:worker.privateKey,workerUid:1002});
 const decision=await reviewSample({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey,identities,rerun:()=>adapter.observe(bound)});
 assert.equal(decision.decision.body.decision,'ACCEPTED');assert.equal(verifySampleDecision({adapter,sample:bound,report,attestation,expected,workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,identities,decision:decision.decision,independentReport:decision.independentReport}),true);
});
test('fixed Python bytecode evidence updates only scoped artifact requirements',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const e=row.evidence.find(x=>x.profileId==='registered-fixed-python-bytecode-provenance');assert.equal(Boolean(e),l.id==='python'&&['LANG-26','LANG-27','LANG-28'].includes(row.id));if(e)assert.equal(row.status,'PARTIALLY_IMPLEMENTED');}
});
