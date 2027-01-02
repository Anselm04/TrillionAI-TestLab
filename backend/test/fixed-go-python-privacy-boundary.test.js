import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerFixedGoPythonPrivacyBoundary,observeFixedGoPythonPrivacyBoundary,validateFixedGoPythonPrivacyBoundary} from '../src/fixed-go-python-privacy-boundary.js';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
const env=process.env,enabled=(env.TESTLAB_GO_PRIVACY_WORKER||env.TESTLAB_GO_SYNTAX)&&env.TESTLAB_GO_DEPENDENCY_BIN&&env.TESTLAB_PYTHON_SCALAR_BIN;
test('actual compiled native Go to CPython JSON privacy boundary uses independently observed typed source and receiver flow',{skip:!enabled,timeout:180000},async()=>{
 const t=await registerFixedGoPythonPrivacyBoundary(),req={revisionSha256:'a'.repeat(64),expectedToolchainSha256:t.toolchainSha256},r=await observeFixedGoPythonPrivacyBoundary(req);
 assert.equal(r.status,'FIXED_GO_PYTHON_PRIVACY_BOUNDARY_MATCHED',JSON.stringify(r));assert.deepEqual(r.records.map(v=>v.classification),['LEAK','AUTHORIZED','PUBLIC','PUBLIC']);
 assert.equal(r.executedCustomerSource,false);assert.equal(r.externalServiceCalled,false);
 assert.equal(validateFixedGoPythonPrivacyBoundary(r,req.revisionSha256,req.expectedToolchainSha256),true);
 const wrong=structuredClone(r);wrong.records[0].origin='PUBLIC';assert.equal(validateFixedGoPythonPrivacyBoundary(wrong,req.revisionSha256,req.expectedToolchainSha256),false);
 const swapped=structuredClone(r);swapped.records[0].packetSha256=swapped.records[2].packetSha256;assert.equal(validateFixedGoPythonPrivacyBoundary(swapped,req.revisionSha256,req.expectedToolchainSha256),false);
 const misbound=structuredClone(r);misbound.records[0].sender.trail=[];assert.equal(validateFixedGoPythonPrivacyBoundary(misbound,req.revisionSha256,req.expectedToolchainSha256),false);
 assert.equal((await observeFixedGoPythonPrivacyBoundary({...req,expectedToolchainSha256:'b'.repeat(64)})).reason,'GO_PYTHON_BOUNDARY_TOOLCHAIN_MISMATCH');
});
test('native Go and Python boundary trace remains limited to participating languages and criteria',()=>{
 for(const l of languageRequirementTrace().languages)for(const row of l.requirements){const p=row.evidence.find(e=>e.profileId==='registered-fixed-go-python-privacy-boundary');assert.equal(Boolean(p),['go','python'].includes(l.id)&&['LANG-09','LANG-16','LANG-25','LANG-46'].includes(row.id));}
});
