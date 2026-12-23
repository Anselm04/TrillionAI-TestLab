import test from 'node:test';
import assert from 'node:assert/strict';
import { executeSignatureControls } from '../src/security-signature-controls.js';
test('executes actual Ed25519 accepting and rejecting controls',()=>{
  const result=executeSignatureControls();
  assert.equal(result.signatureControlsPassed,true);
  assert.equal(result.report.counts.correctAccept,1);
  assert.equal(result.report.counts.correctReject,3);
  assert.equal(result.report.status,'SECURITY_ASSURANCE_INCOMPLETE');
  assert.equal(result.report.missingDomains.length,4);
  assert.equal(result.deploymentAuthorized,false);
});
test('repeat execution retains bounded scope and no qualification claim',()=>{
  for(let i=0;i<3;i++){
    const result=executeSignatureControls();
    assert.equal(result.signatureControlsPassed,true);
    assert.equal(result.independentQualification,'NOT_PERFORMED');
    assert.equal(result.productionReady,false);
  }
});
