import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { assessSecurityAssurance } from './security-assurance-accounting.js';

// Disposable local cryptographic controls. No production credentials or external targets.
export function executeSignatureControls() {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519');
  const other = generateKeyPairSync('ed25519');
  const payload = Buffer.from('testlab-signature-control-v1');
  const signature = sign(null, payload, privateKey);
  const altered = Buffer.from(signature);
  altered[0] ^= 1;
  const controls = [
    ['valid-signature','ACCEPT',payload,publicKey,signature],
    ['modified-payload','REJECT',Buffer.from('modified'),publicKey,signature],
    ['wrong-key','REJECT',payload,other.publicKey,signature],
    ['modified-signature','REJECT',payload,publicKey,altered],
  ];
  const cases = controls.map(([id,expected])=>({id,expected,domain:'SIGNATURE'}));
  const observations = controls.map(([id,,message,key,bytes])=>{
    try { return {id,actual:verify(null,message,key,bytes)?'ACCEPT':'REJECT'}; }
    catch { return {id,actual:'INFRASTRUCTURE_ERROR'}; }
  });
  const report = assessSecurityAssurance(cases,observations);
  return {schemaVersion:1,scope:'Disposable local Ed25519 controls',
    cases,observations,report,
    signatureControlsPassed:report.counts.correctAccept===1 && report.counts.correctReject===3,
    independentQualification:'NOT_PERFORMED',productionReady:false,deploymentAuthorized:false};
}
