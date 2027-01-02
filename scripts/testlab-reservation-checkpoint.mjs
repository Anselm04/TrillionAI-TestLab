import {createPrivateKey,createPublicKey} from 'node:crypto';
import {readProtectedConfig} from '../backend/src/protected-config.js';
import {observeInactiveReservationCheckpoint,attestInactiveReservationCheckpoint} from '../backend/src/reservation-current-checkpoint.js';
try{
 const [path,...extra]=process.argv.slice(2);if(!path||extra.length)throw Error('Usage: node scripts/testlab-reservation-checkpoint.mjs CONFIG');
 const cfg=await readProtectedConfig(path),required=['scopeId','generation','stores','workspaceRoot','collectorPublicKeyPem','reviewerPublicKeyPem'];
 if(required.some(k=>!Object.hasOwn(cfg,k))||Object.keys(cfg).some(k=>!required.includes(k)&&k!=='attestation'))throw Error('Protected reservation checkpoint configuration required');
 if(![cfg.collectorPublicKeyPem,cfg.reviewerPublicKeyPem].every(p=>typeof p==='string'&&p.length<=4096&&p.startsWith('-----BEGIN PUBLIC KEY-----')))throw Error('Protected reservation checkpoint public keys required');
 const {scopeId,generation,stores,workspaceRoot}=cfg,params={scopeId,generation,stores,workspaceRoot,collectorPublicKey:createPublicKey(cfg.collectorPublicKeyPem),reviewerPublicKey:createPublicKey(cfg.reviewerPublicKeyPem)};
 let result;
 if(cfg.attestation!==undefined){
  const {role,privateKeyPem}=cfg.attestation??{};if(typeof privateKeyPem!=='string'||privateKeyPem.length>4096||!privateKeyPem.startsWith('-----BEGIN PRIVATE KEY-----'))throw Error('Protected reservation signing key required');
  result=await attestInactiveReservationCheckpoint({...params,role,privateKey:createPrivateKey(privateKeyPem)});
 }else result=await observeInactiveReservationCheckpoint(params);
 console.log(JSON.stringify(result));
}catch(e){console.error(e.message);process.exitCode=1;}
