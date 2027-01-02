import {createPublicKey} from 'node:crypto';
import {readProtectedConfig} from '../backend/src/protected-config.js';
import {loadServiceKey} from '../backend/src/service-keys.js';
import {attestInactiveCreditCheckpoint} from '../backend/src/execution-credit-reconciliation.js';
try{
 const [path,...extra]=process.argv.slice(2);
 if(!path||extra.length)throw Error('Usage: node scripts/testlab-current-credit-checkpoint.mjs CONFIG');
 const cfg=await readProtectedConfig(path),required=['collectorPublicKeyPem','database','generation','privateKeyPath','reviewerPublicKeyPem','role','tenantId','workspaceRoot'];
 if(Object.keys(cfg).sort().join(',')!==required.join(','))throw Error('Protected credit checkpoint configuration required');
 const {database,workspaceRoot,tenantId,generation,role,privateKeyPath}=cfg;
 if(![cfg.collectorPublicKeyPem,cfg.reviewerPublicKeyPem].every(p=>typeof p==='string'&&p.length<=4096&&p.startsWith('-----BEGIN PUBLIC KEY-----'))||!['collector','reviewer'].includes(role))throw Error('Distinct credit checkpoint authorities required');
 const collectorPublicKey=createPublicKey(cfg.collectorPublicKeyPem),reviewerPublicKey=createPublicKey(cfg.reviewerPublicKeyPem),privateKey=await loadServiceKey(privateKeyPath,{privateKey:true});
 const result=await attestInactiveCreditCheckpoint({database,workspaceRoot,tenantId,generation,role,privateKey,collectorPublicKey,reviewerPublicKey});
 console.log(JSON.stringify(result));
}catch(e){console.error(e.message);process.exitCode=1;}
