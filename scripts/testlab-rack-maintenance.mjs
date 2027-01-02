import {createPublicKey} from 'node:crypto';
import {readProtectedConfig} from '../backend/src/protected-config.js';
import {performOfflineRackMaintenance} from '../backend/src/offline-rack-maintenance.js';

try{
 const [path,...extra]=process.argv.slice(2);
 if(!path||extra.length)throw Error('Usage: node scripts/testlab-rack-maintenance.mjs CONFIG');
 const config=await readProtectedConfig(path);
 const {operatorPublicKeyPem,reviewerPublicKeyPem,...request}=config;
 const publicPem=value=>typeof value==='string'&&value.length<=4096&&value.startsWith('-----BEGIN PUBLIC KEY-----');
 if(![operatorPublicKeyPem,reviewerPublicKeyPem].every(publicPem))throw Error('Pinned maintenance public keys required');
 if(Object.keys(request).some(key=>!['action','rackDatabase','jobsDatabase','workspaceRoot','deviceId','ttlMs','evidence','jobId','challengeId'].includes(key)))
  throw Error('Invalid rack maintenance configuration');
 process.umask(0o077);
 const result=await performOfflineRackMaintenance({...request,
  operatorKey:createPublicKey(operatorPublicKeyPem),reviewerKey:createPublicKey(reviewerPublicKeyPem)});
 console.log(JSON.stringify(result));
}catch(error){console.error(error.message);process.exitCode=1;}
