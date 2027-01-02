import {createPublicKey} from 'node:crypto';
import {openDeclarativeDslRegistry} from '../backend/src/declarative-dsl-onboarding.js';
import {readProtectedConfig} from '../backend/src/protected-config.js';
try{
 const [path,...extra]=process.argv.slice(2);if(!path||extra.length)throw Error('Usage: node scripts/testlab-declarative-dsl.mjs CONFIG');
 const config=await readProtectedConfig(path,{maximumBytes:131072});
 const {database,workspaceRoot,operatorPublicKeyPem,reviewerPublicKeyPem,action,request}=config;
 if(Object.keys(config).sort().join(',')!=='action,database,operatorPublicKeyPem,request,reviewerPublicKeyPem,workspaceRoot'||
    !['apply','analyze','checkpoint'].includes(action)||![operatorPublicKeyPem,reviewerPublicKeyPem].every(p=>typeof p==='string'&&p.length<=4096&&p.startsWith('-----BEGIN PUBLIC KEY-----')))throw Error('Invalid protected custom dialect configuration');
 const registry=await openDeclarativeDslRegistry({path:database,workspaceRoot,operatorPublicKey:createPublicKey(operatorPublicKeyPem),reviewerPublicKey:createPublicKey(reviewerPublicKeyPem)});
 try{const result=action==='apply'?registry.apply(request):action==='checkpoint'?registry.checkpoint(request):registry.analyze(request);console.log(JSON.stringify(result));
  if(!['REGISTERED','IDEMPOTENT','REVOKED','DECLARATIVE_RECORDS_VALID','LOCAL_CHECKPOINT_OBSERVED'].includes(result.status))process.exitCode=1;
 }finally{registry.close();}
}catch(e){console.error(e.message);process.exitCode=1;}
