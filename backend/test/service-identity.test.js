import test from 'node:test';
import assert from 'node:assert/strict';
import {requireSeparatedServiceIdentity} from '../src/service-identity.js';

const config={controllerUid:1001,workerUid:1002,reviewerUid:1003};

test('each service accepts only its own distinct non-root account',()=>{
 for(const role of ['controller','worker','reviewer']){
  const uid=config[role+'Uid'];
  assert.equal(requireSeparatedServiceIdentity(config,role,uid),uid);
  for(const other of [0,9999,...Object.values(config).filter(x=>x!==uid)])
   assert.throws(()=>requireSeparatedServiceIdentity(config,role,other),/Distinct non-root/);
 }
});
test('incomplete, aliased and invalid identities fail closed',()=>{
 for(const invalid of [
  {},
  {...config,workerUid:config.controllerUid},
  {...config,reviewerUid:0},
  {...config,workerUid:-1},
  {...config,workerUid:1002.5},
  {...config,workerUid:'1002'},
  {...config,workerUid:Number.MAX_SAFE_INTEGER+1}
 ])assert.throws(()=>requireSeparatedServiceIdentity(invalid,'controller',1001),/Distinct non-root/);
 assert.throws(()=>requireSeparatedServiceIdentity(config,'unknown',1001),/Unknown service role/);
});
