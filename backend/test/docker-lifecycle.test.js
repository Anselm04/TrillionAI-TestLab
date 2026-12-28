import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DOCKER_BINARIES,resolveDockerBinary,runDockerLifecycle} from '../src/docker-lifecycle.js';
import {classifyExecution} from '../src/evidence.js';
const name='testlab-12345678-1234-1234-1234-123456789abc';
const args=['run','--rm','--name',name,'node:22-alpine','node','--test'];
const ok={status:'COMMAND_SUCCEEDED',exitCode:0,terminationConfirmed:true,output:'',outputTruncated:false};
const lifecycle=(extra={})=>runDockerLifecycle(args,{resolveBinary:async()=>'/usr/bin/docker',...extra});
test('default lifecycle verifies removal after command completion',async()=>{
 const calls=[];
 const result=await lifecycle({execute:async c=>{calls.push(c);return ok;}});
 assert.equal(result.cleanupVerified,true);assert.equal(classifyExecution(result).status,'PASSED');
 assert.equal(calls[0].binary,'/usr/bin/docker');
 assert.deepEqual(calls[1].args,['rm','--force',name]);assert.equal(calls[2].args[0],'ps');
});
test('timeout still triggers scoped cleanup and remains timeout',async()=>{
 const result=await lifecycle({execute:async c=>c.args[0]==='run'?{...ok,status:'TIMEOUT',exitCode:null}:ok});
 assert.equal(result.cleanupVerified,true);assert.equal(classifyExecution(result).status,'TIMEOUT');
});
test('daemon failure, remaining container and truncated inventory cannot pass',async()=>{
 for(const listing of [{...ok,status:'COMMAND_FAILED',exitCode:1},{...ok,output:name},{...ok,outputTruncated:true}]){
 const result=await lifecycle({execute:async c=>c.args[0]==='ps'?listing:ok});
 assert.equal(result.cleanupVerified,false);assert.equal(classifyExecution(result).status,'INFRASTRUCTURE_ERROR');
 assert.match(result.error,/cleanup unconfirmed/);
 }
});
test('unconfirmed execution and invalid names fail closed',async()=>{
 const result=await lifecycle({execute:async c=>c.args[0]==='run'?{...ok,terminationConfirmed:false}:ok});
 assert.equal(classifyExecution(result).status,'INFRASTRUCTURE_ERROR');
 assert.match(result.error,/execution unconfirmed/);
 await assert.rejects(runDockerLifecycle(['run','--name','other'],{execute:async()=>{assert.fail('must not run');}}));
});
test('documented layouts are selectable and a missing executable is not cleanup uncertainty',async()=>{
 for(const binary of DOCKER_BINARIES){
  const calls=[];
  const result=await runDockerLifecycle(args,{resolveBinary:async()=>binary,execute:async c=>{calls.push(c.binary);return c.args[0]==='run'?ok:ok;}});
  assert.equal(result.cleanupVerified,true);
  assert.equal(calls[0],binary);
 }
 const missing=await runDockerLifecycle(args,{
  resolveBinary:async()=>{const error=Error('Docker executable unavailable');error.code='DOCKER_EXECUTABLE_UNAVAILABLE';throw error;},
  execute:async()=>{assert.fail('must not start');},
 });
 assert.equal(missing.error,'Docker executable unavailable');
 assert.equal(missing.cleanupVerified,false);
 assert.equal(classifyExecution(missing).status,'INFRASTRUCTURE_ERROR');
 const spawned=await lifecycle({execute:async c=>{
  assert.equal(c.args[0],'run');
  return {status:'INFRASTRUCTURE_ERROR',exitCode:null,terminationConfirmed:false,launchError:'ENOENT',output:'',outputTruncated:false};
 }});
 assert.equal(spawned.error,'Docker executable unavailable');
 assert.equal(spawned.cleanupVerified,false);
 const denied=await lifecycle({execute:async()=>({status:'INFRASTRUCTURE_ERROR',exitCode:null,terminationConfirmed:false,launchError:'EPERM',output:'',outputTruncated:false})});
 assert.equal(denied.error,'Docker launch failed');
 assert.notEqual(denied.error,'Docker cleanup unconfirmed');
});
test('resolver accepts only the two documented binaries',async()=>{
 const accessFile=async path=>{if(path!=='/usr/local/bin/docker'){const error=Error('missing');error.code='ENOENT';throw error;}};
 assert.equal(await resolveDockerBinary({env:{},accessFile}),'/usr/local/bin/docker');
 assert.equal(await resolveDockerBinary({configured:'/usr/bin/docker',env:{},accessFile:async()=>{}}),'/usr/bin/docker');
 await assert.rejects(resolveDockerBinary({configured:'/tmp/docker',env:{},accessFile:async()=>{}}),error=>error.code==='DOCKER_EXECUTABLE_UNTRUSTED');
 await assert.rejects(resolveDockerBinary({configured:'/usr/bin/docker',env:{TESTLAB_DOCKER_BINARY:'/usr/local/bin/docker'},accessFile}),error=>error.code==='DOCKER_EXECUTABLE_UNAVAILABLE');
 await assert.rejects(resolveDockerBinary({env:{},accessFile:async()=>{const error=Error('missing');error.code='ENOENT';throw error;}}),error=>error.code==='DOCKER_EXECUTABLE_UNAVAILABLE');
 const rejected=await runDockerLifecycle(args,{binary:'/opt/docker',execute:async()=>{assert.fail('must not start');}});
 assert.equal(rejected.error,'Untrusted Docker executable path');
});