import assert from 'node:assert/strict';
import {test} from 'node:test';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {readProtectedConfig} from '../src/protected-config.js';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import * as roles from '../src/python-runtime-role-service.js';
const scope={tenantId:'tenant-a',projectId:'python-a'}, revisionSha256='a'.repeat(64), definitionSha256='b'.repeat(64), profileId='python-approved';
const token='c'.repeat(64), otherToken='d'.repeat(64);
const expected={runId:randomUUID(),profileId,revisionSha256,definitionSha256};
function enrolled(role,execute){return Object.assign(execute,{profileId,revisionSha256,definitionSha256,scope,role,validateContext(context){if(context.profileId!==profileId||context.revisionSha256!==revisionSha256||context.definitionSha256!==definitionSha256)throw Error('Scope mismatch');}});}

test('protected Python runtime role only receives enrolled contexts, persists receipt and never reruns a replay',async t=>{
 const root=await mkdtemp(join(tmpdir(),'python-role-service-'));t.after(()=>rm(root,{recursive:true,force:true}));
 let executions=0;
 const profile=enrolled('worker',async context=>({role:'worker',runId:context.runId,result:'bounded',number:++executions}));
 let durable=roles.createDurablePythonRuntimeRole({role:'worker',profiles:[profile],database:join(root,'role.sqlite')});
 let service=roles.createPythonRuntimeRoleService({token,role:'worker',durable});
 let address=await service.listen();let client=roles.createPythonRuntimeRoleClient({port:address.port,token});
 try{
  const unauthorized=roles.createPythonRuntimeRoleClient({port:address.port,token:otherToken});await assert.rejects(unauthorized(expected),/unavailable/);
  await assert.rejects(client({...expected,source:'forbidden'}),/unavailable/);assert.equal(executions,0);
  assert.equal((await client.lookup(expected)).status,'NOT_FOUND');
  const first=await client(expected);assert.equal(first.number,1);assert.deepEqual(await client(expected),first);
  assert.deepEqual(await client.lookup(expected),{status:'RECORDED',result:first});assert.equal(executions,1);
  await assert.rejects(client({...expected,definitionSha256:'f'.repeat(64)}),/unavailable/);
  await new Promise(resolve=>service.server.close(resolve));durable.close();
  durable=roles.createDurablePythonRuntimeRole({role:'worker',profiles:[profile],database:join(root,'role.sqlite')});
  service=roles.createPythonRuntimeRoleService({token,role:'worker',durable});address=await service.listen();client=roles.createPythonRuntimeRoleClient({port:address.port,token});
  assert.deepEqual(await client(expected),first);assert.equal(executions,1);
 }finally{await new Promise(resolve=>service.server.close(resolve));durable.close();}
});

test('interrupted runtime role cannot dispatch a second guest, and role ownership is explicit',async t=>{
 const root=await mkdtemp(join(tmpdir(),'python-role-interrupted-'));t.after(()=>rm(root,{recursive:true,force:true}));
 let calls=0;const worker=enrolled('worker',async()=>{calls++;throw Error('interrupted');});
 assert.throws(()=>roles.createDurablePythonRuntimeRole({role:'reviewer',profiles:[worker],database:join(root,'wrong.sqlite')}),/role/);
 let durable=roles.createDurablePythonRuntimeRole({role:'worker',profiles:[worker],database:join(root,'role.sqlite')});
 try{await assert.rejects(durable.execute(expected),/interrupted/);assert.equal(durable.lookup(expected).status,'UNCERTAIN');}finally{durable.close();}
 durable=roles.createDurablePythonRuntimeRole({role:'worker',profiles:[worker],database:join(root,'role.sqlite')});
 try{await assert.rejects(durable.execute(expected),/interrupted or corrupt/);assert.equal(calls,1);}finally{durable.close();}
});

// Only the role's explicit bounded source-file read raises the usual 64 KiB
// config budget. Existing operator config callers retain their default limit.
test('protected project request may use explicit bounded read without loosening ordinary config reads',async t=>{
 const root=await mkdtemp(join(tmpdir(),'python-protected-request-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const path=join(root,'project.json'),value={source:'x'.repeat(70000)};await writeFile(path,JSON.stringify(value),{mode:0o600});
 await assert.rejects(readProtectedConfig(path),/Private owner configuration/);
 assert.deepEqual(await readProtectedConfig(path,{maximumBytes:1024*1024}),value);
 await assert.rejects(readProtectedConfig(path,{maximumBytes:1024*1024+1}),/limit/);
});
