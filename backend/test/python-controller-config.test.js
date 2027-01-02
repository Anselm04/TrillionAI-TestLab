import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {mkdtemp,mkdir,writeFile,chmod,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerPythonProjectFixture} from '../src/vm-python-ast-runner.js';
import * as controller from '../src/python-controller-config.js';
import {qualifyPythonCustomerHttp} from './python-customer-http-e2e.mjs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const fingerprint=key=>hash(key.export({type:'spki',format:'der'}));
const revisionSha256=hash('project-fixture');
const projectRequest={schemaVersion:1,revisionSha256,testModule:'test_maths',files:[{path:'test_maths.py',sourceSha256:hash('import unittest\n'),sourceBase64:Buffer.from('import unittest\n').toString('base64')}]};
const runtimeProject=registerPythonProjectFixture(Buffer.from(JSON.stringify(projectRequest)),{expectedTests:1});
const manifest={schemaVersion:1,pythonVersion:'3.12.8',baseImage:'python@sha256:'+hash('base'),analyzerSha256:hash('analyzer'),grammarSha256:hash('grammar'),runtimeSha256:hash('runtime'),kernelSha256:hash('kernel'),initrdSha256:hash('initrd')};
test('protected Python controller loads scoped approved source, independent public keys and distinct loopback endpoints; rejects unsafe configuration',async t=>{
 const root=await mkdtemp(join(tmpdir(),'python-controller-config-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted'),reportRoot=join(root,'reports'),sourceRoot=join(root,'source'),bundleRoot=join(root,'bundles');
 for(const path of [workspaceRoot,reportRoot,sourceRoot,bundleRoot])await mkdir(path,{mode:0o700});
 const requestFile=join(sourceRoot,'fixture.json');await writeFile(requestFile,JSON.stringify(projectRequest),{mode:0o600});
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const workerPublicKey=join(root,'worker.pub'),reviewerPublicKey=join(root,'reviewer.pub');for(const [file,key] of [[workerPublicKey,a.publicKey],[reviewerPublicKey,b.publicKey]]){await writeFile(file,key.export({type:'spki',format:'pem'}),{mode:0o400});await chmod(file,0o400);}
 const scope={tenantId:'tenant-a',projectId:'approved-python'},uid=process.getuid();
 const config={controllerUid:uid,workerUid:uid+10000,reviewerUid:uid+10001,scope,sourceRoot,bundleRoot,database:join(root,'journal.sqlite'),worker:{port:32100,token:'a'.repeat(64)},reviewer:{port:32101,token:'b'.repeat(64)},workerPublicKey,reviewerPublicKey,workerKeyId:fingerprint(a.publicKey),reviewerKeyId:fingerprint(b.publicKey),toolchainManifest:manifest,profiles:[{profileId:'project-tests',testId:'project-tests',environmentId:'qemu-python-ast-v1',scope,runtimeProject,requestFile}]};
 const opened=await controller.openProtectedPythonController({config,workspaceRoot,reportRoot,checkCapacity:()=>true});
 assert.deepEqual(opened.runtime.scope,scope);assert.deepEqual(opened.profiles,[{id:'project-tests',project:scope.projectId,tenantId:scope.tenantId,revisionSha256}]);
 // A restart must fail closed on an overly permissive existing journal;
 // a private SQLite journal created under the server's umask can reopen.
 const probe=spawnSync(process.execPath,['--input-type=module','-e',
  "import {DatabaseSync} from 'node:sqlite';process.umask(0o077);const db=new DatabaseSync(process.argv[1]);db.exec('CREATE TABLE private_state(id INTEGER)');db.close();",config.database],{encoding:'utf8'});
 assert.equal(probe.status,0,probe.stderr);
 const recovered=await controller.openProtectedPythonController({config,workspaceRoot,reportRoot,checkCapacity:()=>true});
 assert.deepEqual(recovered.profiles,opened.profiles);
 await chmod(config.database,0o644);
 await assert.rejects(controller.openProtectedPythonController({config,workspaceRoot,reportRoot,checkCapacity:()=>true}),/Private database file required/);
 await chmod(config.database,0o600);
 const http=await qualifyPythonCustomerHttp({...config,workspaceRoot,reportRoot},{executeGuest:false});
 assert.equal(http.status,'HTTP_ADMISSION_VERIFIED');
 for(const invalid of [{...config,controllerUid:uid+99},{...config,reviewer:{...config.reviewer,token:config.worker.token}},{...config,reviewer:{...config.reviewer,port:config.worker.port}},{...config,workerPrivateKey:'/private'},{...config,sourceRoot:workspaceRoot},{...config,bundleRoot:sourceRoot},{...config,profiles:[{...config.profiles[0],scope:{...scope,tenantId:'foreign'}}]},{...config,profiles:[{...config.profiles[0],requestFile:workerPublicKey}]},{...config,profiles:[{...config.profiles[0],runtimeProject:{...runtimeProject,inventoryDigest:'f'.repeat(64)}}]}]){
  await assert.rejects(controller.openProtectedPythonController({config:invalid,workspaceRoot,reportRoot,checkCapacity:()=>true}),/scope|protected|distinct|owner|outside|inventory|configuration|private|source|independent|service accounts/i);
 }
});

test('server refuses conflicting runtime choice or Python without managed Identity and metering',()=>{
 const script=fileURLToPath(new URL('../src/server.js',import.meta.url));
 for(const [env,reason] of [[{TESTLAB_NODE_EXECUTION_CONFIG:'/not-read-node',TESTLAB_PYTHON_EXECUTION_CONFIG:'/not-read-python'},/Choose one protected reviewed execution runtime/],[{TESTLAB_PYTHON_EXECUTION_CONFIG:'/not-read-python'},/Protected Python execution requires managed Identity/]]){
  const result=spawnSync(process.execPath,[script],{env:{PATH:process.env.PATH,...env},encoding:'utf8',timeout:5000});
  assert.equal(result.status,1,result.stderr);assert.match(result.stderr,reason);
 }
});
