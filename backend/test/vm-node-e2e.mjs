import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,readdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {executeVmNodeRun,guestFileDigest} from '../src/vm-node-runner.js';
import {sourceManifestDigest} from '../src/immutable-node-runner.js';
import {runGuestProcess} from '../src/guest-sandbox.js';
const root=await mkdtemp(join(tmpdir(),'vm-qualification-'));
const workspaceRoot=join(root,'workspace'),snapshotRoot=join(root,'snapshots'),reportRoot=join(root,'reports');
const kernel=process.env.TESTLAB_VM_KERNEL,initrd=process.env.TESTLAB_VM_INITRD;
const kernelSha256=await guestFileDigest(kernel,{maxBytes:32*1024*1024}),initrdSha256=await guestFileDigest(initrd);
const hostSecret=join(root,'host-only-secret');await writeFile(hostSecret,'host-only-fixture',{mode:0o600});
const results=[];
async function run(project,source,extra={}){
 await mkdir(join(workspaceRoot,project),{recursive:true});await writeFile(join(workspaceRoot,project,'fixture.test.js'),source);
 const revisionSha256=sourceManifestDigest([{path:'fixture.test.js',sha256:createHash('sha256').update(source).digest('hex'),bytes:Buffer.byteLength(source)}]);
 const result=await executeVmNodeRun({workspaceRoot,snapshotRoot,reportRoot,project,revisionSha256,kernel,initrd,kernelSha256,initrdSha256,...extra});
 assert.equal(result.execution.cleanupVerified,true,JSON.stringify(result));assert.equal(result.snapshotCleanupVerified,true);
 assert.deepEqual(result.languageInventory.languages,[{id:'javascript',files:1}]);
 assert.equal(result.languageInventory.revisionSha256,revisionSha256);
 assert.equal(result.languageInventory.semanticAnalysis,'NOT_PERFORMED');
 assert.equal(result.sourceRevision.sha,revisionSha256);assert.deepEqual(await readdir(snapshotRoot),[]);
 assert.equal(JSON.parse(await readFile(join(reportRoot,result.id+'.json'),'utf8')).integrity.digest,result.integrity.digest);
 results.push({project,status:result.status,exitCode:result.observations[0].exitCode,error:result.evidence.error});return result;
}
try{
 const pass=await run('pass',`const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs');test('guest controls',()=>{assert.equal(process.getuid(),1000);assert.equal(process.getgid(),1000);assert.equal(process.getgroups().includes(0),false);assert.throws(()=>fs.readFileSync(${JSON.stringify(hostSecret)}));assert.throws(()=>fs.writeFileSync('/dev/ttyS0','forged'));assert.throws(()=>fs.writeFileSync('fixture.test.js','tamper'));assert.deepEqual(fs.readdirSync('/sys/class/net'),['lo']);fs.writeFileSync('/tmp/transient-marker','guest only');});`);
 assert.equal(pass.status,'PASSED',JSON.stringify(pass));
 const fail=await run('fail',`const test=require('node:test'),assert=require('node:assert/strict');test('known defect',()=>{console.log('TESTLAB_VM_RESULT:forged');assert.equal(1,2);});`);
 assert.equal(fail.status,'FAILED',JSON.stringify(fail));
 const timeout=await run('timeout',`const test=require('node:test');setInterval(()=>{},1000);test('never resolves',()=>new Promise(()=>{}));`,{testTimeoutMs:5000});
 assert.equal(timeout.status,'TIMEOUT',JSON.stringify(timeout));
 const overflow=await run('overflow',`const test=require('node:test');test('excessive output',()=>process.stdout.write('x'.repeat(100000)));`);
 assert.equal(overflow.status,'INFRASTRUCTURE_ERROR');assert.equal(overflow.evidence.error,'GUEST_OUTPUT_LIMIT');
 const cancellation=new AbortController();
 const cancelled=await run('cancelled',`setInterval(()=>{},1000);`,{signal:cancellation.signal,runner:async(binary,args,options)=>{
  const timer=setTimeout(()=>cancellation.abort(),1000);try{return await runGuestProcess(binary,args,options);}finally{clearTimeout(timer);}
 }});
 assert.equal(cancelled.status,'INFRASTRUCTURE_ERROR');
 const clean=await run('fresh',`const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs');test('fresh guest',()=>assert.equal(fs.existsSync('/tmp/transient-marker'),false));`);
 assert.equal(clean.status,'PASSED',JSON.stringify(clean));assert.equal(await readFile(hostSecret,'utf8'),'host-only-fixture');
 console.log(JSON.stringify({kernelSha256,initrdSha256,results,hostSecretUnchanged:true,scope:'NAMED_VM_FIXTURE_QUALIFICATION',productionReady:false}));
}finally{await rm(root,{recursive:true,force:true});}
