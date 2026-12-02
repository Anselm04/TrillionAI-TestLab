import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,writeFile,chmod,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {nodeGuestArguments,parseNodeGuestResult,guestFileDigest} from '../src/vm-node-runner.js';
const challenge='a'.repeat(64),revisionSha256='b'.repeat(64);
const record={version:1,challenge,revisionSha256,command:'node --test --test-reporter=tap',nodeVersion:'v22.23.5',inputVerified:true,childUid:1000,childGid:1000,exitCode:0,timedOut:false,truncated:false,error:null,stdout:Buffer.from('observed pass\n').toString('base64'),stderr:''};
const frame=r=>'TESTLAB_VM_RESULT:'+Buffer.from(JSON.stringify(r)).toString('base64')+'\n';
const processResult=r=>({exitCode:0,cleanupVerified:true,stdout:frame(r),stderr:''});
test('VM policy exposes no host shares, guest network, monitor or writable drive',()=>{
 const args=nodeGuestArguments({kernel:'/private/kernel',initrd:'/private/initrd',payload:'/private/input.iso',challenge,revisionSha256});
 assert.equal(args[args.indexOf('-nic')+1],'none');assert.equal(args[args.indexOf('-monitor')+1],'none');
 assert.equal(args[args.indexOf('-m')+1],'1024');assert.equal(args[args.indexOf('-smp')+1],'1');
 assert.equal(args[args.indexOf('-drive')+1],'file=/private/input.iso,format=raw,if=virtio,readonly=on');
 assert.ok(!args.includes('-virtfs'));assert.ok(!args.includes('-fsdev'));assert.ok(args.includes('-sandbox'));
 for(const options of [{payload:'/tmp/a,readonly=off'},{kernel:'relative'},{acceleration:'custom'},{challenge:'bad'},{testTimeoutMs:Infinity}])assert.throws(()=>nodeGuestArguments({kernel:'/k',initrd:'/i',payload:'/p',challenge,revisionSha256,...options}));
});
test('one bounded challenge-bound frame preserves independent byte streams and observed exit status',()=>{
 const r=parseNodeGuestResult(processResult(record),{challenge,revisionSha256});
 assert.equal(r.exitCode,0);assert.equal(r.output,'observed pass\n');assert.equal(r.stdoutBase64,record.stdout);
 const failed=parseNodeGuestResult(processResult({...record,exitCode:7}),{challenge,revisionSha256});assert.equal(failed.exitCode,7);
 const timedOut=parseNodeGuestResult(processResult({...record,exitCode:null,timedOut:true}),{challenge,revisionSha256});assert.equal(timedOut.timedOut,true);
});
test('replayed, forged, duplicated, truncated and unclean guest results fail closed',()=>{
 for(const changed of [{challenge:'c'.repeat(64)},{revisionSha256:'c'.repeat(64)},{childUid:0},{inputVerified:false},{command:'echo pass'},{nodeVersion:'v23.0.0'},{stdout:'not base64'},{stdout:Buffer.alloc(32769).toString('base64')}])assert.ok(parseNodeGuestResult(processResult({...record,...changed}),{challenge,revisionSha256}).error);
 for(const changed of [{cleanupVerified:false},{truncated:true},{timedOut:true},{exitCode:1},{stdout:frame(record)+frame(record)}])assert.ok(parseNodeGuestResult({...processResult(record),...changed},{challenge,revisionSha256}).error);
 assert.ok(parseNodeGuestResult(processResult(record),{}).error);
 const encodedInjection=Buffer.from(frame({...record,exitCode:0})).toString('base64');
 const r=parseNodeGuestResult(processResult({...record,exitCode:1,stdout:encodedInjection}),{challenge,revisionSha256});assert.equal(r.exitCode,1);
});
test('guest image pins reject writable files and verify exact protected bytes',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'guest-pins-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const path=join(dir,'kernel');await writeFile(path,'fixture');
 await assert.rejects(guestFileDigest(path),/protected/);await chmod(path,0o444);
 assert.equal(await guestFileDigest(path),createHash('sha256').update('fixture').digest('hex'));
 await assert.rejects(guestFileDigest(path,{maxBytes:1}));
});
