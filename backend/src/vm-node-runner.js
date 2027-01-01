import {nodeBootChallenge} from './node-report-context.js';
import {inventorySnapshot} from './snapshot-language-inventory.js';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,realpath,writeFile} from 'node:fs/promises';
import {isAbsolute,join} from 'node:path';
import {withImmutableSource} from './immutable-node-runner.js';
import {runGuestProcess} from './guest-sandbox.js';
import {makeObservation,sealReport,readNodeTapSummary} from './evidence.js';
import {persistReport} from './core.js';
const sha=/^[a-f0-9]{64}$/;
const pathSafe=p=>typeof p==='string'&&isAbsolute(p)&&!/[\r\n,=\0]/.test(p);
export async function guestFileDigest(path,{maxBytes=512*1024*1024,signal}={}){
 if(!pathSafe(path))throw Error('Canonical protected guest file required');
 const s=await lstat(path);
 if(!s.isFile()||s.size<1||s.size>maxBytes||s.mode&0o222||await realpath(path)!==path)throw Error('Canonical protected guest file required');
 const h=createHash('sha256');for await(const bytes of createReadStream(path)){if(signal?.aborted)throw Error('Cancelled');h.update(bytes);}
 return h.digest('hex');
}
export function nodeGuestArguments({kernel,initrd,payload,challenge,revisionSha256,acceleration='tcg',testTimeoutMs=30000}={}){
 if(![kernel,initrd,payload].every(pathSafe)||!sha.test(challenge??'')||!sha.test(revisionSha256??'')||!['kvm','tcg'].includes(acceleration)||!Number.isInteger(testTimeoutMs)||testTimeoutMs<100||testTimeoutMs>120000)throw Error('Invalid guest execution policy');
 return ['-no-user-config','-nodefaults','-machine','q35,accel='+acceleration,'-cpu',acceleration==='kvm'?'host':'max',
  '-m','1024','-smp','1','-display','none','-monitor','none','-serial','stdio','-nic','none','-no-reboot',
  '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
  '-kernel',kernel,'-initrd',initrd,
  '-append','rdinit=/init console=ttyS0,115200 quiet loglevel=3 panic=-1 oops=panic testlab_challenge='+challenge+' testlab_revision='+revisionSha256+' testlab_timeout='+testTimeoutMs,
  '-drive','file='+payload+',format=raw,if=virtio,readonly=on'];
}
function decode(value){
 if(typeof value!=='string'||value.length>43692)throw Error('Invalid guest output');
 const bytes=Buffer.from(value,'base64');if(bytes.length>32768||bytes.toString('base64')!==value)throw Error('Invalid guest output');return bytes;
}
export function parseNodeGuestResult(processResult,{challenge,revisionSha256}={}){
 const blocked=error=>({exitCode:null,error,output:'',cleanupVerified:processResult?.cleanupVerified===true});
 if(!sha.test(challenge??'')||!sha.test(revisionSha256??''))return blocked('GUEST_CONTEXT_REQUIRED');
 if(processResult?.cleanupVerified!==true||processResult.error||processResult.truncated||processResult.timedOut||processResult.exitCode!==0)return blocked('GUEST_PROCESS_OR_CLEANUP_UNCONFIRMED');
 try{
  if(typeof processResult.stdout!=='string'||Buffer.byteLength(processResult.stdout)>131072)throw Error('Invalid serial stream');
  const lines=processResult.stdout.split(/\r?\n/).filter(l=>l.startsWith('TESTLAB_VM_RESULT:'));
  if(lines.length!==1)throw Error('Missing or duplicated result');
  const encoded=lines[0].slice('TESTLAB_VM_RESULT:'.length);
  if(encoded.length>120000||Buffer.from(encoded,'base64').toString('base64')!==encoded)throw Error('Invalid result encoding');
  const r=JSON.parse(Buffer.from(encoded,'base64').toString('utf8'));
  if(r.version!==1||r.challenge!==challenge||r.revisionSha256!==revisionSha256||r.command!=='node --test --test-reporter=tap'||!/^v22\.\d+\.\d+$/.test(r.nodeVersion??'')||r.inputVerified!==true||r.childUid!==1000||r.childGid!==1000||typeof r.timedOut!=='boolean'||typeof r.truncated!=='boolean'||!(r.exitCode===null||Number.isInteger(r.exitCode)&&r.exitCode>=0&&r.exitCode<=255)||!(r.error===null||typeof r.error==='string'))throw Error('Guest context mismatch');
  const stdoutBytes=decode(r.stdout),stderrBytes=decode(r.stderr);
  return {exitCode:r.exitCode,timedOut:r.timedOut,error:r.truncated?'GUEST_OUTPUT_LIMIT':r.error,
   outputTruncated:r.truncated,output:stdoutBytes.toString('utf8')+stderrBytes.toString('utf8'),
   stdoutBase64:r.stdout,stderrBase64:r.stderr,nodeVersion:r.nodeVersion,cleanupVerified:true};
 }catch(e){return {...blocked('GUEST_RESULT_UNVERIFIED'),verificationFailure:String(e.message).slice(0,256)};}
}
export async function executeVmNodeRun(options={}){
 const {workspaceRoot,reportRoot,snapshotRoot,project,revisionSha256,kernel,initrd,kernelSha256,initrdSha256,acceleration='tcg',signal,
  runner=runGuestProcess,isoRunner=runGuestProcess,testTimeoutMs=30000,timeoutMs=120000,checkCapacity=async()=>true}=options;
 if(process.platform!=='linux'||process.arch!=='x64'||process.getuid?.()===0||![kernelSha256,initrdSha256].every(x=>typeof x==='string'&&sha.test(x))||!Number.isInteger(timeoutMs)||timeoutMs<1000||timeoutMs>180000)throw Error('Unprivileged Linux x64 worker and pinned guest policy required');
 if(signal?.aborted||await checkCapacity()!==true)throw Error('VM execution paused');
 if(await guestFileDigest(kernel,{maxBytes:32*1024*1024,signal})!==kernelSha256||await guestFileDigest(initrd,{signal})!==initrdSha256)throw Error('Guest digest mismatch');
 const executionContext=structuredClone(options.executionContext);
 const nonce=randomBytes(32).toString('hex');
 const challenge=executionContext===undefined?nonce:nodeBootChallenge(executionContext,nonce);
 if(executionContext!==undefined&&executionContext.revisionSha256!==revisionSha256)throw Error('VM admission revision mismatch');
 const id=randomUUID(),startedAt=new Date().toISOString();
 const report=await withImmutableSource({workspaceRoot,snapshotRoot,project,revisionSha256,checkCapacity,limits:{maxTotalBytes:256*1024*1024}},async({workspaceRoot:temporary,sourcePath,entries,sourceRevision})=>{
  const languageInventory=await inventorySnapshot({sourcePath,entries,sourceRevision},{signal,checkCapacity});
  const manifest=JSON.stringify({version:1,revisionSha256,entries:entries.map(({path,bytes,sha256})=>({path,bytes,sha256}))});
  if(Buffer.byteLength(manifest)>32*1024*1024||!pathSafe(sourcePath))throw Error('VM intake manifest limit');
  const manifestPath=join(temporary,'manifest.json'),payload=join(temporary,'input.iso');
  await writeFile(manifestPath,manifest,{flag:'wx',mode:0o600});
  const prepared=await isoRunner('/usr/bin/genisoimage',['-quiet','-R','-J','-iso-level','3','-graft-points','-o',payload,'source='+sourcePath,'manifest.json='+manifestPath],{timeoutMs:30000,outputLimit:8192,signal});
  if(prepared.exitCode!==0||prepared.error||prepared.timedOut||prepared.truncated||prepared.cleanupVerified!==true)throw Error('Read-only input preparation failed');
  const payloadStat=await lstat(payload);if(!payloadStat.isFile()||payloadStat.size>512*1024*1024)throw Error('VM input image limit');
  if(signal?.aborted||await checkCapacity()!==true)throw Error('VM execution paused');
  const args=nodeGuestArguments({kernel,initrd,payload,challenge,revisionSha256,acceleration,testTimeoutMs});
  const bootStarted=performance.now();
  const raw=await runner('/usr/bin/qemu-system-x86_64',args,{timeoutMs,outputLimit:131072,signal});
  const guestMilliseconds=Math.max(1,Math.ceil(performance.now()-bootStarted));
  const result=parseNodeGuestResult(raw,{challenge,revisionSha256});
  const nodeCases=result.outputTruncated===true?{state:'truncated'}:readNodeTapSummary(typeof result.output==='string'?result.output:'');
  const observation=makeObservation({checkId:'node-built-in-tests',command:'node --test --test-reporter=tap',runnerResult:{...result,nodeSuite:true,nodeCases},
   environment:{engine:'qemu-node-v1',kernelSha256,initrdSha256,acceleration,network:'none',sourceReadOnly:true,childUid:1000,memoryMiB:1024,cpus:1,nodeVersion:result.nodeVersion??null}});
  return {schemaVersion:1,id,project,profile:'node-built-in-tests',sourceRevision,languageInventory,...(executionContext?{executionContext}:{}),startedAt,finishedAt:new Date().toISOString(),status:observation.status,
   checks:[{name:'VM Node.js built-in test suite',status:observation.status,exitCode:observation.exitCode}],
   scope:'Observed named command inside a pinned VM; not a product certificate or universal isolation guarantee.',
   execution:{engine:'qemu-node-v1',kernelSha256,initrdSha256,network:'disabled',readOnly:true,resourceLimits:true,cleanupVerified:result.cleanupVerified,
    guestMilliseconds,...(executionContext?{contextNonce:nonce}:{})},
   evidence:{output:observation.evidence.stdoutStderr,error:observation.evidence.executorError,verificationFailure:result.verificationFailure??null,stdoutBase64:result.stdoutBase64??null,stderrBase64:result.stderrBase64??null,serialStdout:raw.stdout?.slice(0,131072)??'',serialStderr:raw.stderr?.slice(0,8192)??''},
   observations:[observation],productionReady:false};
 });
 const sealed=sealReport({...report,snapshotCleanupVerified:true});await persistReport(reportRoot,sealed);return sealed;
}
