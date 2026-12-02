// Trusted guest supervisor. Customer output stays inside encoded result fields;
// the unprivileged child never receives the serial console file descriptor.
import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFile,lstat,opendir,open} from 'node:fs/promises';
import {join} from 'node:path';
const sha=/^[a-f0-9]{64}$/;
const args=(await readFile('/proc/cmdline','utf8')).trim().split(/\s+/);
const value=key=>args.find(x=>x.startsWith(key+'='))?.slice(key.length+1);
const challenge=value('testlab_challenge'),revision=value('testlab_revision'),testTimeoutMs=Number(value('testlab_timeout'));
const context={version:1,challenge,revisionSha256:revision,command:'node --test --test-reporter=tap',nodeVersion:process.version};
const validPath=p=>typeof p==='string'&&p&&!p.startsWith('/')&&!p.includes('\\')&&!p.includes('\0')&&!p.split('/').some(x=>!x||x==='.'||x==='..');
async function checkInput(){
 if(!sha.test(challenge??'')||!sha.test(revision??'')||!Number.isInteger(testTimeoutMs)||testTimeoutMs<100||testTimeoutMs>120000||process.getuid()!==0)throw Error('INVALID_SUPERVISOR_CONTEXT');
 const manifestInfo=await lstat('/inputs/manifest.json');
 if(!manifestInfo.isFile()||manifestInfo.size>32*1024*1024)throw Error('MANIFEST_LIMIT');
 const manifestBytes=await readFile('/inputs/manifest.json');
 const m=JSON.parse(manifestBytes);
 if(m.version!==1||m.revisionSha256!==revision||!Array.isArray(m.entries)||!m.entries.length||m.entries.length>100000)throw Error('INVALID_MANIFEST');
 const expected=new Map(),rows=[];let total=0;
 for(const e of m.entries){
  if(!validPath(e.path)||expected.has(e.path)||!sha.test(e.sha256??'')||!Number.isSafeInteger(e.bytes)||e.bytes<0||e.bytes>64*1024*1024)throw Error('INVALID_ENTRY');
  total+=e.bytes;if(total>256*1024*1024)throw Error('SOURCE_LIMIT');
  expected.set(e.path,e);rows.push({path:e.path,sha256:e.sha256,bytes:e.bytes});
 }
 rows.sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 const digest=createHash('sha256').update('testlab-source-manifest-v1\n');for(const e of rows)digest.update(JSON.stringify(e)+'\n');
 if(digest.digest('hex')!==revision)throw Error('MANIFEST_DIGEST');
 let count=0,directories=0;
 async function walk(dir,relative='',depth=0){
  if(depth>64||++directories>100000)throw Error('DEPTH_OR_DIRECTORY_LIMIT');
  for await(const e of await opendir(dir)){
   const path=relative?relative+'/'+e.name:e.name,full=join(dir,e.name),s=await lstat(full);
   if(s.isDirectory()){await walk(full,path,depth+1);continue;}
   const wanted=expected.get(path);
   if(!s.isFile()||!wanted||s.size!==wanted.bytes)throw Error('SOURCE_TYPE_OR_SIZE');
   const fd=await open(full,'r');
   try{
    const h=createHash('sha256'),buffer=Buffer.alloc(65536);let position=0;
    while(position<s.size){const {bytesRead}=await fd.read(buffer,0,Math.min(buffer.length,s.size-position),position);if(!bytesRead)throw Error('SHORT_READ');h.update(buffer.subarray(0,bytesRead));position+=bytesRead;}
    if(h.digest('hex')!==wanted.sha256)throw Error('SOURCE_DIGEST');
   }finally{await fd.close();}
   count++;
  }
 }
 await walk('/inputs/source');if(count!==expected.size)throw Error('SOURCE_OMISSION');
 const mount=(await readFile('/proc/mounts','utf8')).split('\n').find(l=>l.split(' ')[1]==='/inputs');
 if(!mount?.split(' ')[3]?.split(',').includes('ro'))throw Error('READ_ONLY_INPUT_REQUIRED');
}
async function execute(){
 await checkInput();
 const child=spawn('/bin/sh',['-c','ulimit -u 128; exec /usr/local/bin/node --test --test-reporter=tap'],{
  cwd:'/inputs/source',uid:1000,gid:1000,detached:true,stdio:['ignore','pipe','pipe'],
  env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:'/tmp',TMPDIR:'/tmp',LANG:'C.UTF-8',NODE_OPTIONS:'--max-old-space-size=128'}
 });
 const chunks={stdout:[],stderr:[]},size={stdout:0,stderr:0};let timedOut=false,truncated=false,error=null;
 const kill=()=>{try{process.kill(-child.pid,'SIGKILL');}catch(e){if(e.code!=='ESRCH')error='CHILD_TERMINATION_FAILED';}};
 const timer=setTimeout(()=>{timedOut=true;kill();},testTimeoutMs);
 for(const stream of ['stdout','stderr'])child[stream].on('data',bytes=>{
  const remaining=32768-size[stream],part=bytes.subarray(0,Math.max(0,remaining));chunks[stream].push(part);size[stream]+=part.length;
  if(part.length!==bytes.length){truncated=true;kill();}
 });
 child.once('error',()=>{error='CHILD_SPAWN_FAILED';});
 const exitCode=await new Promise(resolve=>child.once('close',resolve));clearTimeout(timer);kill();
 return {...context,exitCode,timedOut,truncated,error,inputVerified:true,childUid:1000,childGid:1000,
  stdout:Buffer.concat(chunks.stdout).toString('base64'),stderr:Buffer.concat(chunks.stderr).toString('base64')};
}
let report;
try{report=await execute();}catch(e){report={...context,error:String(e.message).slice(0,128),exitCode:null,inputVerified:false};}
await new Promise(resolve=>process.stdout.write('\nTESTLAB_VM_RESULT:'+Buffer.from(JSON.stringify(report)).toString('base64')+'\n',resolve));
