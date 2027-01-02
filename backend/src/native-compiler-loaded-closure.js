import {createHash} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat,realpath} from 'node:fs/promises';
import {runBoundedProcess} from './bounded-process.js';
import {registerNativeObjectToolchain} from './native-object-replay.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const admitted=path=>['/usr/bin/','/usr/lib/','/usr/libexec/','/lib/','/lib64/'].some(prefix=>path.startsWith(prefix));
async function pin(path){
 const resolved=await realpath(path);if(!admitted(resolved))throw Error('Unregistered loaded component path');
 const before=await lstat(resolved);if(!before.isFile()||before.size<1||before.size>256*1024*1024)throw Error('Loaded component budget');
 const h=createHash('sha256');let count=0;
 for await(const bytes of createReadStream(resolved)){count+=bytes.length;if(count>256*1024*1024)throw Error('Loaded component budget');h.update(bytes);}
 const after=await lstat(resolved);if(count!==before.size||['dev','ino','size','mtimeMs','ctimeMs'].some(k=>before[k]!==after[k]))throw Error('Loaded component changed');
 return {path:resolved,sha256:h.digest('hex')};
}
export function parseNativeCompilerLoadedClosure(output){
 if(typeof output!=='string'||output.length>16384)throw Error('Loaded component output budget');
 const lines=output.trim().split('\n');if(lines.length<1||lines.length>64)throw Error('Loaded component count budget');
 const result=[];const names=new Set();let kernelVdso=false;
 for(const raw of lines){
  const line=raw.trim();
  if(/^linux-vdso\.so\.1 \(0x[0-9a-f]+\)$/.test(line)){if(kernelVdso)throw Error('Duplicate kernel pseudo-object');kernelVdso=true;continue;}
  const mapped=/^([A-Za-z0-9_.+-]+) => (\/[A-Za-z0-9_./+-]+) \(0x[0-9a-f]+\)$/.exec(line),loader=/^(\/[A-Za-z0-9_./+-]+) \(0x[0-9a-f]+\)$/.exec(line);
  const name=mapped?.[1]??loader?.[1]?.split('/').at(-1),path=mapped?.[2]??loader?.[1];
  if(!path||!admitted(path)||path.split('/').some(p=>p==='..'||p==='.')||names.has(name))throw Error('Unresolved or unexpected loaded component');
  names.add(name);result.push({name,path});
 }
 if(!result.length||!kernelVdso)throw Error('Incomplete dynamic loader inventory');
 return {kernelVdso,libraries:result.sort((a,b)=>a.name.localeCompare(b.name))};
}
// Enroll only the existing admitted C/C++ GNU compiler executable set;
// argv cannot select a user file or arbitrary probe/command. Native ldd
// observes the dynamic loader library inventory, not all runtime inputs.
export async function registerNativeCompilerLoadedClosure({language,signal}={}){
 if(!['c','cpp'].includes(language)||signal?.aborted||process.platform!=='linux'||process.arch!=='x64')throw Error('Unregistered compiler closure');
 const tool=await registerNativeObjectToolchain(language,{signal}),probe=await pin('/usr/bin/ldd'),known=new Map(),components=[];
 for(const c of tool.components){
  const current=await pin(c.path);if(current.sha256!==c.sha256||current.path!==c.path)throw Error('Compiler component changed');
  const run=await runBoundedProcess({binary:probe.path,args:[c.path],signal,timeoutMs:10000,outputLimit:16384});
  if(run.status!=='COMMAND_SUCCEEDED'||run.exitCode!==0||!run.terminationConfirmed||run.outputTruncated)throw Error('Loaded closure unavailable');
  const declared=parseNativeCompilerLoadedClosure(run.output),libraries=[];
  for(const entry of declared.libraries){
   const resolved=await realpath(entry.path);let pinned=known.get(resolved);
   if(!pinned){if(known.size>=64)throw Error('Loaded closure component budget');pinned=await pin(resolved);known.set(resolved,pinned);}
   libraries.push({name:entry.name,...pinned});
  }
  if((await pin(c.path)).sha256!==c.sha256)throw Error('Compiler component changed after observation');
  components.push({role:c.role,path:c.path,sha256:c.sha256,kernelVdso:declared.kernelVdso,libraries});
 }
 for(const prior of known.values())if((await pin(prior.path)).sha256!==prior.sha256)throw Error('Loaded component changed after observation');
 if(signal?.aborted||(await pin(probe.path)).sha256!==probe.sha256)throw Error('Loaded component probe changed');
 const body={schemaVersion:1,language,toolchainSha256:tool.toolchainSha256,probe,components,scope:'OBSERVED_DYNAMIC_LOADER_CLOSURE_ONLY',kernelPinned:false,completeToolchainTrust:false,productionReady:false};
 return {...body,closureSha256:hash(JSON.stringify(body))};
}
