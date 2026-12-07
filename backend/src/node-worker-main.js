import {mkdir,realpath} from 'node:fs/promises';
import {resolve,relative,isAbsolute,sep} from 'node:path';
import {readProtectedConfig,requirePrivateDirectory,requireProtectedDatabase} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {nodeKeyId} from './node-execution-review.js';
import {createNodeWorkerExecution} from './node-worker-execution.js';
import {createDurableNodeWorker} from './node-worker-journal.js';
import {createNodeWorkerService} from './node-worker-transport.js';
import {executeVmNodeRun} from './vm-node-runner.js';
import {inspectHostCapacity} from './host-resource-gate.js';

process.umask(0o077);
const config=await readProtectedConfig(process.env.TESTLAB_NODE_WORKER_CONFIG);
requireSeparatedServiceIdentity(config,'worker');
for(const k of ['workspaceRoot','snapshotRoot','reportRoot','database']){
 if(typeof config[k]!=='string'||resolve(config[k])!==config[k])
  throw Error('Absolute canonical worker paths required');
}
for(const k of ['snapshotRoot','reportRoot']){
 await mkdir(config[k],{recursive:true,mode:0o700});
 await requirePrivateDirectory(config[k]);
}
const roots=[await realpath(config.workspaceRoot),config.snapshotRoot,config.reportRoot];
for(let i=0;i<roots.length;i++)for(let j=i+1;j<roots.length;j++){
 for(const [a,b] of [[roots[i],roots[j]],[roots[j],roots[i]]]){
  const rel=relative(a,b);
  if(!rel||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep)))
   throw Error('Separate source and worker state required');
 }
}
await requireProtectedDatabase(config.database,config.workspaceRoot);
const workerPrivateKey=await loadServiceKey(config.workerPrivateKey,{privateKey:true});
const checkCapacity=async()=>{
 for(const path of roots)
  if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
 return true;
};
const execute=createNodeWorkerExecution({
 profiles:config.profiles,workerPrivateKey,
 execute:(profile,signal)=>executeVmNodeRun({...profile,
  workspaceRoot:config.workspaceRoot,snapshotRoot:config.snapshotRoot,
  reportRoot:config.reportRoot,signal,checkCapacity})
});
const worker=createDurableNodeWorker({database:config.database,execute});
try{
 const service=createNodeWorkerService({
  token:config.controllerToken,execute:(expected,signal)=>worker.execute(expected,signal),
  lookup:expected=>worker.lookup(expected)
 });
 const address=await service.listen(config.port??0);
 console.log(JSON.stringify({service:'testlab-node-worker',port:address.port,workerKeyId:nodeKeyId(workerPrivateKey)}));
 const stop=()=>service.server.close(()=>worker.close());
 process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(e){worker.close();throw e;}
