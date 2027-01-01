import {readProtectedConfig} from './protected-config.js';
import {prepareNodeServicePaths} from './node-service-paths.js';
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
const roots=await prepareNodeServicePaths(config,config.workerPrivateKey);
const workerPrivateKey=await loadServiceKey(config.workerPrivateKey,{privateKey:true});
const checkCapacity=async()=>{
 for(const path of roots)
  if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
 return true;
};
const execute=createNodeWorkerExecution({
 profiles:config.profiles,workerPrivateKey,requireExecutionContext:true,
 execute:(profile,signal)=>executeVmNodeRun({...profile,
  workspaceRoot:roots[0],snapshotRoot:config.snapshotRoot,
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
