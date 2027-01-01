import {readProtectedConfig} from './protected-config.js';
import {prepareNodeServicePaths} from './node-service-paths.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {NodeReviewJournal} from './node-review-journal.js';
import {nodeProfileDefinition,nodeKeyId,verifyNodeAttestation,reviewNodeReport} from './node-execution-review.js';
import {createNodeReviewerService} from './node-review-transport.js';
import {executeVmNodeRun} from './vm-node-runner.js';
import {inspectHostCapacity} from './host-resource-gate.js';
const config=await readProtectedConfig(process.env.TESTLAB_NODE_REVIEW_CONFIG);
process.umask(0o077);
if(['controllerUid','workerUid','reviewerUid'].some(k=>Object.hasOwn(config,k)))
 requireSeparatedServiceIdentity(config,'reviewer');
if(!Array.isArray(config.profiles)||!config.profiles.length||config.profiles.length>500)throw Error('Pinned reviewer profiles required');
const roots=await prepareNodeServicePaths(config,config.reviewerPrivateKey);
const workerPublicKey=await loadServiceKey(config.workerPublicKey),reviewerPrivateKey=await loadServiceKey(config.reviewerPrivateKey,{privateKey:true});
if(nodeKeyId(workerPublicKey)===nodeKeyId(reviewerPrivateKey))throw Error('Independent signing authorities required');
const profiles=new Map();for(const p of config.profiles){nodeProfileDefinition(p);if(profiles.has(p.id))throw Error('Duplicate reviewer profile');profiles.set(p.id,p);}
const journal=new NodeReviewJournal(config.database);
const checkCapacity=async()=>{
 for(const path of roots)if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
 return true;
};
const service=createNodeReviewerService({token:config.controllerToken,review:async(request,signal)=>{
 const profile=profiles.get(request?.expected?.profileId);
 if(!profile||!verifyNodeAttestation({...request,profile,workerPublicKey,requireExecutionContext:true}))throw Error('Unapproved review');
 return journal.review(request,body=>reviewNodeReport({...body,profile,workerPublicKey,reviewerPrivateKey,signal,requireExecutionContext:true,
  rerun:(_,signal)=>executeVmNodeRun({...profile,executionContext:body.expected,workspaceRoot:roots[0],snapshotRoot:config.snapshotRoot,reportRoot:config.reportRoot,signal,checkCapacity})}));
}});
try{
 const address=await service.listen(config.port??0);console.log(JSON.stringify({service:'testlab-node-reviewer',port:address.port,reviewerKeyId:nodeKeyId(reviewerPrivateKey)}));
 const stop=()=>service.server.close(()=>journal.close());process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(e){journal.close();throw e;}
