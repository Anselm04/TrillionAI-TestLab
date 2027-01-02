import {relative,resolve,isAbsolute,sep} from 'node:path';
import {readProtectedConfig,requirePrivateDirectory} from './protected-config.js';
import {prepareNodeServicePaths} from './node-service-paths.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {inspectHostCapacity} from './host-resource-gate.js';
import {createPythonProjectFixtureExecutor} from './vm-python-ast-runner.js';
import {createPythonRuntimeEvidenceRole} from './python-runtime-reviewed-profile.js';
import {readStoredReport} from './core.js';
import {createDurablePythonRuntimeRole,createPythonRuntimeRoleService} from './python-runtime-role-service.js';

// This is a protected operator service, never public customer intake. Each
// role has its own service account, private signing key, approved inventory,
// disposable VM state and durable receipt journal. All requests are context only.
process.umask(0o077);
const config=await readProtectedConfig(process.env.TESTLAB_PYTHON_RUNTIME_ROLE_CONFIG);
if(!['worker','reviewer'].includes(config.role)||config.workerPrivateKey!==undefined||config.reviewerPrivateKey!==undefined||
   !Array.isArray(config.profiles)||!config.profiles.length||config.profiles.length>32||
   !/^[a-f0-9]{64}$/.test(config.roleKeyId??'')||!/^[a-f0-9]{64}$/.test(config.toolchainKeyId??''))throw Error('Protected Python role configuration required');
requireSeparatedServiceIdentity(config,config.role);
await requirePrivateDirectory(config.sourceRoot);
const roots=await prepareNodeServicePaths({workspaceRoot:config.sourceRoot,snapshotRoot:config.workspaceRoot,reportRoot:config.reportRoot,database:config.database},config.privateKey);
const privateKey=await loadServiceKey(config.privateKey,{privateKey:true,expectedKeyId:config.roleKeyId});
const toolchainPublicKey=await loadServiceKey(config.toolchainPublicKey,{expectedKeyId:config.toolchainKeyId});
const checkCapacity=async()=>{
 for(const path of roots)if(!(await inspectHostCapacity({path,minFreeMiB:2048,minDiskMiB:3072})).ready)return false;
 return true;
};
const profiles=[];
for(const p of config.profiles){
 if(typeof p?.requestFile!=='string'||resolve(p.requestFile)!==p.requestFile)throw Error('Canonical approved project request file required');
 const rel=relative(config.sourceRoot,p.requestFile);
 if(!rel||isAbsolute(rel)||rel==='..'||rel.startsWith('..'+sep))throw Error('Approved project source must be inside protected role source root');
 const projectRequest=Buffer.from(JSON.stringify(await readProtectedConfig(p.requestFile,{maximumBytes:1024*1024})));
 const execute=createPythonProjectFixtureExecutor({kernel:config.kernel,initrd:config.initrd,workspaceRoot:config.workspaceRoot,reportRoot:config.reportRoot,
  toolchainManifest:config.toolchainManifest,toolchainApproval:config.toolchainApproval,toolchainTrust:{publicKey:toolchainPublicKey},runtimeProject:p.runtimeProject,checkCapacity});
 profiles.push(createPythonRuntimeEvidenceRole({profileId:p.profileId,testId:p.testId,environmentId:p.environmentId,scope:p.scope,projectRequest,runtimeProject:p.runtimeProject,
  toolchainManifest:config.toolchainManifest,role:config.role,privateKey,execute,readReport:id=>readStoredReport(config.reportRoot,id)}));
}
const durable=createDurablePythonRuntimeRole({role:config.role,profiles,database:config.database});
try{
 const service=createPythonRuntimeRoleService({token:config.controllerToken,role:config.role,durable});
 const address=await service.listen(config.port??0);
 console.log(JSON.stringify({service:'testlab-python-runtime-role',role:config.role,port:address.port,roleKeyId:config.roleKeyId}));
 let stopping=false;
 const stop=()=>{if(stopping)return;stopping=true;service.server.close(()=>{durable.stop().catch(error=>{console.error(error.message);process.exitCode=1;});});};
 process.once('SIGINT',stop);process.once('SIGTERM',stop);
}catch(error){durable.close();throw error;}
