import {isAbsolute,relative,resolve,sep} from 'node:path';
import {realpath,mkdir} from 'node:fs/promises';
import {readProtectedConfig,requirePrivateDirectory,requireProtectedDatabase} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';
import {createReviewedPythonRuntimeProfile} from './python-runtime-reviewed-profile.js';
import {createPythonRuntimeRoleClient} from './python-runtime-role-service.js';
import {createPythonProjectControllerRuntime} from './python-project-controller-runtime.js';
const contains=(parent,child)=>{const rel=relative(parent,child);return !rel||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep));};
const canonical=path=>typeof path==='string'&&isAbsolute(path)&&resolve(path)===path;
const endpoint=entry=>entry&&Number.isInteger(entry.port)&&entry.port>=1&&entry.port<=65535&&typeof entry.token==='string'&&/^[a-f0-9]{64}$/.test(entry.token);

// The controller never loads a role private key, executes submitted source,
// or accepts network endpoints from a customer. All source enrollment is a
// private operator file copied to the independently operated roles.
export async function openProtectedPythonController({config,workspaceRoot,reportRoot,checkCapacity}={}){
 requireSeparatedServiceIdentity(config,'controller');
 const scope=normalizeProjectExecutionScope(config.scope);
 if(!scope||typeof checkCapacity!=='function'||!Array.isArray(config.profiles)||!config.profiles.length||config.profiles.length>32||
    ['workerPrivateKey','reviewerPrivateKey','privateKey'].some(key=>Object.hasOwn(config,key))||
    !endpoint(config.worker)||!endpoint(config.reviewer)||config.worker.token===config.reviewer.token||config.worker.port===config.reviewer.port||
    !/^[a-f0-9]{64}$/.test(config.workerKeyId??'')||!/^[a-f0-9]{64}$/.test(config.reviewerKeyId??'')||config.workerKeyId===config.reviewerKeyId||
    ![config.sourceRoot,config.bundleRoot,config.database,workspaceRoot,reportRoot,config.workerPublicKey,config.reviewerPublicKey].every(canonical))throw Error('Distinct protected Python controller configuration required');
 const source=await realpath(config.sourceRoot),workspace=await realpath(workspaceRoot),reports=await realpath(reportRoot);
 if(source!==config.sourceRoot||contains(workspace,source)||contains(source,workspace)||contains(reports,source)||contains(source,reports)||
    [source,workspace,reports].some(root=>contains(root,config.bundleRoot)||contains(config.bundleRoot,root)||contains(root,config.database))||contains(config.bundleRoot,config.database)||contains(workspace,config.workerPublicKey)||contains(workspace,config.reviewerPublicKey))throw Error('Separate protected Python controller source, bundle and database roots required');
 await requirePrivateDirectory(source);
 await mkdir(config.bundleRoot,{recursive:true,mode:0o700});await requirePrivateDirectory(config.bundleRoot);
 await requireProtectedDatabase(config.database,workspace);
 const [workerPublicKey,reviewerPublicKey]=await Promise.all([loadServiceKey(config.workerPublicKey,{expectedKeyId:config.workerKeyId}),loadServiceKey(config.reviewerPublicKey,{expectedKeyId:config.reviewerKeyId})]);
 if(workerPublicKey.equals(reviewerPublicKey))throw Error('Independent Python role authorities required');
 const collect=createPythonRuntimeRoleClient(config.worker),review=createPythonRuntimeRoleClient(config.reviewer);
 const enrolled=[],profiles=[];
 for(const p of config.profiles){
  if(!p||!sameProjectExecutionScope(scope,normalizeProjectExecutionScope(p.scope))||!canonical(p.requestFile)||!contains(source,p.requestFile)||p.requestFile===source)throw Error('Approved Python profile source scope mismatch');
  const projectRequest=Buffer.from(JSON.stringify(await readProtectedConfig(p.requestFile,{maximumBytes:1024*1024})));
  const profile=createReviewedPythonRuntimeProfile({profileId:p.profileId,testId:p.testId,environmentId:p.environmentId,scope,projectRequest,runtimeProject:p.runtimeProject,
   toolchainManifest:config.toolchainManifest,workerPublicKey,reviewerPublicKey,collect,review,checkCapacity});
  enrolled.push(profile);profiles.push({id:profile.id,project:scope.projectId,tenantId:scope.tenantId,revisionSha256:profile.revisionSha256});
 }
 const runtime=await createPythonProjectControllerRuntime({scope,profiles:enrolled,bundleRoot:config.bundleRoot});
 return Object.freeze({runtime,profiles:Object.freeze(profiles.map(Object.freeze))});
}
