export function requireSeparatedServiceIdentity(config,role,uid=process.getuid?.()){
 if(!['controller','worker','reviewer'].includes(role))throw Error('Unknown service role');
 const ids=[config?.controllerUid,config?.workerUid,config?.reviewerUid];
 if(!ids.every(id=>Number.isSafeInteger(id)&&id>0)||
  new Set(ids).size!==3||uid!==config[role+'Uid'])
  throw Error('Distinct non-root service accounts required');
 return uid;
}
