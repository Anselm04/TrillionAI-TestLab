import {createHash} from 'node:crypto';
import {open} from 'node:fs/promises';
import {dirname,resolve} from 'node:path';
import {AccessError,indexProductGrants} from './api-access.js';
import {readProtectedConfig,requirePrivateDirectory,requireProtectedDatabase} from './protected-config.js';

export async function prepareManagedGrantDatabase(path, workspaceRoot) {
 await requireProtectedDatabase(path,workspaceRoot);
 try {
  const file=await open(path,'wx',0o600);
  await file.close();
 } catch (error) {
  if (error.code!=='EEXIST') throw error;
 }
 await requireProtectedDatabase(path,workspaceRoot);
}

export async function openManagedApiGrants({path,workspaceRoot,resources}={}) {
 if (typeof path!=='string'||resolve(path)!==path) throw Error('Canonical managed grant file required');
 const directory=dirname(path);
 // Use the same private-path rules as other operator-controlled runtime files.
 await requireProtectedDatabase(path,workspaceRoot);
 async function read() {
  await requirePrivateDirectory(directory);
  const {generation,grants,version}=await readProtectedConfig(path);
  if (version!==1 || !Number.isSafeInteger(generation) || generation<1) throw Error('Invalid managed grant policy');
  const users=indexProductGrants(grants,{allowEmpty:true});
  const records=[...users].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,grant])=>({
   ...grant,projects:[...grant.projects].sort(),permissions:[...grant.permissions].sort()
  }));
  const digest=createHash('sha256').update(JSON.stringify(records)).digest('hex');
  resources.pinGrantRevision(generation,digest);
  return users;
 }
 await read();
 async function loadGrants() {
  try { return await read(); }
  catch { throw new AccessError(503,'GRANTS_UNAVAILABLE'); }
 }
 return {
  loadGrants,
  async mayDispatch(authority,project) {
   if (!authority) return false;
   const grant=(await loadGrants()).get(authority.userId);
   return grant?.tenantId===authority.tenantId && grant.projects.includes(project) &&
    grant.permissions.includes('runs:submit') && (!grant.requireMfa||authority.aal2);
  }
 };
}
