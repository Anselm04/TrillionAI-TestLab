import {lstat} from 'node:fs/promises';
import {requireProtectedDatabase} from './protected-config.js';
export async function observeProtectedRestorationSet(sources,workspaceRoot) {
  const entries=Object.entries(sources).filter(([,path])=>path!==undefined);
  const files=new Set(), identities={};
  for(const [name,path] of entries){
    await requireProtectedDatabase(path,workspaceRoot);
    for (const suffix of ['-wal', '-shm', '-journal', '.supervisor-lock']) {
      try {await lstat(path + suffix);throw Error('Use an inactive restored SQLite copy for retention');}
      catch (error) {if (error.code !== 'ENOENT') throw error;}
    }
    const s=await lstat(path,{bigint:true});
    if(!s.isFile()||s.nlink!==1n||files.has(s.dev+':'+s.ino))throw Error('Distinct private retention database files required');
    files.add(s.dev+':'+s.ino);
    identities[name]=['dev','ino','size','mtimeNs','ctimeNs','mode','nlink','uid'].map(k=>s[k]).join(':');
  }
  return identities;
}
