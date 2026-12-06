import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,link,rm,realpath} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync} from 'node:crypto';
import {readProtectedConfig,requireProtectedDatabase} from '../src/protected-config.js';
import {loadServiceKey} from '../src/service-keys.js';

test('protected state refuses hard links and noncanonical database paths', async t=>{
 const root=await realpath(await mkdtemp(join(tmpdir(),'testlab-protected-')));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const workspace=join(root,'workspace'),state=join(root,'state');
 await mkdir(workspace,{mode:0o700});await mkdir(state,{mode:0o700});
 const config=join(state,'config.json');
 await writeFile(config,'{"enabled":true}',{mode:0o600});
 assert.deepEqual(await readProtectedConfig(config),{enabled:true});
 await link(config,join(state,'config-alias.json'));
 await assert.rejects(readProtectedConfig(config),/Private owner configuration/);
 await requireProtectedDatabase(join(state,'db.sqlite'),workspace);
 await assert.rejects(requireProtectedDatabase(state+'/../state/db.sqlite',workspace),/canonical/);
 const keyPath=join(state,'key.pem');
 const {privateKey}=generateKeyPairSync('ed25519');
 await writeFile(keyPath,privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
 assert.equal((await loadServiceKey(keyPath,{privateKey:true})).asymmetricKeyType,'ed25519');
 await link(keyPath,join(state,'key-alias.pem'));
 await assert.rejects(loadServiceKey(keyPath,{privateKey:true}),/Unsafe key file/);
});
