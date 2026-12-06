import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,readFile,readdir,symlink,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {sourceManifestDigest,executeImmutableNodeRun} from '../src/immutable-node-runner.js';
const hash=s=>createHash('sha256').update(s).digest('hex');
const image='node@sha256:'+'a'.repeat(64);
async function fixture(t){
 const root=await mkdtemp(join(tmpdir(),'immutable-run-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'workspace'),source=join(workspaceRoot,'project'),snapshotRoot=join(root,'snapshots'),reportRoot=join(root,'reports');
 await mkdir(source,{recursive:true});await writeFile(join(source,'test.js'),'original');
 return {source,snapshotRoot,workspaceRoot,reportRoot,project:'project',image,revisionSha256:sourceManifestDigest([{path:'test.js',sha256:hash('original'),bytes:8}])};
}
test('content identity is independent of enumeration order and rejects duplicate paths',()=>{
 const a={path:'a',sha256:hash('a'),bytes:1},b={path:'b',sha256:hash('b'),bytes:1};
 assert.equal(sourceManifestDigest([a,b]),sourceManifestDigest([b,a]));
 assert.throws(()=>sourceManifestDigest([a,a]));
 for(const path of ['../escape','/absolute','a//b','a/./b'])assert.throws(()=>sourceManifestDigest([{...a,path}]));
});
test('execution mounts a verified snapshot, pins the image and retains the exact revision in saved evidence',async t=>{
 const f=await fixture(t);let mounted;
 const report=await executeImmutableNodeRun({...f,runner:async(binary,args)=>{
  assert.equal(binary,'docker');assert.ok(args.includes(image));
  const mount=args[args.indexOf('--mount')+1];mounted=mount.slice('type=bind,source='.length,mount.indexOf(',target='));
  await writeFile(join(f.source,'test.js'),'changed after capture');
  assert.equal(await readFile(join(mounted,'test.js'),'utf8'),'original');
  assert.ok(args.includes('none'));assert.ok(args.includes('--read-only'));
  return {exitCode:0,output:'observed fixture',cleanupVerified:true};
 }});
 assert.equal(report.project,'project');assert.equal(report.sourceRevision.sha,f.revisionSha256);assert.equal(report.sourceRevision.status,'SNAPSHOT_VERIFIED');
 assert.equal(JSON.parse(await readFile(join(f.reportRoot,report.id+'.json'),'utf8')).sourceRevision.sha,f.revisionSha256);
 assert.deepEqual(await readdir(f.snapshotRoot),[]);assert.equal(report.productionReady,false);
});
test('revision mismatch, unsupported paths and mutable images never dispatch',async t=>{
 const f=await fixture(t),runner=()=>assert.fail('must not execute');
 await assert.rejects(executeImmutableNodeRun({...f,runner,revisionSha256:'b'.repeat(64)}),/approved manifest/);
 assert.deepEqual(await readdir(f.snapshotRoot),[]);
 await assert.rejects(executeImmutableNodeRun({...f,runner,image:'node:22'}),/Pinned/);
 await symlink('/etc/passwd',join(f.source,'link'));
 await assert.rejects(executeImmutableNodeRun({...f,runner}),/Complete source snapshot/);
 assert.deepEqual(await readdir(f.snapshotRoot),[]);
});
test('snapshot storage cannot be inside a submitted tree',async t=>{
 const f=await fixture(t);
 await assert.rejects(executeImmutableNodeRun({...f,snapshotRoot:join(f.source,'snapshots'),runner:()=>assert.fail('must not execute')}),/Separate private/);
});

test('capacity refusal during capture preserves the source and never dispatches',async t=>{
 const f=await fixture(t);
 await assert.rejects(executeImmutableNodeRun({...f,checkCapacity:async()=>false,runner:()=>assert.fail('must not execute')}),/SOURCE_CAPTURE_PAUSED/);
 assert.equal(await readFile(join(f.source,'test.js'),'utf8'),'original');
 assert.deepEqual(await readdir(f.snapshotRoot),[]);
});
