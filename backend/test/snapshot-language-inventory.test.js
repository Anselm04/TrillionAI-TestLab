import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdir, mkdtemp, readdir, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {sourceManifestDigest,withImmutableSource} from '../src/immutable-node-runner.js';
import {inventorySnapshot,validLanguageInventory} from '../src/snapshot-language-inventory.js';

const options={checkCapacity:async()=>true};
async function fixture(t) {
  const root=await mkdtemp(join(tmpdir(),'source-language-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const workspaceRoot=join(root,'work'),snapshotRoot=join(root,'snapshots'),project='fixture';
  await mkdir(join(workspaceRoot,project),{recursive:true});
  const entries=[];
  for (const [path,data] of [
    ['sensitive-name.js','console.log("private content")'],['module.py','print(1)'],
    ['run','#!/usr/bin/env python3\n'],['ambiguous.m','function f()'],['binary',Buffer.from([255])],
    ['unrecognized.xyz','unknown'],['oversize.py',Buffer.alloc(4194305,32)],
  ]) {
    const bytes=Buffer.from(data);
    await writeFile(join(workspaceRoot,project,path),bytes);
    entries.push({path,bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')});
  }
  return {workspaceRoot,project,snapshotRoot,revisionSha256:sourceManifestDigest(entries)};
}

test('inventory covers every snapshot entry, survives ordering changes and discloses no paths',async t=>{
  const config=await fixture(t);
  await withImmutableSource(config,async input=>{
    const actual=await inventorySnapshot(input,options);
    assert.deepEqual(actual.languages,[{id:'javascript',files:1},{id:'python',files:2}]);
    assert.equal(actual.fileCount,7);
    assert.equal(actual.unidentified,2);
    assert.equal(actual.excluded,1);
    assert.equal(actual.conflicts,1);
    assert.doesNotMatch(JSON.stringify(actual),/sensitive-name|private content/);
    assert.deepEqual(await inventorySnapshot({...input,entries:input.entries.toReversed()},options),actual);
    for (const change of [
      {revisionSha256:'0'.repeat(64)},{fileCount:8},{conflicts:0},{excluded:-1},{semanticAnalysis:'COMPLETE'},
      {languages:actual.languages.toReversed()},{languages:[{id:'python',files:1},{id:'python',files:2}]},
      {languages:[{id:'unknown',files:3}]},{languages:[{id:'python',files:3,path:'extra'}]},
      {inventorySha256:null},{unexpected:true},
    ]) assert.equal(validLanguageInventory({...actual,...change},input.sourceRevision),false);
  });
  assert.deepEqual(await readdir(config.snapshotRoot),[]);
});

test('capacity loss, cancellation and byte substitution cannot publish inventory',async t=>{
  const config=await fixture(t);
  for (const check of [
    input=>inventorySnapshot(input,{checkCapacity:async()=>false}),
    input=>inventorySnapshot(input,{...options,signal:AbortSignal.abort()}),
    input=>{
      const entries=input.entries.map(e=>e.path==='module.py'?{...e,sha256:'0'.repeat(64)}:e);
      return inventorySnapshot({...input,entries,sourceRevision:{...input.sourceRevision,sha:sourceManifestDigest(entries)}},options);
    },
  ]) {
    await assert.rejects(withImmutableSource(config,check),/paused|aborted|source mismatch/i);
    assert.deepEqual(await readdir(config.snapshotRoot),[]);
  }
});
