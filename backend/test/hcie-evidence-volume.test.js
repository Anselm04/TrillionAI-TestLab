import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, mkdir, open, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {openHcieEvidenceVolume, openQuotaBoundHcieRun} from '../src/hcie-evidence-volume.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';

const sixteenMiB = 16 * 1024 * 1024;
const limits = {maxBytes: sixteenMiB, minFreeBytes: 128 * 1024};
const hash = value => createHash('sha256').update(value).digest('hex');

test('ordinary directories cannot act as physical evidence volumes', async t => {
 const root = await mkdtemp(join(tmpdir(), 'hcie-unmounted-'));
 t.after(() => rm(root, {recursive: true, force: true}));
 const expected = process.platform === 'linux' ? /private dedicated volume mount/ : /Invalid evidence volume policy/;
 await assert.rejects(openHcieEvidenceVolume({root, ...limits}), expected);
});

test('isolated filesystem enforces the hard quota and the HCIE run recovers after reserve pressure', {
 skip: !process.env.TESTLAB_HCIE_VOLUME
}, async t => {
 const root = process.env.TESTLAB_HCIE_VOLUME;
 const volume = {root, ...limits};
 const bounded = await openHcieEvidenceVolume(volume);
 const {capacity} = await bounded.inspect();
 assert.ok(capacity > BigInt(8 * 1024 * 1024) && capacity <= BigInt(sixteenMiB));
 await assert.rejects(openHcieEvidenceVolume({...volume, maxBytes: Number(capacity - 4096n)}), /exceeds its policy/);
 const local = await mkdtemp(join(tmpdir(), 'hcie-physical-'));
 t.after(() => rm(local, {recursive: true, force: true}));
 const sourceRoot = join(local, 'source');
 await mkdir(sourceRoot);
 await writeFile(join(sourceRoot, 'sample.txt'), 'checked');
 const revisionSha256 = hash('physical-fixture');
 const entry = {path:'sample.txt', sha256:hash('checked'), bytes:7, status:'INDEXED', reason:null};
 const expectedInventoryDigest = hash(revisionSha256 + '\n' + JSON.stringify(entry) + '\n');
 const budgets = {runs: 1, sourceBytes: 1024, tasks: 4, workers: 1, storageBytes: sixteenMiB};
 const admission = new HcieRunAdmission(join(local, 'admission.sqlite'), {tenant:budgets, global:budgets});
 t.after(() => admission.close());
 const configuration = {
  volume, runId:'fixture', runAdmission:admission, maxActive:1,
  options:{tenantId:'fixture-tenant', revisionSha256, policySha256:hash('fixture-policy'),
   expectedInventoryDigest, expectedFileCount:1, maxSourceBytes:1024, maxTasks:4},
  workers:[{workerId:'fixture', token:'a'.repeat(64)}], checkCapacity:()=>true, review:()=>null
 };
 const run = await openQuotaBoundHcieRun(configuration);
 t.after(() => run.close());
 await assert.rejects(openQuotaBoundHcieRun({
  ...configuration, runId:'other', options:{...configuration.options, tenantId:'other-tenant'}
 }), /volume tenant mismatch/);
 const filler = join(root, 'fixture-quota-fill');
 const file = await open(filler, 'wx', 0o600);
 try {
  await assert.rejects(file.writeFile(Buffer.alloc(Number(capacity) + 4096, 1)), {code:'ENOSPC'});
  assert.equal((await bounded.inspect()).ready, false);
  assert.deepEqual(await run.step(), {status:'PAUSED', phase:'INDEX'});
 } finally { try { await file.close(); } finally { await rm(filler); } }
 assert.equal((await run.ingest({sourceRoot})).status, 'INVENTORY_SEALED');
 for (let i = 0; i < 25 && run.status().phase !== 'ANALYZE'; i++) await run.step();
 assert.equal(run.status().phase, 'ANALYZE');
});
