import {link, lstat, mkdir, open, readFile, realpath, statfs, unlink} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {dirname, join, resolve} from 'node:path';
import {HcieChunkStore} from './hcie-chunk-store.js';
import {createHcieDistributedRun} from './hcie-distributed-run.js';
import {ingestSourceInventory} from './hcie-ingestion.js';
import {HcieInventoryStore} from './hcie-inventory-store.js';
import {HcieMapQueue} from './hcie-map-queue.js';
import {HcieSourceStore} from './hcie-source-store.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const privateDirectory = stat => stat.isDirectory() && stat.uid === BigInt(process.getuid()) && (stat.mode & 0o077n) === 0n;

// The kernel enforces the hard capacity of a dedicated filesystem. Checking
// its identity and advertised capacity prevents fallback to an ordinary path.
export async function openHcieEvidenceVolume({root, maxBytes, minFreeBytes} = {}) {
 if (process.platform !== 'linux' || typeof root !== 'string' || resolve(root) !== root ||
     !Number.isSafeInteger(maxBytes) || !Number.isSafeInteger(minFreeBytes) ||
     minFreeBytes < 1 || maxBytes <= minFreeBytes) throw Error('Invalid evidence volume policy');
 const parent = await lstat(dirname(root), {bigint: true});
 const original = await lstat(root, {bigint: true});
 if (!privateDirectory(original) || original.dev === parent.dev || await realpath(root) !== root) {
  throw Error('Evidence requires a private dedicated volume mount');
 }
 const inspect = async () => {
  const stat = await lstat(root, {bigint: true});
  if (!privateDirectory(stat) || stat.dev !== original.dev || stat.ino !== original.ino) {
   throw Error('Evidence volume identity changed');
  }
  const fs = await statfs(root, {bigint: true});
  const capacity = fs.blocks * fs.bsize;
  const available = fs.bavail * fs.bsize;
  if (fs.bsize < 1n || capacity < 1n || capacity > BigInt(maxBytes) || available < 0n || available > capacity) {
   throw Error('Evidence volume exceeds its policy or is unavailable');
  }
  return {device: original.dev, capacity, available, ready: available >= BigInt(minFreeBytes)};
 };
 if (!(await inspect()).ready) throw Error('Evidence volume free-space reserve reached');
 return Object.freeze({root, inspect});
}

// This entry point places every run artifact, including temporary source
// objects, SQLite journals and the supervisor lock, on the bounded volume.
export async function openQuotaBoundHcieRun({volume, runId, options, checkCapacity, ...configuration} = {}) {
 options = {...options};
 if (typeof runId !== 'string' || !id.test(runId) || typeof checkCapacity !== 'function' ||
     typeof options.tenantId !== 'string' || !id.test(options.tenantId) ||
     (configuration.incremental && !configuration.dependencyTrust)) throw Error('Invalid quota-bound run policy');
 const storage = await openHcieEvidenceVolume(volume);
 const {device, capacity} = await storage.inspect();
 // An atomic owner marker prevents accidental cross-tenant reuse of a volume.
 const owner = join(storage.root, '.testlab-tenant');
 const temporary = join(storage.root, '.tenant-' + randomUUID());
 const marker = await open(temporary, 'wx', 0o600);
 try {
  await marker.writeFile(options.tenantId);
  await marker.sync();
  await link(temporary, owner).catch(error => {if (error.code !== 'EEXIST') throw error;});
  const directory = await open(storage.root, 'r');
  try { await directory.sync(); } finally { await directory.close(); }
 } finally {
  try { await marker.close(); } finally { await unlink(temporary); }
 }
 const ownerInfo = await lstat(owner, {bigint: true});
 if (!ownerInfo.isFile() || ownerInfo.dev !== device || ownerInfo.uid !== BigInt(process.getuid()) ||
     (ownerInfo.mode & 0o077n) !== 0n || ownerInfo.size > 96n ||
     await readFile(owner, 'utf8') !== options.tenantId) throw Error('Evidence volume tenant mismatch');
 const dir = join(storage.root, runId);
 await mkdir(dir, {mode: 0o700}).catch(error => {if (error.code !== 'EEXIST') throw error;});
 const original = await lstat(dir, {bigint: true});
 if (!privateDirectory(original) || original.dev !== device) throw Error('Invalid evidence run directory');
 const path = name => join(dir, name);
 const databases = ['inventory.sqlite', 'chunks.sqlite', 'queue.sqlite', 'reduction.sqlite',
  'coordinator.sqlite', 'coordinator.sqlite.supervisor-lock'];
 for (const name of databases) {
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
   const file = await lstat(path(name + suffix), {bigint: true}).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
   });
   if (file && (!file.isFile() || file.dev !== device || file.nlink !== 1n || file.uid !== original.uid ||
       (file.mode & 0o022n) !== 0n)) throw Error('Evidence database is outside its protected storage policy');
  }
 }
 const store = new HcieSourceStore(path('objects'));
 await store.root();
 const objects = await lstat(path('objects'), {bigint: true});
 if (!privateDirectory(objects) || objects.dev !== device) throw Error('Invalid evidence object directory');
 const allowed = async () => {
  try {
   const mount = await storage.inspect();
   const [current, source] = await Promise.all([dir, path('objects')].map(name => lstat(name, {bigint: true})));
   return mount.ready && privateDirectory(current) && current.dev === device && current.ino === original.ino &&
    privateDirectory(source) && source.dev === device && source.ino === objects.ino && await checkCapacity() === true;
  } catch { return false; }
 };
 if (!await allowed()) throw Error('Evidence capacity unavailable');

 const opened = [];
 try {
  const inventory = new HcieInventoryStore(path('inventory.sqlite'), options);
  opened.push(inventory);
  const chunks = new HcieChunkStore(path('chunks.sqlite'), options);
  opened.push(chunks);
  const queue = new HcieMapQueue(path('queue.sqlite'), {...options, runId});
  opened.push(queue);
  const run = createHcieDistributedRun({
   ...configuration, runId, coordinatorPath: path('coordinator.sqlite'),
   options: {...options, maxStorageBytes: Number(capacity), reductionPath: path('reduction.sqlite')}, inventory, chunks, queue, store,
   checkCapacity: allowed
  });
  return {
   ...run,
   async ingest({sourceRoot, signal, limits = {}} = {}) {
    return ingestSourceInventory({
     inventory, store, sourceRoot, signal, checkCapacity: allowed,
     expectedManifest: {expectedFileCount: options.expectedFileCount, expectedDigest: options.expectedInventoryDigest},
     limits: {...limits, maxTotalBytes: Math.min(options.maxSourceBytes, limits.maxTotalBytes ?? options.maxSourceBytes)}
    });
   },
   close() {
    run.close();
    for (const db of opened.reverse()) db.close();
   }
  };
 } catch (error) {
  for (const db of opened.reverse()) db.close();
  throw error;
 }
}
