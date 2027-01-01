// Synthetic source only. Keep the generated source and evidence outside TestLab.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdir, writeFile} from 'node:fs/promises';
import {join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const harness = fileURLToPath(new URL('../../backend/test/hcie-repository-qualification.mjs', import.meta.url));
const [directory, ...sizes] = process.argv.slice(2);
const counts = sizes.map(Number);
if (!directory || !counts.length || counts.some((n,i) =>
 !Number.isSafeInteger(n) || n <= (counts[i - 1] ?? 0) || n > 10000)) {
 throw Error('Supply a new output directory and increasing file counts up to 10000');
}

const output = resolve(directory);
await mkdir(output, {mode: 0o700});
for (const count of counts) {
 const source = join(output, 'fixture-' + count);
 await mkdir(source);
 const revision = createHash('sha256');
 for (let i = 0; i < count; i++) {
  const index = String(i).padStart(5, '0');
  const bytes = (('// fixture ' + index).padEnd(63) + '\n').repeat(1024);
  revision.update(index + '.js\n').update(bytes);
  await writeFile(join(source, index + '.js'), bytes);
 }
 const digest = revision.digest('hex');
 let baseline;
 for (let trial = 1; trial <= 2; trial++) {
  const path = join(output, 'run-' + count + '-' + trial);
  const result = JSON.parse(execFileSync(process.execPath,
   [harness, source, path, digest, String(count * 65536), '--full-replay'],
   {encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit']}));
  assert.equal(result.sourceReplay.analyzed, count);
  assert.equal(result.sourceReplay.incomplete, 0);
  assert.equal(result.capacityPauseAndReopenVerified, true);
  const identity = [result.inventoryDigest, result.expectedTaskDigest, result.rootId, result.sourceReplay.outcomeSha256];
  for (const field of identity) assert.match(field, /^[0-9a-f]{64}$/);
  if (trial === 1) baseline = identity;
  else assert.deepEqual(identity, baseline, 'Non-deterministic replay');
  console.log(JSON.stringify({count, trial, rootId: result.rootId, elapsedMilliseconds: result.elapsedMilliseconds,
   coordinatorMaxRssKiB: result.coordinatorMaxRssKiB, largestWorkerMaxRssKiB: Math.max(...result.workerMaxRssKiB)}));
 }
}
