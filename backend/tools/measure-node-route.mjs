import {createHash} from 'node:crypto';
import {open} from 'node:fs/promises';

const digest = value => createHash('sha256').update(value).digest('hex');
const [modulePath, expectedSha256, input] = process.argv.slice(2);
const file = await open(modulePath, 'r');
let source;
try {
  const stat = await file.stat();
  if (!stat.isFile() || stat.size < 1 || stat.size > 1024 * 1024) throw Error('Invalid route module size');
  source = Buffer.alloc(stat.size + 1);
  let offset = 0;
  while (offset < source.length) {
    const {bytesRead} = await file.read(source, offset, source.length - offset, offset);
    if (!bytesRead) break;
    offset += bytesRead;
  }
  source = source.subarray(0, offset);
  if (offset !== stat.size || digest(source) !== expectedSha256) throw Error('Route module digest mismatch');
} finally {
  await file.close();
}
const module = await import('data:text/javascript;base64,' + source.toString('base64'));
const result = JSON.stringify(await module.run(JSON.parse(input)));
if (typeof result !== 'string' || Buffer.byteLength(result) > 1024 * 1024) throw Error('Invalid route result');
process.stdout.write(JSON.stringify({digest: digest(result), memoryBytes: process.resourceUsage().maxRSS * 1024}));
