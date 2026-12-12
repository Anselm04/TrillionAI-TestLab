import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {resolveParsedGoImports} from '../src/go-submitted-imports.js';

const worker = process.argv[2];
assert.ok(worker, 'A pinned Go syntax worker is required');
const revisionSha256 = createHash('sha256').update('Go import integration fixture').digest('hex');
const fixtures = {
  'main.go': 'package main\nimport "example.com/app/lib"\n',
  'lib/lib.go': 'package lib\nimport "fmt"\n',
};
const files = [];
const reports = [];
for (const [path, text] of Object.entries(fixtures)) {
  const source = Buffer.from(text);
  const sourceSha256 = createHash('sha256').update(source).digest('hex');
  files.push({path, sourceSha256});
  const output = spawnSync(worker, [], {
    input: JSON.stringify({schemaVersion: 1, path, sourceSha256, revisionSha256, sourceBase64: source.toString('base64')}),
    encoding: 'utf8', timeout: 5000, maxBuffer: 512 * 1024
  });
  assert.ifError(output.error);
  assert.equal(output.status, 0);
  reports.push(JSON.parse(output.stdout));
}
const graph = resolveParsedGoImports({modulePath: 'example.com/app', revisionSha256, files, reports});
assert.deepEqual(graph.files[0].dependencies, [
  {path: 'example.com/app/lib', category: 'resolved', files: ['lib/lib.go']}
]);
assert.deepEqual(graph.files[1].dependencies, [{path: 'fmt', category: 'external', files: []}]);
console.log('Pinned Go syntax worker reports resolved against the submitted fixture');
