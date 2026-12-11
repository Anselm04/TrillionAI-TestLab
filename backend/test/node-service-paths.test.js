import assert from 'node:assert/strict';
import {lstat, mkdir, mkdtemp, realpath, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {prepareNodeServicePaths} from '../src/node-service-paths.js';

test('worker and reviewer state roots cannot write into submitted sources', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'testlab-node-paths-')));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'submitted');
  await mkdir(workspaceRoot, {mode: 0o700});
  const key = join(root, 'key.pem');
  await writeFile(key, 'fixture', {mode: 0o600});
  const config = {
    workspaceRoot, snapshotRoot: join(root, 'state', 'snapshots'), reportRoot: join(root, 'reports'),
    database: join(root, 'jobs.sqlite')
  };
  const inside = join(workspaceRoot, 'reports');
  await assert.rejects(prepareNodeServicePaths({...config, reportRoot: inside}, key), /Separate source/);
  const alias = join(root, 'alias');
  await symlink(workspaceRoot, alias, 'dir');
  await assert.rejects(prepareNodeServicePaths({...config, reportRoot: join(alias, 'reports')}, key), /Canonical service/);
  await assert.rejects(lstat(inside), {code: 'ENOENT'});
  await assert.rejects(prepareNodeServicePaths(config, join(workspaceRoot, 'key.pem')), /outside submitted sources/);
  assert.deepEqual(await prepareNodeServicePaths(config, key), [workspaceRoot, config.snapshotRoot, config.reportRoot]);
});
