import {lstat, mkdir, realpath} from 'node:fs/promises';
import {dirname, isAbsolute, relative, resolve, sep} from 'node:path';
import {requirePrivateDirectory, requireProtectedDatabase} from './protected-config.js';

function contains(parent, child) {
  const rel = relative(parent, child);
  return !rel || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + sep));
}

async function requireCanonicalAncestor(path) {
  try {
    await lstat(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return requireCanonicalAncestor(dirname(path));
  }
  if (await realpath(path) !== path) throw Error('Canonical service state path required');
}

export async function prepareNodeServicePaths({workspaceRoot, snapshotRoot, reportRoot, database}, privateKeyPath) {
  for (const path of [workspaceRoot, snapshotRoot, reportRoot, database]) {
    if (typeof path !== 'string' || resolve(path) !== path) {
      throw Error('Absolute canonical service paths required');
    }
  }
  const source = await realpath(workspaceRoot);
  const roots = [source, snapshotRoot, reportRoot];
  for (const [index, root] of roots.entries()) {
    if (roots.slice(index + 1).some(other => contains(root, other) || contains(other, root))) {
      throw Error('Separate source and worker state required');
    }
  }
  if (typeof privateKeyPath !== 'string' || resolve(privateKeyPath) !== privateKeyPath ||
      contains(source, privateKeyPath) || await realpath(privateKeyPath) !== privateKeyPath) {
    throw Error('Signing key must use a canonical path outside submitted sources');
  }
  for (const path of [snapshotRoot, reportRoot]) await requireCanonicalAncestor(path);
  for (const path of [snapshotRoot, reportRoot]) {
    await mkdir(path, {recursive: true, mode: 0o700});
    await requirePrivateDirectory(path);
  }
  await requireProtectedDatabase(database, source);
  return roots;
}
