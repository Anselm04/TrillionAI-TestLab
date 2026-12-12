const sha = /^[a-f0-9]{64}$/;
const identifier = /^[A-Za-z_][A-Za-z0-9_]*$/;
const modulePattern = /^[A-Za-z0-9][A-Za-z0-9._~+-]*(?:\/[A-Za-z0-9][A-Za-z0-9._~+-]*){0,16}$/;
const importPattern = /^(?:[A-Za-z0-9][A-Za-z0-9._~+-]*)(?:\/[A-Za-z0-9][A-Za-z0-9._~+-]*){0,16}$/;

function relativePath(path) {
  return typeof path === 'string' && path.length > 3 && path.length <= 4096 && path.endsWith('.go') &&
    !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
    path.split('/').every(part => part && part !== '.' && part !== '..');
}

function packagePathFor(modulePath, path) {
  const slash = path.lastIndexOf('/');
  const directory = slash === -1 ? '' : path.slice(0, slash);
  return directory ? `${modulePath}/${directory}` : modulePath;
}

// Match Go import paths to package paths already present in the submitted set.
// This does not parse source, read a module cache, or follow imports outside the set.
export function resolveSubmittedGoImports({modulePath, revisionSha256, files} = {}) {
  if (typeof modulePath !== 'string' || !modulePattern.test(modulePath) || modulePath.length > 256 ||
      typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
      !Array.isArray(files) || files.length < 1 || files.length > 128) {
    throw Error('Invalid submitted Go set');
  }
  const byPackage = new Map();
  const seenPaths = new Set();
  let importCount = 0;
  const accepted = [];
  for (const file of files) {
    if (!file || typeof file !== 'object' || Array.isArray(file) ||
        !relativePath(file.path) || seenPaths.has(file.path) || file.status !== 'PARSED' ||
        typeof file.packageName !== 'string' || !identifier.test(file.packageName) ||
        file.packagePath !== packagePathFor(modulePath, file.path) ||
        typeof file.sourceSha256 !== 'string' || !sha.test(file.sourceSha256) ||
        file.revisionSha256 !== revisionSha256 || !Array.isArray(file.imports)) {
      throw Error('Invalid submitted Go parser result');
    }
    seenPaths.add(file.path);
    const imports = [];
    const seenImports = new Set();
    for (const imported of file.imports) {
      if (typeof imported !== 'string' || imported.length > 256 || seenImports.has(imported) || imported.includes('..') || imported.includes('\\')) {
        throw Error('Invalid Go import path');
      }
      seenImports.add(imported);
      imports.push(imported);
    }
    importCount += imports.length;
    if (importCount > 4096) throw Error('Submitted Go import budget exceeded');
    const entries = byPackage.get(file.packagePath) ?? [];
    entries.push({path: file.path, packageName: file.packageName});
    byPackage.set(file.packagePath, entries);
    accepted.push({path: file.path, packageName: file.packageName, packagePath: file.packagePath, imports});
  }
  const conflicts = [...byPackage.entries()].filter(([, entries]) => new Set(entries.map(entry => entry.packageName)).size !== 1).map(([packagePath]) => packagePath);
  const conflicted = new Set(conflicts);
  const results = [];
  const counts = {resolved: 0, external: 0, unresolvedInModule: 0, unsupportedRelative: 0};
  for (const file of accepted) {
    const dependencies = file.imports.map(imported => {
      const relative = imported.startsWith('.');
      const inModule = imported === modulePath || imported.startsWith(`${modulePath}/`);
      let category;
      let filesForPackage = [];
      if (relative || !importPattern.test(imported)) category = 'unsupportedRelative';
      else if (!inModule) category = 'external';
      else if (conflicted.has(imported) || !byPackage.has(imported)) category = 'unresolvedInModule';
      else {
        category = 'resolved';
        filesForPackage = byPackage.get(imported).map(entry => entry.path);
      }
      counts[category]++;
      return {path: imported, category, files: filesForPackage};
    });
    results.push({path: file.path, packagePath: file.packagePath, dependencies});
  }
  const open = counts.unresolvedInModule || counts.unsupportedRelative || conflicts.length;
  return {
    schemaVersion: 1,
    language: 'go',
    modulePath,
    revisionSha256,
    scope: 'SUBMITTED_PACKAGE_PATHS_ONLY',
    status: open ? 'UNRESOLVED_REMAINS' : 'RESOLVED_WITHIN_SUBMITTED_SET',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    moduleResolution: 'NOT_PERFORMED',
    counts,
    packageNameConflicts: conflicts,
    files: results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
