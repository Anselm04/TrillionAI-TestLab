import {createHash} from 'node:crypto';
import {compareSubmittedDependencyImpact} from './submitted-dependency-impact.js';
import {validateSubmissionManifest} from './submission-manifest.js';
import {normalizeProjectExecutionScope,sameProjectExecutionScope} from './project-execution-scope.js';

const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');

function enrolledSnapshot(entry, scope) {
  if (!sameProjectExecutionScope(scope, normalizeProjectExecutionScope(entry?.scope)) ||
      !Array.isArray(entry?.snapshot?.inventory) || !Array.isArray(entry.entries) ||
      entry.entries.length>512) throw Error('Registered project dependency snapshot required');
  const snapshot=structuredClone(entry.snapshot);
  const manifest=validateSubmissionManifest({tenantId:scope.tenantId,entries:entry.entries,maxFiles:512});
  if (manifest.revisionSha256!==snapshot.revisionSha256 ||
      snapshot.inventory.length!==manifest.fileCount) throw Error('Dependency snapshot manifest revision mismatch');
  const inventory=new Map(snapshot.inventory.map(file=>[file.path,file.sourceSha256]));
  if (inventory.size!==manifest.fileCount ||
      manifest.entries.some(file=>inventory.get(file.path)!==file.sha256))
    throw Error('Dependency snapshot inventory mismatch');
  return snapshot;
}

// Operator-only priority advice from exact revision manifests and registered
// components. Never changes the canonical plan, skips checks or authorizes
// reuse of a result from another revision. Declared interfaces are not inferred
// as a proof of live behavior; the actual reviewer still verifies every test.
export function planWholeSystemDependencyReview({enrollment, projectScope, plan, componentByTest, components}) {
  if (!projectScope || !sameProjectExecutionScope(projectScope,normalizeProjectExecutionScope(enrollment?.scope)))
    throw Error('Dependency review requires exact registered project scope');
  const prior=enrolledSnapshot(enrollment.before,projectScope);
  const current=enrolledSnapshot(enrollment.after,projectScope);
  if (current.revisionSha256!==plan.revisionSha256)
    throw Error('Dependency review requires candidate plan revision');
  const impact=compareSubmittedDependencyImpact(prior,current);
  const paths=new Set([...prior.inventory,...current.inventory].map(file=>file.path));
  const roots=enrollment.componentRoots,interfaces=enrollment.interfaces;
  if (!Array.isArray(roots)||roots.length>100||!Array.isArray(interfaces)||interfaces.length>1000)
    throw Error('Bounded dependency component enrollment required');
  const byComponent=new Map();
  for (const row of roots) {
    if (!components.has(row?.componentId)||byComponent.has(row.componentId)||
        !Array.isArray(row.paths)||row.paths.length<1||row.paths.length>32||
        new Set(row.paths).size!==row.paths.length||!row.paths.every(path=>paths.has(path)))
      throw Error('Invalid registered component dependency roots');
    byComponent.set(row.componentId,[...row.paths].sort());
  }
  const consumers=new Map([...components.keys()].map(id=>[id,new Set()]));
  for (const edge of interfaces) {
    if (!components.has(edge?.consumer)||!components.has(edge?.provider)||edge.consumer===edge.provider||
        consumers.get(edge.provider).has(edge.consumer)) throw Error('Invalid registered component interface');
    consumers.get(edge.provider).add(edge.consumer);
  }
  const changes=new Set([...impact.changed,...impact.removed]);
  const staticImpact=new Set([...changes,...impact.recheck]);
  const direct=new Set(),affected=new Set(),unmapped=[];
  for (const id of components.keys()) {
    const roots=byComponent.get(id);
    if (!roots) {unmapped.push(id);continue;}
    if (roots.some(path=>changes.has(path))) direct.add(id);
    if (roots.some(path=>staticImpact.has(path))) affected.add(id);
  }
  // Reverse declared interface edges, including transitive consumers. Cycles
  // terminate via the set; a cycle does not prove a runtime dependency.
  for (const provider of affected) for (const consumer of consumers.get(provider)) affected.add(consumer);
  const unmappedSet=new Set(unmapped);
  const rank=id=>direct.has(id)?0:affected.has(id)?1:unmappedSet.has(id)?2:3;
  // Stable sort preserves canonical plan order for equal priority.
  const ordered=plan.tests.map(test=>test.id).sort((a,b)=>
    rank(componentByTest.get(a))-rank(componentByTest.get(b)));
  return {
    schemaVersion:1,status:'ADVISORY_RECHECK_PRIORITY',scope:projectScope,
    beforeRevisionSha256:prior.revisionSha256,afterRevisionSha256:current.revisionSha256,
    analysisStatus:impact.status,impactSha256:digest(impact),
    directlyChangedComponents:[...direct].sort(),affectedComponents:[...affected].sort(),
    interfaceAffectedComponents:[...affected].filter(id=>!byComponent.get(id)?.some(path=>staticImpact.has(path))).sort(),
    unmappedComponents:unmapped.sort(),unresolvedPaths:impact.unresolved,
    orderedTestIds:ordered,allTestsRetained:true,cacheReuseAuthorized:false,
    sourceProved:false,productionReady:false,deploymentAuthorized:false,
  };
}
