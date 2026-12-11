import {createHash} from 'node:crypto';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
import {summarizeNumericLiteralConditions} from './typescript-numeric-literal-conditions.js';
import {followedSyntacticEdges, summarizeSyntacticReachability} from './typescript-syntactic-reachability.js';

const hash = value => createHash('sha256').update(value).digest('hex');

/**
 * Apply numeric literal decisions to a copy of the syntactic successor edges.
 * summarizeSyntacticReachability and the boolean integrator are not modified.
 * Boolean literals and identifiers stay undecided here. Conditional expressions
 * are not control-flow nodes. This is not catalog semantic analysis.
 */
export function integrateNumericLiteralConditions(source, path) {
  const reachability = summarizeSyntacticReachability(source, path);
  const literals = summarizeNumericLiteralConditions(source, path);
  if (reachability.status !== 'STRUCTURED' && reachability.status !== 'UNRESOLVED_REMAINS') {
    return report(path, source, reachability.status, reachability, literals, [], [], [], 0);
  }
  if (literals.status !== 'STRUCTURED') return report(path, source, literals.status, reachability, literals, [], [], [], 0);
  const suppressed = [];
  let unmapped = 0;
  for (const decision of literals.decisions) {
    const kind = decision.kind === 'if' ? 'if' : decision.kind === 'while' || decision.kind === 'for' || decision.kind === 'do' ? 'loop' : null;
    if (!kind) {
      unmapped += 1;
      continue;
    }
    const node = reachability.nodes.find(item => item.kind === kind && item.startByte === decision.startByte && item.endByte === decision.endByte);
    if (!node) {
      unmapped += 1;
      continue;
    }
    for (const edge of reachability.edges) {
      if (edge.from === node.id && suppress(decision, edge.kind)) suppressed.push({from: edge.from, to: edge.to, kind: edge.kind});
    }
  }
  const blocked = new Set(suppressed.map(edge => `${edge.from}\0${edge.to}\0${edge.kind}`));
  const open = followedSyntacticEdges(reachability.nodes, reachability.edges).filter(edge => !blocked.has(`${edge.from}\0${edge.to}\0${edge.kind}`));
  const outgoing = new Map();
  for (const edge of open) {
    const outs = outgoing.get(edge.from);
    if (outs) outs.push(edge.to);
    else outgoing.set(edge.from, [edge.to]);
  }
  const reachable = new Set();
  const regions = reachability.regions.map(region => {
    const ids = walk(region.entry, outgoing);
    for (const id of ids) reachable.add(id);
    return {...region, reachableNodeIds: [...ids]};
  });
  const originally = new Set(reachability.nodes.filter(node => !reachability.unreachableNodes.some(item => item.id === node.id)).map(node => node.id));
  const newlyUnreachable = reachability.nodes.filter(node => originally.has(node.id) && !reachable.has(node.id)).map(node => ({
    id: node.id, kind: node.kind, startByte: node.startByte, endByte: node.endByte,
  }));
  return report(path, source, reachability.status, reachability, literals, regions, suppressed, newlyUnreachable, unmapped);
}

function walk(entry, outgoing) {
  const seen = new Set();
  const stack = [entry];
  while (stack.length) {
    const id = stack.pop();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    for (const next of outgoing.get(id) ?? []) stack.push(next);
  }
  return seen;
}

function suppress(decision, kind) {
  if (decision.kind === 'if') {
    if (kind === 'then' && decision.thenReachable === false) return true;
    if (kind === 'else' && decision.elseReachable === false) return true;
    return false;
  }
  if (decision.kind === 'while' || decision.kind === 'for') {
    if (kind === 'loop' && decision.bodyReachable === false) return true;
    if (kind === 'next' && decision.exitReachable === false) return true;
    return false;
  }
  if (decision.kind === 'do') {
    if (kind === 'loop' && decision.value === false) return true;
    if (kind === 'next' && decision.exitReachable === false) return true;
  }
  return false;
}

function report(path, source, status, reachability, literals, regions, suppressedEdges, newlyUnreachable, unmappedDecisions) {
  return {
    schemaVersion: 1,
    status,
    sourcePath: path,
    sourceSha256: typeof source === 'string' ? hash(source) : reachability.sourceSha256,
    language: 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    regions,
    suppressedEdges,
    newlyUnreachable,
    undecidedConditions: literals.undecidedConditions ?? 0,
    unmappedDecisions,
    compiler: reachability.compiler ?? {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SINGLE_FILE',
      constantConditions: status === 'STRUCTURED' || status === 'UNRESOLVED_REMAINS' ? 'NUMERIC_LITERAL_ON_SYNTACTIC_EDGES' : 'NOT_APPLICABLE',
      pinnedConstantConditions: 'NOT_DECIDED',
      pinnedReachability: 'NOT_MUTATED',
      pinnedBooleanIntegration: 'NOT_MUTATED',
      booleans: 'NOT_DECIDED',
      identifiers: 'NOT_DECIDED',
      calls: 'NOT_DECIDED',
      abruptExits: 'NOT_DECIDED',
      conditionalExpressions: 'NOT_IN_CONTROL_FLOW',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}
