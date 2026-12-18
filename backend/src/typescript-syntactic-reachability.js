import {extractSyntacticControlFlow} from './typescript-control-successors.js';

const abrupt = new Set(['return', 'throw', 'break', 'continue']);

/**
 * Syntactic reachability over successor edges from each region entry.
 * createSourceFile does not execute source. Constant conditions, infinite
 * loops and declaration hoisting are not decided. A finally block's normal
 * continuation is used only when a non-abrupt edge enters that finally.
 * Data flow and semantic analysis are not modeled.
 */
export function summarizeSyntacticReachability(source, path, options) {
  const graph = extractSyntacticControlFlow(source, path, options);
  if (graph.status !== 'STRUCTURED' && graph.status !== 'UNRESOLVED_REMAINS') {
    return {
      ...graph,
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      unreachableNodes: [],
      coverage: {...graph.coverage, reachability: 'NOT_APPLICABLE', dataFlow: 'NOT_IMPLEMENTED', semanticAnalysis: 'NOT_IMPLEMENTED', catalogSemanticAnalysis: 'NOT_IMPLEMENTED'},
    };
  }
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const outgoing = new Map();
  const incoming = new Map();
  for (const edge of graph.edges) {
    const outs = outgoing.get(edge.from);
    if (outs) outs.push(edge);
    else outgoing.set(edge.from, [edge]);
    const ins = incoming.get(edge.to);
    if (ins) ins.push(edge);
    else incoming.set(edge.to, [edge]);
  }
  const finallyNormal = normalFinallyContinuation(graph.nodes, incoming, byId);
  const reachable = new Set();
  const regions = graph.regions.map(region => {
    const ids = walk(region.entry, outgoing, byId, finallyNormal);
    for (const id of ids) reachable.add(id);
    return {...region, reachableNodeIds: [...ids]};
  });
  return {
    ...graph,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    regions,
    unreachableNodes: graph.nodes.filter(node => !reachable.has(node.id)).map(node => ({
      id: node.id, kind: node.kind, startByte: node.startByte, endByte: node.endByte,
    })),
    coverage: {
      ...graph.coverage,
      reachability: 'SYNTACTIC_FROM_REGION_ENTRY',
      constantConditions: 'NOT_DECIDED',
      finallyNormalContinuation: 'ONLY_NON_ABRUPT_ENTRIES',
      dataFlow: 'NOT_IMPLEMENTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}

function walk(entry, outgoing, byId, finallyNormal) {
  const seen = new Set();
  const stack = [entry];
  while (stack.length) {
    const id = stack.pop();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    for (const edge of outgoing.get(id) ?? []) {
      if (byId.get(id)?.kind === 'finally-exit' && edge.kind === 'next' && finallyNormal.get(id) !== true) continue;
      stack.push(edge.to);
    }
  }
  return seen;
}

function normalFinallyContinuation(nodes, incoming, byId) {
  const enabled = new Map();
  for (const node of nodes) {
    if (node.kind !== 'finally-exit') continue;
    const body = new Set([node.id]);
    const stack = [node.id];
    while (stack.length) {
      const id = stack.pop();
      for (const edge of incoming.get(id) ?? []) {
        if (edge.kind !== 'next') continue;
        const source = byId.get(edge.from);
        if (!source || source.kind === 'try' || source.kind === 'finally-exit' || body.has(source.id)) continue;
        body.add(source.id);
        stack.push(source.id);
      }
    }
    let normal = false;
    for (const id of body) {
      for (const edge of incoming.get(id) ?? []) {
        const source = byId.get(edge.from);
        if (!source || body.has(source.id)) continue;
        const enters = edge.kind === 'finally' || (edge.kind === 'next' && source.kind === 'try');
        if (enters && !abrupt.has(source.kind)) normal = true;
      }
    }
    enabled.set(node.id, normal);
  }
  return enabled;
}

/** Edges the reachability walk may follow. Finally `next` stays only for a non-abrupt entry. */
export function followedSyntacticEdges(nodes, edges) {
  const byId = new Map(nodes.map(node => [node.id, node]));
  const incoming = new Map();
  for (const edge of edges) {
    const ins = incoming.get(edge.to);
    if (ins) ins.push(edge);
    else incoming.set(edge.to, [edge]);
  }
  const finallyNormal = normalFinallyContinuation(nodes, incoming, byId);
  return edges.filter(edge => !(byId.get(edge.from)?.kind === 'finally-exit' && edge.kind === 'next' && finallyNormal.get(edge.from) !== true));
}
