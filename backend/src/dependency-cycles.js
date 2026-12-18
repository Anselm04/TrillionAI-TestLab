// The caller supplies a closed adjacency map of vertex IDs and their neighbors.
export function cyclicDependencyGroups(graph) {
  const reverse = new Map(Array.from(graph.keys(), id => [id, []]));
  const order = [];
  const visited = new Set();
  for (const [id, neighbors] of graph) {
    for (const neighbor of neighbors) reverse.get(neighbor).push(id);
    if (visited.has(id)) continue;
    visited.add(id);
    const stack = [{id, neighbors: neighbors.values()}];
    while (stack.length) {
      const frame = stack.at(-1);
      const next = frame.neighbors.next();
      if (next.done) {
        stack.pop();
        order.push(frame.id);
      } else if (!visited.has(next.value)) {
        visited.add(next.value);
        stack.push({id: next.value, neighbors: graph.get(next.value).values()});
      }
    }
  }

  const assigned = new Set();
  const cycles = [];
  for (const id of order.reverse()) {
    if (assigned.has(id)) continue;
    assigned.add(id);
    const pending = [id];
    const component = [];
    while (pending.length) {
      const member = pending.pop();
      component.push(member);
      for (const neighbor of reverse.get(member)) {
        if (assigned.has(neighbor)) continue;
        assigned.add(neighbor);
        pending.push(neighbor);
      }
    }
    if (component.length > 1 || graph.get(id).has(id)) cycles.push(component.sort());
  }
  return cycles.sort((left, right) => left[0] < right[0] ? -1 : left[0] > right[0] ? 1 : 0);
}

export function describeDependencyGraph(neighbors) {
  const nodes = [...neighbors.keys()].sort();
  return {
    nodes,
    edges: nodes.flatMap(from => [...neighbors.get(from)].sort().map(to => ({from, to}))),
    cycles: cyclicDependencyGroups(neighbors),
  };
}
