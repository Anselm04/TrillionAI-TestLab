const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const sinkPattern = /^[A-Za-z0-9][A-Za-z0-9 .:_/-]{0,127}$/;

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === keys;
}

// Classify supplied information flows. This does not trace a program and it is
// not a cross-language privacy proof.
export function assessInformationFlow(flows) {
  if (!Array.isArray(flows) || flows.length < 1 || flows.length > 256) throw new Error('Invalid information flows');
  const seen = new Set();
  const results = [];
  for (const flow of flows) {
    if (!exact(flow, 'authorized,id,sink,source') || typeof flow.id !== 'string' || !idPattern.test(flow.id) || seen.has(flow.id) ||
        (flow.source !== 'PUBLIC' && flow.source !== 'SENSITIVE') || typeof flow.sink !== 'string' || !sinkPattern.test(flow.sink) ||
        flow.authorized !== true && flow.authorized !== false && flow.authorized !== 'UNKNOWN') {
      throw new Error('Invalid or duplicate information flow');
    }
    seen.add(flow.id);
    const category = flow.source === 'SENSITIVE' && flow.authorized === false ? 'leak'
      : flow.source === 'SENSITIVE' && flow.authorized === 'UNKNOWN' ? 'unresolved'
      : flow.source === 'SENSITIVE' ? 'authorized'
      : 'public';
    results.push({id: flow.id, source: flow.source, sink: flow.sink, category});
  }
  const counts = {public: 0, authorized: 0, leak: 0, unresolved: 0};
  for (const result of results) counts[result.category]++;
  const sensitive = counts.authorized + counts.leak + counts.unresolved;
  const status = counts.leak ? 'INFORMATION_FLOW_FAILED' : !sensitive || counts.unresolved ? 'INFORMATION_FLOW_INCOMPLETE' : 'INFORMATION_FLOW_RECORDED';
  return {
    schemaVersion: 1,
    scope: 'Supplied information-flow observations only',
    status,
    proof: 'NOT_A_PROOF',
    crossLanguage: 'NOT_ASSESSED',
    counts,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
