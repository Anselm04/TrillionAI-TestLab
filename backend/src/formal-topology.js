const id = /^[a-z0-9][a-z0-9.-]{0,63}$/;

function registered(topology) {
  if (typeof topology?.tenantId !== 'string' || !id.test(topology.tenantId) ||
      typeof topology.workerHost !== 'string' || !id.test(topology.workerHost) ||
      typeof topology.reviewerHost !== 'string' || !id.test(topology.reviewerHost) ||
      topology.workerHost === topology.reviewerHost) {
    throw new Error('Distinct protected formal hosts required');
  }
  return {schemaVersion: 1, tenantId: topology.tenantId, workerHost: topology.workerHost, reviewerHost: topology.reviewerHost};
}

// Records the operator-approved worker and reviewer hosts. It does not inspect or qualify those hosts.
export function registerFormalTopology(topology) {
  return {...registered(topology), hostQualified: false, containmentQualified: false};
}

export function assessFormalTopology(topology, evidence) {
  const expected = registered(topology);
  const matched = evidence?.tenantId === expected.tenantId && evidence?.workerHost === expected.workerHost &&
    evidence?.reviewerHost === expected.reviewerHost;
  return {schemaVersion: 1, status: matched ? 'REGISTERED' : 'REJECTED',
    reason: matched ? 'REGISTERED_TOPOLOGY_MATCHED' : 'TOPOLOGY_MISMATCH',
    hostQualified: false, containmentQualified: false, productionReady: false, deploymentAuthorized: false};
}
