const fields = ['authenticated', 'cleanedUp', 'deviceCompatible', 'handoffCompleted', 'isolated', 'productionSecretsPresent', 'reconnected', 'withinResourceBounds'];

// Classify one supplied remote-workspace observation. This does not open a session.
export function assessRemoteWorkspace(observation) {
  if (!observation || typeof observation !== 'object' || Array.isArray(observation) || Object.keys(observation).sort().join() !== fields.join() || fields.some(field => typeof observation[field] !== 'boolean')) {
    throw new Error('Invalid remote workspace observation');
  }
  const reason = observation.productionSecretsPresent ? 'PRODUCTION_SECRET'
    : !observation.authenticated ? 'UNAUTHENTICATED'
    : !observation.deviceCompatible ? 'INCOMPATIBLE_DEVICE'
    : !observation.handoffCompleted ? 'HANDOFF_FAILED'
    : !observation.reconnected ? 'RECONNECT_FAILED'
    : !observation.isolated ? 'NOT_ISOLATED'
    : !observation.cleanedUp ? 'CLEANUP_INCOMPLETE'
    : !observation.withinResourceBounds ? 'RESOURCE_BOUND'
    : 'CONTAINED';
  return {
    schemaVersion: 1,
    scope: 'Supplied remote workspace observation only',
    status: reason === 'CONTAINED' ? 'WORKSPACE_CONTAINED' : 'WORKSPACE_NOT_CONTAINED',
    reason,
    sessionOpened: false,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
