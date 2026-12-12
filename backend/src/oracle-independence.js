const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = /^[a-f0-9]{64}$/;
const sources = new Set(['REQUIREMENT', 'REFERENCE', 'INVARIANT', 'IMPLEMENTATION']);

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === keys;
}

// An expected value copied from the implementation is not an independent oracle.
// Independence does not establish that the expected value is correct.
export function assessOracleIndependence(oracles) {
  if (!Array.isArray(oracles) || oracles.length < 1 || oracles.length > 256) throw new Error('Invalid oracle inputs');
  const seen = new Set();
  const results = [];
  for (const oracle of oracles) {
    if (!exact(oracle, 'expectedDigest,id,implementationDigest,source') || typeof oracle.id !== 'string' || !idPattern.test(oracle.id) || seen.has(oracle.id) ||
        !sources.has(oracle.source) || typeof oracle.expectedDigest !== 'string' || !digest.test(oracle.expectedDigest) ||
        typeof oracle.implementationDigest !== 'string' || !digest.test(oracle.implementationDigest)) {
      throw new Error('Invalid or duplicate oracle');
    }
    seen.add(oracle.id);
    const category = oracle.source === 'IMPLEMENTATION' || oracle.expectedDigest === oracle.implementationDigest ? 'copied' : 'independent';
    results.push({id: oracle.id, source: oracle.source, category});
  }
  return {
    schemaVersion: 1,
    scope: 'Supplied oracle provenance only',
    status: results.some(result => result.category === 'copied') ? 'ORACLE_UNSUPPORTED' : 'ORACLE_INDEPENDENT',
    correctness: 'NOT_ESTABLISHED',
    counts: {
      independent: results.filter(result => result.category === 'independent').length,
      copied: results.filter(result => result.category === 'copied').length,
    },
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
