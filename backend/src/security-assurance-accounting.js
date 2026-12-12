const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const domains = ['ROTATION', 'SIGNATURE', 'SUPPLY_CHAIN', 'MEMORY_SAFETY', 'ISOLATED_SCENARIO'];
const domainSet = new Set(domains);
const actuals = new Set(['ACCEPT', 'REJECT', 'INCONCLUSIVE', 'TIMEOUT', 'INFRASTRUCTURE_ERROR', 'NOT_EXECUTED']);

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === keys;
}

// Classify supplied security observations. This does not rotate keys, verify a
// signature, inspect memory, run a scenario, or make a blanket safety claim.
// Signed supply-chain envelopes remain a separate check.
export function assessSecurityAssurance(cases, observations) {
  if (!Array.isArray(cases) || cases.length < 2 || cases.length > 256 || !Array.isArray(observations) || observations.length > cases.length) {
    throw new Error('Invalid security assurance inputs');
  }
  const expected = new Map();
  for (const item of cases) {
    if (!exact(item, 'domain,expected,id') || typeof item.id !== 'string' || !idPattern.test(item.id) || expected.has(item.id) || !domainSet.has(item.domain) || (item.expected !== 'ACCEPT' && item.expected !== 'REJECT')) {
      throw new Error('Invalid or duplicate security case');
    }
    expected.set(item.id, item);
  }
  if (new Set([...expected.values()].map(item => item.expected)).size !== 2) {
    throw new Error('Both accepting and rejecting controls required');
  }
  const observed = new Map();
  for (const observation of observations) {
    if (!exact(observation, 'actual,id') || !expected.has(observation.id) || observed.has(observation.id) || !actuals.has(observation.actual)) {
      throw new Error('Invalid or duplicate security observation');
    }
    observed.set(observation.id, observation.actual);
  }
  const counts = {correctAccept: 0, correctReject: 0, falseAccept: 0, falseReject: 0, inconclusive: 0, timeout: 0, infrastructureError: 0, notExecuted: 0, missing: 0};
  const results = [];
  for (const [caseId, item] of expected) {
    const actual = observed.get(caseId) ?? 'MISSING';
    const category = actual === 'MISSING' ? 'missing'
      : actual === 'ACCEPT' ? (item.expected === 'ACCEPT' ? 'correctAccept' : 'falseAccept')
      : actual === 'REJECT' ? (item.expected === 'REJECT' ? 'correctReject' : 'falseReject')
      : {INCONCLUSIVE: 'inconclusive', TIMEOUT: 'timeout', INFRASTRUCTURE_ERROR: 'infrastructureError', NOT_EXECUTED: 'notExecuted'}[actual];
    counts[category]++;
    results.push({id: caseId, domain: item.domain, expected: item.expected, actual, category});
  }
  const missingDomains = domains.filter(domain => ![...expected.values()].some(item => item.domain === domain));
  const failed = counts.falseAccept || counts.falseReject;
  const incomplete = missingDomains.length || counts.inconclusive || counts.timeout || counts.infrastructureError || counts.notExecuted || counts.missing;
  return {
    schemaVersion: 1,
    scope: 'Supplied security observations only',
    status: failed ? 'SECURITY_ASSURANCE_FAILED' : incomplete ? 'SECURITY_ASSURANCE_INCOMPLETE' : 'SECURITY_ASSURANCE_RECORDED',
    blanketSafetyClaim: false,
    counts,
    missingDomains,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
