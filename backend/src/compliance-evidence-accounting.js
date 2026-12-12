const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const fields = ['complete', 'documentPresent', 'exportVerified', 'fresh', 'id', 'independentlyTested', 'intact', 'revisionBound'];

// A present document is not evidence that a control works.
export function assessComplianceEvidence(controls) {
  if (!Array.isArray(controls) || controls.length < 1 || controls.length > 256) throw new Error('Invalid compliance controls');
  const seen = new Set();
  const counts = {recorded: 0, documentOnly: 0, missing: 0, integrityFailure: 0, incomplete: 0};
  const results = [];
  for (const control of controls) {
    if (!control || typeof control !== 'object' || Array.isArray(control) || Object.keys(control).sort().join() !== fields.join() ||
        typeof control.id !== 'string' || !idPattern.test(control.id) || seen.has(control.id) ||
        fields.some(field => field !== 'id' && typeof control[field] !== 'boolean')) {
      throw new Error('Invalid or duplicate compliance control');
    }
    seen.add(control.id);
    const category = control.independentlyTested && !control.intact ? 'integrityFailure'
      : !control.independentlyTested && control.documentPresent ? 'documentOnly'
      : !control.independentlyTested ? 'missing'
      : !control.revisionBound || !control.fresh || !control.complete || !control.exportVerified ? 'incomplete'
      : 'recorded';
    counts[category]++;
    results.push({id: control.id, category, documentPresent: control.documentPresent, independentlyTested: control.independentlyTested});
  }
  return {
    schemaVersion: 1,
    scope: 'Supplied compliance evidence observations only',
    status: counts.integrityFailure ? 'EVIDENCE_FAILED' : counts.recorded === controls.length ? 'EVIDENCE_RECORDED' : 'EVIDENCE_INCOMPLETE',
    documentsAreNotControls: true,
    effectivenessClaim: false,
    counts,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
