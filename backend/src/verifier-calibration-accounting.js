// Compare observed binary verifier outcomes with independently supplied fixture labels.
// This is calibration accounting, not an oracle or proof of reviewer independence.
export function assessVerifierCalibration(fixtures, observations) {
  if (!Array.isArray(fixtures) || fixtures.length < 2 || fixtures.length > 10000 || !Array.isArray(observations) || observations.length > fixtures.length) throw new Error('Invalid calibration inputs');
  const expected = new Map();
  for (const f of fixtures) {
    if (typeof f?.id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(f.id) || expected.has(f.id) || !['ACCEPT','REJECT'].includes(f.expected)) throw new Error('Invalid or duplicate fixture');
    expected.set(f.id, f.expected);
  }
  if (new Set(expected.values()).size !== 2) throw new Error('Both positive and negative controls required');
  const observed = new Map();
  for (const o of observations) {
    if (!expected.has(o?.id) || observed.has(o.id) || !['ACCEPT','REJECT','INCONCLUSIVE','TIMEOUT','INFRASTRUCTURE_ERROR'].includes(o.actual)) throw new Error('Invalid or duplicate observation');
    observed.set(o.id,o.actual);
  }
  const counts = {correctAccept:0,correctReject:0,falseAccept:0,falseReject:0,inconclusive:0,timeout:0,infrastructureError:0,missing:0};
  const results = [];
  for (const [id,want] of expected) {
    const actual = observed.get(id) ?? 'MISSING';
    const category = actual === 'ACCEPT' ? (want === 'ACCEPT' ? 'correctAccept' : 'falseAccept') :
      actual === 'REJECT' ? (want === 'REJECT' ? 'correctReject' : 'falseReject') :
      ({INCONCLUSIVE:'inconclusive',TIMEOUT:'timeout',INFRASTRUCTURE_ERROR:'infrastructureError',MISSING:'missing'})[actual];
    counts[category]++;
    results.push({id,expected:want,actual,category});
  }
  const complete = counts.correctAccept + counts.correctReject + counts.falseAccept + counts.falseReject === fixtures.length;
  return {schemaVersion:1,scope:'Supplied binary fixture outcome accounting only',status:!complete?'CALIBRATION_INCOMPLETE':counts.falseAccept||counts.falseReject?'CALIBRATION_FAILED':'CALIBRATION_PASSED',counts,results,productionReady:false,deploymentAuthorized:false};
}
