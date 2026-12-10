const id = /^[A-Za-z0-9._:-]{1,128}$/;
const scalar = value => value === null || ['boolean', 'number', 'string'].includes(typeof value);
function observation(value) {
  if (!scalar(value) || (typeof value === 'number' && !Number.isFinite(value)) || (typeof value === 'string' && value.length > 512)) throw new Error('Invalid specification observation');
  return value;
}
// Compare a candidate with an immutable baseline against an independent specification.
// Matching two wrong results is not preservation. This does not test a product migration.
export function assessSpecificationDifferential(specification, baseline, candidate) {
  if (!Array.isArray(specification) || specification.length < 1 || specification.length > 256 || !baseline || typeof baseline !== 'object' || Array.isArray(baseline) || !candidate || typeof candidate !== 'object' || Array.isArray(candidate)) throw new Error('Invalid differential specification');
  const cases = new Map();
  for (const item of specification) {
    if (typeof item?.id !== 'string' || !id.test(item.id) || cases.has(item.id) || item.required !== true && item.required !== false) throw new Error('Invalid or duplicate specification case');
    cases.set(item.id, {expected: observation(item.expected), required: item.required});
  }
  function read(record, caseId) {
    if (!Object.hasOwn(record, caseId)) return {present: false};
    return {present: true, value: observation(record[caseId])};
  }
  const counts = {preserved: 0, changed: 0, unsupported: 0, baselineMismatch: 0};
  const results = [];
  for (const [caseId, item] of cases) {
    const before = read(baseline, caseId);
    const after = read(candidate, caseId);
    let category;
    if (!before.present || !after.present) category = 'unsupported';
    else if (before.value !== item.expected) category = 'baselineMismatch';
    else if (after.value !== item.expected) category = 'changed';
    else category = 'preserved';
    counts[category]++;
    results.push({id: caseId, expected: item.expected, required: item.required, category});
  }
  const required = results.filter(result => result.required);
  const status = required.some(result => result.category === 'changed' || result.category === 'baselineMismatch') ? 'DIFFERENTIAL_FAILED' :
    required.some(result => result.category === 'unsupported') || required.length === 0 ? 'DIFFERENTIAL_UNSUPPORTED' : 'DIFFERENTIAL_PASSED';
  return {schemaVersion: 1, scope: 'Supplied specification observations only', status, counts, results, productionReady: false, deploymentAuthorized: false};
}
