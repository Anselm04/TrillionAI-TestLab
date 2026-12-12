const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const textPattern = /^[A-Za-z0-9][A-Za-z0-9 .:_/-]{0,127}$/;
const obligations = new Set(['MUST', 'MUST_NOT', 'UNSPECIFIED']);

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === keys;
}

// Record structural gaps in a supplied requirement list. This does not decide
// vacuity or claim that the list is complete.
export function assessSpecificationStructure(requirements) {
  if (!Array.isArray(requirements) || requirements.length < 1 || requirements.length > 256) {
    throw new Error('Invalid specification requirements');
  }
  const seen = new Set();
  const byClause = new Map();
  const rows = [];
  for (const requirement of requirements) {
    if (!exact(requirement, 'authority,id,object,obligation,subject') || typeof requirement.id !== 'string' || !idPattern.test(requirement.id) || seen.has(requirement.id) ||
        typeof requirement.subject !== 'string' || !textPattern.test(requirement.subject) ||
        typeof requirement.object !== 'string' || !textPattern.test(requirement.object) ||
        !obligations.has(requirement.obligation) ||
        typeof requirement.authority !== 'string' || (requirement.authority !== '' && !textPattern.test(requirement.authority))) {
      throw new Error('Invalid or duplicate specification requirement');
    }
    seen.add(requirement.id);
    const clause = `${requirement.subject}\0${requirement.object}`;
    const obligationsForClause = byClause.get(clause) ?? new Set();
    obligationsForClause.add(requirement.obligation);
    byClause.set(clause, obligationsForClause);
    rows.push(requirement);
  }
  const results = rows.map(requirement => {
    const clause = byClause.get(`${requirement.subject}\0${requirement.object}`);
    const category = clause.has('MUST') && clause.has('MUST_NOT') ? 'contradiction'
      : requirement.obligation === 'UNSPECIFIED' ? 'ambiguous'
      : requirement.authority === '' ? 'missingAuthority'
      : 'structured';
    return {id: requirement.id, subject: requirement.subject, object: requirement.object, obligation: requirement.obligation, category};
  });
  const counts = {structured: 0, contradiction: 0, ambiguous: 0, missingAuthority: 0};
  for (const result of results) counts[result.category]++;
  const status = counts.contradiction ? 'SPECIFICATION_CONTRADICTION' : counts.ambiguous || counts.missingAuthority ? 'SPECIFICATION_GAPS' : 'SPECIFICATION_STRUCTURE_RECORDED';
  return {
    schemaVersion: 1,
    scope: 'Supplied specification clauses only',
    status,
    completeness: 'NOT_CLAIMED',
    vacuity: 'NOT_ASSESSED',
    counts,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
