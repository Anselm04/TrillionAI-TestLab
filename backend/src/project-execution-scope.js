const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const valid = value => typeof value === 'string' && identifier.test(value);

// Only protected operator configuration may enroll these scopes. They are
// not derived from uploaded files or unauthenticated request parameters.
export function normalizeProjectExecutionScope(scope) {
  if (scope === undefined || scope === null) return null;
  if (typeof scope !== 'object' || !Object.hasOwn(scope,'tenantId') || !Object.hasOwn(scope,'projectId') ||
      !valid(scope.tenantId) || !valid(scope.projectId) || Object.keys(scope).length !== 2)
    throw Error('Invalid project execution scope');
  return Object.freeze({tenantId:scope.tenantId,projectId:scope.projectId});
}

export function sameProjectExecutionScope(first, second) {
  return first === null && second === null || Boolean(first && second &&
    first.tenantId === second.tenantId && first.projectId === second.projectId);
}
