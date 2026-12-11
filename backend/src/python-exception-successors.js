const sha = /^[a-f0-9]{64}$/;
const regions = ['bodyRaises', 'handlerRaises', 'elseRaises', 'finallyRaises'];
const raiseKinds = new Set(['INSTANCE', 'TYPE', 'RERAISE', 'DYNAMIC']);
const handlerKinds = new Set(['BARE', 'NAMED', 'DYNAMIC']);
const validLine = value => Number.isSafeInteger(value) && value > 0;

// This graph describes local routing for explicit raise sites. It neither
// evaluates the exception expression nor resolves dynamic exception types.
export function derivePythonExceptionSuccessors(report, {sourceSha256, revisionSha256, analyzerSha256} = {}) {
  if (![sourceSha256, revisionSha256, analyzerSha256].every(value => typeof value === 'string' && sha.test(value)) ||
      report?.schemaVersion !== 1 || report.language !== 'python' || report.languageVersion !== '3.12.8' ||
      report.executed !== false || report.sourceSha256 !== sourceSha256 || report.revisionSha256 !== revisionSha256 ||
      report.analyzer?.analyzerId !== 'testlab-python-exception-flow' ||
      report.analyzer.analyzerSha256 !== analyzerSha256 ||
      !['STRUCTURED', 'UNRESOLVED_REMAINS'].includes(report.status) || report.coverage?.truncated !== false ||
      typeof report.sourcePath !== 'string' || report.sourcePath.length < 1 || report.sourcePath.length > 4096 ||
      !Array.isArray(report.tries) || !Array.isArray(report.unhandledRaises)) {
    throw Error('Complete pinned Python exception syntax report required');
  }
  let remaining = 8192;
  function count(entries) {
    if (!Array.isArray(entries) || entries.length > remaining) throw Error('Python exception graph budget exceeded');
    remaining -= entries.length;
  }
  function sites(entries, successors) {
    count(entries);
    return entries.map(entry => {
      if (!validLine(entry?.lineno) || !raiseKinds.has(entry.kind) ||
          typeof entry.scope !== 'string' || entry.scope.length < 1 || entry.scope.length > 4096) {
        throw Error('Invalid Python raise site');
      }
      return {line: entry.lineno, scope: entry.scope, kind: entry.kind, successors};
    });
  }
  count(report.tries);
  const tries = report.tries.map(record => {
    if (!validLine(record?.lineno) || typeof record.star !== 'boolean' || typeof record.hasFinally !== 'boolean' ||
        typeof record.hasElse !== 'boolean') throw Error('Invalid Python try region');
    count(record.handlers);
    const handlerSelection = record.handlers.map((handler, index) => {
      if (!handlerKinds.has(handler?.kind) || (handler.kind === 'BARE' && (record.star || index !== record.handlers.length - 1))) {
        throw Error('Invalid Python exception handler order');
      }
      return {
        index, kind: handler.kind,
        condition: handler.kind === 'BARE' ? 'IF_PRECEDING_HANDLERS_DO_NOT_MATCH' : 'RUNTIME_TYPE_MATCH_REQUIRED'
      };
    });
    const outward = record.hasFinally ? 'ENTER_FINALLY_WITH_PENDING_EXCEPTION' : 'LEAVE_TRY_WITH_EXCEPTION';
    const local = {
      bodyRaises: record.star ? ['EXCEPTION_GROUP_DISPATCH_UNRESOLVED'] :
        record.handlers.length ? ['ORDERED_HANDLER_SEARCH'] : [outward],
      handlerRaises: record.star ? ['EXCEPTION_GROUP_RECOMBINATION_UNRESOLVED'] : [outward],
      elseRaises: [outward],
      finallyRaises: ['LEAVE_TRY_WITH_EXCEPTION']
    };
    return {
      line: record.lineno,
      handlerSelection: record.star ? null : handlerSelection,
      noMatch: record.star ? null : handlerSelection.at(-1)?.kind === 'BARE' ? null : outward,
      handlerEvaluationFailure: !record.star && handlerSelection.some(handler => handler.kind !== 'BARE') ? outward : null,
      sites: Object.fromEntries(regions.map(region => [region, sites(record[region], local[region])]))
    };
  });
  return {
    schemaVersion: 1, sourcePath: report.sourcePath, sourceSha256, revisionSha256, analyzerSha256,
    scope: 'EXPLICIT_RAISES_IN_RECORDED_TRY_REGIONS', reachability: 'NOT_DECIDED', executed: false,
    tries, outsideRecordedTry: sites(report.unhandledRaises, ['SURROUNDING_RUNTIME_CONTEXT_UNRESOLVED'])
  };
}
