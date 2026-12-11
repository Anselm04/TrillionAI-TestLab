import {integrateNumericLiteralConditions} from './typescript-numeric-literal-integration.js';
import {summarizeSubmittedArguments} from './typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';
import {summarizeSubmittedLocalReturns} from './typescript-submitted-local-returns.js';
import {summarizeSubmittedMethodCalls} from './typescript-submitted-method-calls.js';
import {summarizeSubmittedNestedCalls} from './typescript-submitted-nested-calls.js';
import {summarizeSubmittedObjectFields} from './typescript-submitted-object-fields.js';
import {summarizeSubmittedReturnCalls} from './typescript-submitted-return-calls.js';
import {summarizeSubmittedReturns} from './typescript-submitted-returns.js';

const extensions = new Set(['.ts', '.mts', '.cts']);

/**
 * Compose the bounded submitted-set call, field and numeric-edge analyses.
 * Status BOUNDED is not a proof and not catalog semantic analysis.
 * Nothing is executed. The pinned analyses are not mutated.
 */
export function summarizeSubmittedInterprocedural(files, bindings) {
  const calls = summarizeSubmittedCalls(files, bindings);
  const argumentResult = summarizeSubmittedArguments(files, bindings);
  const returns = summarizeSubmittedReturns(files, bindings);
  const localReturns = summarizeSubmittedLocalReturns(files, bindings);
  const returnedCalls = summarizeSubmittedReturnCalls(files, bindings);
  const methods = summarizeSubmittedMethodCalls(files, bindings);
  const nested = summarizeSubmittedNestedCalls(files, bindings);
  const fields = summarizeSubmittedObjectFields(files, bindings);
  const numeric = [];
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const integrated = integrateNumericLiteralConditions(file.source, file.path);
    numeric.push({
      path: file.path,
      status: integrated.status,
      suppressedEdges: integrated.suppressedEdges.length,
      newlyUnreachable: integrated.newlyUnreachable.length,
    });
  }
  const extended = [localReturns, returnedCalls, methods, nested, fields];
  const failed = [calls, argumentResult, returns, ...extended].some(part => part.status === 'FAILED') ||
    numeric.some(item => item.status === 'FAILED');
  const unresolved = calls.status !== 'RESOLVED' || argumentResult.status !== 'RESOLVED' ||
    extended.some(part => part.status !== 'RESOLVED') ||
    numeric.some(item => item.status !== 'STRUCTURED' && item.status !== 'UNRESOLVED_REMAINS');
  return {
    schemaVersion: 1,
    status: failed ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'BOUNDED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    parts: {
      calls: calls.status,
      arguments: argumentResult.status,
      returns: returns.status,
      localReturns: localReturns.status,
      returnedCalls: returnedCalls.status,
      methods: methods.status,
      nested: nested.status,
      objectFields: fields.status,
    },
    numeric,
    counts: {
      directCalls: calls.directCalls.length,
      localFlows: localReturns.flows.length,
      returnedFlows: returnedCalls.flows.length,
      methodCalls: methods.calls.length,
      nestedCalls: nested.calls.length,
      fieldReads: fields.reads.length,
    },
    coverage: {
      scope: 'SUBMITTED_SET',
      interprocedural: 'BOUNDED_COMPOSITION',
      proof: 'NOT_A_PROOF',
      hostFilesystem: 'NOT_READ',
      pinnedAnalyses: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}
