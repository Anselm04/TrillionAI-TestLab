import {integrateLiteralConditions} from './typescript-literal-integration.js';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';
import {summarizeSubmittedSymbols} from './typescript-submitted-symbols.js';
import {resolveSubmittedJavaScriptAndTypeScriptDependencies, resolveSubmittedTypeScriptDependencies} from './typescript-submitted-dependencies.js';
import {resolveSubmittedJavaScriptAndTypeScriptBindings, typeCheckSubmittedTypeScript} from './typescript-submitted-typecheck.js';

import {summarizeSyntacticDataFlow} from './typescript-syntactic-dataflow.js';

const extensions = new Set(['.ts', '.mts', '.cts']);

/**
 * Bounded composition of submitted-set analyses.
 * It does not read the host filesystem, load lib types, or execute source.
 * catalog semanticAnalysis stays NOT_IMPLEMENTED. This is not a proof of the program.
 */
export function summarizeSubmittedProgram(files, bindings) {
  const dependencies = resolveSubmittedTypeScriptDependencies(files, bindings);
  const symbols = summarizeSubmittedSymbols(files, bindings);
  const calls = summarizeSubmittedCalls(files, bindings);
  const types = typeCheckSubmittedTypeScript(files, bindings);
  const conditions = [];
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) {
      conditions.push({path: file.path, status: 'UNSUPPORTED', suppressedEdges: 0, newlyUnreachable: 0});
      continue;
    }
    const integrated = integrateLiteralConditions(file.source, file.path);
    conditions.push({
      path: file.path,
      status: integrated.status,
      suppressedEdges: integrated.suppressedEdges.length,
      newlyUnreachable: integrated.newlyUnreachable.length,
      constantConditions: integrated.coverage.constantConditions,
      pinnedConstantConditions: integrated.coverage.pinnedConstantConditions,
    });
  }
  const open = dependencies.status !== 'RESOLVED' || symbols.status !== 'RESOLVED' || calls.status !== 'RESOLVED' || types.typeStatus !== 'CHECKED';
  return {
    schemaVersion: 1,
    status: open ? 'UNRESOLVED_REMAINS' : 'BOUNDED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    dependencies: {status: dependencies.status, reExports: dependencies.coverage.reExports, hostFilesystem: dependencies.coverage.hostFilesystem},
    symbols: {status: symbols.status, reads: symbols.reads.length, fields: symbols.fields.length},
    calls: {status: calls.status, directCalls: calls.directCalls.length, expansions: calls.expansions.length},
    conditions,
    typeCheck: {typeStatus: types.typeStatus, executed: types.executed, semanticAnalysis: types.semanticAnalysis},
    coverage: {
      scope: 'SUBMITTED_SET',
      wholeProgram: 'BOUNDED_COMPOSITION',
      constantConditions: 'LITERAL_BOOLEAN_PER_FILE',
      symbols: 'IMPORT_BINDINGS_AND_DIRECT_ALIASES',
      calls: 'DIRECT_IDENTIFIER_ONLY',
      typeChecking: 'SUBMITTED_SET_NO_LIB',
      libTypes: 'OMITTED',
      hostFilesystem: 'NOT_READ',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}


/** Observations from one bounded mixed-language set of submitted source files. */
export function summarizeSubmittedJavaScriptAndTypeScriptProgram(files, bindings) {
  const dependencies = resolveSubmittedJavaScriptAndTypeScriptDependencies(files, bindings);
  const symbols = resolveSubmittedJavaScriptAndTypeScriptBindings(files, bindings);
  const sources = new Map(files.map(file => [file.path, file.source]));
  const flow = dependencies.files.map(file => {
    if (file.status !== 'PARSED') return {path: file.path, status: 'NOT_APPLICABLE', definitions: 0, reads: 0};
    const observation = summarizeSyntacticDataFlow(sources.get(file.path), file.path, {includeJavaScript: true});
    return {
      path: file.path,
      status: observation.status,
      definitions: observation.definitions.length,
      reads: observation.reads.length,
      dataFlow: observation.coverage.dataFlow,
    };
  });
  const bounded = dependencies.status === 'RESOLVED' && symbols.status === 'RECORDED' &&
    symbols.testDiscovery.status === 'SCANNED' &&
    flow.every(observation => observation.status === 'STRUCTURED');
  return {
    schemaVersion: 1,
    status: bounded ? 'BOUNDED' : 'UNRESOLVED_REMAINS',
    executed: false,
    implementationLinked: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    proof: 'NOT_A_PROOF',
    wholeSystem: 'NOT_ASSURED',
    dependencies,
    symbols,
    flow,
    coverage: {
      scope: 'SUBMITTED_SET',
      crossModuleTypes: 'SUBMITTED_SET_CHECK_JS_NO_LIB',
      dataFlow: 'SYNTACTIC_INTRA_FILE_ONLY',
      crossModuleDataFlow: 'DIRECT_POSITIONAL_ARGUMENT_BINDINGS_ONLY',
      runtimeVerification: 'NOT_PERFORMED',
      formalVerification: 'NOT_PERFORMED',
    },
  };
}
