import {adaSampleObservation} from './ada-bounded-syntax.js';
import {assemblySampleObservation} from './assembly-bounded-syntax.js';
import {csharpSampleObservation} from './csharp-bounded-syntax.js';
import {dartSampleObservation} from './dart-bounded-syntax.js';
import {analyzeGrammarSubset, grammarBoundedLanguageIds} from './grammar-bounded-subset.js';
import {kotlinSampleObservation} from './kotlin-bounded-syntax.js';
import {querySampleObservation} from './query-language-frontends.js';
import {scalaSampleObservation} from './scala-bounded-syntax.js';
import {scriptingSampleObservation} from './scripting-language-frontends.js';
import {observeStaticStructure} from './static-structure-flow.js';
import {systemsSampleObservation} from './systems-language-frontends.js';
import {zigSampleObservation} from './zig-bounded-syntax.js';

const systems = new Set(['c', 'cpp', 'rust', 'java', 'shell']);
const scripting = new Set(['php', 'ruby', 'lua']);
const queries = new Set(['sql', 'graphql']);
const structural = new Set(['html', 'css', 'yaml', 'dockerfile']);
const dedicated = new Map([
  ['ada', adaSampleObservation],
  ['assembly', assemblySampleObservation],
  ['csharp', csharpSampleObservation],
  ['dart', dartSampleObservation],
  ['kotlin', kotlinSampleObservation],
  ['scala', scalaSampleObservation],
  ['zig', zigSampleObservation],
]);

export const structuredSyntaxLanguageIds = [
  ...grammarBoundedLanguageIds,
  ...systems, ...scripting, ...queries, ...dedicated.keys(), ...structural,
];

function namedRanges(rows, fallbackKind) {
  const ranges = [];
  for (const row of rows ?? []) {
    if (typeof row?.name !== 'string' || row.name.length < 1 ||
        !Number.isSafeInteger(row.startByte) || !Number.isSafeInteger(row.endByte) || row.endByte <= row.startByte) continue;
    ranges.push({name: row.name, kind: row.kind ?? fallbackKind, startByte: row.startByte, endByte: row.endByte});
  }
  return ranges;
}

function declarationsFrom(report) {
  const symbols = namedRanges(report.symbols, 'SYMBOL');
  if (symbols.length) return symbols;
  const declared = namedRanges(report.declarations, 'DECLARATION');
  if (declared.length) return declared;
  return namedRanges(report.functions, 'FUNCTION');
}

function project(language, report) {
  if (!report || report.executed !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' || report.proof === 'PROVED') {
    throw new Error('Structured evidence refuses an executing or semantic report');
  }
  const recorded = report.status === 'PARSED' || report.status === 'RECORDED';
  const declarations = recorded ? declarationsFrom(report) : [];
  const successors = recorded ? (report.controlFlow?.successors ?? []) : [];
  const reads = recorded ? (report.dataFlow?.reads ?? []) : [];
  const useful = declarations.length > 0 || successors.length > 0 || reads.length > 0;
  return {
    schemaVersion: 1, scope: 'STRUCTURED_SYNTACTIC_EVIDENCE', language,
    status: recorded && useful ? 'RECORDED' : 'NOT_RECORDED',
    reason: recorded && useful ? null : (report.status ?? 'EMPTY_STRUCTURE'),
    sourcePath: report.sourcePath ?? null, sourceSha256: report.sourceSha256 ?? null,
    declarations, successors, reads,
    executed: false, semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
    productionReady: false, runtimeResolution: 'NOT_EVALUATED',
  };
}

function observe(language, source, path) {
  if (grammarBoundedLanguageIds.includes(language)) return analyzeGrammarSubset(language, source, path);
  if (systems.has(language)) return systemsSampleObservation(language, source, path);
  if (scripting.has(language)) return scriptingSampleObservation(language, source, path);
  if (queries.has(language)) return querySampleObservation(language, source, path);
  if (structural.has(language)) return observeStaticStructure(language, source, path);
  const dedicatedObserver = dedicated.get(language);
  if (dedicatedObserver) return dedicatedObserver(source, path);
  throw new TypeError('No structured syntax evidence for ' + language);
}

// Projects an existing bounded parser report. It does not parse a new language,
// execute source, resolve names, or authorize a semantic claim.
export function structuredSyntaxEvidence(language, source, path) {
  return project(language, observe(language, source, path));
}
