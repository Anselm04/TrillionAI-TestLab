import {createHash} from 'node:crypto';
import {reviewedParserEvidence} from './reviewed-parser-evidence.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const sha = /^[a-f0-9]{64}$/;
const failure = 'Reviewed native grammar syntax evidence required';

export async function createReviewedNativeGrammarEvidence(options = {}) {
  return projectGrammar(options, 'reviewed-native-grammar-v1', evidence => evidence);
}

export async function createReviewedVyperFlow(options = {}) {
  return projectGrammar(options, 'reviewed-vyper-flow-v1', projectFlow);
}

async function projectGrammar({runtime, observation, expected, source, signal}, definition, transform) {
  if (!(source instanceof Uint8Array) || source.length < 1 || source.length > 65536) throw Error(failure);
  const bytes = Buffer.from(source);
  const sourceSha256 = hash(bytes);
  return reviewedParserEvidence({runtime, observation, expected, signal, failure,
    definition,
    project(report, request) {
      if (report?.schemaVersion !== 1 || report.status !== 'PARSED' || report.executed !== false ||
          report.productionReady !== false || report.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
          request.profileId !== 'grammar-syntax:' + report.language || !sha.test(request.revisionSha256 ?? '') ||
          report.sourceSha256 !== sourceSha256 || report.sourceBytes !== bytes.length ||
          !sha.test(report.toolchainSha256 ?? '') || !Array.isArray(report.nodes) ||
          report.nodes.length < 1 || report.nodes.length > 2048 || report.nodes[0]?.[0] !== -1) throw Error(failure);

      const topLevelNodes = [];
      let cursor = 0;
      let line = 1;
      let previousEnd = 0;
      const lineAt = target => {
        while (cursor < target) if (bytes[cursor++] === 10) line++;
        return line;
      };
      for (const [parent, startByte, endByte, kind, , error, missing] of report.nodes) {
        if (error || missing) throw Error(failure);
        if (parent !== 0 || startByte === endByte) continue;
        if (!Number.isSafeInteger(startByte) || !Number.isSafeInteger(endByte) || startByte < previousEnd ||
            endByte <= startByte || endByte > bytes.length || typeof kind !== 'string' || !kind) throw Error(failure);
        const range = {kind, startByte, endByte, startLine: lineAt(startByte), endLine: lineAt(endByte - 1)};
        topLevelNodes.push({nodeId: hash(JSON.stringify([sourceSha256, range])), ...range});
        previousEnd = endByte;
      }
      return transform({
        schemaVersion: 1,
        revisionSha256: request.revisionSha256,
        sourcePath: report.sourcePath,
        sourceSha256,
        language: report.language,
        languageVersion: 'NOT_DETERMINED',
        // The approved toolchain fingerprint commits to the worker and grammar,
        // or to the compiler binary when the grammar is embedded.
        analyzerSha256: report.toolchainSha256,
        grammarSha256: report.toolchainSha256,
        topLevelNodes,
      }, report.nodes);
    },
  });
}

// Use the verified Vyper Module's statement fields. Expression children,
// decorators and argument annotations are never treated as statements.
function projectFlow(evidence, rows) {
  const unsupported = () => { throw Error('Unsupported reviewed Vyper statement tree'); };
  if (evidence.language !== 'vyper' || rows[0][3] !== 'Module') unsupported();
  const children = rows.map(() => ({body: [], orelse: [], test: []}));
  for (let i = 1; i < rows.length; i++) {
    const [parent, start, end, , field] = rows[i];
    if (!Number.isSafeInteger(parent) || parent < 0 || parent >= i) unsupported();
    if (!Object.hasOwn(children[parent], field)) continue;
    const siblings = children[parent][field];
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) ||
        start < rows[parent][1] || end > rows[parent][2] || start >= end ||
        (siblings.length && rows[siblings.at(-1)][2] > start)) unsupported();
    siblings.push(i);
  }
  const nodes = [];
  const successors = [];
  const add = (id, owner) => {
    const [, startByte, endByte, kind] = rows[id];
    nodes.push({id, owner, kind, startByte, endByte});
  };
  const link = (from, to, edge) => successors.push({from, to, edge});
  // Work backwards so a missing else and both branch tails inherit the
  // correct continuation. A null target denotes this function's exit.
  function sequence(ids, next, owner, depth) {
    if (depth > 48) unsupported();
    for (let i = ids.length - 1; i >= 0; i--) {
      const id = ids[i];
      const kind = rows[id][3];
      const {body, orelse, test} = children[id];
      add(id, owner);
      if (kind === 'If') {
        if (!body.length || test.length !== 1) unsupported();
        link(id, sequence(body, next, owner, depth + 1), 'THEN');
        link(id, sequence(orelse, next, owner, depth + 1), 'ELSE');
      } else {
        if (body.length || orelse.length || test.length) unsupported();
        if (kind === 'Return' || kind === 'Raise') link(id, null, kind.toUpperCase());
        else if (['Assign', 'AnnAssign', 'AugAssign', 'Pass'].includes(kind)) link(id, next, 'NEXT');
        else unsupported();
      }
      next = id;
    }
    return next;
  }
  const functions = children[0].body;
  if (!functions.length || functions.length !== evidence.topLevelNodes.length) unsupported();
  for (const id of functions) {
    if (rows[id][3] !== 'FunctionDef' || !children[id].body.length) unsupported();
    add(id, id);
    link(id, sequence(children[id].body, null, id, 0), 'ENTRY');
  }
  nodes.sort((a, b) => a.id - b.id);
  successors.sort((a, b) => a.from - b.from);
  return {...evidence, status: 'SYNTACTIC_SUCCESSORS', nodes, successors,
    executed: false, productionReady: false, semanticAnalysis: 'NOT_IMPLEMENTED',
    reachability: 'NOT_DECIDED', proof: 'NOT_A_PROOF'};
}
