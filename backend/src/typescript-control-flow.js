import {createHash} from 'node:crypto';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Structural control-flow summary of one TypeScript file.
 * createSourceFile does not evaluate conditions or execute either branch.
 * This is not reachability, data flow, or semantic analysis.
 */
export function summarizeIntraFileControlFlow(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [], [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return result(path, source, 'FAILED', [], parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })));
  }
  const branches = [];
  let overflow = false;
  function push(entry) {
    branches.push(entry);
    if (branches.length > 2000) overflow = true;
  }
  function walk(node) {
    if (overflow || !node) return;
    if (ts.isIfStatement(node)) {
      push({kind: 'if', hasElse: Boolean(node.elseStatement)});
      walk(node.thenStatement);
      walk(node.elseStatement);
      return;
    }
    if (ts.isWhileStatement(node) || ts.isDoStatement(node) || ts.isForStatement(node) ||
        ts.isForInStatement(node) || ts.isForOfStatement(node)) {
      push({kind: 'loop'});
      walk(node.statement);
      return;
    }
    if (ts.isSwitchStatement(node)) {
      push({kind: 'switch', cases: node.caseBlock.clauses.length});
      for (const clause of node.caseBlock.clauses) walkList(clause.statements);
      return;
    }
    if (ts.isTryStatement(node)) {
      push({kind: 'try', hasCatch: Boolean(node.catchClause), hasFinally: Boolean(node.finallyBlock)});
      walk(node.tryBlock);
      walk(node.catchClause?.block);
      walk(node.finallyBlock);
      return;
    }
    if (ts.isReturnStatement(node)) {
      push({kind: 'return'});
      return;
    }
    if (ts.isThrowStatement(node)) {
      push({kind: 'throw'});
      return;
    }
    if (ts.isBlock(node)) {
      walkList(node.statements);
      return;
    }
    ts.forEachChild(node, walk);
  }
  function walkList(statements) {
    for (const statement of statements) {
      if (overflow) return;
      walk(statement);
    }
  }
  walkList(sourceFile.statements);
  if (overflow) return result(path, source, 'FAILED', [], [{severity: 'error', message: 'Control-flow budget exceeded'}]);
  return result(path, source, 'RECORDED', branches, []);
}

function result(path, source, status, branches, diagnostics) {
  return {
    schemaVersion: 1,
    status,
    parseStatus: status === 'UNSUPPORTED' ? 'UNSUPPORTED' : status === 'FAILED' ? 'FAILED' : 'PARSED',
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    language: 'typescript',
    languageVersion: `typescript@${PINNED_TYPESCRIPT_VERSION}`,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    branches,
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      controlFlow: 'SINGLE_FILE_STRUCTURE',
      reachability: 'NOT_IMPLEMENTED',
      dataFlow: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}
