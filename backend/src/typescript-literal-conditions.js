import {createHash} from 'node:crypto';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Literal boolean conditions in one TypeScript file.
 * createSourceFile does not execute source. Identifiers, calls and numeric
 * literals stay undecided. This does not change syntactic reachability, which
 * still reports constantConditions NOT_DECIDED. It is not catalog semantic analysis.
 */
export function summarizeLiteralConditions(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) return report(path, source, 'UNSUPPORTED', [], 0, [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return report(path, source, 'FAILED', [], 0, parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })));
  }
  const decisions = [];
  const undecided = {count: 0};
  const flags = {overflow: false};
  walk(sourceFile, '<module>', sourceFile, decisions, undecided, flags);
  if (flags.overflow) {
    return report(path, source, 'FAILED', [], undecided.count, [{severity: 'error', message: 'Literal-condition budget exceeded'}]);
  }
  return report(path, source, 'STRUCTURED', decisions, undecided.count, []);
}

function walk(node, region, sourceFile, decisions, undecided, flags) {
  if (flags.overflow) return;
  if (node !== sourceFile && functionLike(node)) {
    const next = node.name && ts.isIdentifier(node.name) ? node.name.text : '<anonymous>';
    ts.forEachChild(node, child => walk(child, next, sourceFile, decisions, undecided, flags));
    return;
  }
  record(node, region, sourceFile, decisions, undecided, flags);
  ts.forEachChild(node, child => walk(child, region, sourceFile, decisions, undecided, flags));
}

function record(node, region, sourceFile, decisions, undecided, flags) {
  if (ts.isIfStatement(node)) return decide(node, 'if', node.expression, region, sourceFile, decisions, undecided, flags, node.elseStatement ? 'if-else' : 'if');
  if (ts.isWhileStatement(node)) return decide(node, 'while', node.expression, region, sourceFile, decisions, undecided, flags, 'while');
  if (ts.isDoStatement(node)) return decide(node, 'do', node.expression, region, sourceFile, decisions, undecided, flags, 'do');
  if (ts.isForStatement(node)) {
    if (!node.condition) {
      undecided.count += 1;
      return;
    }
    return decide(node, 'for', node.condition, region, sourceFile, decisions, undecided, flags, 'for');
  }
  if (ts.isConditionalExpression(node)) return decide(node, 'conditional', node.condition, region, sourceFile, decisions, undecided, flags, 'conditional');
}

function decide(node, kind, expression, region, sourceFile, decisions, undecided, flags, shape) {
  const value = booleanLiteral(expression, 0);
  if (value === null) {
    undecided.count += 1;
    return;
  }
  if (decisions.length >= 64) {
    flags.overflow = true;
    return;
  }
  const start = node.getStart(sourceFile);
  decisions.push({
    kind,
    region,
    value,
    ...effects(shape, value),
    startByte: Buffer.byteLength(sourceFile.text.slice(0, start)),
    endByte: Buffer.byteLength(sourceFile.text.slice(0, node.end)),
  });
}

function effects(shape, value) {
  if (shape === 'if') return {thenReachable: value, elseReachable: null};
  if (shape === 'if-else') return {thenReachable: value, elseReachable: !value};
  if (shape === 'while' || shape === 'for') return {bodyReachable: value, exitReachable: !value};
  if (shape === 'do') return {bodyReachable: true, exitReachable: !value};
  return {whenTrueReachable: value, whenFalseReachable: !value};
}

function booleanLiteral(expression, depth) {
  if (!expression || depth > 8) return null;
  if (expression.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (expression.kind === ts.SyntaxKind.FalseKeyword) return false;
  if (ts.isParenthesizedExpression(expression)) return booleanLiteral(expression.expression, depth);
  if (ts.isPrefixUnaryExpression(expression) && expression.operator === ts.SyntaxKind.ExclamationToken) {
    const inner = booleanLiteral(expression.operand, depth + 1);
    return inner === null ? null : !inner;
  }
  return null;
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) || ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node);
}

function report(path, source, status, decisions, undecidedConditions, diagnostics) {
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
    decisions,
    undecidedConditions,
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SINGLE_FILE',
      constantConditions: 'LITERAL_BOOLEAN_ONLY',
      foldedOperators: 'LOGICAL_NOT_ON_BOOLEAN',
      identifiers: 'NOT_DECIDED',
      calls: 'NOT_DECIDED',
      abruptExits: 'NOT_DECIDED',
      reachabilityGraph: 'NOT_MUTATED',
      dataFlow: 'NOT_IMPLEMENTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}
