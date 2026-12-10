import {createHash} from 'node:crypto';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Syntactic successors for one TypeScript file.
 * createSourceFile does not execute source. Nested functions are separate regions.
 * Exception edges stop at the lexically enclosing try/catch. Finally propagation,
 * data flow and semantic analysis are not modeled.
 */
export function extractSyntacticControlFlow(source, path) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  if (!extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [], [], [], [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return result(path, source, 'FAILED', [], [], [], parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })));
  }
  const graph = build(sourceFile);
  if (graph.overflow) return result(path, source, 'FAILED', [], [], [], [{severity: 'error', message: 'Control-flow budget exceeded'}]);
  return result(path, source, graph.unresolved ? 'UNRESOLVED_REMAINS' : 'STRUCTURED', graph.regions, graph.nodes, graph.edges, []);
}

function build(sourceFile) {
  const nodes = [];
  const edges = [];
  const regions = [];
  const flags = {unresolved: false, overflow: false};
  let nextId = 1;
  function add(kind, node) {
    if (nodes.length >= 400) {
      flags.overflow = true;
      return 0;
    }
    const id = nextId++;
    const start = node?.getStart?.(sourceFile) ?? 0;
    const end = node?.end ?? sourceFile.end;
    nodes.push({
      id, kind,
      startByte: Buffer.byteLength(sourceFile.text.slice(0, start)),
      endByte: Buffer.byteLength(sourceFile.text.slice(0, end)),
    });
    return id;
  }
  function edge(from, to, kind) {
    if (!from || !to || flags.overflow) return;
    if (edges.length >= 2000) {
      flags.overflow = true;
      return;
    }
    edges.push({from, to, kind});
  }
  function region(name, kind, body, range) {
    const exitId = add('exit', range);
    const abnormalId = add('abnormal', range);
    const ctx = {exitId, abnormalId, loops: [], labels: [], tries: [], pendingLabel: null, flags};
    const entry = Array.isArray(body)
      ? sequence(body, {id: exitId, edgeKind: 'next'}, ctx)
      : expressionExit(body, ctx);
    regions.push({name, kind, entry, exit: exitId, abnormal: abnormalId});
  }
  function expressionExit(node, ctx) {
    const id = add('return', node);
    edge(id, ctx.exitId, 'return');
    return id;
  }
  function sequence(statements, successor, ctx) {
    let entry = successor.id;
    for (let index = statements.length - 1; index >= 0; index--) {
      entry = statement(statements[index], {id: entry, edgeKind: successor.edgeKind}, ctx);
      successor = {id: entry, edgeKind: 'next'};
    }
    return entry;
  }
  function statement(node, next, ctx) {
    if (flags.overflow) return next.id;
    if (ts.isBlock(node)) return sequence(node.statements, next, ctx);
    if (ts.isIfStatement(node)) return ifStatement(node, next, ctx);
    if (ts.isSwitchStatement(node)) return switchStatement(node, next, ctx);
    if (ts.isTryStatement(node)) return tryStatement(node, next, ctx);
    if (ts.isLabeledStatement(node)) return labeled(node, next, ctx);
    if (ts.isWhileStatement(node) || ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node)) {
      return loop(node, next, ctx, node.statement);
    }
    if (ts.isDoStatement(node)) return doWhile(node, next, ctx);
    if (ts.isReturnStatement(node)) {
      const id = add('return', node);
      edge(id, ctx.exitId, 'return');
      return id;
    }
    if (ts.isThrowStatement(node)) {
      const id = add('throw', node);
      edge(id, ctx.tries[0]?.catchId ?? ctx.abnormalId, 'throw');
      return id;
    }
    if (ts.isBreakStatement(node) || ts.isContinueStatement(node)) return jump(node, ctx);
    if (ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) || ts.isEnumDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)) {
      const id = add(ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) ? (ts.isClassDeclaration(node) ? 'class' : 'function') : 'statement', node);
      edge(id, next.id, 'next');
      return id;
    }
    const id = add('statement', node);
    edge(id, next.id, next.edgeKind);
    return id;
  }
  function ifStatement(node, next, ctx) {
    const id = add('if', node);
    edge(id, statement(node.thenStatement, next, ctx), 'then');
    edge(id, node.elseStatement ? statement(node.elseStatement, next, ctx) : next.id, node.elseStatement ? 'else' : 'next');
    return id;
  }
  function loop(node, next, ctx, body) {
    const id = add('loop', node);
    if (ctx.pendingLabel) ctx.pendingLabel.continueId = id;
    const loopCtx = child(ctx, {loops: [{breakId: next.id, continueId: id}, ...ctx.loops], pendingLabel: null});
    edge(id, statement(body, {id, edgeKind: 'loop'}, loopCtx), 'loop');
    edge(id, next.id, 'next');
    return id;
  }
  function doWhile(node, next, ctx) {
    const id = add('loop', node);
    if (ctx.pendingLabel) ctx.pendingLabel.continueId = id;
    const loopCtx = child(ctx, {loops: [{breakId: next.id, continueId: id}, ...ctx.loops], pendingLabel: null});
    const bodyEntry = statement(node.statement, {id, edgeKind: 'loop'}, loopCtx);
    edge(id, bodyEntry, 'loop');
    edge(id, next.id, 'next');
    return bodyEntry;
  }
  function switchStatement(node, next, ctx) {
    const id = add('switch', node);
    const switchCtx = child(ctx, {loops: [{breakId: next.id, continueId: null}, ...ctx.loops]});
    const entries = new Array(node.caseBlock.clauses.length);
    let clauseEntry = next.id;
    for (let index = node.caseBlock.clauses.length - 1; index >= 0; index--) {
      clauseEntry = sequence(node.caseBlock.clauses[index].statements, {id: clauseEntry, edgeKind: 'next'}, switchCtx);
      entries[index] = clauseEntry;
    }
    let hasDefault = false;
    node.caseBlock.clauses.forEach((clause, index) => {
      const kind = ts.isDefaultClause(clause) ? 'default' : 'case';
      if (kind === 'default') hasDefault = true;
      edge(id, entries[index], kind);
    });
    if (!hasDefault) edge(id, next.id, 'next');
    return id;
  }
  function tryStatement(node, next, ctx) {
    const id = add('try', node);
    const finallyEntry = node.finallyBlock ? sequence(node.finallyBlock.statements, next, ctx) : null;
    const tail = finallyEntry ? {id: finallyEntry, edgeKind: 'next'} : next;
    const outerCatch = ctx.tries[0]?.catchId ?? ctx.abnormalId;
    const catchCtx = child(ctx, {tries: [{catchId: finallyEntry ?? outerCatch}, ...ctx.tries]});
    const catchId = node.catchClause ? sequence(node.catchClause.block.statements, tail, catchCtx) : null;
    const tryCtx = child(ctx, {tries: [{catchId: catchId ?? finallyEntry ?? ctx.abnormalId}, ...ctx.tries]});
    edge(id, sequence(node.tryBlock.statements, tail, tryCtx), 'next');
    if (catchId) edge(id, catchId, 'catch');
    return id;
  }
  function labeled(node, next, ctx) {
    const id = add('label', node);
    const label = {name: node.label.text, breakId: next.id, continueId: null};
    const labelCtx = child(ctx, {
      labels: [label, ...ctx.labels],
      pendingLabel: ts.isIterationStatement(node.statement) ? label : null,
    });
    edge(id, statement(node.statement, next, labelCtx), 'next');
    return id;
  }
  function jump(node, ctx) {
    const id = add(ts.isBreakStatement(node) ? 'break' : 'continue', node);
    const labeledTarget = node.label ? ctx.labels.find(label => label.name === node.label.text) : undefined;
    const target = labeledTarget
      ? (ts.isBreakStatement(node) ? labeledTarget.breakId : labeledTarget.continueId)
      : ts.isBreakStatement(node)
        ? ctx.loops.find(loop => loop.breakId)?.breakId
        : ctx.loops.find(loop => loop.continueId)?.continueId;
    if (!target) {
      flags.unresolved = true;
      edge(id, ctx.abnormalId, 'unresolved');
    } else edge(id, target, ts.isBreakStatement(node) ? 'break' : 'continue');
    return id;
  }
  region(null, 'module', sourceFile.statements, sourceFile);
  for (const node of functions(sourceFile)) {
    const name = node.name && ts.isIdentifier(node.name) ? node.name.text : null;
    const kind = ts.isArrowFunction(node) ? 'arrow' : ts.isConstructorDeclaration(node) ? 'constructor' : ts.isMethodDeclaration(node) ? 'method' : ts.isGetAccessor(node) || ts.isSetAccessor(node) ? 'accessor' : 'function';
    if (ts.isBlock(node.body)) region(name, kind, node.body.statements, node);
    else if (node.body) region(name, kind, node.body, node);
  }
  return {nodes, edges, regions, unresolved: flags.unresolved, overflow: flags.overflow};
}

function child(ctx, patch) {
  return {...ctx, ...patch, flags: ctx.flags};
}

function functions(sourceFile) {
  const found = [];
  function visit(node) {
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
        ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) || ts.isGetAccessor(node) || ts.isSetAccessor(node)) {
      if (node.body) found.push(node);
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  return found;
}

function result(path, source, status, regions, nodes, edges, diagnostics) {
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
    regions,
    nodes,
    edges,
    diagnostics,
    compiler: {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    coverage: {
      scope: 'SINGLE_FILE',
      controlFlow: 'SYNTACTIC_SUCCESSORS',
      exceptions: 'LEXICAL_TRY_CATCH',
      finallyPropagation: 'NOT_MODELED',
      dataFlow: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}
