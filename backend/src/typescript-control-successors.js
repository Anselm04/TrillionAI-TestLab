import {createHash} from 'node:crypto';
import ts from 'typescript';
import {parseJavaScriptGrammar} from './javascript-grammar.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const extensions = new Set(['.ts', '.mts', '.cts']);
const javaScriptExtensions = new Set(['.js', '.mjs', '.cjs']);
const relativePath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
  !path.startsWith('/') && !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) &&
  path.split('/').every(part => part && part !== '.' && part !== '..');

/**
 * Syntactic successors for one TypeScript file.
 * createSourceFile does not execute source. Nested functions are separate regions.
 * Exception edges stop at the lexically enclosing try/catch. Abrupt exits record
 * the enclosing finally blocks in order, without cloning those blocks.
 * Reachability, data flow and semantic analysis are not modeled.
 */
export function extractSyntacticControlFlow(source, path, {includeJavaScript = false} = {}) {
  if (!relativePath(path) || typeof source !== 'string' || Buffer.byteLength(source) > 1024 * 1024) {
    throw Error('Invalid TypeScript source scope');
  }
  const extension = path.slice(path.lastIndexOf('.'));
  const javaScript = includeJavaScript && javaScriptExtensions.has(extension);
  if (!javaScript && !extensions.has(extension)) {
    return result(path, source, 'UNSUPPORTED', [], [], [], [{severity: 'info', message: 'Only .ts, .mts and .cts are accepted; JSX and .tsx are unsupported'}]);
  }
  if (javaScript) {
    const grammar = parseJavaScriptGrammar(source, path);
    if (grammar.parseStatus !== 'PARSED') {
      return result(path, source, grammar.parseStatus, [], [], [], grammar.diagnostics, 'javascript');
    }
  }
  const language = javaScript ? 'javascript' : 'typescript';
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, javaScript ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  const parseDiagnostics = sourceFile.parseDiagnostics ?? [];
  if (parseDiagnostics.length) {
    return result(path, source, 'FAILED', [], [], [], parseDiagnostics.slice(0, 20).map(diagnostic => ({
      severity: 'error',
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, '\n').slice(0, 180),
      start: diagnostic.start ?? 0,
      length: diagnostic.length ?? 0,
    })), language);
  }
  const graph = build(sourceFile);
  if (graph.overflow) return result(path, source, 'FAILED', [], [], [], [{severity: 'error', message: 'Control-flow budget exceeded'}], language);
  return result(path, source, graph.unresolved ? 'UNRESOLVED_REMAINS' : 'STRUCTURED', graph.regions, graph.nodes, graph.edges, [], language);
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
    if (edges.some(item => item.from === from && item.to === to && item.kind === kind)) return;
    edges.push({from, to, kind});
  }
  function region(name, kind, body, range) {
    const exitId = add('exit', range);
    const abnormalId = add('abnormal', range);
    const ctx = {exitId, abnormalId, loops: [], labels: [], tries: [], finallies: [], pendingLabel: null, flags};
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
      transfer(id, ctx.exitId, 'return', ctx.finallies);
      return id;
    }
    if (ts.isThrowStatement(node)) {
      const id = add('throw', node);
      if (ctx.tries[0]?.catchId) edge(id, ctx.tries[0].catchId, 'throw');
      else transfer(id, throwHandler(ctx.tries.slice(1), ctx.abnormalId), 'throw', ctx.finallies);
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
    const loopCtx = child(ctx, {loops: [{breakId: next.id, continueId: id, finallyDepth: ctx.finallies.length}, ...ctx.loops], pendingLabel: null});
    edge(id, statement(body, {id, edgeKind: 'loop'}, loopCtx), 'loop');
    edge(id, next.id, 'next');
    return id;
  }
  function doWhile(node, next, ctx) {
    const id = add('loop', node);
    if (ctx.pendingLabel) ctx.pendingLabel.continueId = id;
    const loopCtx = child(ctx, {loops: [{breakId: next.id, continueId: id, finallyDepth: ctx.finallies.length}, ...ctx.loops], pendingLabel: null});
    const bodyEntry = statement(node.statement, {id, edgeKind: 'loop'}, loopCtx);
    edge(id, bodyEntry, 'loop');
    edge(id, next.id, 'next');
    return bodyEntry;
  }
  function switchStatement(node, next, ctx) {
    const id = add('switch', node);
    const switchCtx = child(ctx, {loops: [{breakId: next.id, continueId: null, finallyDepth: ctx.finallies.length}, ...ctx.loops]});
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
    let frame = null;
    if (node.finallyBlock) {
      const exitId = add('finally-exit', node.finallyBlock);
      edge(exitId, next.id, 'next');
      const entryId = sequence(node.finallyBlock.statements, {id: exitId, edgeKind: 'next'}, ctx);
      frame = {entryId, exitId};
    }
    const enclosed = frame ? child(ctx, {finallies: [frame, ...ctx.finallies]}) : ctx;
    const tail = frame ? {id: frame.entryId, edgeKind: 'finally'} : next;
    const catchCtx = child(enclosed, {tries: [{catchId: null}, ...ctx.tries]});
    const catchId = node.catchClause ? sequence(node.catchClause.block.statements, tail, catchCtx) : null;
    const tryCtx = child(enclosed, {tries: [{catchId}, ...ctx.tries]});
    edge(id, sequence(node.tryBlock.statements, tail, tryCtx), 'next');
    if (catchId) edge(id, catchId, 'catch');
    return id;
  }
  function labeled(node, next, ctx) {
    const id = add('label', node);
    const label = {name: node.label.text, breakId: next.id, continueId: null, finallyDepth: ctx.finallies.length};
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
    const loopTarget = ts.isBreakStatement(node)
      ? ctx.loops.find(loop => loop.breakId)
      : ctx.loops.find(loop => loop.continueId);
    const target = labeledTarget
      ? (ts.isBreakStatement(node) ? labeledTarget.breakId : labeledTarget.continueId)
      : ts.isBreakStatement(node) ? loopTarget?.breakId : loopTarget?.continueId;
    const depth = (labeledTarget ?? loopTarget)?.finallyDepth ?? ctx.finallies.length;
    const kind = ts.isBreakStatement(node) ? 'break' : 'continue';
    if (!target) {
      flags.unresolved = true;
      transfer(id, ctx.abnormalId, 'unresolved', ctx.finallies);
    } else transfer(id, target, kind, ctx.finallies.slice(0, Math.max(0, ctx.finallies.length - depth)));
    return id;
  }
  function transfer(from, target, kind, chain) {
    if (!chain.length) {
      edge(from, target, kind);
      return;
    }
    edge(from, chain[0].entryId, 'finally');
    for (let index = 0; index < chain.length - 1; index++) edge(chain[index].exitId, chain[index + 1].entryId, 'finally');
    edge(chain[chain.length - 1].exitId, target, 'after-finally');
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

function throwHandler(tries, abnormalId) {
  for (const frame of tries) if (frame.catchId) return frame.catchId;
  return abnormalId;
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

function result(path, source, status, regions, nodes, edges, diagnostics, language = 'typescript') {
  return {
    schemaVersion: 1,
    status,
    parseStatus: status === 'UNSUPPORTED' ? 'UNSUPPORTED' : status === 'FAILED' ? 'FAILED' : 'PARSED',
    sourcePath: path,
    sourceSha256: hash(source),
    sourceBytes: Buffer.byteLength(source),
    language,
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
      finallyPropagation: 'SYNTACTIC_NOT_DUPLICATED',
      dataFlow: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
  };
}
