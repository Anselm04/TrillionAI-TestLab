import ts from 'typescript';
import {summarizeSubmittedArguments} from './typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxFlows = 256;
const maxDepth = 8;

/**
 * Follow a direct call whose callee returns another direct call.
 * The chain stops at a parameter or literal return, a cycle, or eight hops.
 * The pinned return summary still reports returnedCalls NOT_FOLLOWED.
 * Nothing is executed. This is not catalog semantic analysis.
 */
export function summarizeSubmittedReturnCalls(files, bindings) {
  const calls = summarizeSubmittedCalls(files, bindings);
  const argumentResult = summarizeSubmittedArguments(files, bindings);
  const shapes = collectShapes(files);
  const parameters = collectParameters(files);
  const flows = [];
  let index = 0;
  let cursor = 0;
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = (node, enclosing) => {
      const next = functionLike(node) ? node : enclosing;
      if (ts.isCallExpression(node)) {
        const recorded = calls.directCalls[index++];
        if (recorded) record(file.path, node, recorded, shapes, parameters, calls, argumentResult, flows, cursorBox, () => { overflow = true; });
      }
      if (!overflow) ts.forEachChild(node, child => visit(child, next));
    };
    const cursorBox = {value: cursor};
    visit(sourceFile, null);
    cursor = cursorBox.value;
    if (overflow) break;
  }
  const aligned = index === calls.directCalls.length && cursor === argumentResult.flows.length;
  const broken = overflow || !aligned || calls.status === 'FAILED' || argumentResult.status === 'FAILED';
  const unresolved = flows.some(flow => !carried(flow));
  return {
    schemaVersion: 1,
    status: broken ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    flows,
    coverage: {
      scope: 'SUBMITTED_SET',
      returnedCalls: 'DIRECT_IDENTIFIER_RETURN',
      depth: maxDepth,
      locals: 'NOT_MODELED',
      indirect: 'NOT_FOLLOWED',
      reachability: 'NOT_DECIDED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      pinnedReturns: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function record(path, node, recorded, shapes, parameters, calls, argumentResult, flows, cursorBox, overflow) {
  if (flows.length >= maxFlows) {
    overflow();
    return;
  }
  if (recorded.status !== 'RESOLVED') {
    flows.push(blank(path, recorded, 'NOT_FOLLOWED'));
    return;
  }
  const names = parameters.get(`${recorded.toPath}\0${recorded.toFunction}`) ?? [];
  const count = Math.max(node.arguments.length, names.length);
  const argumentFlows = argumentResult.flows.slice(cursorBox.value, cursorBox.value + count);
  cursorBox.value += argumentFlows.length;
  if (argumentFlows.length !== count) {
    overflow();
    return;
  }
  const summary = follow(recorded.toPath, recorded.toFunction, shapes, calls, new Set(), 0);
  if (!summary || summary.hops.length === 0) {
    flows.push(blank(path, recorded, 'NOT_A_RETURNED_CALL'));
    return;
  }
  const flow = blank(path, recorded, summary.status);
  flow.hops = summary.hops;
  flow.depth = summary.hops.length;
  flow.parameter = summary.parameter;
  flow.literal = summary.literal;
  if (summary.status === 'PARAMETER_RETURN') {
    const matched = argumentFlows.filter(item => item.status === 'BOUND' && item.parameter === summary.parameter);
    if (matched.length === 1) {
      flow.argument = matched[0].argument;
      flow.argumentIndex = matched[0].argumentIndex;
      flow.valueStatus = matched[0].valueStatus;
      flow.status = 'RETURNED_CALL';
    }
  } else if (summary.status === 'LITERAL_RETURN') {
    flow.status = 'RETURNED_CALL';
  }
  flows.push(flow);
}

function follow(path, name, shapes, calls, seen, depth) {
  const key = `${path}\0${name}`;
  if (seen.has(key)) return {status: 'CYCLE', hops: [], parameter: null, literal: null};
  if (depth > maxDepth) return {status: 'DEPTH_LIMIT', hops: [], parameter: null, literal: null};
  seen.add(key);
  const shape = shapes.get(key);
  if (!shape || shape.kind === 'other') return {status: 'NOT_A_RETURNED_CALL', hops: [], parameter: null, literal: null};
  if (shape.kind === 'ambiguous') return {status: 'AMBIGUOUS', hops: [{path, name}], parameter: null, literal: null};
  if (shape.kind === 'parameter') return {status: 'PARAMETER_RETURN', hops: [], parameter: shape.parameter, literal: null};
  if (shape.kind === 'literal') return {status: 'LITERAL_RETURN', hops: [], parameter: null, literal: shape.literal};
  if (shape.kind !== 'call') return {status: 'NOT_A_RETURNED_CALL', hops: [], parameter: null, literal: null};
  const hop = calls.directCalls.find(call => call.fromPath === path && call.fromFunction === name && call.callee === shape.callee && call.status === 'RESOLVED');
  if (!hop) return {status: 'NOT_RESOLVED', hops: [{path, name: shape.callee}], parameter: null, literal: null};
  const next = follow(hop.toPath, hop.toFunction, shapes, calls, seen, depth + 1);
  const hops = [{path: hop.toPath, name: hop.toFunction}, ...next.hops];
  if (next.status === 'PARAMETER_RETURN') {
    if (shape.argumentParameter === next.parameter) {
      return {status: 'PARAMETER_RETURN', hops, parameter: shape.throughParameter, literal: null};
    }
    return {status: 'NOT_CARRIED', hops, parameter: null, literal: null};
  }
  if (next.status === 'LITERAL_RETURN') return {status: 'LITERAL_RETURN', hops, parameter: null, literal: next.literal};
  return {...next, hops};
}

function collectShapes(files) {
  const found = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of sourceFile.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) {
        found.set(`${file.path}\0${statement.name.text}`, shapeOf(statement));
      }
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) {
          found.set(`${file.path}\0${declaration.name.text}`, shapeOf(declaration.initializer));
        }
      }
    }
  }
  return found;
}

function shapeOf(node) {
  const parameters = new Set((node.parameters ?? []).flatMap(parameter => ts.isIdentifier(parameter.name) ? [parameter.name.text] : []));
  const expressions = [];
  if (ts.isArrowFunction(node) && node.body && !ts.isBlock(node.body)) expressions.push(node.body);
  else if (node.body) {
    const visit = child => {
      if (functionLike(child)) return;
      if (ts.isReturnStatement(child)) {
        expressions.push(child.expression ?? null);
        return;
      }
      ts.forEachChild(child, visit);
    };
    visit(node.body);
  }
  if (expressions.length === 0 || expressions.some(expression => !expression)) return {kind: 'other'};
  if (expressions.some(expression => ts.isCallExpression(expression)) &&
    !expressions.every(expression => ts.isCallExpression(expression) && ts.isIdentifier(expression.expression) && expression.expression.text === expressions[0].expression?.text)) {
    return {kind: 'ambiguous'};
  }
  if (expressions.every(expression => ts.isIdentifier(expression) && expression.text === expressions[0].text && parameters.has(expression.text))) {
    return {kind: 'parameter', parameter: expressions[0].text};
  }
  if (expressions.every(expression => sameLiteral(expression, expressions[0]))) {
    return {kind: 'literal', literal: expressions[0].getText(expressions[0].getSourceFile())};
  }
  if (expressions.every(expression => ts.isCallExpression(expression) && ts.isIdentifier(expression.expression) && expression.expression.text === expressions[0].expression.text)) {
    const call = expressions[0];
    const argument = call.arguments.length === 1 && ts.isIdentifier(call.arguments[0]) ? call.arguments[0].text : null;
    return {
      kind: 'call',
      callee: call.expression.text,
      argumentParameter: argument,
      throughParameter: parameters.has(argument) ? argument : null,
    };
  }
  return {kind: 'other'};
}

function sameLiteral(expression, first) {
  if (expression.kind !== first.kind) return false;
  if (ts.isNumericLiteral(expression) || ts.isStringLiteral(expression) || expression.kind === ts.SyntaxKind.BigIntLiteral) return expression.text === first.text;
  return expression.kind === ts.SyntaxKind.TrueKeyword || expression.kind === ts.SyntaxKind.FalseKeyword || expression.kind === ts.SyntaxKind.NullKeyword;
}

function collectParameters(files) {
  const found = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of sourceFile.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) found.set(`${file.path}\0${statement.name.text}`, names(statement));
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) {
          found.set(`${file.path}\0${declaration.name.text}`, names(declaration.initializer));
        }
      }
    }
  }
  return found;
}

function names(node) {
  return (node.parameters ?? []).map(parameter => ts.isIdentifier(parameter.name) ? parameter.name.text : null);
}

function blank(path, recorded, status) {
  return {
    fromPath: path, fromFunction: recorded.fromFunction, toPath: recorded.toPath, toFunction: recorded.toFunction,
    status, hops: [], depth: 0, parameter: null, literal: null, argument: null, argumentIndex: null, valueStatus: null,
  };
}

function carried(flow) {
  return flow.status === 'NOT_A_RETURNED_CALL' ||
    (flow.status === 'RETURNED_CALL' && (flow.literal !== null || flow.argument !== null));
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
