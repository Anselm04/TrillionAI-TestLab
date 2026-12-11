import ts from 'typescript';
import {summarizeSubmittedArguments} from './typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxFlows = 256;

/**
 * A resolved direct call whose callee returns one stable const.
 * The const may copy a parameter or a literal, through at most four consts.
 * The pinned return summary still reports locals NOT_MODELED.
 * Reachability is not decided. Nothing is executed.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedLocalReturns(files, bindings) {
  const calls = summarizeSubmittedCalls(files, bindings);
  const argumentResult = summarizeSubmittedArguments(files, bindings);
  const locals = collectLocalReturns(files);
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
        if (recorded) record(file.path, node, recorded, locals, parameters, argumentResult, flows, cursorBox, () => { overflow = true; });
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
  const unresolved = flows.some(flow => !settled(flow));
  return {
    schemaVersion: 1,
    status: broken ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    flows,
    coverage: {
      scope: 'SUBMITTED_SET',
      locals: 'CONST_PARAMETER_OR_LITERAL',
      aliasDepth: 4,
      letBindings: 'NOT_MODELED',
      reachability: 'NOT_DECIDED',
      returnedCalls: 'NOT_FOLLOWED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      pinnedReturns: 'NOT_MUTATED',
      pinnedArguments: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function record(path, node, recorded, locals, parameters, argumentResult, flows, cursorBox, overflow) {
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
  const summary = locals.get(`${recorded.toPath}\0${recorded.toFunction}`);
  if (!summary || summary.status === 'NOT_A_LOCAL') {
    flows.push(blank(path, recorded, 'LEFT_TO_PINNED'));
    return;
  }
  const flow = blank(path, recorded, summary.status);
  flow.parameter = summary.parameter;
  flow.literal = summary.literal;
  flow.local = summary.local;
  if (summary.status === 'PARAMETER_VIA_LOCAL') {
    const matched = argumentFlows.filter(item => item.status === 'BOUND' && item.parameter === summary.parameter);
    if (matched.length === 1) {
      flow.argument = matched[0].argument;
      flow.argumentIndex = matched[0].argumentIndex;
      flow.valueStatus = matched[0].valueStatus;
    }
  }
  flows.push(flow);
}

function collectLocalReturns(files) {
  const found = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of sourceFile.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) {
        found.set(`${file.path}\0${statement.name.text}`, classifyBody(statement, sourceFile));
      }
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) {
          found.set(`${file.path}\0${declaration.name.text}`, classifyBody(declaration.initializer, sourceFile));
        }
      }
    }
  }
  return found;
}

function classifyBody(node, sourceFile) {
  const parameters = new Set((node.parameters ?? []).flatMap(parameter => ts.isIdentifier(parameter.name) ? [parameter.name.text] : []));
  const body = node.body;
  if (!body || !ts.isBlock(body)) return {status: 'NOT_A_LOCAL', parameter: null, literal: null, local: null};
  const locals = new Map();
  const unstable = new Set();
  for (const statement of body.statements) {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || !declaration.initializer || locals.has(declaration.name.text)) continue;
      locals.set(declaration.name.text, declaration.initializer);
    }
  }
  const visit = child => {
    if (functionLike(child)) return;
    if (ts.isBinaryExpression(child) && child.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(child.left)) {
      unstable.add(child.left.text);
    }
    ts.forEachChild(child, visit);
  };
  visit(body);
  const returned = [];
  const walk = child => {
    if (functionLike(child)) return;
    if (ts.isReturnStatement(child)) {
      returned.push(child.expression ?? null);
      return;
    }
    ts.forEachChild(child, walk);
  };
  walk(body);
  if (returned.length === 0 || returned.some(expression => !expression || !ts.isIdentifier(expression))) {
    return {status: 'NOT_A_LOCAL', parameter: null, literal: null, local: null};
  }
  const name = returned[0].text;
  if (!returned.every(expression => expression.text === name)) {
    return {status: 'NOT_A_LOCAL', parameter: null, literal: null, local: null};
  }
  if (parameters.has(name)) return {status: 'NOT_A_LOCAL', parameter: null, literal: null, local: null};
  if (!locals.has(name)) return {status: 'LOCAL_NOT_MODELED', parameter: null, literal: null, local: name};
  if (unstable.has(name)) return {status: 'UNSTABLE', parameter: null, literal: null, local: name};
  const chain = followConst(name, locals, unstable, new Set(), 0);
  if (!chain) return {status: 'UNSTABLE', parameter: null, literal: null, local: name};
  if (chain.kind === 'parameter' && parameters.has(chain.parameter)) {
    return {status: 'PARAMETER_VIA_LOCAL', parameter: chain.parameter, literal: null, local: name};
  }
  if (chain.kind === 'literal') return {status: 'LITERAL_VIA_LOCAL', parameter: null, literal: chain.literal, local: name};
  return {status: 'LOCAL_NOT_BOUND', parameter: null, literal: null, local: name};
}

function followConst(name, locals, unstable, seen, depth) {
  if (depth > 4 || seen.has(name) || unstable.has(name)) return null;
  seen.add(name);
  const initializer = locals.get(name);
  if (!initializer) return {kind: 'parameter', parameter: name};
  if (ts.isIdentifier(initializer)) return followConst(initializer.text, locals, unstable, seen, depth + 1);
  if (ts.isNumericLiteral(initializer) || ts.isStringLiteral(initializer) || ts.isNoSubstitutionTemplateLiteral(initializer) ||
    initializer.kind === ts.SyntaxKind.TrueKeyword || initializer.kind === ts.SyntaxKind.FalseKeyword ||
    initializer.kind === ts.SyntaxKind.NullKeyword || initializer.kind === ts.SyntaxKind.BigIntLiteral) {
    return {kind: 'literal', literal: initializer.getText(initializer.getSourceFile())};
  }
  return null;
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
    status, local: null, parameter: null, literal: null, argument: null, argumentIndex: null, valueStatus: null,
  };
}

function settled(flow) {
  return flow.status === 'LEFT_TO_PINNED' || flow.status === 'LITERAL_VIA_LOCAL' ||
    (flow.status === 'PARAMETER_VIA_LOCAL' && flow.argument !== null);
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
