import ts from 'typescript';
import {summarizeSubmittedArguments} from './typescript-submitted-arguments.js';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxFlows = 256;

/**
 * Classify the returned expression of a resolved direct call.
 * Identical parameter or literal returns are recorded. Locals, nested calls
 * and differing returns stay unresolved. Possible implicit undefined is retained.
 * General reachability is not decided.
 * Nothing is executed. The pinned call and argument results are not mutated.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedReturns(files, bindings) {
  const calls = summarizeSubmittedCalls(files, bindings);
  const argumentResult = summarizeSubmittedArguments(files, bindings);
  const returns = collectReturns(files);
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
        if (recorded) record(file.path, node, recorded, returns, parameters, argumentResult, flows, cursorBox, () => { overflow = true; });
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
      returns: 'PARAMETER_OR_IDENTICAL_LITERAL',
      locals: 'NOT_MODELED',
      returnedCalls: 'NOT_FOLLOWED',
      effects: 'NOT_MODELED',
      reachability: 'NOT_DECIDED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      pinnedArguments: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function record(path, node, recorded, returns, parameters, argumentResult, flows, cursorBox, overflow) {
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
  const summary = returns.get(`${recorded.toPath}\0${recorded.toFunction}`);
  if (!summary) {
    flows.push(blank(path, recorded, 'NOT_CLASSIFIED'));
    return;
  }
  const flow = blank(path, recorded, summary.status);
  flow.parameter = summary.parameter;
  flow.literal = summary.literal;
  if (summary.status === 'PARAMETER_RETURN') {
    const matched = argumentFlows.filter(item => item.status === 'BOUND' && item.parameter === summary.parameter);
    if (matched.length === 1) {
      flow.argument = matched[0].argument;
      flow.argumentIndex = matched[0].argumentIndex;
      flow.valueStatus = matched[0].valueStatus;
    }
  }
  flows.push(flow);
}

function blank(path, recorded, status) {
  return {
    fromPath: path,
    fromFunction: recorded.fromFunction,
    toPath: recorded.toPath,
    toFunction: recorded.toFunction,
    status,
    parameter: null,
    literal: null,
    argument: null,
    argumentIndex: null,
    valueStatus: null,
  };
}

function carried(flow) {
  return flow.status === 'LITERAL_RETURN' || (flow.status === 'PARAMETER_RETURN' && flow.argument !== null);
}

function collectReturns(files) {
  const found = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const names = new Map();
    const dupes = new Set();
    for (const statement of sourceFile.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) add(names, dupes, statement.name.text, statement, sourceFile);
      if (!ts.isVariableStatement(statement)) continue;
      for (const declaration of statement.declarationList.declarations) {
        if (!ts.isIdentifier(declaration.name) || !declaration.initializer) continue;
        if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) {
          add(names, dupes, declaration.name.text, declaration.initializer, sourceFile);
        }
      }
    }
    for (const [name, summary] of names) found.set(`${file.path}\0${name}`, summary);
  }
  return found;
}

function add(names, dupes, name, node, sourceFile) {
  if (names.has(name) || dupes.has(name)) {
    dupes.add(name);
    names.delete(name);
    return;
  }
  names.set(name, summarizeBody(node, sourceFile));
}

function summarizeBody(node, sourceFile) {
  const parameters = new Set((node.parameters ?? []).flatMap(parameter => ts.isIdentifier(parameter.name) ? [parameter.name.text] : []));
  const found = [];
  if (ts.isArrowFunction(node) && node.body && !ts.isBlock(node.body)) found.push(classify(node.body, sourceFile, parameters));
  else if (node.body) {
    collectReturnExpressions(node.body, sourceFile, parameters, found);
    if (found.length && !endsNormalFlow(node.body)) {
      found.push({kind: 'void', parameter: null, literal: null});
    }
  }
  return reduceReturns(found);
}

// A direct return, throw, or both sides of an if can rule out normal
// fallthrough. Loops, switches and exception handling stay conservative.
function endsNormalFlow(statement) {
  if (ts.isReturnStatement(statement) || ts.isThrowStatement(statement)) return true;
  if (ts.isBlock(statement)) return statement.statements.some(endsNormalFlow);
  return ts.isIfStatement(statement) && statement.elseStatement !== undefined &&
    endsNormalFlow(statement.thenStatement) && endsNormalFlow(statement.elseStatement);
}

function collectReturnExpressions(body, sourceFile, parameters, found) {
  const visit = node => {
    if (functionLike(node)) return;
    if (ts.isReturnStatement(node)) {
      found.push(classify(node.expression, sourceFile, parameters));
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(body);
}

function classify(expression, sourceFile, parameters) {
  if (!expression) return {kind: 'void', parameter: null, literal: null};
  if (ts.isIdentifier(expression)) {
    if (parameters.has(expression.text)) return {kind: 'parameter', parameter: expression.text, literal: null};
    return {kind: 'local', parameter: null, literal: null};
  }
  if (ts.isNumericLiteral(expression) || ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression) ||
    expression.kind === ts.SyntaxKind.TrueKeyword || expression.kind === ts.SyntaxKind.FalseKeyword ||
    expression.kind === ts.SyntaxKind.NullKeyword) {
    return {kind: 'literal', parameter: null, literal: expression.getText(sourceFile)};
  }
  return {kind: 'expression', parameter: null, literal: null};
}

function reduceReturns(found) {
  if (found.length === 0) return {status: 'NO_RETURN', parameter: null, literal: null};
  const first = found[0];
  const same = found.every(item => item.kind === first.kind && item.parameter === first.parameter && item.literal === first.literal);
  if (!same) return {status: 'AMBIGUOUS', parameter: null, literal: null};
  if (first.kind === 'parameter') return {status: 'PARAMETER_RETURN', parameter: first.parameter, literal: null};
  if (first.kind === 'literal') return {status: 'LITERAL_RETURN', parameter: null, literal: first.literal};
  if (first.kind === 'void') return {status: 'NO_VALUE', parameter: null, literal: null};
  if (first.kind === 'local') return {status: 'LOCAL_NOT_MODELED', parameter: null, literal: null};
  return {status: 'EXPRESSION_NOT_MODELED', parameter: null, literal: null};
}

function collectParameters(files) {
  const found = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    for (const statement of sourceFile.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name && statement.body) {
        found.set(`${file.path}\0${statement.name.text}`, names(statement));
      }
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

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node);
}
