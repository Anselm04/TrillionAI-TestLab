import ts from 'typescript';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';
import {summarizeSubmittedSymbols} from './typescript-submitted-symbols.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxFlows = 256;

/**
 * Bind identifier arguments of a resolved direct call to the callee's parameters.
 * Non-identifier arguments and arity mismatches stay unresolved. Nothing is executed.
 * This does not change the pinned call or symbol results and it is not catalog semantic analysis.
 */
export function summarizeSubmittedArguments(files, bindings) {
  const calls = summarizeSubmittedCalls(files, bindings);
  const symbols = summarizeSubmittedSymbols(files, bindings);
  const parameters = collectParameters(files);
  const reads = new Map(symbols.reads.map(read => [`${read.path}\0${read.startByte}\0${read.name}`, read]));
  const flows = [];
  let index = 0;
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = (node, enclosing) => {
      const next = functionLike(node) ? node : enclosing;
      if (ts.isCallExpression(node)) {
        const recorded = calls.directCalls[index++];
        if (recorded?.status === 'RESOLVED') bind(file.path, sourceFile, node, recorded, parameters, reads, flows, () => { overflow = true; });
      }
      if (!overflow) ts.forEachChild(node, child => visit(child, next));
    };
    visit(sourceFile, null);
    if (overflow) break;
  }
  const aligned = index === calls.directCalls.length;
  const unresolved = !aligned || flows.some(flow => flow.status !== 'BOUND');
  return {
    schemaVersion: 1,
    status: overflow || !aligned ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : calls.status,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    flows,
    coverage: {
      scope: 'SUBMITTED_SET',
      arguments: 'IDENTIFIER_TO_PARAMETER',
      expressions: 'NOT_MODELED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function bind(path, sourceFile, node, recorded, parameters, reads, flows, overflow) {
  const names = parameters.get(`${recorded.toPath}\0${recorded.toFunction}`) ?? [];
  const count = Math.max(node.arguments.length, names.length);
  for (let argumentIndex = 0; argumentIndex < count; argumentIndex += 1) {
    if (flows.length >= maxFlows) {
      overflow();
      return;
    }
    const argument = node.arguments[argumentIndex];
    const parameter = names[argumentIndex] ?? null;
    if (!argument || !parameter) {
      flows.push({fromPath: path, toPath: recorded.toPath, toFunction: recorded.toFunction, argumentIndex, argument: argument && ts.isIdentifier(argument) ? argument.text : null, parameter, status: 'ARITY_MISMATCH', valueStatus: null});
      continue;
    }
    if (!ts.isIdentifier(argument)) {
      flows.push({fromPath: path, toPath: recorded.toPath, toFunction: recorded.toFunction, argumentIndex, argument: null, parameter, status: 'EXPRESSION_NOT_MODELED', valueStatus: null});
      continue;
    }
    const startByte = Buffer.byteLength(sourceFile.text.slice(0, argument.getStart(sourceFile)));
    const symbol = reads.get(`${path}\0${startByte}\0${argument.text}`);
    flows.push({
      fromPath: path, toPath: recorded.toPath, toFunction: recorded.toFunction, argumentIndex,
      argument: argument.text, parameter, status: 'BOUND', valueStatus: symbol?.status ?? 'UNRESOLVED',
    });
  }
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
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
