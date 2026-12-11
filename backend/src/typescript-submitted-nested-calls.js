import ts from 'typescript';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxCalls = 256;

/**
 * Direct calls whose target is a function declared inside another function.
 * Top-level calls stay with the pinned call summary. A parameter that shares
 * the nested name is not followed. Nothing is executed.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedNestedCalls(files, bindings) {
  const pinned = summarizeSubmittedCalls(files, bindings);
  const calls = [];
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = node => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        const found = resolveNested(node.expression);
        if (found) {
          if (calls.length >= maxCalls) overflow = true;
          else calls.push({
            fromPath: file.path,
            fromFunction: callerName(node),
            callee: node.expression.text,
            status: found.status,
            toPath: found.status === 'NESTED_RESOLVED' ? file.path : null,
            toFunction: found.status === 'NESTED_RESOLVED' ? found.name : null,
            depth: found.depth,
          });
        }
      }
      if (!overflow) ts.forEachChild(node, visit);
    };
    visit(sourceFile);
    if (overflow) break;
  }
  const unresolved = calls.some(call => call.status !== 'NESTED_RESOLVED');
  return {
    schemaVersion: 1,
    status: overflow || pinned.status === 'FAILED' ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    calls,
    coverage: {
      scope: 'SUBMITTED_SET',
      nestedCalls: 'DIRECT_NESTED_FUNCTION',
      topLevelCalls: 'LEFT_TO_PINNED',
      methods: 'NOT_MODELED',
      callbacks: 'NOT_FOLLOWED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function resolveNested(identifier) {
  const name = identifier.text;
  let current = identifier.parent;
  let depth = 0;
  while (current) {
    if (functionLike(current) && current.body && ts.isBlock(current.body)) {
      depth += 1;
      const nested = directNested(current.body, name);
      const shadowed = (current.parameters ?? []).some(parameter => ts.isIdentifier(parameter.name) && parameter.name.text === name);
      if (nested && shadowed) return {status: 'AMBIGUOUS', name, depth};
      if (shadowed) return null;
      if (nested) return {status: 'NESTED_RESOLVED', name, depth};
    }
    current = current.parent;
  }
  return null;
}

function directNested(body, name) {
  for (const statement of body.statements) {
    if (ts.isFunctionDeclaration(statement) && statement.name?.text === name && statement.body) return true;
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== name || !declaration.initializer) continue;
      if (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer)) return true;
    }
  }
  return false;
}

function callerName(node) {
  let current = node.parent;
  while (current) {
    if (functionLike(current)) {
      if (current.name && ts.isIdentifier(current.name)) return current.name.text;
      const parent = current.parent;
      if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
      return '<anonymous>';
    }
    current = current.parent;
  }
  return '<module>';
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
