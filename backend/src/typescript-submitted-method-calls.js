import ts from 'typescript';
import {summarizeSubmittedCalls} from './typescript-submitted-calls.js';
import {summarizeSubmittedObjectFields} from './typescript-submitted-object-fields.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const maxCalls = 256;

/**
 * Calls of the form object.method() when object is a stable top-level const
 * object and method is a function-valued field. Parameter receivers and other
 * indirect calls are not followed. Nothing is executed.
 * The pinned direct-call summary still reports these as INDIRECT_NOT_MODELED.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedMethodCalls(files, bindings) {
  const pinned = summarizeSubmittedCalls(files, bindings);
  const fields = summarizeSubmittedObjectFields(files, bindings);
  const calls = [];
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = (node, enclosing) => {
      const next = functionLike(node) ? node : enclosing;
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) &&
        ts.isIdentifier(node.expression.expression) && ts.isIdentifier(node.expression.name)) {
        if (calls.length >= maxCalls) overflow = true;
        else calls.push(classify(file.path, sourceFile, node, next, fields));
      }
      if (!overflow) ts.forEachChild(node, child => visit(child, next));
    };
    visit(sourceFile, null);
    if (overflow) break;
  }
  const unresolved = calls.some(call => call.status !== 'RESOLVED');
  return {
    schemaVersion: 1,
    status: overflow || pinned.status === 'FAILED' || fields.status === 'FAILED' ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    calls,
    coverage: {
      scope: 'SUBMITTED_SET',
      methods: 'CONST_OBJECT_FUNCTION_FIELD',
      otherIndirect: 'NOT_MODELED',
      nestedMethods: 'NOT_MODELED',
      hostFilesystem: 'NOT_READ',
      pinnedCalls: 'NOT_MUTATED',
      pinnedObjectFields: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function classify(path, sourceFile, node, enclosing, fields) {
  const access = node.expression;
  const start = access.getStart(sourceFile);
  const startByte = Buffer.byteLength(sourceFile.text.slice(0, start));
  const receiver = access.expression.text;
  const method = access.name.text;
  const read = fields.reads.find(item => item.path === path && item.startByte === startByte && item.property === method);
  const base = {fromPath: path, fromFunction: callerName(enclosing), receiver, method, toPath: null, toFunction: null};
  if (read?.status === 'FIELD' && read.valueKind === 'FUNCTION') {
    return {...base, status: 'RESOLVED', toPath: read.originPath, toFunction: read.originName ? `${read.originName}.${method}` : method};
  }
  if (enclosing && (enclosing.parameters ?? []).some(parameter => ts.isIdentifier(parameter.name) && parameter.name.text === receiver)) {
    return {...base, status: 'PARAMETER_RECEIVER'};
  }
  if (read?.status === 'UNSTABLE' || read?.status === 'INCOMPLETE') return {...base, status: 'UNSTABLE_RECEIVER'};
  return {...base, status: 'NOT_RESOLVED'};
}

function callerName(enclosing) {
  if (!enclosing) return '<module>';
  if (enclosing.name && ts.isIdentifier(enclosing.name)) return enclosing.name.text;
  const parent = enclosing.parent;
  if (parent && ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) return parent.name.text;
  return '<anonymous>';
}

function functionLike(node) {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) || ts.isConstructorDeclaration(node);
}
