import ts from 'typescript';
import {resolveSubmittedTypeScriptDependencies} from './typescript-submitted-dependencies.js';

const extensions = new Set(['.ts', '.mts', '.cts']);
const resolvedImport = new Set(['EXPORTED', 'RE_EXPORTED']);
const maxReads = 256;

/**
 * Property reads of a top-level const object literal in a submitted TypeScript set.
 * One level only. Computed properties, spreads and function-local objects are not modeled.
 * A later assignment makes the object unstable. Nothing is executed.
 * This does not change pinned symbol results, which still report objectFields NOT_MODELED.
 * This is not catalog semantic analysis.
 */
export function summarizeSubmittedObjectFields(files, bindings) {
  const dependencies = resolveSubmittedTypeScriptDependencies(files, bindings);
  const objects = new Map();
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    collectObjects(sourceFile, file.path, objects);
    markUnstable(sourceFile, file.path, objects);
  }
  const imports = importMaps(dependencies);
  const reads = [];
  let overflow = false;
  for (const file of files) {
    const extension = file.path.slice(file.path.lastIndexOf('.'));
    if (!extensions.has(extension)) continue;
    const sourceFile = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const visit = node => {
      if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && ts.isIdentifier(node.name) && !isWrite(node)) {
        if (reads.length >= maxReads) overflow = true;
        else {
          const read = fieldRead(file.path, sourceFile, node, objects, imports);
          if (read) reads.push(read);
        }
      }
      if (!overflow) ts.forEachChild(node, visit);
    };
    visit(sourceFile);
    if (overflow) break;
  }
  const listed = [...objects.values()].map(object => ({
    path: object.path, name: object.name, status: object.unstable ? 'UNSTABLE' : object.complete ? 'STABLE' : 'INCOMPLETE',
    properties: object.properties.map(property => ({...property})),
  }));
  const unresolved = listed.some(object => object.status !== 'STABLE') || reads.some(read => read.status !== 'FIELD' || read.valueKind === 'EXPRESSION');
  return {
    schemaVersion: 1,
    status: overflow ? 'FAILED' : unresolved ? 'UNRESOLVED_REMAINS' : dependencies.status === 'FAILED' ? 'FAILED' : 'RESOLVED',
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    objects: listed,
    reads,
    coverage: {
      scope: 'SUBMITTED_SET',
      objectFields: 'TOP_LEVEL_CONST_OBJECT_LITERAL',
      depth: 1,
      locals: 'NOT_MODELED',
      computedProperties: 'NOT_MODELED',
      spreads: 'NOT_MODELED',
      reachability: 'NOT_DECIDED',
      hostFilesystem: 'NOT_READ',
      pinnedSymbols: 'NOT_MUTATED',
      executed: false,
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      jsx: 'UNSUPPORTED',
    },
  };
}

function collectObjects(sourceFile, path, objects) {
  for (const statement of sourceFile.statements) {
    if (!ts.isVariableStatement(statement) || !(statement.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || !declaration.initializer || !ts.isObjectLiteralExpression(declaration.initializer)) continue;
      const key = `${path}\0${declaration.name.text}`;
      if (objects.has(key)) {
        objects.get(key).duplicate = true;
        continue;
      }
      const properties = [];
      let complete = true;
      for (const property of declaration.initializer.properties) {
        const named = propertyName(property);
        if (!named) {
          complete = false;
          continue;
        }
        if (ts.isMethodDeclaration(property)) {
          properties.push({name: named, valueKind: 'FUNCTION', valueName: null, literal: null});
          continue;
        }
        if (ts.isShorthandPropertyAssignment(property)) {
          properties.push({name: named, valueKind: 'IDENTIFIER', valueName: named, literal: null});
          continue;
        }
        if (!ts.isPropertyAssignment(property)) {
          complete = false;
          continue;
        }
        properties.push(classifyValue(property.initializer, sourceFile, named));
      }
      objects.set(key, {path, name: declaration.name.text, properties, complete, unstable: false, duplicate: false});
    }
  }
}

function classifyValue(initializer, sourceFile, name) {
  if (ts.isIdentifier(initializer)) return {name, valueKind: 'IDENTIFIER', valueName: initializer.text, literal: null};
  if (ts.isNumericLiteral(initializer) || ts.isStringLiteral(initializer) || ts.isNoSubstitutionTemplateLiteral(initializer) ||
    initializer.kind === ts.SyntaxKind.TrueKeyword || initializer.kind === ts.SyntaxKind.FalseKeyword || initializer.kind === ts.SyntaxKind.NullKeyword ||
    initializer.kind === ts.SyntaxKind.BigIntLiteral) {
    return {name, valueKind: 'LITERAL', valueName: null, literal: initializer.getText(sourceFile)};
  }
  if (ts.isArrowFunction(initializer) || ts.isFunctionExpression(initializer)) return {name, valueKind: 'FUNCTION', valueName: null, literal: null};
  return {name, valueKind: 'EXPRESSION', valueName: null, literal: null};
}

function propertyName(property) {
  if (!property.name || !ts.isIdentifier(property.name)) return null;
  return property.name.text;
}

function markUnstable(sourceFile, path, objects) {
  const visit = node => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      if (ts.isIdentifier(node.left)) note(path, node.left.text);
      if (ts.isPropertyAccessExpression(node.left) && ts.isIdentifier(node.left.expression)) note(path, node.left.expression.text);
    }
    ts.forEachChild(node, visit);
  };
  const note = (file, name) => {
    const object = objects.get(`${file}\0${name}`);
    if (object) object.unstable = true;
  };
  visit(sourceFile);
}

function fieldRead(path, sourceFile, node, objects, imports) {
  const target = resolveObject(path, node.expression.text, objects, imports);
  if (!target) return null;
  const start = node.getStart(sourceFile);
  const property = target.properties.find(item => item.name === node.name.text) ?? null;
  let status = 'ABSENT';
  if (target.duplicate || target.unstable) status = 'UNSTABLE';
  else if (!target.complete) status = 'INCOMPLETE';
  else if (property) status = 'FIELD';
  return {
    path,
    object: node.expression.text,
    property: node.name.text,
    status,
    valueKind: property?.valueKind ?? null,
    valueName: property?.valueName ?? null,
    literal: property?.literal ?? null,
    originPath: target.path,
    originName: target.name,
    startByte: Buffer.byteLength(sourceFile.text.slice(0, start)),
    endByte: Buffer.byteLength(sourceFile.text.slice(0, node.end)),
  };
}

function resolveObject(path, name, objects, imports) {
  const local = objects.get(`${path}\0${name}`);
  if (local) return local;
  const imported = imports.get(path)?.get(name);
  if (!imported || !resolvedImport.has(imported.status)) return null;
  return objects.get(`${imported.originPath}\0${imported.originName}`) ?? null;
}

function importMaps(dependencies) {
  const byFile = new Map();
  for (const file of dependencies.files) {
    const names = new Map();
    for (const item of file.imports ?? []) {
      for (const name of item.names ?? []) {
        if (name.exported === '*' || names.has(name.local)) continue;
        names.set(name.local, {status: name.status, originPath: name.originPath ?? null, originName: name.originName ?? null});
      }
    }
    byFile.set(file.path, names);
  }
  return byFile;
}

function isWrite(node) {
  const parent = node.parent;
  return !!parent && ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && parent.left === node;
}
