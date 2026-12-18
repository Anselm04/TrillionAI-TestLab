import {createHash} from 'node:crypto';
import ts from 'typescript';
import {resolveIntraFileBindings} from './typescript-bindings.js';
import {PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256, PINNED_TYPESCRIPT_VERSION} from './typescript-syntax.js';
import {followedSyntacticEdges, summarizeSyntacticReachability} from './typescript-syntactic-reachability.js';

const hash = value => createHash('sha256').update(value).digest('hex');

/**
 * May-reaching definitions along syntactic successors in one TypeScript file.
 * createSourceFile does not execute source. Aliases, fields, calls, captures,
 * compound assignments and order inside one statement are not modeled.
 * This is not semantic analysis.
 */
export function summarizeSyntacticDataFlow(source, path, options) {
  const reachability = summarizeSyntacticReachability(source, path, options);
  if (reachability.status !== 'STRUCTURED' && reachability.status !== 'UNRESOLVED_REMAINS') {
    return annotate(reachability, [], [], 'NOT_APPLICABLE');
  }
  const sourceFile = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true,
    reachability.language === 'javascript' ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  const lexical = options?.includeJavaScript
    ? resolveIntraFileBindings(source, path, {includeJavaScript: true})
    : null;
  if (lexical && !['RESOLVED_LOCAL', 'UNRESOLVED_REMAINS'].includes(lexical.status)) {
    return reject(reachability, 'Lexical bindings could not be established');
  }
  const bindingKeys = new Map(lexical?.references
    .filter(reference => reference.status === 'LOCAL')
    .map(reference => [reference.startByte, reference.declarationStartByte]));
  const functions = collectFunctions(sourceFile);
  if (reachability.regions[0]?.kind !== 'module' || reachability.regions.length !== functions.length + 1) {
    return reject(reachability, 'Data-flow regions did not match the parsed functions');
  }
  const definitions = [];
  const keys = new Map();
  const notModeled = new Set();
  const gens = new Map();
  let overflow = false;
  function addDefinition(name, kind, nameNode, owner) {
    if (definitions.length >= 400) {
      overflow = true;
      return;
    }
    const startByte = byte(sourceFile, nameNode.getStart(sourceFile));
    const endByte = byte(sourceFile, nameNode.end);
    const key = !lexical ? name : kind === 'assignment' ? bindingKeys.get(startByte) : startByte;
    if (key === undefined) {
      notModeled.add(name);
      return;
    }
    const id = definitions.length + 1;
    const regionIndex = owner ?? regionIndexFor(startByte, endByte, functions, sourceFile);
    const node = kind === 'parameter' ? null : smallestNode(startByte, endByte, reachability.nodes);
    if (kind !== 'parameter' && !node) {
      overflow = true;
      return;
    }
    definitions.push({
      id, name, kind, startByte, endByte, nodeId: node?.id ?? null, regionIndex,
      region: reachability.regions[regionIndex]?.name ?? null,
    });
    keys.set(id, key);
    if (kind === 'parameter') return;
    const byName = gens.get(node.id) ?? new Map();
    const ids = byName.get(key) ?? new Set();
    ids.add(id);
    byName.set(key, ids);
    gens.set(node.id, byName);
  }
  function visit(node) {
    if (overflow) return;
    if ((ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) || ts.isClassDeclaration(node) || ts.isMethodDeclaration(node)) &&
        node.name && ts.isIdentifier(node.name)) notModeled.add(node.name.text);
    if (ts.isImportClause(node)) {
      if (node.name) notModeled.add(node.name.text);
      if (node.namedBindings && ts.isNamedImports(node.namedBindings)) {
        for (const specifier of node.namedBindings.elements) notModeled.add(specifier.name.text);
      } else if (node.namedBindings && ts.isNamespaceImport(node.namedBindings)) notModeled.add(node.namedBindings.name.text);
    }
    if (ts.isParameter(node) && ts.isIdentifier(node.name)) {
      const regionIndex = functions.findIndex(fn => fn === node.parent || fn.parameters?.includes(node));
      addDefinition(node.name.text, 'parameter', node.name, regionIndex >= 0 ? regionIndex + 1 : regionIndexFor(byte(sourceFile, node.getStart(sourceFile)), byte(sourceFile, node.end), functions, sourceFile));
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      addDefinition(node.name.text, 'declaration', node.name);
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(node.left)) {
      addDefinition(node.left.text, 'assignment', node.left);
    }
    ts.forEachChild(node, visit);
  }
  visit(sourceFile);
  if (overflow) return reject(reachability, 'Data-flow budget exceeded');

  const edges = followedSyntacticEdges(reachability.nodes, reachability.edges);
  const outgoing = new Map();
  const incoming = new Map();
  for (const edge of edges) {
    const outs = outgoing.get(edge.from);
    if (outs) outs.push(edge);
    else outgoing.set(edge.from, [edge]);
    const ins = incoming.get(edge.to);
    if (ins) ins.push(edge);
    else incoming.set(edge.to, [edge]);
  }
  const reachingIn = new Map();
  for (const [index, region] of reachability.regions.entries()) {
    const parameters = new Map();
    for (const definition of definitions) {
      if (definition.kind !== 'parameter' || definition.regionIndex !== index) continue;
      const key = keys.get(definition.id);
      const ids = parameters.get(key) ?? new Set();
      ids.add(definition.id);
      parameters.set(key, ids);
    }
    const outs = new Map();
    const work = [region.entry];
    const queued = new Set([region.entry]);
    let steps = 0;
    while (work.length) {
      if (++steps > 10000) return reject(reachability, 'Data-flow budget exceeded');
      const id = work.shift();
      queued.delete(id);
      const maps = [];
      if (id === region.entry) maps.push(parameters);
      for (const edge of incoming.get(id) ?? []) if (outs.has(edge.from)) maps.push(outs.get(edge.from));
      const incomingDefs = union(maps);
      const transferred = transfer(incomingDefs, gens.get(id));
      reachingIn.set(id, incomingDefs);
      if (same(outs.get(id), transferred)) continue;
      outs.set(id, transferred);
      for (const edge of outgoing.get(id) ?? []) {
        if (!queued.has(edge.to)) {
          queued.add(edge.to);
          work.push(edge.to);
        }
      }
    }
  }

  const reads = [];
  function read(node) {
    if (overflow || !ts.isIdentifier(node) || !isValueRead(node)) return;
    if (reads.length >= 2000) {
      overflow = true;
      return;
    }
    const startByte = byte(sourceFile, node.getStart(sourceFile));
    const endByte = byte(sourceFile, node.end);
    const owner = smallestNode(startByte, endByte, reachability.nodes);
    const regionIndex = regionIndexFor(startByte, endByte, functions, sourceFile);
    const region = reachability.regions[regionIndex];
    const reachable = owner ? region?.reachableNodeIds.includes(owner.id) : false;
    const key = lexical ? bindingKeys.get(startByte) : node.text;
    const local = definitions.some(definition => keys.get(definition.id) === key && definition.regionIndex === regionIndex);
    let status = 'UNRESOLVED';
    let definitionIds = [];
    if (!reachable) status = 'NOT_REACHABLE';
    else if (local) {
      status = 'REACHING';
      definitionIds = [...(reachingIn.get(owner.id)?.get(key) ?? [])].sort((left, right) => left - right);
    } else if (notModeled.has(node.text) || definitions.some(definition => definition.name === node.text)) status = 'NOT_MODELED';
    reads.push({name: node.text, startByte, endByte, nodeId: owner?.id ?? null, status, definitionIds});
  }
  function walkReads(node) {
    read(node);
    ts.forEachChild(node, walkReads);
  }
  walkReads(sourceFile);
  if (overflow) return reject(reachability, 'Data-flow budget exceeded');
  const result = annotate(reachability, definitions, reads, 'SYNTACTIC_REACHING_DEFINITIONS');
  if (lexical) result.coverage.bindingIdentity = 'SINGLE_LEXICAL_DECLARATION';
  return result;
}

function reject(reachability, message) {
  return {...annotate(reachability, [], [], 'NOT_APPLICABLE', [{severity: 'error', message}]), status: 'FAILED'};
}

function annotate(reachability, definitions, reads, dataFlow, diagnostics = []) {
  return {
    ...reachability,
    executed: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    definitions,
    reads,
    diagnostics: diagnostics.length ? diagnostics : reachability.diagnostics,
    coverage: {
      ...reachability.coverage,
      dataFlow,
      aliases: 'NOT_MODELED',
      fields: 'NOT_MODELED',
      calls: 'NOT_MODELED',
      captures: 'NOT_MODELED',
      compoundAssignments: 'NOT_MODELED',
      intraStatementOrder: 'NOT_MODELED',
      semanticAnalysis: 'NOT_IMPLEMENTED',
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    },
    compiler: reachability.compiler ?? {
      name: 'typescript',
      version: PINNED_TYPESCRIPT_VERSION,
      implementationSha256: PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
    },
    sourceSha256: reachability.sourceSha256 ?? hash(''),
  };
}

function union(maps) {
  const out = new Map();
  for (const map of maps) {
    for (const [name, ids] of map) {
      const dest = out.get(name) ?? new Set();
      for (const id of ids) dest.add(id);
      out.set(name, dest);
    }
  }
  return out;
}

function transfer(incoming, generated) {
  const out = new Map();
  for (const [name, ids] of incoming) {
    if (generated?.has(name)) continue;
    out.set(name, new Set(ids));
  }
  if (generated) for (const [name, ids] of generated) out.set(name, new Set(ids));
  return out;
}

function same(left, right) {
  if (!left || left.size !== right.size) return false;
  for (const [name, ids] of left) {
    const other = right.get(name);
    if (!other || other.size !== ids.size) return false;
    for (const id of ids) if (!other.has(id)) return false;
  }
  return true;
}

function regionIndexFor(startByte, endByte, functions, sourceFile) {
  let best = 0;
  let span = Infinity;
  functions.forEach((fn, index) => {
    const start = byte(sourceFile, fn.getStart(sourceFile));
    const end = byte(sourceFile, fn.end);
    if (start <= startByte && endByte <= end && end - start < span) {
      best = index + 1;
      span = end - start;
    }
  });
  return best;
}

function smallestNode(startByte, endByte, nodes) {
  let best = null;
  let span = Infinity;
  for (const node of nodes) {
    if (node.startByte <= startByte && endByte <= node.endByte && node.endByte - node.startByte < span) {
      best = node;
      span = node.endByte - node.startByte;
    }
  }
  return best;
}

function byte(sourceFile, index) {
  return Buffer.byteLength(sourceFile.text.slice(0, index));
}

function collectFunctions(sourceFile) {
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

function isValueRead(node) {
  const parent = node.parent;
  if (!parent) return false;
  if (inTypePosition(node)) return false;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) return false;
  if (ts.isQualifiedName(parent) && parent.right === node) return false;
  if (ts.isLabeledStatement(parent) && parent.label === node) return false;
  if (ts.isImportSpecifier(parent) || ts.isNamespaceImport(parent)) return false;
  if (ts.isBinaryExpression(parent) && parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && parent.left === node) return false;
  if (parent.name === node && (ts.isVariableDeclaration(parent) || ts.isFunctionDeclaration(parent) ||
      ts.isClassDeclaration(parent) || ts.isParameter(parent) || ts.isBindingElement(parent) ||
      ts.isFunctionExpression(parent) || ts.isClassExpression(parent) || ts.isMethodDeclaration(parent) ||
      ts.isPropertyDeclaration(parent) || ts.isImportClause(parent))) return false;
  return true;
}

function inTypePosition(node) {
  let current = node.parent;
  while (current) {
    if (ts.isTypeNode(current)) return true;
    current = current.parent;
  }
  return false;
}
