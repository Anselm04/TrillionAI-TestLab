import ts from 'typescript';
import {hasTypeScriptSyntax} from './javascript-grammar.js';

// A recognized module name is evidence of a reference only. Do not load
// packages, infer installed versions or treat syntactic calls as executed.
const types = new Map([
  ['node:test', new Set(['test','it','describe','suite'])],
  ['vitest', new Set(['test','it','describe','suite'])],
  ['@jest/globals', new Set(['test','it','describe'])],
  ['mocha', new Set(['test','it','describe','suite'])],
  ['@playwright/test', new Set(['test'])],
]);
const scope = {scope:'STATIC_IMPORTED_TEST_CALLS', executed:false, packageIdentity:'NOT_VERIFIED',
  coordinates:'UTF8_BYTES_HALF_OPEN', runtimeCoverage:'NOT_MEASURED'};
const cap = 256;

function registration(expression, checker, imports) {
  const member = ts.isPropertyAccessExpression(expression);
  const target = member ? expression.expression : expression;
  if (!ts.isIdentifier(target) || expression.questionDotToken) return null;
  const symbol = checker.getSymbolAtLocation(target);
  const binding = imports.get(symbol);
  if (!binding || symbol.declarations?.length !== 1 || symbol.declarations[0] !== binding.declaration) return null;
  if (member !== ts.isNamespaceImport(binding.declaration)) return null;
  const api = member ? expression.name.text : binding.name;
  return types.get(binding.module).has(api) ? {module:binding.module, api} : null;
}

// On a duplicate import TypeScript may resolve uses to just the first
// declaration, even when the second names an entirely different package.
function ambiguousImports(file) {
  const locals=new Set();
  const duplicate=local=>{
    if (locals.has(local.text)) return true;
    locals.add(local.text);
    return false;
  };
  for (const statement of file.statements) {
    if (ts.isImportEqualsDeclaration(statement) && duplicate(statement.name)) return true;
    if (!ts.isImportDeclaration(statement)) continue;
    const clause=statement.importClause;
    if (clause?.name && duplicate(clause.name)) return true;
    const named=clause?.namedBindings;
    if (!named) continue;
    if (ts.isNamespaceImport(named) ? duplicate(named.name) : named.elements.some(e=>duplicate(e.name))) return true;
  }
  return false;
}

// Convert selected TS offsets in a single forward pass per file. No repeated
// encoding of long prefixes for a densely populated test module.
function locate(source, calls) {
  const positions = new Set(calls.flatMap(c=>[c.start,c.end]));
  const offsets = new Map();
  let cursor=0, bytes=0;
  for (const offset of [...positions].sort((a,b)=>a-b)) {
    bytes += Buffer.byteLength(source.slice(cursor,offset));
    offsets.set(offset,bytes);
    cursor=offset;
  }
  return calls.map(({start,end,...call})=>({...call,startByte:offsets.get(start),endByte:offsets.get(end)}));
}

export function discoverSubmittedTests(program, bindings, paths) {
  const checker = program?.getTypeChecker();
  const files = [];
  let remaining=cap;
  for (const path of paths) {
    const file=program?.getSourceFile(path);
    if (!file || file.fileName!==path || file.isDeclarationFile || !file.text.isWellFormed() ||
        file.text.includes('\0') || program.getSyntacticDiagnostics(file).length || ambiguousImports(file) ||
        (/\.[cm]?js$/.test(path) && hasTypeScriptSyntax(file,{rejectJsx:true}))) {
      files.push({path,status:'UNASSESSED',calls:[]});
      continue;
    }
    const imports=new Map();
    for (const statement of file.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      const module=statement.moduleSpecifier.text, clause=statement.importClause;
      if (!types.has(module) || bindings.has(module) || !clause || clause.isTypeOnly) continue;
      const bind=(local,name,declaration)=>{
        const symbol=checker.getSymbolAtLocation(local);
        if (symbol) imports.set(symbol,{module,name,declaration});
      };
      if (clause.name && module==='node:test') bind(clause.name,'test',clause);
      const named=clause.namedBindings;
      if (named && ts.isNamespaceImport(named)) bind(named.name,'*',named);
      else for (const entry of named?.elements??[]) {
        if (!entry.isTypeOnly) bind(entry.name,(entry.propertyName??entry.name).text,entry);
      }
    }
    const calls=[];
    if (imports.size) {
      const pending=[file];
      while (pending.length) {
        const node=pending.pop();
        if (ts.isCallExpression(node) && !node.questionDotToken) {
          const info=registration(node.expression,checker,imports);
          if (info) {
            if (remaining===0) return {...scope,status:'TRUNCATED',files:[]};
            remaining--;
            const first=node.arguments[0];
            calls.push({...info,kind:['describe','suite'].includes(info.api)?'SUITE':'TEST',
              titleKind:first && ts.isStringLiteralLike(first)?'LITERAL':'DYNAMIC_OR_OMITTED',
              start:node.getStart(file),end:node.end});
          }
        }
        ts.forEachChild(node,child=>{pending.push(child);});
      }
    }
    calls.sort((a,b)=>a.start-b.start);
    files.push({path,status:'SCANNED',calls:locate(file.text,calls)});
  }
  return {...scope,status:files.some(f=>f.status==='UNASSESSED')?'INCOMPLETE':'SCANNED',files};
}
