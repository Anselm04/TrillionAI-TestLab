import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';

const require = createRequire(import.meta.url);

const MAX_SCHEMA_BYTES = 32 * 1024;
const MAX_SCHEMA_TOKENS = 2048;
const MAX_DEPTH = 32;
const MAX_DIAGNOSTICS = 32;
const sqlName = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const sha256 = value => createHash('sha256').update(value).digest('hex');

function location(node) {
  return {startByte: node.start, endByte: node.end};
}

function diagnostic(code, message, node, target = 'QUERY') {
  return {code, message, target, ...location(node)};
}

function result(status, diagnostics = [], bindings = [], columns = []) {
  return {status, diagnostics, bindings, columns};
}

function sqlSchema(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 64) {
    throw new TypeError('SQL schema requires one to 64 declared tables');
  }
  const tables = new Map();
  const declarations = [];
  for (const {name, columns} of input) {
    if (typeof name !== 'string' || !sqlName.test(name) || tables.has(name.toLowerCase()) ||
        !Array.isArray(columns) || columns.length < 1 || columns.length > 128) {
      throw new TypeError('Invalid SQL table declaration');
    }
    const members = new Map();
    for (const column of columns) {
      if (typeof column !== 'string' || !sqlName.test(column) || members.has(column.toLowerCase())) {
        throw new TypeError('Invalid SQL column declaration');
      }
      members.set(column.toLowerCase(), column);
    }
    tables.set(name.toLowerCase(), {name, members});
    declarations.push({name, columns: [...members.values()]});
  }
  return {tables, digest: sha256(JSON.stringify(declarations))};
}

export function validateSqlQuery(parsed, input) {
  const {tables, digest: schemaSha256} = sqlSchema(input);
  if (!parsed) return {schemaSha256, ...result('QUERY_NOT_PARSED')};
  const table = tables.get(parsed.table.value.toLowerCase());
  if (!table) {
    return {schemaSha256, ...result('INVALID_QUERY', [
      diagnostic('UNKNOWN_TABLE', 'Table is absent from the declared schema', parsed.table),
    ])};
  }

  const bindings = [{kind: 'TABLE', table: table.name, ...location(parsed.table)}];
  const diagnostics = [];
  const columns = [];
  const resolveColumn = (name, role, token) => {
    const column = table.members.get(name.toLowerCase());
    if (column === undefined) {
      diagnostics.push(diagnostic('UNKNOWN_COLUMN', 'Column is absent from the declared table', token));
      return;
    }
    bindings.push({kind: 'COLUMN', role, table: table.name, column, ...location(token)});
    return column;
  };

  for (const projection of parsed.projections) {
    if (projection.kind === 'star') {
      for (const column of table.members.values()) {
        columns.push({name: column, sourceColumn: column});
        bindings.push({kind: 'COLUMN', role: 'STAR', table: table.name, column, ...location(projection)});
      }
      continue;
    }
    const token = {start: projection.start, end: projection.start + projection.name.length};
    const column = resolveColumn(projection.name, 'PROJECTION', token);
    if (column !== undefined) columns.push({name: projection.alias ?? column, sourceColumn: column});
  }

  const pending = parsed.where ? [parsed.where] : [];
  while (pending.length) {
    const node = pending.pop();
    if (node.kind === 'name') resolveColumn(node.name, 'PREDICATE', node);
    if (node.argument) pending.push(node.argument);
    if (node.left) pending.push(node.right, node.left);
  }

  return {
    schemaSha256,
    ...result(diagnostics.length ? 'INVALID_QUERY' : 'VALIDATED',
      diagnostics.slice(0, MAX_DIAGNOSTICS), bindings, diagnostics.length ? [] : columns),
    diagnosticsTruncated: diagnostics.length > MAX_DIAGNOSTICS,
  };
}

/** Bind a bounded joined SELECT against only caller-declared table metadata.
 * Join predicates see preceding tables plus the newly introduced relation;
 * projection and WHERE references see the complete validated relation scope.
 */
export function validateSqlJoinedQuery(parsed,input){
  const {tables,digest:schemaSha256}=sqlSchema(input);
  if(!parsed)return {schemaSha256,...result('QUERY_NOT_PARSED')};
  const relations=new Map(),bindings=[],diagnostics=[],columns=[];
  const report=(code,message,token)=>diagnostics.push(diagnostic(code,message,token));
  const normalize=value=>value.toLowerCase();
  const introduce=entry=>{
    const table=tables.get(normalize(entry.name.value));
    if(!table){report('UNKNOWN_TABLE','Table is absent from the declared schema',entry.name);return null;}
    const name=entry.alias?.value??entry.name.value,key=normalize(name);
    if(relations.has(key)){report('DUPLICATE_RELATION','Relation names must be distinct',entry.alias??entry.name);return null;}
    const relation={name,key,table};
    relations.set(key,relation);
    bindings.push({kind:'TABLE',table:table.name,relation:name,...location(entry.name)});
    if(entry.alias)bindings.push({kind:'RELATION_ALIAS',table:table.name,relation:name,...location(entry.alias)});
    return relation;
  };
  const resolve=(ref,role)=>{
    const {qualifier,column}=ref,key=normalize(column.value);
    let candidates;
    if(qualifier){
      const relation=relations.get(normalize(qualifier.value));
      if(!relation){report('UNKNOWN_RELATION','Qualifier is not visible in this relation scope',qualifier);return null;}
      candidates=relation.table.members.has(key)?[relation]:[];
    }else candidates=[...relations.values()].filter(relation=>relation.table.members.has(key));
    if(candidates.length!==1){
      report(candidates.length?'AMBIGUOUS_COLUMN':'UNKNOWN_COLUMN',candidates.length?'Column has multiple visible relation candidates':'Column is absent from the visible relations',column);return null;
    }
    const relation=candidates[0],sourceColumn=relation.table.members.get(key);
    if(qualifier)bindings.push({kind:'RELATION_REFERENCE',role,relation:relation.name,table:relation.table.name,...location(qualifier)});
    bindings.push({kind:'COLUMN',role,table:relation.table.name,relation:relation.name,column:sourceColumn,...location(column)});
    return {relation,sourceColumn};
  };
  introduce(parsed.base);
  for(const join of parsed.joins){
    const next=introduce(join.table);
    if(!next)continue;
    const left=resolve(join.left,'JOIN'),right=resolve(join.right,'JOIN');
    if(left&&right&&((left.relation===next)===(right.relation===next))){
      report('JOIN_RELATION_SCOPE','Join equality must connect the new relation to a preceding relation',join.left.column);
    }
  }
  for(const projection of parsed.projections){
    const bound=resolve(projection.ref,'PROJECTION');
    if(bound)columns.push({name:projection.alias?.value??bound.sourceColumn,sourceTable:bound.relation.table.name,sourceColumn:bound.sourceColumn,relation:bound.relation.name});
  }
  for(const predicate of parsed.predicates){
    if(predicate.left.ref)resolve(predicate.left.ref,'PREDICATE');
    if(predicate.right.ref)resolve(predicate.right.ref,'PREDICATE');
  }
  return {schemaSha256,...result(diagnostics.length?'INVALID_QUERY':'VALIDATED',diagnostics.slice(0,MAX_DIAGNOSTICS),bindings,diagnostics.length?[]:columns),
    diagnosticsTruncated:diagnostics.length>MAX_DIAGNOSTICS,joinKinds:parsed.joins.map(j=>j.kind),
    limitations:['Declared table and column names only','No runtime cardinality, nullability, query execution, planner or production database qualification']};
}

function sdlLimit(input, {Lexer, Source, TokenKind}, target='SCHEMA') {
  const lexer = new Lexer(new Source(input));
  let depth = 0;
  let count = 0;
  for (let token = lexer.advance(); token.kind !== TokenKind.EOF; token = lexer.advance()) {
    count += 1;
    if (count > MAX_SCHEMA_TOKENS) {
      return diagnostic(target+'_TOKEN_LIMIT', 'GraphQL tokens exceed the analysis budget', token, target);
    }
    if (['{', '(', '['].includes(token.kind)) depth += 1;
    if (['}', ')', ']'].includes(token.kind)) depth = Math.max(0, depth - 1);
    if (depth > MAX_DEPTH) {
      return diagnostic(target+'_DEPTH_LIMIT', 'GraphQL nesting exceeds the analysis budget', token, target);
    }
  }
  return null;
}

function graphDiagnostic(error, code, target) {
  const node = error.nodes?.[0];
  const offset = error.positions?.[0] ?? 0;
  const span = node?.name?.loc ?? node?.loc ?? {start: offset, end: offset};
  return diagnostic(code, error.message.slice(0, 512), span, target);
}

// Bound fragment expansion before running GraphQL.js validation. A compact
// repeated-spread DAG can otherwise describe an enormous expanded selection.
function inspectGraphqlDocument(document, {Kind, visit}) {
  const operations=document.definitions.filter(node=>node.kind===Kind.OPERATION_DEFINITION);
  const fragments=document.definitions.filter(node=>node.kind===Kind.FRAGMENT_DEFINITION);
  const issue=(code,message,node)=>diagnostic(code,message,node?.loc??{start:0,end:0});
  if(operations.length!==1||operations[0].operation!=='query'||operations.length+fragments.length!==document.definitions.length)
    return {status:'QUERY_UNSUPPORTED',finding:issue('READ_ONLY_DOCUMENT_REQUIRED','One query operation and local fragments are required',operations[0]??document)};
  if(fragments.length>16||(operations[0].variableDefinitions?.length??0)>32)
    return {status:'QUERY_LIMIT',finding:issue('DOCUMENT_INVENTORY_LIMIT','Fragment or variable budget exceeded',document)};
  let unsupported=null,spreads=0;
  visit(document,{
    Directive(node){if(!['skip','include'].includes(node.name.value))unsupported??=issue('DIRECTIVE_UNSUPPORTED','Only built-in conditional directives are analyzed',node.name);},
    Field(node){if(['__schema','__type'].includes(node.name.value))unsupported??=issue('INTROSPECTION_UNSUPPORTED','Schema introspection is not analyzed',node.name);},
    FragmentSpread(){spreads++;},
  });
  if(unsupported)return {status:'QUERY_UNSUPPORTED',finding:unsupported};
  if(spreads>64)return {status:'QUERY_LIMIT',finding:issue('FRAGMENT_SPREAD_LIMIT','Fragment spread budget exceeded',document)};
  const byName=new Map(fragments.map(node=>[node.name.value,node]));
  const memo=new Map(),active=new Set();
  const cost=selection=>{
    let count=0;
    for(const node of selection.selections){
      count++;
      if(node.kind===Kind.FRAGMENT_SPREAD){
        const name=node.name.value,fragment=byName.get(name);
        if(fragment)count+=fragmentCost(name,fragment);
      }else if(node.selectionSet)count+=cost(node.selectionSet);
      if(count>4096)throw issue('FRAGMENT_EXPANSION_LIMIT','Expanded selection budget exceeded',node);
    }
    return count;
  };
  const fragmentCost=(name,fragment)=>{
    if(active.has(name))throw issue('FRAGMENT_CYCLE','Cyclic fragment reference',fragment.name);
    if(memo.has(name))return memo.get(name);
    active.add(name);
    const count=cost(fragment.selectionSet);
    active.delete(name);memo.set(name,count);
    return count;
  };
  try{
    cost(operations[0].selectionSet);
    for(const [name,fragment] of byName)fragmentCost(name,fragment);
  }catch(finding){return {status:finding.code==='FRAGMENT_CYCLE'?'INVALID_QUERY':'QUERY_LIMIT',finding};}
  return {status:'PARSED',operation:operations[0],fragments:byName};
}

export function validateGraphqlQuery(source, parsed, input, {documentProfile=false}={}) {
  if (typeof input !== 'string' || input.length > MAX_SCHEMA_BYTES || /[^\x09\x0a\x0d\x20-\x7e]/.test(input)) {
    throw new TypeError('GraphQL schema must be bounded ASCII SDL');
  }
  // Existing parse-only consumers also run in guests that do not need GraphQL.js.
  const graphql = require('graphql');
  const {buildASTSchema, Kind, parse, specifiedRules, TypeInfo, validate, validateSchema, visit, visitWithTypeInfo} = graphql;
  const base = {engine: `graphql.js@${graphql.version}`, schemaSha256: sha256(input)};
  let schema;
  try {
    const limit = sdlLimit(input, graphql);
    if (limit) return {...base, ...result('SCHEMA_LIMIT', [limit])};
    const sdl = parse(input, {maxTokens: MAX_SCHEMA_TOKENS});
    const executable = sdl.definitions.find(node => [Kind.OPERATION_DEFINITION, Kind.FRAGMENT_DEFINITION].includes(node.kind));
    if (executable) {
      return {...base, ...result('INVALID_SCHEMA', [
        diagnostic('EXECUTABLE_SCHEMA_DEFINITION', 'Schema input must contain only SDL definitions', executable.loc, 'SCHEMA'),
      ])};
    }
    schema = buildASTSchema(sdl);
    const errors = validateSchema(schema);
    if (errors.length) return {
      ...base,
      ...result('INVALID_SCHEMA', errors.slice(0, MAX_DIAGNOSTICS).map(error =>
        graphDiagnostic(error, 'SCHEMA_VALIDATION', 'SCHEMA'))),
      diagnosticsTruncated: errors.length > MAX_DIAGNOSTICS,
    };
  } catch (error) {
    return {...base, ...result('INVALID_SCHEMA', [graphDiagnostic(error, 'SCHEMA_SDL', 'SCHEMA')])};
  }
  if (!parsed && !documentProfile) return {...base, ...result('QUERY_NOT_PARSED')};

  let operation,inventory;
  if(documentProfile && /^\s*#\s*import\b/im.test(source))return {...base,...result('QUERY_UNSUPPORTED',[
    diagnostic('IMPORT_UNSUPPORTED','External fragment imports are not followed',{start:0,end:0})])};
  try {
    if(documentProfile){
      const limit=sdlLimit(source,graphql,'QUERY');
      if(limit)return {...base,...result('QUERY_LIMIT',[limit])};
    }
    operation = parse(source, {maxTokens: MAX_SCHEMA_TOKENS});
    if(documentProfile){
      inventory=inspectGraphqlDocument(operation,graphql);
      if(inventory.status!=='PARSED')return {...base,...result(inventory.status,[inventory.finding])};
    }
  } catch (error) {
    return {...base, ...result('INVALID_QUERY', [graphDiagnostic(error, 'QUERY_GRAMMAR', 'QUERY')])};
  }
  const errors = validate(schema, operation, specifiedRules, {maxErrors: MAX_DIAGNOSTICS});
  if (errors.length) return {
    ...base,
    ...result('INVALID_QUERY',
      errors.slice(0, MAX_DIAGNOSTICS).map(error => graphDiagnostic(error, 'QUERY_VALIDATION', 'QUERY'))),
    diagnosticsTruncated: errors.length > MAX_DIAGNOSTICS,
  };

  const bindings = [];
  const typeInfo = new TypeInfo(schema);
  const variableTypes=new Map((inventory?.operation.variableDefinitions??[]).map(node=>[node.variable.name.value,String(graphql.typeFromAST(schema,node.type))]));
  visit(operation, visitWithTypeInfo(typeInfo, {
    Field(node) {
      bindings.push({kind: 'FIELD', name: node.name.value, parentType: typeInfo.getParentType().name,
        returnType: String(typeInfo.getType()), ...location(node.name.loc)});
    },
    Argument(node) {
      const directive=typeInfo.getDirective();
      bindings.push({kind: 'ARGUMENT', name: node.name.value, ...(directive?{directive:directive.name}:{field:typeInfo.getFieldDef().name}),
        inputType: String(typeInfo.getInputType()), ...location(node.name.loc)});
    },
    ...(documentProfile?{
      VariableDefinition(node){bindings.push({kind:'VARIABLE_DECLARATION',name:node.variable.name.value,declaredType:variableTypes.get(node.variable.name.value),...location(node.variable.name.loc)});},
      Variable(node,key,parent){
        if(parent?.kind===Kind.VARIABLE_DEFINITION)return;
        bindings.push({kind:'VARIABLE_REFERENCE',name:node.name.value,declaredType:variableTypes.get(node.name.value),inputType:String(typeInfo.getInputType()),...location(node.name.loc)});
      },
      FragmentDefinition(node){bindings.push({kind:'FRAGMENT_DECLARATION',name:node.name.value,typeCondition:node.typeCondition.name.value,...location(node.name.loc)});},
      FragmentSpread(node){bindings.push({kind:'FRAGMENT_REFERENCE',name:node.name.value,typeCondition:inventory.fragments.get(node.name.value).typeCondition.name.value,...location(node.name.loc)});},
      InlineFragment(node){if(node.typeCondition)bindings.push({kind:'INLINE_FRAGMENT_TYPE',typeCondition:node.typeCondition.name.value,...location(node.typeCondition.name.loc)});},
    }:{}),
  }));
  return {...base, ...result('VALIDATED', [], bindings),...(documentProfile?{operation:inventory.operation.name?.value??null,limitations:['Static query and SDL validation only','No runtime variable values, resolver execution, authorization or remote schema access']}: {})};
}
