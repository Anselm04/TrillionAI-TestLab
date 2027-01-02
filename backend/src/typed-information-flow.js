import {createHash} from 'node:crypto';
import ts from 'typescript';
import {buildClosedScriptProgram,collectClosedScriptNodes,admittedClosedScript} from './typescript-async-semantics.js';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,typeCheckSuppressionDiagnostics} from './typescript-syntax.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/,id=/^[A-Za-z_$][A-Za-z0-9_$]{0,63}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,proof:'NOT_A_PROOF'};
const block=reason=>({status:'BLOCKED',reason,flows:[],...flags});
const keys=(o,k)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).sort().join(',')===k;
const span=(n,f)=>({path:f.fileName,startByte:Buffer.byteLength(f.text.slice(0,n.getStart(f))),endByte:Buffer.byteLength(f.text.slice(0,n.end))});
function policyOf(p){
 if(!keys(p,'entryFunction,sensitiveParameters,sinks')||typeof p.entryFunction!=='string'||!id.test(p.entryFunction)||!Array.isArray(p.sensitiveParameters)||p.sensitiveParameters.length<1||p.sensitiveParameters.length>16||
 p.sensitiveParameters.some(n=>!Number.isInteger(n)||n<0||n>15)||new Set(p.sensitiveParameters).size!==p.sensitiveParameters.length||
 !Array.isArray(p.sinks)||!p.sinks.length||p.sinks.length>16)return null;
 const names=new Set();for(const s of p.sinks){if(!keys(s,'authorized,function')||typeof s.function!=='string'||!id.test(s.function)||s.function===p.entryFunction||names.has(s.function)||![true,false,'UNKNOWN'].includes(s.authorized))return null;names.add(s.function);}
 return {entryFunction:p.entryFunction,sensitiveParameters:[...p.sensitiveParameters].sort((a,b)=>a-b),sinks:[...p.sinks].sort((a,b)=>a.function<b.function?-1:1)};
}
const origin=(label,trail=[])=>({label,trail});
const join=(a,b)=>origin(a.label==='SENSITIVE'||b.label==='SENSITIVE'?'SENSITIVE':a.label==='UNRESOLVED'||b.label==='UNRESOLVED'?'UNRESOLVED':'PUBLIC',[...a.trail,...b.trail]);
const add=(value,range)=>origin(value.label,[...value.trail,range].slice(-32));
/** Actual native symbol attribution for a bounded straight-line program.
 * Policy labels trusted entry parameters and declared sink functions;
 * these labels are not inferred from variable names. No execution. */
export function observeTypedInformationFlow(input={}){
 if(!input||Object.keys(input).some(k=>!['path','source','sourceSha256','revisionSha256','policy'].includes(k))||
 typeof input.path!=='string'||! /^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/.test(input.path)||
 typeof input.source!=='string'||!input.source.isWellFormed()||Buffer.byteLength(input.source)>32768||input.sourceSha256!==hash(input.source)||
 typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256))return block('INVALID_SOURCE_REQUEST');
 const {path,source,sourceSha256,revisionSha256}=input,policy=policyOf(input.policy);
 if(!policy||/@ts-(?:ignore|nocheck|expect-error)/i.test(source)||/^\s*\/\/\/\s*<reference/m.test(source))return block('UNREGISTERED_POLICY_OR_SUPPRESSION');
 try{
  const first=ts.createSourceFile(path,source,ts.ScriptTarget.ES2022,true,path.endsWith('.js')?ts.ScriptKind.JS:ts.ScriptKind.TS);
  if(!admittedClosedScript(first))return block('OUTSIDE_CLOSED_SOURCE');
  const {program,library}=buildClosedScriptProgram(source,path),file=program.getSourceFile(path),checker=program.getTypeChecker();
  const scope={path,sourceSha256,revisionSha256,policySha256:hash(JSON.stringify(policy)),compilerVersion:PINNED_TYPESCRIPT_VERSION,compilerImplementationSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,standardLibraryManifestSha256:library.scope.manifestSha256};
  const diagnostics=[...ts.getPreEmitDiagnostics(program),...typeCheckSuppressionDiagnostics(program)];
  if(diagnostics.length)return {status:'COMPILER_REJECTED',scope,flows:[],diagnosticCodes:diagnostics.slice(0,64).map(d=>d.code),...flags};
  const all=collectClosedScriptNodes(file),functions=new Map(),byName=new Map();
  if(all.some(n=>ts.isFunctionDeclaration(n)&&n.parent!==file))return block('NESTED_FUNCTION_UNSUPPORTED');
  for(const fn of file.statements){
   if(!ts.isFunctionDeclaration(fn)||!fn.name||!fn.body||fn.typeParameters?.length||fn.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||fn.parameters.length>16||
    fn.parameters.some(p=>!ts.isIdentifier(p.name)||p.dotDotDotToken||p.initializer||p.questionToken))return block('UNSUPPORTED_FUNCTION_PROFILE');
   const sym=checker.getSymbolAtLocation(fn.name);if(!sym||functions.has(sym)||byName.has(fn.name.text))return block('AMBIGUOUS_FUNCTION');
   functions.set(sym,fn);byName.set(fn.name.text,{sym,fn});
  }
  const entry=byName.get(policy.entryFunction);if(!entry||policy.sensitiveParameters.some(i=>i>=entry.fn.parameters.length))return block('ENTRY_NOT_DECLARED');
  const sinks=new Map();for(const s of policy.sinks){const f=byName.get(s.function);if(!f||!f.fn.parameters.length)return block('SINK_NOT_DECLARED');sinks.set(f.sym,s);}
  const flows=[],unresolved=[];let steps=0;
  const unresolvedAt=(node,reason)=>{if(unresolved.length<64)unresolved.push({reason,range:span(node,file)});else throw Error('Unresolved budget');return origin('UNRESOLVED',[span(node,file)]);};
  function run(fn,args,active){
   if(active.length>=8||active.includes(fn))return unresolvedAt(fn,'RECURSION_OR_DEPTH_LIMIT');
   if(args.length!==fn.parameters.length)return unresolvedAt(fn,'ARGUMENT_COUNT_UNRESOLVED');
   const values=new Map();for(let i=0;i<fn.parameters.length;i++){const p=fn.parameters[i],s=checker.getSymbolAtLocation(p.name);if(!s)return unresolvedAt(p,'UNRESOLVED_PARAMETER');values.set(s,add(args[i],span(p.name,file)));}
   const expression=(n)=>{
    if(++steps>8192)throw Error('Flow step budget');
    if(ts.isParenthesizedExpression(n))return expression(n.expression);
    if(ts.isStringLiteral(n)||ts.isNumericLiteral(n)||n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword||n.kind===ts.SyntaxKind.NullKeyword)return origin('PUBLIC',[span(n,file)]);
    if(ts.isIdentifier(n)){const sym=checker.getSymbolAtLocation(n),v=values.get(sym);return v?add(v,span(n,file)):unresolvedAt(n,'UNBOUND_OR_EXTERNAL_VALUE');}
    if(ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.PlusToken)return add(join(expression(n.left),expression(n.right)),span(n,file));
    if(ts.isTemplateExpression(n)){let v=origin('PUBLIC');for(const t of n.templateSpans)v=join(v,expression(t.expression));return add(v,span(n,file));}
    if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)){
     const sym=checker.getSymbolAtLocation(n.expression),target=functions.get(sym),signature=checker.getResolvedSignature(n)?.declaration;
     if(!target||signature!==target)return unresolvedAt(n,'CALL_TARGET_UNRESOLVED');
     const parameters=n.arguments.map(expression),sink=sinks.get(sym);
     if(sink){
      if(flows.length+parameters.length>128)throw Error('Flow budget');
      for(const [index,v] of parameters.entries()){
       const classification=v.label==='UNRESOLVED'?'UNRESOLVED':v.label==='PUBLIC'?'PUBLIC':sink.authorized===true?'AUTHORIZED':sink.authorized===false?'LEAK':'UNRESOLVED';
       flows.push({sink:sink.function,argumentIndex:index,origin:v.label,classification,authorization:sink.authorized,callRange:span(n,file),argumentRange:span(n.arguments[index],file),sinkDeclarationRange:span(target.name,file),trail:v.trail});
      }
      // No sink result provenance is assumed; a returned sink value is unresolved.
      return origin('UNRESOLVED',[span(n,file)]);
     }
     return add(run(target,parameters,[...active,fn]),span(n,file));
    }
    return unresolvedAt(n,'EXPRESSION_OUTSIDE_CLOSED_FLOW');
   };
   for(const statement of fn.body.statements){
    if(ts.isVariableStatement(statement)&&statement.declarationList.flags&ts.NodeFlags.Const){
     for(const d of statement.declarationList.declarations){
      if(!ts.isIdentifier(d.name)||!d.initializer)return unresolvedAt(d,'UNSUPPORTED_BINDING');
      const symbol=checker.getSymbolAtLocation(d.name);if(!symbol||values.has(symbol))return unresolvedAt(d,'AMBIGUOUS_BINDING');
      values.set(symbol,add(expression(d.initializer),span(d.name,file)));
     }
    }else if(ts.isExpressionStatement(statement)&&ts.isCallExpression(statement.expression)){expression(statement.expression);}
    else if(ts.isReturnStatement(statement)){return statement.expression?expression(statement.expression):origin('PUBLIC');}
    else return unresolvedAt(statement,'CONTROL_FLOW_OR_MUTATION_UNASSESSED');
   }
   return origin('PUBLIC');
  }
  const args=entry.fn.parameters.map((p,i)=>origin(policy.sensitiveParameters.includes(i)?'SENSITIVE':'PUBLIC',[span(p.name,file)]));
  run(entry.fn,args,[]);
  const counts={LEAK:0,AUTHORIZED:0,PUBLIC:0,UNRESOLVED:0};for(const f of flows)counts[f.classification]++;
  return {status:counts.LEAK?'LEAK_OBSERVED':unresolved.length||counts.UNRESOLVED||!flows.length?'PARTIAL_FLOW':'SCOPED_FLOW_RECORDED',
   scope,flows,counts,unresolved,...flags,limitations:['Fixed closed straight-line native symbol-linked parameter and direct call flow only','Declared policy is not a verified external service or universal privacy proof']};
 }catch{return block('FLOW_ANALYSIS_UNCONFIRMED');}
}
