import {createHash} from 'node:crypto';
import ts from 'typescript';
import {buildClosedScriptProgram,admittedClosedScript,collectClosedScriptNodes} from './typescript-async-semantics.js';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,typeCheckSuppressionDiagnostics} from './typescript-syntax.js';
import {standardLibraryPrefix} from './typescript-standard-library.js';
const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,securityProved:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,findings:[],diagnostics:[],...flags});
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/;
const keys=new Set(['source','path','revisionSha256','sourceSha256']);
const span=(node,file)=>{
 const start=node.getStart(file),end=node.end;
 if(start<0||end<=start||end>file.text.length)throw Error('Source range');
 return {path:file.fileName,startByte:Buffer.byteLength(file.text.slice(0,start)),endByte:Buffer.byteLength(file.text.slice(0,end))};
};
const originJoin=values=>values.includes('UNRESOLVED')?'UNRESOLVED':values.includes('PARAMETER_DERIVED')?'PARAMETER_DERIVED':'LITERAL';
function unparen(node){while(ts.isParenthesizedExpression(node))node=node.expression;return node;}
function nativeDynamicBinding(expression,checker){
 if(!ts.isIdentifier(expression)||!['eval','Function'].includes(expression.text))return null;
 const sym=checker.getSymbolAtLocation(expression);
 if(!sym?.declarations?.length||!sym.declarations.every(d=>d.getSourceFile().fileName.startsWith(standardLibraryPrefix)))return null;
 return expression.text==='eval'?'EVAL':'FUNCTION_CONSTRUCTOR';
}
// Closed straight-line data-flow over actual compiler-resolved parameters
// and constants; parameters are origins, not a claim of adversarial input.
// No submitted source is emitted, invoked, or loaded.
export function observeClosedScriptSecurity(input={}){
 if(!input||Object.keys(input).some(k=>!keys.has(k))||typeof input.path!=='string'||input.path.length>256||!pathPattern.test(input.path)||
    typeof input.source!=='string'||!input.source.isWellFormed()||Buffer.byteLength(input.source)<1||Buffer.byteLength(input.source)>32768||
    typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,revisionSha256,sourceSha256}=input;
 if(/@ts-(?:ignore|nocheck|expect-error)/i.test(source)||/^\s*\/\/\/\s*<reference/m.test(source))return blocked('SUPPRESSED_OR_EXTERNAL_SOURCE');
 try{
  const syntax=ts.createSourceFile(path,source,ts.ScriptTarget.ES2022,true,path.endsWith('.js')?ts.ScriptKind.JS:ts.ScriptKind.TS);
  if(!admittedClosedScript(syntax))return blocked('UNSUPPORTED_SOURCE');
  const {program,library}=buildClosedScriptProgram(source,path),file=program.getSourceFile(path),checker=program.getTypeChecker();
  const scope={revisionSha256,sourceSha256,path,compilerVersion:PINNED_TYPESCRIPT_VERSION,compilerImplementationSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,
   standardLibraryManifestSha256:library.scope.manifestSha256};
  const diagnostics=[...ts.getPreEmitDiagnostics(program),...typeCheckSuppressionDiagnostics(program)];
  if(diagnostics.length){
   if(diagnostics.length>64)return blocked('DIAGNOSTIC_BUDGET');
   const rows=diagnostics.filter(d=>d.file?.fileName===path).map(d=>({code:d.code,range:{path,startByte:Buffer.byteLength(source.slice(0,d.start??0)),endByte:Buffer.byteLength(source.slice(0,(d.start??0)+(d.length??0)))}}));
   return {status:'COMPILER_REJECTED',scope,findings:[],diagnostics:rows,...flags};
  }
  collectClosedScriptNodes(file); // validate budget on compiler-owned tree
  const findings=[];let incomplete=false;
  for(const fn of file.statements){
   if(!ts.isFunctionDeclaration(fn)||!fn.body)return blocked('UNSUPPORTED_SOURCE');
   const values=new Map();
   for(const p of fn.parameters){
    if(!ts.isIdentifier(p.name)||p.initializer||p.dotDotDotToken){incomplete=true;continue;}
    const symbol=checker.getSymbolAtLocation(p.name);if(!symbol){incomplete=true;continue;}
    values.set(symbol,{origin:'PARAMETER_DERIVED',range:span(p.name,file)});
   }
   function provenance(raw,depth=0){
    if(!raw||depth>32)return 'UNRESOLVED';
    const n=unparen(raw);
    if(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n)||ts.isNumericLiteral(n)||n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword)return 'LITERAL';
    if(ts.isIdentifier(n))return values.get(checker.getSymbolAtLocation(n))?.origin??'UNRESOLVED';
    if(ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.PlusToken)return originJoin([provenance(n.left,depth+1),provenance(n.right,depth+1)]);
    if(ts.isTemplateExpression(n))return originJoin(n.templateSpans.map(part=>provenance(part.expression,depth+1)));
    return 'UNRESOLVED';
   }
   function inspectExpression(root){
    const nodes=collectClosedScriptNodes(root);
    for(const node of nodes){
     if(ts.isFunctionDeclaration(node)){incomplete=true;continue;}
     if(ts.isIdentifier(node)&&nativeDynamicBinding(node,checker)){
      const p=node.parent;
      if(!(ts.isCallExpression(p)||ts.isNewExpression(p))||p.expression!==node)incomplete=true;
     }
     if(ts.isCallExpression(node)||ts.isNewExpression(node)){
      const expression=unparen(node.expression),sink=nativeDynamicBinding(expression,checker);
      if(!sink){incomplete=true;continue;}
      if(sink==='EVAL'&&!ts.isCallExpression(node)){incomplete=true;continue;}
      const decl=checker.getResolvedSignature(node)?.declaration;
      if(!decl?.getSourceFile().fileName.startsWith(standardLibraryPrefix)){incomplete=true;continue;}
      const args=node.arguments??[];
      if(findings.length>=128||args.length>16)throw Error('Finding budget');
      const origins=args.map(a=>provenance(a));
      const index=origins.indexOf('PARAMETER_DERIVED')>=0?origins.indexOf('PARAMETER_DERIVED'):origins.indexOf('UNRESOLVED')>=0?origins.indexOf('UNRESOLVED'):args.length-1;
      const origin=index<0?'LITERAL':origins[index];
      if(origin==='UNRESOLVED'||origins.includes('UNRESOLVED'))incomplete=true;
      findings.push({code:'DYNAMIC_CODE_EXECUTION',sink,origin,range:span(node,file),inputRange:index<0?null:span(args[index],file),
       compilerDeclaration:decl.getSourceFile().fileName.slice(standardLibraryPrefix.length),argumentOrigins:origins});
     }
    }
   }
   for(const statement of fn.body.statements){
    if(ts.isVariableStatement(statement)&&statement.declarationList.flags&ts.NodeFlags.Const){
     for(const d of statement.declarationList.declarations){
      if(!ts.isIdentifier(d.name)||!d.initializer){incomplete=true;continue;}
      inspectExpression(d.initializer);
      const symbol=checker.getSymbolAtLocation(d.name);if(!symbol||values.has(symbol)){incomplete=true;continue;}
      values.set(symbol,{origin:provenance(d.initializer),range:span(d.name,file)});
     }
    }else if(ts.isExpressionStatement(statement)){inspectExpression(statement.expression);}
    else if(ts.isReturnStatement(statement)){if(statement.expression)inspectExpression(statement.expression);}
    else incomplete=true;
   }
  }
  return {status:incomplete?'PARTIAL':findings.length?'FINDINGS_OBSERVED':'NO_FINDINGS_OBSERVED',scope,findings,diagnostics:[],...flags,
   limitations:['Actual native global symbol binding and bounded straight-line parameter/const data flow only','Unknown calls, aliases and branches remain partial; no source execution or vulnerability absence proof']};
 }catch{return blocked('ANALYSIS_UNCONFIRMED');}
}
