import {createHash} from 'node:crypto';
import ts from 'typescript';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256} from './typescript-syntax.js';
import {collectClosedScriptNodes} from './typescript-async-semantics.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/;
const namePattern=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const low=Number.MIN_SAFE_INTEGER,high=Number.MAX_SAFE_INTEGER;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const blocked=reason=>({status:'BLOCKED',reason,...flags});
const exact=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===keys;
function interval(min,max){if(!Number.isSafeInteger(min)||!Number.isSafeInteger(max)||min>max)throw Error('INVALID_INTERVAL');return {min,max};}
function safeBounds(values){
 let min=values[0],max=values[0];for(const v of values){if(v<min)min=v;if(v>max)max=v;}
 if(min<BigInt(low)||max>BigInt(high))throw Error('SAFE_INTEGER_RANGE_UNCONFIRMED');return interval(Number(min),Number(max));
}
const singleton=n=>interval(n,n);
const clone=state=>state===null?null:new Map([...state].map(([name,v])=>[name,{...v}]));
function subset(a,b){return a===null||b!==null&&a.size===b.size&&[...a].every(([name,v])=>b.has(name)&&v.min>=b.get(name).min&&v.max<=b.get(name).max);}
function join(a,b){
 if(a===null)return clone(b);if(b===null)return clone(a);
 if(a.size!==b.size||[...a.keys()].some(k=>!b.has(k)))throw Error('SCOPE_JOIN_UNSUPPORTED');
 return new Map([...a].map(([k,v])=>[k,interval(Math.min(v.min,b.get(k).min),Math.max(v.max,b.get(k).max))]));
}
function widen(a,b){return new Map([...a].map(([k,v])=>{const n=b.get(k);return [k,interval(n.min<v.min?low:v.min,n.max>v.max?high:v.max)];}));}
const span=(n,file)=>({path:file.fileName,startByte:Buffer.byteLength(file.text.slice(0,n.getStart(file))),endByte:Buffer.byteLength(file.text.slice(0,n.end))});
function numeral(n){
 if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken){const value=numeral(n.operand);if(value===null)return null;return -value;}
 if(!ts.isNumericLiteral(n)||!/^(?:0|[1-9][0-9]{0,15})$/.test(n.getText()))return null;
 const value=Number(n.getText());return Number.isSafeInteger(value)?value:null;
}
// Parser-native closed syntax. No dynamic evaluation, imports, calls,
// nested declarations, shadowing, coercion or arbitrary type assertions.
// The caller declares safe-integer ranges for each entry parameter.
export function analyzeClosedIntegerIntervals(input={}){
 if(!input||Object.keys(input).some(k=>!['source','sourceSha256','revisionSha256','path','inputs'].includes(k))||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||!pathPattern.test(input.path)||typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.sourceSha256!=='string'||!sha.test(input.sourceSha256)||hash(input.source)!==input.sourceSha256||
 !input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs))return blocked('INVALID_INTERVAL_REQUEST');
 if(ts.version!==PINNED_TYPESCRIPT_VERSION)return blocked('UNPINNED_COMPILER');
 const file=ts.createSourceFile(input.path,input.source,ts.ScriptTarget.Latest,true,input.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
 if(file.parseDiagnostics.length||file.referencedFiles?.length||file.typeReferenceDirectives?.length||file.libReferenceDirectives?.length)return blocked('PARSER_REJECTED');
 try{collectClosedScriptNodes(file);}catch{return blocked('AST_BUDGET');}
 const [fn]=file.statements;
 if(file.statements.length!==1||!ts.isFunctionDeclaration(fn)||!fn.name||!fn.body||fn.modifiers?.length||fn.typeParameters?.length||fn.asteriskToken||
 fn.parameters.length<1||fn.parameters.length>16||fn.parameters.some(p=>!ts.isIdentifier(p.name)||!namePattern.test(p.name.text)||p.initializer||p.dotDotDotToken||p.questionToken||
 (p.type&&p.type.kind!==ts.SyntaxKind.NumberKeyword))||(fn.type&&fn.type.kind!==ts.SyntaxKind.NumberKeyword))return blocked('UNSUPPORTED_ENTRY_PROFILE');
 const names=fn.parameters.map(p=>p.name.text);
 if(new Set(names).size!==names.length||Object.keys(input.inputs).length!==names.length||names.some(n=>!Object.hasOwn(input.inputs,n)))return blocked('INPUT_SCOPE_MISMATCH');
 let state=new Map();try{for(const n of names){const v=input.inputs[n];if(!exact(v,'max,min'))return blocked('INVALID_INPUT_INTERVAL');state.set(n,interval(v.min,v.max));}}catch{return blocked('INVALID_INPUT_INTERVAL');}
 const mutable=new Set(names),declared=new Set(names),trace=[];let steps=0,currentNode=fn;
 const budget=()=>{if(++steps>4096||trace.length>256)throw Error('INTERVAL_WORK_BUDGET');};
 const note=(kind,node,fields)=>{budget();trace.push({kind,range:span(node,file),...fields});};
 function expr(n,s){
  budget();currentNode=n;
  if(ts.isParenthesizedExpression(n))return expr(n.expression,s);
  const num=numeral(n);if(num!==null)return singleton(num);
  if(ts.isIdentifier(n)){if(!s.has(n.text))throw Error('UNBOUND_INTERVAL_SYMBOL');return s.get(n.text);}
  if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken){const x=expr(n.operand,s);return safeBounds([-BigInt(x.min),-BigInt(x.max)]);}
  if(!ts.isBinaryExpression(n)||![ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken,ts.SyntaxKind.AsteriskToken].includes(n.operatorToken.kind))throw Error('UNSUPPORTED_INTERVAL_EXPRESSION');
  const a=expr(n.left,s),b=expr(n.right,s),op=n.operatorToken.kind;
  if(op===ts.SyntaxKind.PlusToken)return safeBounds([BigInt(a.min)+BigInt(b.min),BigInt(a.max)+BigInt(b.max)]);
  if(op===ts.SyntaxKind.MinusToken)return safeBounds([BigInt(a.min)-BigInt(b.max),BigInt(a.max)-BigInt(b.min)]);
  return safeBounds([a.min,a.max].flatMap(x=>[b.min,b.max].map(y=>BigInt(x)*BigInt(y))));
 }
 const comparisons=new Map([[ts.SyntaxKind.LessThanToken,'<'],[ts.SyntaxKind.LessThanEqualsToken,'<='],[ts.SyntaxKind.GreaterThanToken,'>'],[ts.SyntaxKind.GreaterThanEqualsToken,'>='],[ts.SyntaxKind.EqualsEqualsEqualsToken,'=='],[ts.SyntaxKind.ExclamationEqualsEqualsToken,'!=']]);
 const inverse={'<':'>=','<=':'>','>':'<=','>=':'<','==':'!=','!=':'=='};
 // Validate the entire AST before interpretation, including unreachable
 // branches. Unsupported statements cannot be hidden in a false branch.
 const syntaxNames=new Set(names),syntaxMutable=new Set(names);
 function checkExpr(n){
  if(ts.isParenthesizedExpression(n))return checkExpr(n.expression);
  if(numeral(n)!==null)return;
  if(ts.isIdentifier(n)){if(!syntaxNames.has(n.text))throw Error('UNBOUND_INTERVAL_SYMBOL');return;}
  if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken)return checkExpr(n.operand);
  if(ts.isBinaryExpression(n)&&[ts.SyntaxKind.PlusToken,ts.SyntaxKind.MinusToken,ts.SyntaxKind.AsteriskToken].includes(n.operatorToken.kind)){checkExpr(n.left);checkExpr(n.right);return;}
  throw Error('UNSUPPORTED_INTERVAL_EXPRESSION');
 }
 function checkCondition(n){
  if(ts.isParenthesizedExpression(n))return checkCondition(n.expression);
  if(!ts.isBinaryExpression(n)||!ts.isIdentifier(n.left)||!syntaxNames.has(n.left.text)||!comparisons.has(n.operatorToken.kind)||numeral(n.right)===null)throw Error('UNSUPPORTED_INTERVAL_CONDITION');
 }
 function checkStatement(node,depth){
  if(depth>8)throw Error('INTERVAL_NESTING_BUDGET');
  if(ts.isBlock(node)){for(const n of node.statements)checkStatement(n,depth+1);return;}
  if(ts.isVariableStatement(node)){
   if(depth!==0||node.declarationList.declarations.length!==1||!(node.declarationList.flags&(ts.NodeFlags.Let|ts.NodeFlags.Const)))throw Error('SCOPE_DECLARATION_UNSUPPORTED');
   const d=node.declarationList.declarations[0];
   if(!ts.isIdentifier(d.name)||syntaxNames.has(d.name.text)||!namePattern.test(d.name.text)||!d.initializer||(d.type&&d.type.kind!==ts.SyntaxKind.NumberKeyword))throw Error('INVALID_INTERVAL_DECLARATION');
   checkExpr(d.initializer);syntaxNames.add(d.name.text);if(node.declarationList.flags&ts.NodeFlags.Let)syntaxMutable.add(d.name.text);return;
  }
  if(ts.isExpressionStatement(node)&&ts.isBinaryExpression(node.expression)&&node.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isIdentifier(node.expression.left)){
   if(!syntaxMutable.has(node.expression.left.text))throw Error('UNBOUND_OR_IMMUTABLE_ASSIGNMENT');checkExpr(node.expression.right);return;
  }
  if(ts.isIfStatement(node)){checkCondition(node.expression);checkStatement(node.thenStatement,depth+1);if(node.elseStatement)checkStatement(node.elseStatement,depth+1);return;}
  if(ts.isWhileStatement(node)){checkCondition(node.expression);checkStatement(node.statement,depth+1);return;}
  throw Error('UNSUPPORTED_INTERVAL_STATEMENT');
 }
 const syntaxStatements=Array.from(fn.body.statements),syntaxReturn=syntaxStatements.pop();
 try{if(!syntaxReturn||!ts.isReturnStatement(syntaxReturn)||!syntaxReturn.expression)throw Error('FINAL_RETURN_REQUIRED');
  for(const n of syntaxStatements)checkStatement(n,0);checkExpr(syntaxReturn.expression);
 }catch(e){return blocked(e.message);}

 function refine(s,n,truth){
  if(s===null)return null;budget();currentNode=n;
  if(ts.isParenthesizedExpression(n))return refine(s,n.expression,truth);
  if(!ts.isBinaryExpression(n)||!ts.isIdentifier(n.left)||!comparisons.has(n.operatorToken.kind)||!s.has(n.left.text))throw Error('UNSUPPORTED_INTERVAL_CONDITION');
  const compare=numeral(n.right);if(compare===null)throw Error('UNSUPPORTED_INTERVAL_CONDITION');let op=comparisons.get(n.operatorToken.kind);if(!truth)op=inverse[op];
  const v=s.get(n.left.text);let {min,max}=v;
  if(op==='<'){if(compare===low)return null;max=Math.min(max,compare-1);}
  if(op==='<=')max=Math.min(max,compare);
  if(op==='>'){if(compare===high)return null;min=Math.max(min,compare+1);}
  if(op==='>=')min=Math.max(min,compare);
  if(op==='=='){min=Math.max(min,compare);max=Math.min(max,compare);}
  if(op==='!='){if(min===max&&min===compare)return null;if(min===compare)min++;else if(max===compare)max--; /* nonconvex hole conservatively retained */}
  if(min>max)return null;const result=clone(s);result.set(n.left.text,interval(min,max));return result;
 }
 function statement(node,s,depth){
  budget();currentNode=node;if(s===null)return null;if(depth>8)throw Error('INTERVAL_NESTING_BUDGET');
  if(ts.isBlock(node)){let current=s;for(const n of node.statements)current=statement(n,current,depth+1);return current;}
  if(ts.isVariableStatement(node)){
   if(depth!==0||node.declarationList.declarations.length!==1||!(node.declarationList.flags&(ts.NodeFlags.Let|ts.NodeFlags.Const)))throw Error('SCOPE_DECLARATION_UNSUPPORTED');
   const d=node.declarationList.declarations[0];
   if(!ts.isIdentifier(d.name)||!namePattern.test(d.name.text)||declared.has(d.name.text)||!d.initializer||(d.type&&d.type.kind!==ts.SyntaxKind.NumberKeyword))throw Error('INVALID_INTERVAL_DECLARATION');
   const v=expr(d.initializer,s),name=d.name.text;declared.add(name);if(node.declarationList.flags&ts.NodeFlags.Let)mutable.add(name);
   s=clone(s);s.set(name,v);note('ASSIGN',node,{name,interval:v});return s;
  }
  if(ts.isExpressionStatement(node)&&ts.isBinaryExpression(node.expression)&&node.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isIdentifier(node.expression.left)){
   const name=node.expression.left.text;if(!mutable.has(name)||!s.has(name))throw Error('UNBOUND_OR_IMMUTABLE_ASSIGNMENT');const v=expr(node.expression.right,s);
   s=clone(s);s.set(name,v);note('ASSIGN',node,{name,interval:v});return s;
  }
  if(ts.isIfStatement(node)){
   const yes=refine(s,node.expression,true),no=refine(s,node.expression,false);
   note('BRANCH',node,{trueAbstractReachable:yes!==null,falseAbstractReachable:no!==null});
   return join(statement(node.thenStatement,yes,depth+1),node.elseStatement?statement(node.elseStatement,no,depth+1):no);
  }
  if(ts.isWhileStatement(node)){
   let head=clone(s),widened=false;
   for(let i=0;i<12;i++){
    const enter=refine(head,node.expression,true),next=join(s,statement(node.statement,enter,depth+1));
    if(subset(next,head)){note('LOOP',node,{iterations:i+1,widened});return refine(head,node.expression,false);}
    if(i>=6){head=widen(head,next);widened=true;}else head=next;
   }
   throw Error('ABSTRACT_LOOP_NOT_CONVERGED');
  }
  throw Error('UNSUPPORTED_INTERVAL_STATEMENT');
 }
 try{
  const statements=Array.from(fn.body.statements),last=statements.pop();
  if(!last||!ts.isReturnStatement(last)||!last.expression)throw Error('FINAL_RETURN_REQUIRED');
  for(const n of statements)state=statement(n,state,0);
  if(state===null)throw Error('NO_ABSTRACT_RETURN');
  const returnInterval=expr(last.expression,state);note('RETURN',last,{interval:returnInterval});
  return {status:'INTERVALS_OBSERVED',scope:{path:input.path,revisionSha256:input.revisionSha256,sourceSha256:input.sourceSha256,compilerSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,compilerVersion:PINNED_TYPESCRIPT_VERSION,inputIntervals:structuredClone(input.inputs),inputDomain:'DECLARED_SAFE_INTEGER_VALUES'},returnInterval,trace,...flags};
 }catch(e){return {status:'INCONCLUSIVE',reason:e.message,range:span(currentNode,file),...flags};}
}
