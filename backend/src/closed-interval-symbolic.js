import {createHash} from 'node:crypto';
import {mkdtemp,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {analyzeClosedIntegerIntervals} from './closed-interval-analysis.js';
import {runGuestProcess} from './guest-sandbox.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const bridge=fileURLToPath(new URL('./z3-formal-bridge.py',import.meta.url));
const flags={executedCustomerSource:false,sourceProved:false,terminationProved:false,productionReady:false,deploymentAuthorized:false};
const pending=reason=>({status:'INCONCLUSIVE',reason,...flags});
const int=n=>n<0?'(- '+String(-n)+')':String(n);
const limit=65536;
function bounded(s){if(s.length>limit)throw Error('SYMBOLIC_EXPRESSION_BUDGET');return s;}
function op(name,...args){return bounded('('+name+' '+args.join(' ')+')');}
const low=int(Number.MIN_SAFE_INTEGER),high=int(Number.MAX_SAFE_INTEGER);
function literal(n){
 if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken){const value=literal(n.operand);return value===null?null:-value;}
 if(!ts.isNumericLiteral(n)||!/^(?:0|[1-9][0-9]{0,15})$/.test(n.getText()))return null;
 const value=Number(n.getText());return Number.isSafeInteger(value)?value:null;
}
// Independently compile a loop-free subset to exact mathematical integer
// formulas. All intermediate arithmetic expressions have path-guarded
// safe-integer checks; names from submitted code never enter SMT syntax.
function queryFor(input,result){
 const file=ts.createSourceFile(input.path,input.source,ts.ScriptTarget.Latest,true,input.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
 const [fn]=file.statements;if(file.parseDiagnostics.length||file.statements.length!==1||!ts.isFunctionDeclaration(fn)||!fn.body)throw Error('SYMBOLIC_ENTRY_UNCONFIRMED');
 const params=fn.parameters.map((p,i)=>[p.name.text,'p'+i]),declared=new Set(params.map(([n])=>n)),mutable=new Set(declared),checks=[],constraints=[];let work=0;
 const budget=()=>{if(++work>2048||checks.length>256)throw Error('SYMBOLIC_WORK_BUDGET');};
 let env=new Map(params);
 for(const [name,symbol] of params){const range=input.inputs[name];constraints.push(op('and',op('<=',int(range.min),symbol),op('<=',symbol,int(range.max))));}
 function safe(expr,guard){checks.push(op('and',guard,op('or',op('<',expr,low),op('>',expr,high))));return expr;}
 function expression(n,s,guard){
  budget();if(ts.isParenthesizedExpression(n))return expression(n.expression,s,guard);
  const value=literal(n);if(value!==null)return int(value);
  if(ts.isIdentifier(n)&&s.has(n.text))return s.get(n.text);
  if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken)return safe(op('-',expression(n.operand,s,guard)),guard);
  if(ts.isBinaryExpression(n)){
   const operator=new Map([[ts.SyntaxKind.PlusToken,'+'],[ts.SyntaxKind.MinusToken,'-'],[ts.SyntaxKind.AsteriskToken,'*']]).get(n.operatorToken.kind);
   if(operator)return safe(op(operator,expression(n.left,s,guard),expression(n.right,s,guard)),guard);
  }
  throw Error('SYMBOLIC_EXPRESSION_UNSUPPORTED');
 }
 function condition(n,s){
  budget();if(ts.isParenthesizedExpression(n))return condition(n.expression,s);
  if(!ts.isBinaryExpression(n)||!ts.isIdentifier(n.left)||!s.has(n.left.text))throw Error('SYMBOLIC_CONDITION_UNSUPPORTED');
  const rhs=literal(n.right),c=new Map([[ts.SyntaxKind.LessThanToken,'<'],[ts.SyntaxKind.LessThanEqualsToken,'<='],[ts.SyntaxKind.GreaterThanToken,'>'],[ts.SyntaxKind.GreaterThanEqualsToken,'>='],[ts.SyntaxKind.EqualsEqualsEqualsToken,'='],[ts.SyntaxKind.ExclamationEqualsEqualsToken,'distinct']]).get(n.operatorToken.kind);
  if(rhs===null||!c)throw Error('SYMBOLIC_CONDITION_UNSUPPORTED');return op(c,s.get(n.left.text),int(rhs));
 }
 function statement(n,s,guard,depth){
  budget();if(depth>8)throw Error('SYMBOLIC_NESTING_BUDGET');
  if(ts.isBlock(n)){for(const child of n.statements)s=statement(child,s,guard,depth+1);return s;}
  if(ts.isWhileStatement(n))throw Error('SYMBOLIC_LOOP_UNSUPPORTED');
  if(ts.isVariableStatement(n)){
   if(depth!==0||n.declarationList.declarations.length!==1)throw Error('SYMBOLIC_DECLARATION_UNSUPPORTED');
   const d=n.declarationList.declarations[0];if(!ts.isIdentifier(d.name)||declared.has(d.name.text)||!d.initializer)throw Error('SYMBOLIC_DECLARATION_UNSUPPORTED');
   const value=expression(d.initializer,s,guard);s=new Map(s);s.set(d.name.text,value);declared.add(d.name.text);if(n.declarationList.flags&ts.NodeFlags.Let)mutable.add(d.name.text);return s;
  }
  if(ts.isExpressionStatement(n)&&ts.isBinaryExpression(n.expression)&&n.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isIdentifier(n.expression.left)){
   const name=n.expression.left.text;if(!mutable.has(name)||!s.has(name))throw Error('SYMBOLIC_ASSIGNMENT_UNSUPPORTED');
   const value=expression(n.expression.right,s,guard);s=new Map(s);s.set(name,value);return s;
  }
  if(ts.isIfStatement(n)){
   const predicate=condition(n.expression,s),yes=statement(n.thenStatement,new Map(s),op('and',guard,predicate),depth+1);
   const no=n.elseStatement?statement(n.elseStatement,new Map(s),op('and',guard,op('not',predicate)),depth+1):s;
   if(yes.size!==s.size||no.size!==s.size)throw Error('SYMBOLIC_JOIN_UNSUPPORTED');
   return new Map([...s.keys()].map(name=>[name,yes.get(name)===no.get(name)?yes.get(name):op('ite',predicate,yes.get(name),no.get(name))]));
  }
  throw Error('SYMBOLIC_STATEMENT_UNSUPPORTED');
 }
 const statements=Array.from(fn.body.statements),last=statements.pop();if(!last||!ts.isReturnStatement(last)||!last.expression)throw Error('SYMBOLIC_RETURN_UNSUPPORTED');
 for(const statementNode of statements)env=statement(statementNode,env,'true',0);
 const value=expression(last.expression,env,'true');checks.push(op('<',value,int(result.returnInterval.min)),op('>',value,int(result.returnInterval.max)));
 const query=['(set-logic QF_NIA)','(set-option :timeout 2500)',...params.map(([,s])=>'(declare-const '+s+' Int)'),...constraints.map(c=>'(assert '+c+')'),'(assert '+op('or',...checks)+')','(check-sat)',''].join('\n');
 if(Buffer.byteLength(query)>limit)throw Error('SYMBOLIC_QUERY_BUDGET');return {query,arithmeticChecks:checks.length-2};
}
export async function verifyClosedIntegerInterval(input,config,{signal,claimedInterval}={}){
 if(signal?.aborted||!config||typeof config.library!=='string'||!isAbsolute(config.library)||typeof config.librarySha256!=='string'||!sha.test(config.librarySha256)||typeof config.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(config.version))return pending('PINNED_SOLVER_REQUIRED');
 if(claimedInterval!==undefined&&(!claimedInterval||Object.keys(claimedInterval).sort().join(',')!=='max,min'||!Number.isSafeInteger(claimedInterval.min)||!Number.isSafeInteger(claimedInterval.max)||claimedInterval.min>claimedInterval.max))return pending('INVALID_CLAIMED_INTERVAL');
 const analysis=analyzeClosedIntegerIntervals(input);
 if(analysis.status!=='INTERVALS_OBSERVED')return pending(analysis.reason??'ABSTRACT_INTERVAL_UNCONFIRMED');
 const checkedInterval=claimedInterval??analysis.returnInterval;
 let symbolic;try{symbolic=queryFor(input,{...analysis,returnInterval:checkedInterval});}catch(e){return pending(e.message);}
 if(process.platform!=='linux'||!process.getuid||process.getuid()===0)return pending('SOLVER_UNAVAILABLE');
 try{if(await realpath(config.library)!==config.library)return pending('SOLVER_PATH_UNCONFIRMED');}
 catch{return pending('SOLVER_PATH_UNCONFIRMED');}
 const root=await mkdtemp(join(tmpdir(),'testlab-interval-symbolic-'));
 try{
  const queryPath=join(root,'interval.smt2');await writeFile(queryPath,symbolic.query,{flag:'wx',mode:0o600});
  const r=await runGuestProcess('/usr/bin/python3',['-I','-B',bridge,config.library,config.librarySha256,config.version,queryPath],{signal,timeoutMs:5000,outputLimit:4096});
  if(signal?.aborted||!r.cleanupVerified||r.timedOut||r.truncated||r.error||r.exitCode!==0)return pending('SOLVER_UNCONFIRMED');
  const parsed=JSON.parse(r.stdout);if(parsed.version!==config.version||parsed.status!=='unsat')return pending(parsed.status==='sat'?'ABSTRACT_BOUND_OR_SAFE_INTERMEDIATE_VIOLATION':'SOLVER_UNCONFIRMED');
  return {status:'CLOSED_INTERVAL_MODEL_VERIFIED',scope:analysis.scope,returnInterval:checkedInterval,abstractReturnInterval:analysis.returnInterval,querySha256:hash(symbolic.query),arithmeticChecks:symbolic.arithmeticChecks,
   solver:{name:'Z3',version:config.version,librarySha256:config.librarySha256,status:parsed.status},assumptions:['Exact admitted loop-free integer AST, no external calls or side effects.','Each entry receives a declared safe-integer value.','Integer formulas model arithmetic only when all intermediate values remain safe integers.'],...flags};
 }catch{return pending('SOLVER_UNCONFIRMED');}finally{await rm(root,{recursive:true,force:true});}
}
