import {createHash} from 'node:crypto';
import {mkdtemp,realpath,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';
import {analyzeClosedIntegerIntervals} from './closed-interval-analysis.js';
import {runGuestProcess} from './guest-sandbox.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const bridge=fileURLToPath(new URL('./z3-formal-bridge.py',import.meta.url)),safe=BigInt(Number.MAX_SAFE_INTEGER);
const flags={executedCustomerSource:false,sourceProved:false,universalTerminationProved:false,productionReady:false,deploymentAuthorized:false};
const fail=reason=>({status:'LOOP_PROGRESS_INCONCLUSIVE',reason,...flags});
const integer=n=>n<0n?'(- '+String(-n)+')':String(n);
function literal(n){
 if(ts.isParenthesizedExpression(n))return literal(n.expression);
 if(ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.MinusToken){const v=literal(n.operand);return v===null?null:-v;}
 if(!ts.isNumericLiteral(n)||!/^(?:0|[1-9][0-9]{0,15})$/.test(n.getText()))return null;
 const v=BigInt(n.getText());return v<=safe?v:null;
}
const unwrap=n=>{while(ts.isParenthesizedExpression(n))n=n.expression;return n;};
function modelFor(input){
 const file=ts.createSourceFile(input.path,input.source,ts.ScriptTarget.Latest,true,input.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS),[fn]=file.statements;
 if(file.parseDiagnostics.length||file.statements.length!==1||!ts.isFunctionDeclaration(fn)||!fn.body||fn.parameters.length!==1||!ts.isIdentifier(fn.parameters[0].name)||fn.body.statements.length!==2)throw Error('SINGLE_MONOTONE_LOOP_REQUIRED');
 const name=fn.parameters[0].name.text,[loop,last]=fn.body.statements;
 if(!ts.isWhileStatement(loop)||!ts.isReturnStatement(last)||!last.expression||!ts.isIdentifier(last.expression)||last.expression.text!==name)throw Error('SINGLE_MONOTONE_LOOP_REQUIRED');
 const cond=unwrap(loop.expression);
 if(!ts.isBinaryExpression(cond)||!ts.isIdentifier(cond.left)||cond.left.text!==name)throw Error('MONOTONE_GUARD_REQUIRED');
 const limit=literal(cond.right);if(limit===null)throw Error('MONOTONE_GUARD_REQUIRED');
 const less=[ts.SyntaxKind.LessThanToken,ts.SyntaxKind.LessThanEqualsToken].includes(cond.operatorToken.kind),greater=[ts.SyntaxKind.GreaterThanToken,ts.SyntaxKind.GreaterThanEqualsToken].includes(cond.operatorToken.kind);
 if(!less&&!greater)throw Error('MONOTONE_GUARD_REQUIRED');
 const inclusive=[ts.SyntaxKind.LessThanEqualsToken,ts.SyntaxKind.GreaterThanEqualsToken].includes(cond.operatorToken.kind);
 const body=ts.isBlock(loop.statement)?Array.from(loop.statement.statements):[loop.statement];
 if(body.length!==1||!ts.isExpressionStatement(body[0])||!ts.isBinaryExpression(body[0].expression)||body[0].expression.operatorToken.kind!==ts.SyntaxKind.EqualsToken)throw Error('SOLE_MONOTONE_UPDATE_REQUIRED');
 const assign=body[0].expression,rhs=unwrap(assign.right);
 if(!ts.isIdentifier(assign.left)||assign.left.text!==name||!ts.isBinaryExpression(rhs)||!ts.isIdentifier(rhs.left)||rhs.left.text!==name)throw Error('SOLE_MONOTONE_UPDATE_REQUIRED');
 const k=literal(rhs.right);if(k===null||k<=0n||rhs.operatorToken.kind!==(less?ts.SyntaxKind.PlusToken:ts.SyntaxKind.MinusToken))throw Error('MONOTONE_PROGRESS_NOT_CONFIRMED');
 const r=input.inputs[name],direction=less?1n:-1n,min=direction===1n?BigInt(r.min):-BigInt(r.max),max=direction===1n?BigInt(r.max):-BigInt(r.min),target=direction*limit+(inclusive?1n:0n);
 const enters=min<target,bound=enters?(target-min+k-1n)/k:0n,high=enters?(target+k-1n>max?target+k-1n:max):max;
 if(high>safe||min< -safe||bound>1_000_000n)throw Error('SAFE_PROGRESS_BOUND_UNCONFIRMED');
 const range={path:input.path,startByte:Buffer.byteLength(file.text.slice(0,loop.getStart(file))),endByte:Buffer.byteLength(file.text.slice(0,loop.end))};
 // z is the guard variable oriented in its increasing direction. Every
 // reachable guarded state stays within the declared conservative envelope,
 // rank is positive and bounded, and the update strictly lowers rank.
 const q=[
 '(set-logic QF_LIA)','(set-option :timeout 2500)','(declare-const z Int)',
 '(define-fun rank ((v Int)) Int (ite (>= v '+integer(target)+') 0 (div (+ (- '+integer(target)+' v) '+integer(k-1n)+') '+integer(k)+')))',
 '(assert (and (<= '+integer(min)+' z) (<= z '+integer(high)+') (< z '+integer(target)+')))',
 '(assert (or (< (rank z) 1) (> (rank z) '+integer(bound)+') (> (+ z '+integer(k)+') '+integer(high)+') (> (+ z '+integer(k)+') '+integer(safe)+') (>= (rank (+ z '+integer(k)+')) (rank z))))',
 '(check-sat)',''
 ].join('\n');
 return {q,bound:Number(bound),range,direction:direction===1n?'INCREASING':'DECREASING',step:Number(k),guardBoundary:Number(limit),inclusive,entryMayIterate:enters,orientedEnvelope:{min:Number(min),max:Number(high)}};
}
export async function proveClosedIntegerLoopProgress(input,config,{signal}={}){
 if(signal?.aborted||!config||typeof config.library!=='string'||!isAbsolute(config.library)||!sha.test(config.librarySha256??'')||typeof config.version!=='string'||!/^4\.\d{1,3}\.\d{1,3}\.\d{1,5}$/.test(config.version)||process.platform!=='linux'||!process.getuid||process.getuid()===0)return fail('PINNED_SOLVER_REQUIRED');
 const analysis=analyzeClosedIntegerIntervals(input);
 if(analysis.status!=='INTERVALS_OBSERVED')return fail(analysis.reason??'ABSTRACT_SOURCE_UNCONFIRMED');
 let model;try{model=modelFor(input);}catch(e){return fail(e.message);}
 let root;try{
  if(await realpath(config.library)!==config.library)return fail('SOLVER_PATH_UNCONFIRMED');
  root=await mkdtemp(join(tmpdir(),'testlab-loop-progress-'));const p=join(root,'rank.smt2');await writeFile(p,model.q,{flag:'wx',mode:0o600});
  const r=await runGuestProcess('/usr/bin/python3',['-I','-B',bridge,config.library,config.librarySha256,config.version,p],{timeoutMs:5000,outputLimit:4096,signal});
  if(signal?.aborted||!r.cleanupVerified||r.timedOut||r.truncated||r.error||r.exitCode!==0)return fail('RANK_SOLVER_UNCONFIRMED');
  const result=JSON.parse(r.stdout);if(result.version!==config.version||result.status!=='unsat')return fail('RANK_PROGRESS_UNCONFIRMED');
  const {q,...proof}=model;
  return {status:model.entryMayIterate?'CLOSED_MONOTONE_LOOP_BOUND_VERIFIED':'CLOSED_LOOP_GUARD_UNREACHABLE',scope:analysis.scope,proof,querySha256:hash(q),solver:{name:'Z3',version:config.version,librarySha256:config.librarySha256,status:result.status},assumptions:['Exactly one closed monotone integer guard and unconditional constant update.','Input is a declared safe integer; no external calls or concurrent state.','The ranking argument applies only to this admitted loop and normalized arithmetic.'],...flags};
 }catch{return fail('RANK_SOLVER_UNCONFIRMED');}finally{if(root)await rm(root,{recursive:true,force:true});}
}
