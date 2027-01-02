import {createHash} from 'node:crypto';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerObjectiveCClosedToolchain} from './objective-c-closed-ast.js';
import {runBoundedProcess} from './bounded-process.js';
import {analyzeNormalizedIntegerEvidence,proveNormalizedLoopProgress} from './normalized-integer-interval-evidence.js';
import {verifyClosedIntegerInterval} from './closed-interval-symbolic.js';
const sha=/^[a-f0-9]{64}$/,hash=x=>createHash('sha256').update(x).digest('hex'),id=/^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const flags={executedCustomerSource:false,productionReady:false,deploymentAuthorized:false,terminationProved:false,proof:'ABSTRACT_OVERAPPROXIMATION_ONLY'};
const block=reason=>({status:'BLOCKED',reason,...flags});
const good=r=>r.status==='COMMAND_SUCCEEDED'&&r.exitCode===0&&r.terminationConfirmed&&!r.outputTruncated;
const settings={c:{ext:'c',standard:'c11',dialect:'c'},cpp:{ext:'cpp',standard:'c++17',dialect:'c++'}};
const safe=BigInt(Number.MAX_SAFE_INTEGER);
const canonicalType=n=>n?.type?.qualType==='long long';
function admittedLexically(source){
 if(/[#\\\r\0]|\?\?|%:/.test(source))return false;
 // Refuse compiler directives, strings, preprocessor, assembly, templates
 // and other complex native mechanisms before invoking the closed parser.
 // Comments are removed only for preflight; original bytes are preserved.
 const stripped=source.replace(/\/\*[\s\S]*?\*\//g,' ').replace(/\/\/[^\n]*/g,' ');
 return /^[A-Za-z0-9_ \t\n{}();,+*\-<>=!]*$/.test(stripped)&&
  !/\b(?:asm|typedef|template|class|struct|union|static|extern|inline|constexpr|consteval|goto|switch|for|do|sizeof|alignof|typeof|namespace|using|new|delete|throw|try|catch|operator|auto|volatile|unsigned|register|restrict)\b|\b__\w*/.test(stripped);
}
export async function registerNativeCIntervalToolchain({language,signal,compilerPath,libraryPath}={}){
 if(!Object.hasOwn(settings,language)||signal?.aborted)throw Error('Unregistered native interval compiler');
 const native=await registerObjectiveCClosedToolchain({signal,compilerPath,libraryPath}),configuration={language,target:'x86_64-unknown-linux-gnu',standard:settings[language].standard,scope:'CLOSED_SIGNED_LONG_LONG'};
 const body={native,configuration};return {...body,toolchainSha256:hash(JSON.stringify(body))};
}
function normalizeAst(ast,source,path){
 if(ast?.kind!=='TranslationUnitDecl'||!Array.isArray(ast.inner))throw Error('NATIVE_AST_UNCONFIRMED');
 const root=ast.inner.filter(n=>!n.isImplicit&&Number.isSafeInteger(n.loc?.offset));
 const [fn]=root,params=fn?.inner?.filter(x=>x.kind==='ParmVarDecl')??[],body=fn?.inner?.at(-1);
 if(root.length!==1||fn.kind!=='FunctionDecl'||fn.storageClass||fn.variadic||!id.test(fn.name??'')||!/^long long \(long long(?:, long long){0,15}\)$/.test(fn.type?.qualType??'')||
  body?.kind!=='CompoundStmt'||fn.inner.length!==params.length+1||params.length<1||params.length>16)throw Error('UNSUPPORTED_ENTRY_PROFILE');
 let nodes=0;
 const budget=()=>{if(++nodes>2048)throw Error('AST_BUDGET');};
 const bytes=Buffer.from(source),ranges=[],out=[],symbolMap={},parameterMap={},byId=new Map(),names=new Set();
 const span=n=>{
  const a=n.range?.begin,b=n.range?.end,start=a?.offset,end=b?.offset+b?.tokLen;
  if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<=start||end>bytes.length||a.expansionLoc||b.expansionLoc||a.spellingLoc||b.spellingLoc)throw Error('SOURCE_RANGE_UNCONFIRMED');
  return {path,startByte:start,endByte:end};
 };
 const emit=(line,n)=>{
  if(out.length>=512)throw Error('NORMALIZATION_BUDGET');
  if(n)ranges.push({generatedLine:out.length,sourceStatementRange:span(n)});out.push(line);
 };
 const bind=n=>{
  if(!canonicalType(n)||!id.test(n.name??'')||typeof n.id!=='string'||names.has(n.name)||byId.has(n.id)||names.size>=128)throw Error('UNSUPPORTED_SYMBOL');
  names.add(n.name);const g='v'+byId.size;byId.set(n.id,g);Object.defineProperty(symbolMap,n.name,{value:g,enumerable:true});return g;
 };
 const args=params.map(p=>{if(p.inner?.length)throw Error('UNSUPPORTED_ENTRY_PROFILE');const g=bind(p);Object.defineProperty(parameterMap,p.name,{value:g,enumerable:true});return g;});
 emit('function probe('+args.join(',')+') {');
 const unparen=n=>{while(n?.kind==='ParenExpr'&&n.inner?.length===1)n=n.inner[0];return n;};
 const unwrap=n=>{
  n=unparen(n);if(n?.kind==='ImplicitCastExpr'&&n.castKind==='LValueToRValue'&&canonicalType(n)&&n.inner?.length===1&&canonicalType(n.inner[0]))return unparen(n.inner[0]);return n;
 };
 const variable=n=>{
  n=unwrap(n);if(n?.kind!=='DeclRefExpr'||!canonicalType(n)||!canonicalType(n.referencedDecl)||!byId.has(n.referencedDecl.id))return null;
  const g=byId.get(n.referencedDecl.id);if(symbolMap[n.referencedDecl.name]!==g)throw Error('NATIVE_SYMBOL_MISMATCH');return g;
 };
 function number(n,depth=0){
  if(depth>64)throw Error('EXPRESSION_BUDGET');n=unparen(n);
  if(n?.kind==='ImplicitCastExpr'&&n.castKind==='IntegralCast'&&canonicalType(n)&&n.inner?.length===1&&n.inner[0].kind==='IntegerLiteral'&&n.inner[0].type?.qualType==='int')n=n.inner[0];
  if(n?.kind==='UnaryOperator'&&n.opcode==='-'&&canonicalType(n)&&n.inner?.length===1){const v=number(n.inner[0],depth+1);return v===null?null:-v;}
  if(n?.kind!=='IntegerLiteral'||!['long long','int'].includes(n.type?.qualType)||typeof n.value!=='string'||!/^(?:0|[1-9][0-9]{0,15})$/.test(n.value))return null;
  const r=span(n),text=bytes.subarray(r.startByte,r.endByte).toString('utf8');
  if(!/^(?:0|[1-9][0-9]{0,15})(?:LL|ll)?$/.test(text)||BigInt(text.replace(/(?:LL|ll)$/,''))!==BigInt(n.value))return null;
  const v=BigInt(n.value);return v<=safe?v:null;
 }
 function expr(n,depth=0){
  budget();if(depth>64)throw Error('EXPRESSION_BUDGET');n=unwrap(n);const v=number(n);if(v!==null)return String(v);
  const g=variable(n);if(g!==null)return g;
  if(n?.kind==='UnaryOperator'&&n.opcode==='-'&&canonicalType(n)&&n.inner?.length===1)return '(-'+expr(n.inner[0],depth+1)+')';
  if(n?.kind==='BinaryOperator'&&canonicalType(n)&&['+','-','*'].includes(n.opcode)&&n.inner?.length===2)return '('+expr(n.inner[0],depth+1)+n.opcode+expr(n.inner[1],depth+1)+')';
  throw Error('UNSUPPORTED_INTERVAL_EXPRESSION');
 }
 const condition=n=>{
  n=unparen(n);if(n?.kind!=='BinaryOperator'||!['int','bool'].includes(n.type?.qualType)||n.inner?.length!==2)throw Error('UNSUPPORTED_INTERVAL_CONDITION');
  const g=variable(n.inner[0]),v=number(n.inner[1]),ops={'<':'<','<=':'<=','>':'>','>=':'>=','==':'===','!=':'!=='};if(g===null||v===null||!Object.hasOwn(ops,n.opcode))throw Error('UNSUPPORTED_INTERVAL_CONDITION');
  return g+ops[n.opcode]+String(v);
 };
 function statements(list,depth=0,top=false){
  if(depth>8||!Array.isArray(list))throw Error('STATEMENT_NESTING_BUDGET');
  for(let i=0;i<list.length;i++){budget();const n=list[i];
   if(n.kind==='DeclStmt'&&top&&n.inner?.length===1&&n.inner[0].kind==='VarDecl'){
    const d=n.inner[0];if(d.inner?.length!==1||d.storageClass)throw Error('UNSUPPORTED_INTERVAL_DECLARATION');
    const value=expr(d.inner[0]),g=bind(d);emit('let '+g+'='+value+';',n);
   }else if(n.kind==='BinaryOperator'&&n.opcode==='='&&canonicalType(n)&&n.inner?.length===2){
    const g=variable(n.inner[0]);if(g===null)throw Error('UNBOUND_INTERVAL_SYMBOL');emit(g+'='+expr(n.inner[1])+';',n);
   }else if(n.kind==='IfStmt'&&[2,3].includes(n.inner?.length)&&n.inner[1].kind==='CompoundStmt'&&(n.inner.length===2||n.inner[2].kind==='CompoundStmt')){
    emit('if('+condition(n.inner[0])+') {',n);statements(n.inner[1].inner??[],depth+1,false);
    if(n.inner.length===3){emit('} else {');statements(n.inner[2].inner??[],depth+1,false);}emit('}');
   }else if(n.kind==='WhileStmt'&&n.inner?.length===2&&n.inner[1].kind==='CompoundStmt'){
    emit('while('+condition(n.inner[0])+') {',n);statements(n.inner[1].inner??[],depth+1,false);emit('}');
   }else if(n.kind==='ReturnStmt'&&top&&i===list.length-1&&n.inner?.length===1){emit('return '+expr(n.inner[0])+';',n);}
   else throw Error('UNSUPPORTED_INTERVAL_STATEMENT');
  }
 }
 if(body.inner?.at(-1)?.kind!=='ReturnStmt')throw Error('FINAL_RETURN_REQUIRED');
 statements(body.inner,0,true);emit('}');
 const normalized=out.join('\n');if(Buffer.byteLength(normalized)>32768)throw Error('NORMALIZATION_BUDGET');
 return {normalized,parameterMap,symbolMap,ranges};
}
export function analyzeNativeCIntegerIntervals(input={},options={}){return observe(input,undefined,undefined,undefined,options);}
export function verifyNativeCIntegerInterval(input={},solver,{claimedInterval,compilerPath,libraryPath}={}){return observe(input,solver,'interval',claimedInterval,{compilerPath,libraryPath});}
export function proveNativeCIntegerLoopProgress(input={},solver,options={}){return observe(input,solver,'progress',undefined,options);}
async function observe(input,solver,mode,claimedInterval,{compilerPath,libraryPath}={}){
 if(!input||Object.keys(input).some(k=>!['language','source','sourceSha256','revisionSha256','path','inputs','expectedToolchainSha256','signal'].includes(k))||!Object.hasOwn(settings,input.language)||typeof input.source!=='string'||Buffer.byteLength(input.source)>32768||input.source.length<1||
 typeof input.path!=='string'||input.path.length>256||!new RegExp('^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\\.'+settings[input.language].ext+'$').test(input.path)||
 ![input.sourceSha256,input.revisionSha256,input.expectedToolchainSha256].every(v=>typeof v==='string'&&sha.test(v))||hash(input.source)!==input.sourceSha256||!input.inputs||typeof input.inputs!=='object'||Array.isArray(input.inputs)||input.signal?.aborted)return block('INVALID_INTERVAL_REQUEST');
 if(!admittedLexically(input.source))return block('OUTSIDE_CLOSED_NATIVE_SOURCE');
 const {language,source,sourceSha256,revisionSha256,path,expectedToolchainSha256,signal}=input;let tool;
 try{tool=await registerNativeCIntervalToolchain({language,signal,compilerPath,libraryPath});}catch{return block('NATIVE_C_INTERVAL_TOOLCHAIN_UNAVAILABLE');}
 if(tool.toolchainSha256!==expectedToolchainSha256)return block('NATIVE_C_INTERVAL_TOOLCHAIN_MISMATCH');
 const cwd=await mkdtemp(join(tmpdir(),'testlab-native-c-interval-'));
 try{
  const file='fixture.'+settings[language].ext;await writeFile(join(cwd,file),source,{mode:0o600,flag:'wx'});
  const command=await runBoundedProcess({binary:'/usr/bin/env',args:[...(tool.native.library?['LD_LIBRARY_PATH='+tool.native.library]:[]),tool.native.compiler.path,'-x',settings[language].dialect,'-std='+settings[language].standard,'-target','x86_64-unknown-linux-gnu','-nostdinc',...(language==='cpp'?['-nostdinc++']:[]),'-fsyntax-only','-Werror','-fno-color-diagnostics','-Xclang','-ast-dump=json',file],cwd,signal,timeoutMs:20000,outputLimit:1048576});
  if(!good(command))return block('NATIVE_C_PARSER_OR_TYPE_CHECK_UNCONFIRMED');
  let n;try{n=normalizeAst(JSON.parse(command.output),source,path);}catch(e){return block(/^[A-Z][A-Z0-9_]+$/.test(e.message)?e.message:'NATIVE_AST_UNCONFIRMED');}
  if(signal?.aborted||(await registerNativeCIntervalToolchain({language,signal,compilerPath,libraryPath})).toolchainSha256!==expectedToolchainSha256)return block('NATIVE_C_INTERVAL_TOOLCHAIN_CHANGED');
  const observed=analyzeNormalizedIntegerEvidence(n,input,language.toUpperCase());
  if(!mode||observed.status!=='INTERVALS_OBSERVED')return observed;
  let result;
  if(mode==='progress')result=await proveNormalizedLoopProgress(n,input,observed,solver,{signal});
  else{
   const generated={source:n.normalized,sourceSha256:hash(n.normalized),revisionSha256,path:'generated.js',inputs:Object.fromEntries(Object.keys(n.parameterMap).map(k=>[n.parameterMap[k],input.inputs[k]]))};
   const formal=await verifyClosedIntegerInterval(generated,solver,{signal,claimedInterval});
   result=formal.status!=='CLOSED_INTERVAL_MODEL_VERIFIED'?{status:'INCONCLUSIVE',reason:formal.reason??'NATIVE_C_MODEL_UNCONFIRMED',scope:observed.scope,sourceProved:false,...flags}:{status:'CLOSED_NATIVE_C_INTERVAL_MODEL_VERIFIED',scope:observed.scope,returnInterval:formal.returnInterval,abstractReturnInterval:observed.returnInterval,querySha256:formal.querySha256,arithmeticChecks:formal.arithmeticChecks,solver:formal.solver,sourceProved:false,...flags};
  }
  if(signal?.aborted||(await registerNativeCIntervalToolchain({language,signal,compilerPath,libraryPath})).toolchainSha256!==expectedToolchainSha256)return block('NATIVE_C_INTERVAL_TOOLCHAIN_CHANGED');
  return result;
 }catch{return block('NATIVE_C_INTERVAL_OBSERVATION_UNCONFIRMED');}finally{await rm(cwd,{recursive:true,force:true});}
}
