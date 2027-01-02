import {createHash} from 'node:crypto';
import ts from 'typescript';
import {loadPinnedStandardLibrary,standardLibraryPrefix} from './typescript-standard-library.js';
import {PINNED_TYPESCRIPT_VERSION,PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,typeCheckSuppressionDiagnostics} from './typescript-syntax.js';

const hash=v=>createHash('sha256').update(v).digest('hex'),sha=/^[a-f0-9]{64}$/;
const flags={executed:false,executedCustomerSource:false,productionReady:false,deploymentAuthorized:false};
const blocked=reason=>({status:'BLOCKED',reason,calls:[],findings:[],diagnostics:[],...flags});
const permitted=new Set(['source','path','revisionSha256','sourceSha256']);
const pathPattern=/^(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+\.(?:ts|js)$/;
const maxSource=32768;
function range(file,start,end){
 if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<start||end>file.text.length)throw Error('Unexpected source span');
 return {path:file.fileName,startByte:Buffer.byteLength(file.text.slice(0,start)),endByte:Buffer.byteLength(file.text.slice(0,end))};
}
const span=(node,file)=>range(file,node.getStart(file),node.end);
const callId=(node,file)=>file.fileName+':'+span(node,file).startByte+':'+span(node,file).endByte;

export function collectClosedScriptNodes(root){
 const nodes=[],stack=[[root,0]];
 while(stack.length){
  const [node,depth]=stack.pop();
  if(depth>64||nodes.length>=2048)throw Error('AST budget');
  nodes.push(node);
  const children=[];ts.forEachChild(node,child=>{children.push(child);});
  for(let i=children.length-1;i>=0;i--)stack.push([children[i],depth+1]);
 }
 return nodes;
}
export function admittedClosedScript(file){
 if(!file.statements.length||file.statements.some(s=>!ts.isFunctionDeclaration(s)||!s.name||!s.body||
   s.modifiers?.some(m=>m.kind!==ts.SyntaxKind.AsyncKeyword&&m.kind!==ts.SyntaxKind.ExportKeyword)))return false;
 if(file.referencedFiles?.length||file.typeReferenceDirectives?.length||file.libReferenceDirectives?.length)return false;
 const nodes=collectClosedScriptNodes(file);
 if(nodes.some(n=>ts.isImportDeclaration(n)||ts.isImportEqualsDeclaration(n)||ts.isExportDeclaration(n)||ts.isImportTypeNode(n)||
     ts.isModuleDeclaration(n)||ts.isClassDeclaration(n)||ts.isFunctionExpression(n)||ts.isArrowFunction(n)||
     (ts.isCallExpression(n)&&n.expression.kind===ts.SyntaxKind.ImportKeyword)))return false;
 return true;
}
export function buildClosedScriptProgram(source,path){
 if(ts.version!==PINNED_TYPESCRIPT_VERSION)throw Error('Unpinned TypeScript compiler');
 const library=loadPinnedStandardLibrary(),available=new Map([[path,source],...library.sources]);
 const host={
  getSourceFile:(name,languageVersion)=>{
   const value=available.get(name);
   if(value===undefined)return undefined;
   return ts.createSourceFile(name,value,languageVersion,true,name.endsWith('.js')?ts.ScriptKind.JS:ts.ScriptKind.TS);
  },
  getDefaultLibFileName:()=>standardLibraryPrefix+'lib.es2022.d.ts',
  writeFile:()=>{throw Error('Emit disabled');},getCurrentDirectory:()=>'/',
  getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',
  fileExists:n=>available.has(n),readFile:n=>{if(!available.has(n))throw Error('Undeclared file read');return available.get(n);},
  directoryExists:()=>false,getDirectories:()=>[],readDirectory:()=>[],realpath:n=>n,
  getEnvironmentVariable:()=>undefined,resolveTypeReferenceDirectives:n=>n.map(()=>undefined),resolveModuleNames:n=>n.map(()=>undefined),
 };
 const program=ts.createProgram([path,...library.sources.keys()],{noEmit:true,noLib:true,allowJs:path.endsWith('.js'),checkJs:path.endsWith('.js'),strict:true,types:[],typeRoots:[],target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext,moduleResolution:ts.ModuleResolutionKind.Bundler},host);
 if(program.getSourceFiles().some(file=>!available.has(file.fileName)))throw Error('Unexpected source file');
 return {program,library};
}
const unwrap=node=>{
 let n=node;
 while(n?.parent&&ts.isParenthesizedExpression(n.parent)&&n.parent.expression===n)n=n.parent;
 return n;
};
function consumed(node){
 const n=unwrap(node),parent=n.parent;
 if(ts.isAwaitExpression(parent)&&parent.expression===n)return 'AWAITED';
 if(ts.isReturnStatement(parent)&&parent.expression===n)return 'RETURNED';
 if(ts.isExpressionStatement(parent)&&parent.expression===n)return 'FLOATING';
 if(ts.isVariableDeclaration(parent)&&parent.initializer===n)return 'STORED_UNRESOLVED';
 return 'UNRESOLVED_CONSUMPTION';
}
/** Real TypeScript compiler semantic attribution on one closed JS/TS source
 * and the pinned ES2022 declaration library. Never executes or emits source.
 * Findings cover direct promise-returning calls under the enrolled syntax,
 * not a general scheduler, race-freedom or rejection-handling proof. */
export function observeSubmittedAsyncSemantics(input={}){
 if(!input||Object.keys(input).some(k=>!permitted.has(k))||
    typeof input.path!=='string'||input.path.length>256||!pathPattern.test(input.path)||
    typeof input.source!=='string'||!input.source.isWellFormed()||Buffer.byteLength(input.source)<1||Buffer.byteLength(input.source)>maxSource||
    typeof input.revisionSha256!=='string'||!sha.test(input.revisionSha256)||typeof input.sourceSha256!=='string'||input.sourceSha256!==hash(input.source))return blocked('INVALID_SOURCE_REQUEST');
 const {source,path,revisionSha256,sourceSha256}=input;
 if(/@ts-(?:ignore|nocheck|expect-error)/i.test(source)||/^\s*\/\/\/\s*<reference/m.test(source))return blocked('SUPPRESSED_OR_EXTERNAL_SOURCE');
 try{
  const syntax=ts.createSourceFile(path,source,ts.ScriptTarget.ES2022,true,path.endsWith('.js')?ts.ScriptKind.JS:ts.ScriptKind.TS);
  if(!admittedClosedScript(syntax))return blocked('UNSUPPORTED_SOURCE');
  const {program,library}=buildClosedScriptProgram(source,path),file=program.getSourceFile(path),checker=program.getTypeChecker();
  const scope={revisionSha256,sourceSha256,path,compilerVersion:PINNED_TYPESCRIPT_VERSION,compilerImplementationSha256:PINNED_TYPESCRIPT_IMPLEMENTATION_SHA256,standardLibraryManifestSha256:library.scope.manifestSha256};
  const diagnostics=[...ts.getPreEmitDiagnostics(program),...typeCheckSuppressionDiagnostics(program)];
  if(diagnostics.length){
   if(diagnostics.length>64)return blocked('DIAGNOSTIC_BUDGET');
   return {status:'COMPILER_REJECTED',scope,calls:[],findings:[],diagnostics:diagnostics.filter(d=>d.file?.fileName===path).map(d=>({code:d.code,range:range(file,d.start??0,(d.start??0)+(d.length??0))})),...flags};
  }
  const nodes=collectClosedScriptNodes(file),observed=[],byCall=new Map();
  for(const node of nodes){
   if(!ts.isCallExpression(node))continue;
   const type=checker.getTypeAtLocation(node),promised=checker.getPromisedTypeOfPromise(type);
   if(!promised)continue;
   const signature=checker.getResolvedSignature(node),declaration=signature?.declaration;
   const promiseType=checker.typeToString(type);
   if(promiseType.length>160||observed.length>=128)return blocked('OBSERVATION_BUDGET');
   let kind='UNRESOLVED_PROMISE_CALL',callee=null,targetRange=null;
   if(declaration?.getSourceFile()===file&&ts.isFunctionDeclaration(declaration)&&declaration.name&&ts.isIdentifier(node.expression)){
    kind='SUBMITTED_PROMISE_CALL';callee=declaration.name.text;targetRange=span(declaration.name,file);
   }else if(declaration?.getSourceFile().fileName.startsWith(standardLibraryPrefix)&&ts.isPropertyAccessExpression(node.expression)&&node.expression.name.text==='all'&&
       ts.isIdentifier(node.expression.expression)&&node.expression.expression.text==='Promise'&&
       checker.getSymbolAtLocation(node.expression.expression)?.declarations?.every(d=>d.getSourceFile().fileName.startsWith(standardLibraryPrefix))){
    kind='PINNED_PROMISE_ALL';callee='Promise.all';
   }
   const observation={id:callId(node,file),kind,callee,promiseType,callRange:span(node,file),targetRange,disposition:consumed(node)};
   byCall.set(node,observation);observed.push(observation);
  }
  // Recognize direct const binding with one subsequent read that directly
  // awaits or returns the same compiler-resolved symbol. Others stay open.
  for(const [node,observation] of byCall){
   const n=unwrap(node),decl=n.parent;
   if(observation.disposition!=='STORED_UNRESOLVED'||!ts.isVariableDeclaration(decl)||!ts.isIdentifier(decl.name)||
      !ts.isVariableDeclarationList(decl.parent)||!(decl.parent.flags&ts.NodeFlags.Const))continue;
   const symbol=checker.getSymbolAtLocation(decl.name);
   if(!symbol)continue;
   const refs=nodes.filter(candidate=>ts.isIdentifier(candidate)&&candidate!==decl.name&&checker.getSymbolAtLocation(candidate)===symbol);
   if(refs.length!==1)continue;
   const use=consumed(refs[0]);
   // Only classify a straight-line, immediately following consumer.
   // Conditional/nested reads and intervening control flow cannot prove use.
   const declarationStatement=decl.parent.parent;
   const consumer=unwrap(refs[0]).parent;
   const consumerStatement=use==='RETURNED'?consumer:consumer?.parent;
   const block=declarationStatement.parent;
   if(!ts.isVariableStatement(declarationStatement)||!ts.isBlock(block)||
      !consumerStatement||consumerStatement.parent!==block||
      block.statements.indexOf(consumerStatement)!==block.statements.indexOf(declarationStatement)+1||
      (use==='AWAITED'&&!ts.isExpressionStatement(consumerStatement)))continue;
   if(use==='AWAITED'||use==='RETURNED'){
    observation.disposition=use==='AWAITED'?'STORED_AND_AWAITED':'STORED_AND_RETURNED';
    observation.consumerRange=span(refs[0],file);
   }
  }
  // A child direct call is joined only by the real, unshadowed SDK Promise.all
  // of a literal array whose result is itself consumed. Timing stays unknown.
  for(const [aggregate,outer] of byCall){
   if(outer.kind!=='PINNED_PROMISE_ALL'||aggregate.arguments.length!==1||!ts.isArrayLiteralExpression(aggregate.arguments[0]))continue;
   for(const element of aggregate.arguments[0].elements){
    const inner=byCall.get(element);
    if(!inner||inner.kind!=='SUBMITTED_PROMISE_CALL')continue;
    inner.aggregateCallId=outer.id;
    inner.disposition=['AWAITED','RETURNED','STORED_AND_AWAITED','STORED_AND_RETURNED'].includes(outer.disposition)?'JOINED_BY_ALL':'GROUPED_UNRESOLVED';
   }
  }
  const findings=observed.filter(c=>c.disposition==='FLOATING').map(c=>({code:'FLOATING_PROMISE',callId:c.id,range:c.callRange}));
  const incomplete=observed.length===0||observed.some(c=>c.kind==='UNRESOLVED_PROMISE_CALL'||['STORED_UNRESOLVED','UNRESOLVED_CONSUMPTION','GROUPED_UNRESOLVED'].includes(c.disposition));
  return {status:incomplete?'PARTIAL':'ANALYZED',scope,calls:observed,findings,diagnostics:[],...flags,
   limitations:['Direct submitted promise calls and unshadowed pinned Promise.all literal groups only','Static call shape only; no runtime schedule, rejection handling, arbitrary alias/control-flow or concurrency safety proof']};
 }catch{return blocked('ANALYSIS_UNCONFIRMED');}
}
