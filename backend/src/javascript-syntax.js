import {createHash} from 'node:crypto';

const relativePath=path=>typeof path==='string'&&path.length>0&&path.length<=4096&&
 !path.startsWith('/')&&!path.includes('\\')&&!/[\x00-\x1f\x7f]/.test(path)&&
 path.split('/').every(part=>part&&part!=='.'&&part!=='..');
const hash=value=>createHash('sha256').update(value).digest('hex');
const keywords=new Set(['function','class','import','export','const','let','var','async','default']);

function isIdentStart(char){return /[A-Za-z_$]/.test(char);}
function isIdent(char){return /[A-Za-z0-9_$]/.test(char);}

function wordAt(source,index,word){
 if(source.slice(index,index+word.length)!==word)return false;
 const before=index===0?' ':source[index-1];
 const after=source[index+word.length]??' ';
 return !isIdent(before)&&!isIdent(after);
}

/**
 * Bounded JavaScript declaration scan. This is not an ECMAScript grammar,
 * not a TypeScript parser, and it never evaluates source.
 */
export function extractJavaScriptDeclarations(source,path){
 if(!relativePath(path)||typeof source!=='string'||Buffer.byteLength(source)>1024*1024){
  throw Error('Invalid JavaScript source scope');
 }
 const extension=path.slice(path.lastIndexOf('.'));
 if(extension!=='.js'&&extension!=='.mjs'&&extension!=='.cjs'){
  return unsupported(path,source,'Only .js, .mjs and .cjs are accepted by this worker');
 }
 const scan=scanModule(source);
 if(scan.status!=='PARSED')return result(path,source,scan.status,scan.diagnostics);
 return result(path,source,'PARSED',[],scan.nodes,scan.symbols,scan.dependencies);
}

function unsupported(path,source,message){
 return result(path,source,'UNSUPPORTED',[{severity:'info',message}]);
}

function result(path,source,parseStatus,diagnostics,nodes=[],symbols=[],dependencies=[]){
 return {
  schemaVersion:1,status:parseStatus,parseStatus,sourcePath:path,
  sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
  language:'javascript',languageVersion:'bounded-declaration-scan-1',
  topLevelNodes:nodes,symbols,dependencies,
  completedCapabilities:parseStatus==='PARSED'?['DECLARATIONS','IMPORTS','DECLARATION_RANGES']:[],
  diagnostics,coverage:{truncated:false,grammar:'BOUNDED_NOT_ECMA_262'}
 };
}

function scanModule(source){
 const nodes=[],symbols=[],dependencies=[],diagnostics=[];
 let i=0,line=1;
 if(source.startsWith('#!')){while(i<source.length&&source[i]!=='\n')i++;}
 while(i<source.length){
  const skipped=skipSpace(source,i,line);
  i=skipped.i;line=skipped.line;
  if(i>=source.length)break;
  const start=i,startLine=line;
  const statement=readStatement(source,i,line);
  if(!statement.ok)return {status:statement.status,diagnostics:[{severity:'error',message:statement.message}]};
  i=statement.i;line=statement.line;
  if(statement.node){
   nodes.push({...statement.node,startByte:start,endByte:i,startLine,endLine:line});
   if(statement.symbol)symbols.push({...statement.symbol,startByte:start,endByte:i});
   if(statement.dependency)dependencies.push(statement.dependency);
  }
 }
 return {status:'PARSED',nodes,symbols,dependencies,diagnostics};
}

function skipSpace(source,i,line){
 while(i<source.length){
  const char=source[i];
  if(char===' '||char==='\t'||char==='\r'){i++;continue;}
  if(char==='\n'){line++;i++;continue;}
  if(char==='/'&&source[i+1]==='/'){while(i<source.length&&source[i]!=='\n')i++;continue;}
  if(char==='/'&&source[i+1]==='*'){
   i+=2;
   while(i<source.length&&!(source[i]==='*'&&source[i+1]==='/')){
    if(source[i]==='\n')line++;
    i++;
   }
   if(i>=source.length)return {i,line,error:'unterminated comment'};
   i+=2;continue;
  }
  break;
 }
 return {i,line};
}

function readStatement(source,i,line){
 const space=skipSpace(source,i,line);
 if(space.error)return {ok:false,status:'FAILED',message:space.error};
 i=space.i;line=space.line;
 let exported=false,async=false;
 if(wordAt(source,i,'export')){
  exported=true;i+=6;
  const next=skipSpace(source,i,line);
  i=next.i;line=next.line;
  if(wordAt(source,i,'default')){
   i+=7;
   const after=skipSpace(source,i,line);
   i=after.i;line=after.line;
  }
 }
 if(wordAt(source,i,'async')){async=true;i+=5;const next=skipSpace(source,i,line);i=next.i;line=next.line;}
 if(wordAt(source,i,'import'))return readImport(source,i,line);
 if(wordAt(source,i,'function'))return readNamed(source,i,line,'function',exported||async);
 if(wordAt(source,i,'class'))return readNamed(source,i,line,'class',exported);
 if(wordAt(source,i,'const')||wordAt(source,i,'let')||wordAt(source,i,'var')){
  return readBinding(source,i,line,exported);
 }
 return {ok:false,status:'UNSUPPORTED',message:'Top-level statement is outside the bounded JavaScript subset'};
}

function readNamed(source,i,line,kind,exported){
 const keyword=kind==='function'?8:5;
 i+=keyword;
 const space=skipSpace(source,i,line);
 i=space.i;line=space.line;
 if(!isIdentStart(source[i]??''))return {ok:false,status:'UNSUPPORTED',message:`Unnamed ${kind} is outside the bounded subset`};
 const nameStart=i;
 while(isIdent(source[i]??''))i++;
 const name=source.slice(nameStart,i);
 const body=skipBalanced(source,i,line);
 if(!body.ok)return body;
 return {ok:true,i:body.i,line:body.line,node:{kind,name,exported:Boolean(exported)},symbol:{name,kind}};
}

function readBinding(source,i,line,exported){
 const keyword=source.slice(i,i+3)==='var'||source.slice(i,i+3)==='let'?3:5;
 const kind=source.slice(i,i+keyword);
 i+=keyword;
 const space=skipSpace(source,i,line);
 i=space.i;line=space.line;
 if(!isIdentStart(source[i]??''))return {ok:false,status:'UNSUPPORTED',message:'Destructuring is outside the bounded JavaScript subset'};
 const nameStart=i;
 while(isIdent(source[i]??''))i++;
 const name=source.slice(nameStart,i);
 const rest=skipToTerminator(source,i,line);
 if(!rest.ok)return rest;
 return {ok:true,i:rest.i,line:rest.line,node:{kind,name,exported:Boolean(exported)},symbol:{name,kind}};
}

function readImport(source,i,line){
 i+=6;
 const specifier=readSpecifier(source,i,line);
 if(!specifier.ok)return specifier;
 return {ok:true,i:specifier.i,line:specifier.line,node:{kind:'import',name:specifier.name},dependency:{specifier:specifier.name,kind:'import'}};
}

function readSpecifier(source,i,line){
 while(i<source.length){
  const char=source[i];
  if(char==='\n')line++;
  if(char==='\''||char==='"'){
   const quote=char;i++;const start=i;
   while(i<source.length&&source[i]!==quote){if(source[i]==='\\')i+=2;else i++;}
   if(i>=source.length)return {ok:false,status:'FAILED',message:'Unterminated import specifier'};
   const name=source.slice(start,i);i++;
   const rest=skipToTerminator(source,i,line);
   if(!rest.ok)return rest;
   return {ok:true,i:rest.i,line:rest.line,name};
  }
  i++;
 }
 return {ok:false,status:'FAILED',message:'Import specifier was not found'};
}

function skipBalanced(source,i,line){
 let brace=-1,paren=0,bracket=0,template=0;
 while(i<source.length){
  const char=source[i];
  if(char==='\n')line++;
  if(char==='/'&&source[i+1]==='/'&&template===0){while(i<source.length&&source[i]!=='\n')i++;continue;}
  if(char==='/'&&source[i+1]==='*'&&template===0){i+=2;while(i<source.length&&!(source[i]==='*'&&source[i+1]==='/')){if(source[i]==='\n')line++;i++;}if(i>=source.length)return {ok:false,status:'FAILED',message:'Unterminated comment'};i+=2;continue;}
  if((char==='\''||char==='"')&&template===0){const quote=char;i++;while(i<source.length&&source[i]!==quote){if(source[i]==='\\')i+=2;else{if(source[i]==='\n')line++;i++;}}if(i>=source.length)return {ok:false,status:'FAILED',message:'Unterminated string'};i++;continue;}
  if(char==='`'){template=template===0?1:0;i++;continue;}
  if(char==='{'&&template===0){if(brace<0)brace=1;else brace++;}
  else if(char==='}'&&template===0){brace--;if(brace===0&&paren===0&&bracket===0)return {ok:true,i:i+1,line};}
  else if(char==='('&&template===0)paren++;
  else if(char===')'&&template===0)paren--;
  else if(char==='['&&template===0)bracket++;
  else if(char===']'&&template===0)bracket--;
  if(brace<0&&char===';')return {ok:true,i:i+1,line};
  i++;
 }
 return brace<0?{ok:true,i,line}:{ok:false,status:'FAILED',message:'Unbalanced declaration'};
}

function skipToTerminator(source,i,line){
 let paren=0,bracket=0,brace=0,template=0;
 while(i<source.length){
  const char=source[i];
  if(char==='\n')line++;
  if(char==='\''||char==='"'){const quote=char;i++;while(i<source.length&&source[i]!==quote){if(source[i]==='\\')i+=2;else{if(source[i]==='\n')line++;i++;}}if(i>=source.length)return {ok:false,status:'FAILED',message:'Unterminated string'};i++;continue;}
  if(char==='`'){template=template===0?1:0;i++;continue;}
  if(template){i++;continue;}
  if(char==='(')paren++;
  else if(char===')')paren--;
  else if(char==='[')bracket++;
  else if(char===']')bracket--;
  else if(char==='{')brace++;
  else if(char==='}')brace--;
  else if(char===';'&&paren===0&&bracket===0&&brace===0)return {ok:true,i:i+1,line};
  else if(char==='\n'&&paren===0&&bracket===0&&brace===0){
   const next=skipSpace(source,i,line);
   if(keywords.has(word(source,next.i)))return {ok:true,i,line};
  }
  i++;
 }
 return {ok:true,i,line};
}

function word(source,index){
 let end=index;
 while(isIdent(source[end]??''))end++;
 return source.slice(index,end);
}
