import {createHash} from 'node:crypto';

const sha=/^[a-f0-9]{64}$/;
const id=/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$/;
const language=/^[a-z0-9][a-z0-9._+-]{0,63}$/;
const pathOK=p=>typeof p==='string'&&p.length>0&&p.length<=4096&&!p.includes('\\')&&!p.includes('\0')&&!p.startsWith('/')&&p.split('/').every(part=>part&&part!=='.'&&part!=='..');
const digest=v=>typeof v==='string'&&sha.test(v);
const text=(v,max=1024)=>typeof v==='string'&&v.trim().length>0&&v.length<=max;
const integer=(v,min,max)=>Number.isSafeInteger(v)&&v>=min&&v<=max;
const hash=value=>createHash('sha256').update(value).digest('hex');
const compare=(a,b)=>a<b?-1:a>b?1:0;
const parseStates=new Set(['PARSED','PARTIAL','FAILED','UNSUPPORTED']);
const resolutions=new Set(['RESOLVED','AMBIGUOUS','UNRESOLVED']);
const dependencyStates=new Set(['RESOLVED_INTERNAL','RESOLVED_EXTERNAL','UNRESOLVED']);
const inventoryStates=new Set(['PENDING','INDEXED','UNREADABLE','EXCLUDED','UNSUPPORTED']);
const capabilities=new Set(['AST','SYMBOLS','REFERENCES','IMPORTS','TYPE_INFORMATION','CONTROL_FLOW','DATA_FLOW','MACROS','GENERATED_CODE','CROSS_LANGUAGE_LINKS']);

function fail(message){throw new TypeError(message);}
function deepFreeze(value){
 if(value&&typeof value==='object'&&!Object.isFrozen(value)){
  Object.freeze(value);
  for(const child of Object.values(value))deepFreeze(child);
 }
 return value;
}
function canonical(value){
 if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';
 if(value&&typeof value==='object'){
  return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';
 }
 return JSON.stringify(value);
}
function validateToolchain(toolchain,state,runtimeBound){
 if(state==='UNSUPPORTED'){
  if(toolchain===null||toolchain===undefined)return null;
  if(!runtimeBound)fail('Unsupported source must not claim a parser toolchain');
 }
 if(!toolchain||!text(toolchain.analyzerId,128)||!text(toolchain.analyzerVersion,128)||
    !digest(toolchain.analyzerSha256)||(runtimeBound&&!digest(toolchain.runtimeSha256))||!text(toolchain.grammarId,128)||
    !text(toolchain.grammarVersion,128)||!digest(toolchain.grammarSha256)){
  fail('Parsed source requires exact analyzer and grammar identity and digests');
 }
 return {
  analyzerId:toolchain.analyzerId,analyzerVersion:toolchain.analyzerVersion,
  analyzerSha256:toolchain.analyzerSha256,
  ...(runtimeBound?{runtimeSha256:toolchain.runtimeSha256}:{}),grammarId:toolchain.grammarId,
  grammarVersion:toolchain.grammarVersion,grammarSha256:toolchain.grammarSha256
 };
}
function validateRange(row,file,label){
 if(!integer(row.startByte,0,file.bytes)||!integer(row.endByte,row.startByte+1,file.bytes)||
    !integer(row.startLine,1,Number.MAX_SAFE_INTEGER)||!integer(row.endLine,row.startLine,Number.MAX_SAFE_INTEGER)){
  fail('Invalid '+label+' source range');
 }
}
function canonicalCapabilities(input){
 if(!Array.isArray(input)||input.length>capabilities.size)fail('Invalid parser capability list');
 const values=[...input];
 if(values.some(x=>!capabilities.has(x))||new Set(values).size!==values.length)fail('Unknown or duplicate parser capability');
 return values.sort();
}

const pythonName=value=>text(value,1024)&&/^[_\p{XID_Start}][_\p{XID_Continue}]*$/u.test(value)&&
 value===value.normalize('NFKC');
const importFields=new Set(['dependencyId','fromPath','sourceSha256','toPath','kind','status','requested',
 'unresolvedReason','externalRef','startByte','endByte','startLine','endLine','importedMembers']);

// CPython supplies the statement span for each module in a plain import,
// and one ordered list of members per from-import. Its ID does not include
// aliases. Keep those names in the canonical bundle as separate evidence.
function pythonImport(edge,source){
 const {dependencyId,requested,startByte,endByte,startLine,endLine}=edge;
 if(source.language!=='python'||source.toolchain.analyzerId!=='testlab-python-ast'||
    edge.kind!=='PYTHON_IMPORT'||edge.status!=='UNRESOLVED'||Object.keys(edge).some(key=>!importFields.has(key))||
    (Object.hasOwn(edge,'sourceSha256')&&edge.sourceSha256!==source.sourceSha256)){
  fail('Invalid Python import source or producer');
 }
 validateRange(edge,source,'Python import');
 if(dependencyId!==hash(JSON.stringify([source.path,edge.kind,requested,startByte,endByte]))){
  fail('Invalid Python import identifier');
 }
 const hasMembers=Object.hasOwn(edge,'importedMembers');
 const module=requested.replace(/^\.+/,'');
 if((!hasMembers&&requested!==module)||(module&&!module.split('.').every(pythonName))){
  fail('Invalid Python import module');
 }
 const location={dependencyId,sourceSha256:source.sourceSha256,startByte,endByte,startLine,endLine};
 if(!hasMembers)return location;
 const members=edge.importedMembers;
 if(!Array.isArray(members)||!integer(members.length,1,4096))fail('Invalid Python import member count');
 const importedMembers=Array.from(members,member=>{
  if(!member||typeof member!=='object'||Object.keys(member).length!==2||
     !Object.hasOwn(member,'name')||!Object.hasOwn(member,'alias')||
     (member.name==='*'?members.length!==1||member.alias!==null:!pythonName(member.name))||
     (member.alias!==null&&!pythonName(member.alias)))fail('Invalid Python import member');
  return {name:member.name,alias:member.alias};
 });
 return {...location,importedMembers};
}

/**
 * Validates and canonically binds parser-produced semantic index records to
 * immutable source and toolchain identities. It does not parse code, prove
 * semantic correctness, or independently authenticate the producer.
 */
export function createSemanticEvidenceBundle({
 schemaVersion,tenantId,runId,revisionSha256,inventoryDigest,policySha256,inventoryEntries,sourceFiles,
 symbols=[],references=[],dependencies=[],completedCapabilities=[]
}={}){
 if(!text(tenantId,96)||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(tenantId)||
    !text(runId,96)||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(runId)||
    ![revisionSha256,inventoryDigest,policySha256].every(digest)||
    !Array.isArray(inventoryEntries)||inventoryEntries.length<1||inventoryEntries.length>1000000||
    !Array.isArray(sourceFiles)||sourceFiles.length>1000000||
    !Array.isArray(symbols)||symbols.length>2000000||
    !Array.isArray(references)||references.length>4000000||
    !Array.isArray(dependencies)||dependencies.length>4000000){
  fail('Invalid semantic evidence scope or collection budget');
 }
 const hasRuntimeBoundFields=sourceFiles.some(file=>file?.toolchain?.runtimeSha256!==undefined)||
  symbols.some(symbol=>symbol?.visibilityBasis!=null)||dependencies.some(edge=>edge?.requested!=null);
 const version=schemaVersion??(hasRuntimeBoundFields?2:1);
 if(![1,2,3].includes(version)||(version===1&&hasRuntimeBoundFields))fail('Invalid semantic evidence schema version');
 const runtimeBound=version>=2;
 const canonicalInventoryEntries=inventoryEntries.map(entry=>{
  const unavailable=['UNREADABLE','EXCLUDED','UNSUPPORTED'].includes(entry?.status);
  if(!pathOK(entry?.path)||!inventoryStates.has(entry.status)||
     !(entry.sha256===null&&unavailable||digest(entry.sha256))||
     !(entry.bytes===null&&unavailable||integer(entry.bytes,0,Number.MAX_SAFE_INTEGER))||
     !(entry.reason===null||typeof entry.reason==='string'&&entry.reason.length<=1024)){
   fail('Invalid immutable inventory entry');
  }
  return {path:entry.path,sha256:entry.sha256,bytes:entry.bytes,status:entry.status,reason:entry.reason};
 }).sort((a,b)=>Buffer.compare(Buffer.from(a.path),Buffer.from(b.path)));
 if(new Set(canonicalInventoryEntries.map(entry=>entry.path)).size!==canonicalInventoryEntries.length)fail('Duplicate immutable inventory path');
 const inventoryHash=createHash('sha256').update(revisionSha256+'\n');
 for(const entry of canonicalInventoryEntries)inventoryHash.update(JSON.stringify(entry)+'\n');
 if(inventoryHash.digest('hex')!==inventoryDigest)fail('Semantic evidence inventory digest mismatch');
 const indexedEntries=new Map(canonicalInventoryEntries.filter(entry=>entry.status==='INDEXED').map(entry=>[entry.path,entry]));
 if(sourceFiles.length!==indexedEntries.size)fail('Semantic parser coverage does not account for every indexed source file');
 const files=new Map();
 const canonicalFiles=sourceFiles.map(file=>{
  const inventoryEntry=indexedEntries.get(file?.path);
  if(!pathOK(file?.path)||files.has(file.path)||!inventoryEntry||
     file.sourceSha256!==inventoryEntry.sha256||file.bytes!==inventoryEntry.bytes||
     !digest(file.sourceSha256)||!integer(file.bytes,0,Number.MAX_SAFE_INTEGER)||!language.test(file.language??'')||
     !text(file.languageVersion,128)||!Array.isArray(file.frameworks)||file.frameworks.length>64||
     file.frameworks.some(x=>!text(x,128))||new Set(file.frameworks).size!==file.frameworks.length||
     !parseStates.has(file.parseStatus))fail('Invalid source inventory record');
  const normalized={
   path:file.path,sourceSha256:file.sourceSha256,bytes:file.bytes,language:file.language,
   languageVersion:file.languageVersion,frameworks:[...file.frameworks].sort(),
   parseStatus:file.parseStatus,toolchain:validateToolchain(file.toolchain,file.parseStatus,runtimeBound)
  };
  files.set(file.path,normalized);
  return normalized;
 }).sort((a,b)=>compare(a.path,b.path));
 const symbolMap=new Map();
 const canonicalSymbols=symbols.map(symbol=>{
  const file=files.get(symbol?.path);
  if(!file||file.parseStatus!=='PARSED'&&file.parseStatus!=='PARTIAL'||
     !text(symbol.symbolId,128)||symbolMap.has(symbol.symbolId)||!text(symbol.name,1024)||
     !text(symbol.kind,128)||symbol.sourceSha256!==file.sourceSha256||
     !integer(symbol.startByte,0,file.bytes)||!integer(symbol.endByte,symbol.startByte+1,file.bytes)||
     !integer(symbol.startLine,1,Number.MAX_SAFE_INTEGER)||!integer(symbol.endLine,symbol.startLine,Number.MAX_SAFE_INTEGER)||
     (symbol.scopeId!==null&&symbol.scopeId!==undefined&&!text(symbol.scopeId,128))||
     (symbol.visibilityBasis!==null&&symbol.visibilityBasis!==undefined&&!text(symbol.visibilityBasis,128))||
     typeof symbol.exported!=='boolean')fail('Invalid semantic symbol record');
  const normalized={
   symbolId:symbol.symbolId,name:symbol.name,kind:symbol.kind,path:symbol.path,
   sourceSha256:symbol.sourceSha256,startByte:symbol.startByte,endByte:symbol.endByte,
   startLine:symbol.startLine,endLine:symbol.endLine,scopeId:symbol.scopeId??null,exported:symbol.exported,
   ...(runtimeBound?{visibilityBasis:symbol.visibilityBasis??null}:{})
  };
  symbolMap.set(normalized.symbolId,normalized);
  return normalized;
 }).sort((a,b)=>compare(a.symbolId,b.symbolId));
 for(const symbol of canonicalSymbols){
  if(symbol.scopeId!==null&&!symbolMap.has(symbol.scopeId))fail('Symbol scope references an unknown symbol');
 }
 const canonicalReferences=references.map(reference=>{
  const file=files.get(reference?.path);
  if(!file||!['PARSED','PARTIAL'].includes(file.parseStatus)||
     !text(reference.referenceId,128)||!text(reference.name,1024)||!text(reference.kind,128)||
     reference.sourceSha256!==file.sourceSha256||!Array.isArray(reference.targetSymbolIds)||
     reference.targetSymbolIds.length>128||new Set(reference.targetSymbolIds).size!==reference.targetSymbolIds.length||
     reference.targetSymbolIds.some(target=>!symbolMap.has(target))||!resolutions.has(reference.resolution)){
   fail('Invalid semantic reference record');
  }
  const targets=[...reference.targetSymbolIds].sort();
  if(reference.resolution==='RESOLVED'&&targets.length!==1||
     reference.resolution==='AMBIGUOUS'&&targets.length<2||
     reference.resolution==='UNRESOLVED'&&(targets.length!==0||!text(reference.unresolvedReason,512))){
   fail('Reference resolution contradicts its target evidence');
  }
  validateRange(reference,file,'reference');
  return {
   referenceId:reference.referenceId,name:reference.name,kind:reference.kind,path:reference.path,
   sourceSha256:reference.sourceSha256,startByte:reference.startByte,endByte:reference.endByte,
   startLine:reference.startLine,endLine:reference.endLine,resolution:reference.resolution,
   targetSymbolIds:targets,unresolvedReason:reference.resolution==='UNRESOLVED'?reference.unresolvedReason:null
  };
 }).sort((a,b)=>compare(a.referenceId,b.referenceId));
 const referenceIds=new Set();
 for(const reference of canonicalReferences){
  if(referenceIds.has(reference.referenceId))fail('Duplicate semantic reference identifier');
  referenceIds.add(reference.referenceId);
 }
 const dependencyKeys=new Set();
 const canonicalDependencies=dependencies.map(edge=>{
  const source=files.get(edge?.fromPath);
  if(!source||!['PARSED','PARTIAL'].includes(source.parseStatus)||!text(edge.kind,128)||!dependencyStates.has(edge.status)){
   fail('Invalid semantic dependency edge');
  }
  const contradictoryResolution=runtimeBound&&(edge.requested!=null||edge.unresolvedReason!=null);
  if(edge.status==='RESOLVED_INTERNAL'&&(!pathOK(edge.toPath)||!files.has(edge.toPath)||edge.externalRef!=null||contradictoryResolution)||
     edge.status==='RESOLVED_EXTERNAL'&&(edge.toPath!=null||!text(edge.externalRef,1024)||contradictoryResolution)||
     edge.status==='UNRESOLVED'&&(edge.toPath!=null||!text(edge.unresolvedReason,512)||
      (runtimeBound&&(edge.externalRef!=null||!text(edge.requested,1024))))){
   fail('Dependency resolution contradicts its evidence');
  }
  const normalized={
   fromPath:edge.fromPath,toPath:edge.toPath??null,kind:edge.kind,status:edge.status,
   externalRef:edge.status==='RESOLVED_EXTERNAL'?edge.externalRef:null,
   ...(runtimeBound?{requested:edge.status==='UNRESOLVED'?edge.requested:null}:{}),
   unresolvedReason:edge.status==='UNRESOLVED'?edge.unresolvedReason:null
  };
  if(version===3&&(edge.kind==='PYTHON_IMPORT'||source.toolchain.analyzerId==='testlab-python-ast')){
   Object.assign(normalized,pythonImport(edge,source));
  }
  const key=normalized.dependencyId??canonical(normalized);
  if(dependencyKeys.has(key))fail('Duplicate semantic dependency edge');
  dependencyKeys.add(key);
  return normalized;
 }).sort((a,b)=>compare(canonical(a),canonical(b)));
 const caps=canonicalCapabilities(completedCapabilities);
 const coverage={
  inventoriedFiles:canonicalInventoryEntries.length,
  indexedFiles:indexedEntries.size,
  pendingFiles:canonicalInventoryEntries.filter(f=>f.status==='PENDING').length,
  unreadableFiles:canonicalInventoryEntries.filter(f=>f.status==='UNREADABLE').length,
  excludedFiles:canonicalInventoryEntries.filter(f=>f.status==='EXCLUDED').length,
  unsupportedInventoryFiles:canonicalInventoryEntries.filter(f=>f.status==='UNSUPPORTED').length,
  parsedFiles:canonicalFiles.filter(f=>f.parseStatus==='PARSED').length,
  partialFiles:canonicalFiles.filter(f=>f.parseStatus==='PARTIAL').length,
  failedFiles:canonicalFiles.filter(f=>f.parseStatus==='FAILED').length,
  unsupportedFiles:canonicalFiles.filter(f=>f.parseStatus==='UNSUPPORTED').length,
  symbols:canonicalSymbols.length,references:canonicalReferences.length,
  unresolvedReferences:canonicalReferences.filter(r=>r.resolution==='UNRESOLVED').length,
  ambiguousReferences:canonicalReferences.filter(r=>r.resolution==='AMBIGUOUS').length,
  dependencies:canonicalDependencies.length,
  unresolvedDependencies:canonicalDependencies.filter(d=>d.status==='UNRESOLVED').length,
  externalDependencies:canonicalDependencies.filter(d=>d.status==='RESOLVED_EXTERNAL').length
 };
 const body={
  schemaVersion:version,evidenceType:'TESTLAB_SOURCE_SEMANTIC_INDEX',tenantId,runId,
  revisionSha256,inventoryDigest,policySha256,inventoryEntries:canonicalInventoryEntries,sourceFiles:canonicalFiles,
  symbols:canonicalSymbols,references:canonicalReferences,dependencies:canonicalDependencies,
  completedCapabilities:caps,coverage,
  limitations:[
   'STRUCTURAL_EVIDENCE_ONLY_NOT_INDEPENDENTLY_AUTHENTICATED',
   'PARSER_OUTPUT_IS_NOT_PROOF_OF_SEMANTIC_CORRECTNESS',
   'UNRESOLVED_AND_UNSUPPORTED_ITEMS_MUST_REMAIN_VISIBLE'
  ]
 };
 return deepFreeze({...body,bundleSha256:hash(canonical(body))});
}

export function verifySemanticEvidenceBundle(bundle){
 if(!bundle||typeof bundle!=='object'||![1,2,3].includes(bundle.schemaVersion)||
    bundle.evidenceType!=='TESTLAB_SOURCE_SEMANTIC_INDEX')return false;
 const {bundleSha256,...body}=bundle;
 if(!digest(bundleSha256))return false;
 try{
  const rebuilt=createSemanticEvidenceBundle(body);
  return rebuilt.bundleSha256===bundleSha256&&canonical(rebuilt)===canonical(bundle);
 }catch{return false;}
}
