import {createHash,verify} from 'node:crypto';
import {constants,lstatSync} from 'node:fs';
import {open} from 'node:fs/promises';
import {dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {requireProtectedDatabase} from './protected-config.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[0-9a-f]{64}$/;
const custom=/^custom:[a-z][a-z0-9-]{1,63}$/,id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/,symbol=/^[a-z][a-z0-9_]{0,31}$/;
const kinds=new Set(['identifier','integer','boolean','string']);
const exact=(v,keys)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join(',')===keys;
const matches=(v,p)=>typeof v==='string'&&p.test(v);
const flags={executedCustomerSource:false,executionAuthorized:false,productionReady:false,deploymentAuthorized:false,qualification:'SCOPED_DECLARATIVE_STATIC_ONLY'};
const view=(status,fields={})=>({status,...fields,...flags});
const applicationId=0x544c4453;
function scopeOf(scope){
 if(!exact(scope,'projectId,tenantId')||!matches(scope.tenantId,id)||!matches(scope.projectId,id))throw Error('Protected custom dialect scope required');
 return {tenantId:scope.tenantId,projectId:scope.projectId};
}
function normalizeGrammar(grammar){
 if(!exact(grammar,'rules')||!Array.isArray(grammar.rules)||grammar.rules.length<1||grammar.rules.length>32)throw Error('Invalid bounded declarative grammar');
 const words=new Set();
 const rules=grammar.rules.map(rule=>{
  if(!exact(rule,'fields,keyword')||!matches(rule.keyword,symbol)||words.has(rule.keyword)||!Array.isArray(rule.fields)||rule.fields.length<1||rule.fields.length>8)throw Error('Invalid declarative rule');
  words.add(rule.keyword);const seen=new Set();
  const fields=rule.fields.map(f=>{
   if(!exact(f,'kind,name')||!matches(f.name,symbol)||seen.has(f.name)||!kinds.has(f.kind))throw Error('Invalid declarative field');
   seen.add(f.name);return {name:f.name,kind:f.kind};
  });
  // Every record has an explicit unique identity, scoped to its keyword.
  if(fields[0].kind!=='identifier')throw Error('First field must be record identity');
  return {keyword:rule.keyword,fields};
 }).sort((a,b)=>a.keyword.localeCompare(b.keyword));
 return {rules};
}
export function prepareDeclarativeDslManifest(input={}){
 if(!exact(input,'generation,grammar,languageId,licenseId,scope,specificationSha256,state,version')||
 !matches(input.languageId,custom)||!matches(input.version,/^(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})\.(?:0|[1-9]\d{0,5})$/)||
 !matches(input.licenseId,/^(?:MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|GPL-3\.0-only|GPL-3\.0-or-later|LicenseRef-[A-Za-z0-9.-]{1,80})$/)||
 !matches(input.specificationSha256,sha)||!Number.isSafeInteger(input.generation)||input.generation<1||!['ACTIVE','REVOKED'].includes(input.state))throw Error('Invalid custom dialect manifest');
 const grammar=normalizeGrammar(input.grammar);
 return {schemaVersion:1,languageId:input.languageId,version:input.version,licenseId:input.licenseId,specificationSha256:input.specificationSha256,scope:scopeOf(input.scope),grammar,
  grammarSha256:hash(JSON.stringify(grammar)),generation:input.generation,state:input.state,capability:'STATIC_DECLARATIVE_RECORDS_ONLY'};
}
function canonical(body){
 if(!exact(body,'capability,generation,grammar,grammarSha256,languageId,licenseId,schemaVersion,scope,specificationSha256,state,version')||body.schemaVersion!==1||body.capability!=='STATIC_DECLARATIVE_RECORDS_ONLY')throw Error('Invalid signed custom dialect manifest');
 const {schemaVersion,grammarSha256,capability,...rest}=body,n=prepareDeclarativeDslManifest(rest);
 if(n.grammarSha256!==grammarSha256)throw Error('Custom grammar digest mismatch');
 return n;
}
export function dslManifestPayload(body){return Buffer.from('TestLab protected declarative dialect v1\0'+JSON.stringify(canonical(body)));}
const keyDigest=k=>hash(k.export({type:'spki',format:'der'}));
function authenticated(envelope,keys){
 if(!exact(envelope,'body,operatorSignature,reviewerSignature'))throw Error('Invalid custom dialect envelope');
 const body=canonical(envelope.body),payload=dslManifestPayload(body);
 for(const [key,sig] of [[keys.operatorPublicKey,envelope.operatorSignature],[keys.reviewerPublicKey,envelope.reviewerSignature]]){
  if(!matches(sig,/^[A-Za-z0-9+/]{86}==$/)||Buffer.from(sig,'base64').toString('base64')!==sig||!verify(null,payload,key,Buffer.from(sig,'base64')))throw Error('Custom dialect signature invalid');
 }
 return body;
}
function canonicalCheckpoint(body){
 if(!exact(body,'generation,historySha256,languageId,manifestSha256,schemaVersion,scope,state')||body.schemaVersion!==1||
    !matches(body.languageId,custom)||!Number.isSafeInteger(body.generation)||body.generation<1||!['ACTIVE','REVOKED'].includes(body.state)||
    !matches(body.historySha256,sha)||!matches(body.manifestSha256,sha))throw Error('Invalid external dialect checkpoint');
 return {schemaVersion:1,languageId:body.languageId,scope:scopeOf(body.scope),generation:body.generation,state:body.state,manifestSha256:body.manifestSha256,historySha256:body.historySha256};
}
export function dslCheckpointPayload(body){return Buffer.from('TestLab external dialect checkpoint v1\0'+JSON.stringify(canonicalCheckpoint(body)));}
function checkedCheckpoint(envelope,keys){
 if(!exact(envelope,'body,operatorSignature,reviewerSignature'))throw Error('Invalid dialect checkpoint envelope');
 const body=canonicalCheckpoint(envelope.body),payload=dslCheckpointPayload(body);
 for(const [key,sig] of [[keys.operatorPublicKey,envelope.operatorSignature],[keys.reviewerPublicKey,envelope.reviewerSignature]]){
  if(!matches(sig,/^[A-Za-z0-9+/]{86}==$/)||Buffer.from(sig,'base64').toString('base64')!==sig||!verify(null,payload,key,Buffer.from(sig,'base64')))throw Error('External dialect checkpoint signature invalid');
 }
 return body;
}
function checkpointOf(out){
 const last=out.at(-1);if(!last)return null;
 return canonicalCheckpoint({schemaVersion:1,languageId:last.languageId,scope:last.scope,generation:last.generation,state:last.state,
 manifestSha256:hash(dslManifestPayload(last)),historySha256:hash(JSON.stringify(out.map(body=>hash(dslManifestPayload(body)))))});
}
const identityFields=({generation,state,...rest})=>hash(JSON.stringify(rest));
const artifactFields=body=>body.grammarSha256;
function advancesVersion(next,prior){const a=next.split('.').map(Number),b=prior.split('.').map(Number);for(let i=0;i<3;i++){if(a[i]!==b[i])return a[i]>b[i];}return false;}
function parseRecords(source,grammar){
 if(typeof source!=='string'||Buffer.byteLength(source)>32768||source.length<1||source.includes('\0')||/[^\x09\x0a\x20-\x7e]/.test(source))throw Error('SOURCE_OUTSIDE_FIXED_GRAMMAR');
 const lines=source.split('\n');if(lines.length>257)throw Error('RECORD_BUDGET');
 const rules=new Map(grammar.rules.map(r=>[r.keyword,r])),records=[],seen=new Set();
 for(const [index,line] of lines.entries()){
  if(!line.trim())continue;
  if(line.length>1024||records.length>=256)throw Error('RECORD_BUDGET');
  const start=/^\s*([a-z][a-z0-9_]{0,31})/.exec(line);const rule=rules.get(start?.[1]);if(!rule)throw Error('UNKNOWN_RECORD');
  let pos=start[0].length;const fields=[];
  for(const field of rule.fields){
   const spaces=/^[ \t]+/.exec(line.slice(pos));if(!spaces)throw Error('FIELD_REQUIRED');pos+=spaces[0].length;
   if(!line.startsWith(field.name+'=',pos))throw Error('FIELD_MISMATCH');pos+=field.name.length+1;
   const from=pos;let raw,value;
   if(field.kind==='string'){
    const m=/^"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"/.exec(line.slice(pos));if(!m||m[0].length>384)throw Error('INVALID_STRING');raw=m[0];value=JSON.parse(raw);
    if(typeof value!=='string'||value.length>128||!value.isWellFormed()||/[\x00-\x1f\x7f]/.test(value))throw Error('INVALID_STRING');
   }else{
    const m=/^[^ \t]+/.exec(line.slice(pos));if(!m)throw Error('FIELD_VALUE_REQUIRED');raw=m[0];
    if(field.kind==='identifier'){if(!matches(raw,/^[A-Za-z][A-Za-z0-9_-]{0,63}$/))throw Error('INVALID_IDENTIFIER');value=raw;}
    else if(field.kind==='integer'){if(!matches(raw,/^-?(?:0|[1-9][0-9]{0,15})$/)||raw==='-0'||!Number.isSafeInteger(Number(raw)))throw Error('INVALID_INTEGER');value=Number(raw);}
    else{if(!['true','false'].includes(raw))throw Error('INVALID_BOOLEAN');value=raw==='true';}
   }
   pos+=raw.length;fields.push({name:field.name,kind:field.kind,value,range:{line:index+1,start:from,end:pos}});
  }
  if(line.slice(pos).trim())throw Error('TRAILING_SOURCE');
  const identity=rule.keyword+'\0'+fields[0].value;if(seen.has(identity))throw Error('DUPLICATE_RECORD_IDENTITY');seen.add(identity);
  records.push({keyword:rule.keyword,line:index+1,fields});
 }
 if(!records.length)throw Error('EMPTY_RECORD_SET');
 return records;
}
export async function openDeclarativeDslRegistry({path,workspaceRoot,operatorPublicKey,reviewerPublicKey}={}){
 const keys={operatorPublicKey,reviewerPublicKey};
 if(![operatorPublicKey,reviewerPublicKey].every(k=>k?.type==='public'&&k.asymmetricKeyType==='ed25519')||operatorPublicKey.equals(reviewerPublicKey))throw Error('Distinct custom dialect authority keys required');
 await requireProtectedDatabase(path,workspaceRoot);
 try{const file=await open(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);await file.close();}catch(e){if(e.code!=='EEXIST')throw e;}
 const marker=JSON.stringify([keyDigest(operatorPublicKey),keyDigest(reviewerPublicKey)]);
 const identify=()=>{const file=lstatSync(path,{bigint:true}),parent=lstatSync(dirname(path),{bigint:true});
  if(!file.isFile()||file.nlink!==1n||(file.mode&0o077n)!==0n||Number(file.uid)!==process.getuid?.()||!parent.isDirectory()||(parent.mode&0o077n)!==0n||Number(parent.uid)!==process.getuid?.())throw Error('Protected custom dialect store required');
  return [file.dev,file.ino,parent.dev,parent.ino].map(String).join(':');};
 const born=identify();
 function safety(){if(identify()!==born)throw Error('Custom dialect database identity changed');for(const suffix of ['-journal','-wal','-shm']){
  try{let f=lstatSync(path+suffix,{bigint:true});if(suffix==='-journal'&&f.isFile()&&f.nlink===0n)f=lstatSync(path+suffix,{bigint:true});
   if(suffix!=='-journal'||!f.isFile()||f.nlink!==1n||(f.mode&0o077n)!==0n||Number(f.uid)!==process.getuid?.())throw Error('Unsafe custom dialect sidecar');
  }catch(e){if(e.code!=='ENOENT')throw e;}
 }}
 safety();const db=new DatabaseSync(path);
 function tx(fn){safety();db.exec('BEGIN IMMEDIATE');try{const result=fn();safety();db.exec('COMMIT');return result;}catch(e){db.exec('ROLLBACK');throw e;}}
 try{
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
  if(db.prepare('PRAGMA journal_mode').get().journal_mode!=='delete')throw Error('Dedicated rollback dialect store required');
  tx(()=>{const app=db.prepare('PRAGMA application_id').get().application_id,version=db.prepare('PRAGMA user_version').get().user_version;
   if(app===0&&version===0&&!db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get()){
    db.exec(`PRAGMA application_id=${applicationId}; PRAGMA user_version=1;
     CREATE TABLE dialect_authority(id INTEGER PRIMARY KEY CHECK(id=1),value TEXT NOT NULL) STRICT;
     CREATE TABLE dialect_history(tenant TEXT NOT NULL,project TEXT NOT NULL,language TEXT NOT NULL,generation INTEGER NOT NULL,state TEXT NOT NULL,artifact TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,operator TEXT NOT NULL,reviewer TEXT NOT NULL,PRIMARY KEY(tenant,project,language,generation)) STRICT;`);
    db.prepare('INSERT INTO dialect_authority VALUES(1,?)').run(marker);
   }else if(app!==applicationId||version!==1)throw Error('Dedicated custom dialect store required');
   if(db.prepare('SELECT value FROM dialect_authority WHERE id=1').get()?.value!==marker)throw Error('Custom dialect authority changed');
  });
 }catch(e){db.close();throw e;}
 const keyFor=(scope,language)=>[scope.tenantId,scope.projectId,language];
 const rows=db.prepare('SELECT * FROM dialect_history WHERE tenant=? AND project=? AND language=? ORDER BY generation LIMIT 257');
 const add=db.prepare('INSERT INTO dialect_history VALUES(?,?,?,?,?,?,?,?,?,?)');
 function history(scope,language){
  if(db.prepare('SELECT value FROM dialect_authority WHERE id=1').get()?.value!==marker)throw Error('Dialect authority changed');
  const found=rows.all(...keyFor(scope,language));if(found.length>256)throw Error('Dialect history budget');
  const out=[],revoked=new Set();
  for(const row of found){
   const body=authenticated({body:JSON.parse(row.body),operatorSignature:row.operator,reviewerSignature:row.reviewer},keys),prior=out.at(-1),digest=hash(dslManifestPayload(body)),artifact=artifactFields(body);
   if(JSON.stringify(body)!==row.body||row.digest!==digest||row.artifact!==artifact||row.generation!==body.generation||row.generation!==out.length+1||row.state!==body.state||body.languageId!==language||JSON.stringify(body.scope)!==JSON.stringify(scope))throw Error('Dialect journal integrity mismatch');
   if(body.state==='REVOKED'){if(prior?.state!=='ACTIVE'||identityFields(prior)!==identityFields(body))throw Error('Dialect revocation chain mismatch');revoked.add(artifact);}
   else if(revoked.has(artifact)||prior&&!advancesVersion(body.version,prior.version))throw Error('Revoked or rolled-back dialect artifact replay');
   out.push(body);
  }
  return {out,revoked};
 }
 return Object.freeze({
  apply(envelope){const body=authenticated(envelope,keys),digest=hash(dslManifestPayload(body));return tx(()=>{
   const {out,revoked}=history(body.scope,body.languageId),prior=out.at(-1),artifact=artifactFields(body);
   if(prior?.generation===body.generation){if(hash(dslManifestPayload(prior))!==digest)throw Error('Conflicting dialect generation');return view('IDEMPOTENT',{manifestSha256:digest});}
   if(body.generation!==(prior?.generation??0)+1||out.length>=256)throw Error('Stale or skipped dialect generation');
   if(body.state==='REVOKED'){if(prior?.state!=='ACTIVE'||identityFields(prior)!==identityFields(body))throw Error('Dialect revocation scope mismatch');}
   else if(revoked.has(artifact))throw Error('Previously revoked dialect artifact cannot be reenrolled');
   else if(prior&&!advancesVersion(body.version,prior.version))throw Error('Custom dialect version must increase');
   add.run(...keyFor(body.scope,body.languageId),body.generation,body.state,artifact,JSON.stringify(body),digest,envelope.operatorSignature,envelope.reviewerSignature);
   return view(body.state==='ACTIVE'?'REGISTERED':'REVOKED',{manifestSha256:digest});});},
  checkpoint(request={}){
   if(!exact(request,'languageId,scope')||!matches(request.languageId,custom))return view('INVALID_REQUEST');
   const scope=scopeOf(request.scope);return tx(()=>{const {out}=history(scope,request.languageId),body=checkpointOf(out);
    return body?view('LOCAL_CHECKPOINT_OBSERVED',{body}):view('NOT_ENROLLED');});
  },
  analyze(request={}){if(!request||!['expectedManifestSha256,languageId,scope,source','checkpoint,expectedManifestSha256,languageId,scope,source'].includes(Object.keys(request).sort().join(','))||!matches(request.languageId,custom)||!matches(request.expectedManifestSha256,sha))return view('INVALID_REQUEST');
   let scope,checkpoint;try{scope=scopeOf(request.scope);if(Object.hasOwn(request,'checkpoint'))checkpoint=checkedCheckpoint(request.checkpoint,keys);}catch{return view('INVALID_REQUEST');}
   return tx(()=>{const {out}=history(scope,request.languageId),active=out.at(-1);
    if(checkpoint&&JSON.stringify(checkpointOf(out))!==JSON.stringify(checkpoint))return view('EXTERNAL_CHECKPOINT_MISMATCH');
    if(!active)return view('NOT_ENROLLED');if(active.state==='REVOKED')return view('REVOKED');
    const checkpointStatus=checkpoint?'EXACT_SIGNED_CHECKPOINT_MATCHED':'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED';
    const manifestSha256=hash(dslManifestPayload(active));if(manifestSha256!==request.expectedManifestSha256)return view('MANIFEST_MISMATCH');
    try{const records=parseRecords(request.source,active.grammar);return view('DECLARATIVE_RECORDS_VALID',{manifestSha256,checkpointStatus,sourceSha256:hash(request.source),records});}
    catch(e){return view('DECLARATIVE_RECORDS_REJECTED',{manifestSha256,reason:['SOURCE_OUTSIDE_FIXED_GRAMMAR','RECORD_BUDGET','UNKNOWN_RECORD','FIELD_REQUIRED','FIELD_MISMATCH','INVALID_STRING','FIELD_VALUE_REQUIRED','INVALID_IDENTIFIER','INVALID_INTEGER','INVALID_BOOLEAN','TRAILING_SOURCE','DUPLICATE_RECORD_IDENTITY','EMPTY_RECORD_SET'].includes(e.message)?e.message:'INVALID_SOURCE'});}
   });
  },close(){db.close();}
 });
}
