import {createHash,createPublicKey,sign,verify} from 'node:crypto';
const hash=x=>createHash('sha256').update(x).digest('hex'),sha=/^[a-f0-9]{64}$/;
const tenantPattern=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sig=/^[A-Za-z0-9+/]{86}==$/,same=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join(',')===k;
const keyDigest=k=>hash(k.export({type:'spki',format:'der'}));
function roles(collector,reviewer){
 if(collector?.type!=='public'||reviewer?.type!=='public'||collector.asymmetricKeyType!=='ed25519'||reviewer.asymmetricKeyType!=='ed25519'||keyDigest(collector)===keyDigest(reviewer))throw Error('Distinct credit checkpoint authorities required');
}
function pem(value){if(typeof value!=='string'||value.length>4096||!value.startsWith('-----BEGIN PUBLIC KEY-----'))throw Error('Protected credit checkpoint public key required');return createPublicKey(value);}
const tablePresent=(db,name)=>Boolean(db.prepare("SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name=?").get(name));
const relevant=`WITH relevant_jobs AS (
 SELECT job_id FROM api_credit_jobs WHERE tenant=?1
 UNION SELECT id FROM api_ownership WHERE kind='execution' AND tenant=?1
 UNION SELECT j.job_id FROM api_execution_jobs j JOIN api_run_reservations r ON r.id=j.reservation_id WHERE r.tenant=?1
)`;
const tables=[
 ['api_credit_mode','SELECT * FROM api_credit_mode ORDER BY id',false,false],
 ['api_credit_accounts','SELECT * FROM api_credit_accounts WHERE tenant=?1 ORDER BY tenant',false,true],
 ['api_credit_events','SELECT * FROM api_credit_events WHERE tenant=?1 ORDER BY rowid',false,true],
 ['api_credit_jobs','SELECT * FROM api_credit_jobs WHERE tenant=?1 ORDER BY job_id',false,true],
 ['api_execution_jobs',relevant+' SELECT * FROM api_execution_jobs WHERE job_id IN (SELECT job_id FROM relevant_jobs) ORDER BY job_id',false,true],
 ['api_ownership',relevant+" SELECT * FROM api_ownership WHERE kind='execution' AND id IN (SELECT job_id FROM relevant_jobs) ORDER BY id",false,true],
 ['api_run_reservations',relevant+' SELECT * FROM api_run_reservations WHERE id IN (SELECT reservation_id FROM api_execution_jobs WHERE job_id IN (SELECT job_id FROM relevant_jobs)) ORDER BY id',false,true],
 ...['api_credit_profile_bindings','api_execution_authority','api_execution_outbox','api_execution_session'].map(n=>[n,relevant+' SELECT * FROM '+n+' WHERE job_id IN (SELECT job_id FROM relevant_jobs) ORDER BY job_id',true,true])
];
const stringify=x=>JSON.stringify(x,(_,v)=>{
 if(typeof v==='bigint')return {$sqliteInteger:v.toString()};
 if(typeof v==='number'&&!Number.isFinite(v)||v instanceof Uint8Array)throw Error('Unsupported ledger field');
 return v;
});
// Compute a bounded logical fingerprint, not the file header or file
// timestamp. Do not include another tenant's unrelated ledger events.
export function creditLedgerLogicalProjection(db,tenantId){
 if(typeof tenantId!=='string'||!tenantPattern.test(tenantId))throw Error('Valid tenant required');
 const result={};let totalRows=0,totalBytes=0;
 for(const [name,sql,optional,scoped] of tables){
  if(!tablePresent(db,name)){if(!optional)throw Error('Missing credit checkpoint store');result[name]={present:false,count:0,sha256:null};continue;}
  const schema=db.prepare('SELECT name,type,"notnull" AS required,pk FROM pragma_table_info(?) ORDER BY cid').all(name);
  if(!schema.length||schema.length>128)throw Error('Checkpoint schema budget');
  const h=createHash('sha256');h.update(stringify(schema)+'\n');
  const query=db.prepare(sql);query.setReadBigInts(true);
  let count=0;
  for(const row of (scoped?query.iterate({'?1':tenantId}):query.iterate())){
   const data=stringify(row);totalBytes+=Buffer.byteLength(data);if(++count>20000||++totalRows>140000||Buffer.byteLength(data)>32768||totalBytes>32*1024*1024)throw Error('Credit logical checkpoint budget');
   h.update(data+'\n');
  }
  result[name]={present:true,count,sha256:h.digest('hex')};
 }
 return {schemaVersion:1,tenantSha256:hash(tenantId),projectionSha256:hash(JSON.stringify(result)),tables:result};
}
function canonicalBody(body){
 if(!same(body,'collectorKeySha256,generation,ledgerSha256,reviewerKeySha256,schemaVersion,tenantSha256')||body.schemaVersion!==1||!Number.isSafeInteger(body.generation)||body.generation<1||![body.collectorKeySha256,body.reviewerKeySha256,body.ledgerSha256,body.tenantSha256].every(x=>typeof x==='string'&&sha.test(x))||body.collectorKeySha256===body.reviewerKeySha256)throw Error('Invalid credit checkpoint');
 return {schemaVersion:1,tenantSha256:body.tenantSha256,generation:body.generation,ledgerSha256:body.ledgerSha256,collectorKeySha256:body.collectorKeySha256,reviewerKeySha256:body.reviewerKeySha256};
}
export function creditCheckpointDigest(body){return hash(JSON.stringify(canonicalBody(body)));}
export function creditCheckpointPayload(body){return Buffer.from('TestLab external current execution-credit checkpoint v1\0'+JSON.stringify(canonicalBody(body)));}
export function signObservedCreditCheckpoint({logical,generation,role,privateKey,collectorPublicKey,reviewerPublicKey}={}){
 roles(collectorPublicKey,reviewerPublicKey);const expected=role==='collector'?collectorPublicKey:role==='reviewer'?reviewerPublicKey:null;
 if(!expected||privateKey?.type!=='private'||privateKey.asymmetricKeyType!=='ed25519'||keyDigest(createPublicKey(privateKey))!==keyDigest(expected))throw Error('Invalid credit checkpoint signer');
 const body=canonicalBody({schemaVersion:1,tenantSha256:logical.tenantSha256,generation,ledgerSha256:logical.projectionSha256,collectorKeySha256:keyDigest(collectorPublicKey),reviewerKeySha256:keyDigest(reviewerPublicKey)});
 return {body,signature:sign(null,creditCheckpointPayload(body),privateKey).toString('base64')};
}
export function verifyCurrentCreditAuthority(config,logical){
 if(!same(config,'collectorPublicKeyPem,envelope,expectedCheckpointSha256,expectedGeneration,reviewerPublicKeyPem')||!Number.isSafeInteger(config.expectedGeneration)||config.expectedGeneration<1||!sha.test(config.expectedCheckpointSha256??'')||!same(config.envelope,'body,collectorSignature,reviewerSignature'))throw Error('Pinned external credit checkpoint required');
 const collector=pem(config.collectorPublicKeyPem),reviewer=pem(config.reviewerPublicKeyPem);roles(collector,reviewer);
 const body=canonicalBody(config.envelope.body),payload=creditCheckpointPayload(body);
 if(body.generation!==config.expectedGeneration||creditCheckpointDigest(body)!==config.expectedCheckpointSha256||body.tenantSha256!==logical.tenantSha256||body.ledgerSha256!==logical.projectionSha256||body.collectorKeySha256!==keyDigest(collector)||body.reviewerKeySha256!==keyDigest(reviewer))throw Error('Current credit checkpoint mismatch');
 for(const [field,key] of [['collectorSignature',collector],['reviewerSignature',reviewer]]){
  const value=config.envelope[field];if(typeof value!=='string'||!sig.test(value)||Buffer.from(value,'base64').toString('base64')!==value||!verify(null,payload,key,Buffer.from(value,'base64')))throw Error('Current credit checkpoint signature invalid');
 }
 return {status:'EXTERNAL_CURRENT_CREDIT_CHECKPOINT_MATCHED',checkpointSha256:config.expectedCheckpointSha256,generation:config.expectedGeneration,settlementAuthorized:false,activationAuthorized:false,deploymentAuthorized:false};
}
