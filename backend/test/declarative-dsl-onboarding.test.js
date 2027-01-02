import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {mkdtemp,mkdir,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {openDeclarativeDslRegistry,dslManifestPayload,dslCheckpointPayload,prepareDeclarativeDslManifest} from '../src/declarative-dsl-onboarding.js';
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),scope={tenantId:'fixture-owner',projectId:'fixture-project'};
const grammar={rules:[{keyword:'record',fields:[{name:'key',kind:'identifier'},{name:'weight',kind:'integer'},{name:'enabled',kind:'boolean'},{name:'label',kind:'string'}]}]};
const manifest=(changes={})=>prepareDeclarativeDslManifest({languageId:'custom:record-dsl',version:'1.0.0',licenseId:'LicenseRef-Owner-Approved',specificationSha256:'a'.repeat(64),scope,grammar,generation:1,state:'ACTIVE',...changes});
const signed=(body,reviewKey=reviewer.privateKey)=>({body,operatorSignature:sign(null,dslManifestPayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,dslManifestPayload(body),reviewKey).toString('base64')});
const hash=x=>createHash('sha256').update(x).digest('hex');
test('distinct signed declarative custom dialect enrollment parses only registered records, preserves scope and refuses rollback',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-custom-dsl-'));t.after(()=>rm(root,{recursive:true,force:true}));const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const options={path:join(root,'dsl.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};let registry=await openDeclarativeDslRegistry(options);
 const a=manifest(),digest=hash(dslManifestPayload(a)),text='record key=alpha weight=-2 enabled=true label="local only"\n';
 const request={scope,languageId:a.languageId,expectedManifestSha256:digest,source:text};
 try{
  assert.equal(registry.analyze(request).status,'NOT_ENROLLED');
  assert.throws(()=>registry.apply(signed(a,operator.privateKey)),/signature/);
  assert.equal(registry.apply(signed(a)).status,'REGISTERED');assert.equal(registry.apply(signed(a)).status,'IDEMPOTENT');
  const result=registry.analyze(request);assert.equal(result.status,'DECLARATIVE_RECORDS_VALID',JSON.stringify(result));assert.equal(result.sourceSha256,hash(text));assert.equal(result.records.length,1);
  assert.deepEqual(result.records[0].fields.map(f=>[f.name,f.value]),[['key','alpha'],['weight',-2],['enabled',true],['label','local only']]);assert.equal(result.executedCustomerSource,false);
  for(const bad of ['other key=x','record key=alpha weight=9007199254740992 enabled=true label="x"','record key=x weight=1 enabled=false label="x" trailing','record key=x weight=2 enabled=unknown label="x"','record key=x weight=2 enabled=true label="x"\nrecord key=x weight=3 enabled=true label="y"']){
   const observed=registry.analyze({...request,source:bad});assert.equal(observed.status,'DECLARATIVE_RECORDS_REJECTED',JSON.stringify(observed));assert.equal(observed.records,undefined);
  }
  assert.equal(registry.analyze({...request,scope:{tenantId:'another',projectId:scope.projectId}}).status,'NOT_ENROLLED');
  assert.equal(registry.analyze({...request,expectedManifestSha256:'b'.repeat(64)}).status,'MANIFEST_MISMATCH');
  registry.close();registry=await openDeclarativeDslRegistry(options);
  const other=await openDeclarativeDslRegistry(options);try{assert.equal(other.apply(signed(a)).status,'IDEMPOTENT');assert.throws(()=>other.apply(signed(manifest({version:'1.1.0'}))),/Conflicting/);}finally{other.close();}
  assert.equal(registry.analyze(request).status,'DECLARATIVE_RECORDS_VALID');
  const revoked={...a,generation:2,state:'REVOKED'};registry.apply(signed(revoked));
  assert.equal(registry.analyze(request).status,'REVOKED');assert.throws(()=>registry.apply(signed(a)),/generation/);
  assert.throws(()=>registry.apply(signed({...a,generation:3})),/revoked/);
  assert.throws(()=>registry.apply(signed(manifest({generation:3,version:'9.0.0',specificationSha256:'b'.repeat(64)}))),/revoked/);
  assert.throws(()=>registry.apply(signed(manifest({generation:3,version:'0.1.0',grammar:{rules:[{keyword:'record',fields:[{name:'key',kind:'identifier'}]}]}}))),/version must increase/);
  const next=manifest({generation:3,version:'2.0.0',grammar:{rules:[{keyword:'record',fields:[{name:'key',kind:'identifier'},{name:'enabled',kind:'boolean'}]}]}});
  assert.equal(registry.apply(signed(next)).status,'REGISTERED');assert.equal(registry.analyze(request).status,'MANIFEST_MISMATCH');
  assert.equal(registry.analyze({...request,expectedManifestSha256:hash(dslManifestPayload(next)),source:'record key=alpha enabled=true'}).status,'DECLARATIVE_RECORDS_VALID');
  assert.equal(registry.analyze({...request,expectedManifestSha256:hash(dslManifestPayload(next)),source:'x'.repeat(33000)}).status,'DECLARATIVE_RECORDS_REJECTED');
  const raw=new DatabaseSync(options.path);try{raw.exec("UPDATE dialect_history SET digest='invalid' WHERE generation=3");}finally{raw.close();}
  assert.throws(()=>registry.analyze({...request,expectedManifestSha256:hash(dslManifestPayload(next)),source:'record key=alpha enabled=true'}),/integrity mismatch/);
 }finally{registry.close();}
});
test('DSL manifests refuse unknown grammar features, executable callbacks, duplicate fields and unlicensed or unscoped declarations',()=>{
 for(const changes of [{languageId:'javascript'},{licenseId:'none'},{specificationSha256:'x'},{grammar:{rules:[{keyword:'record',fields:[{name:'x',kind:'regex',pattern:'.*'}]}]}},{grammar:{rules:[{keyword:'record',fields:[{name:'x',kind:'integer'},{name:'x',kind:'integer'}]}]}},{scope:{tenantId:'tenant'}},{callback:'eval'}]){
  assert.throws(()=>manifest(changes));
 }
});

import {spawnSync} from 'node:child_process';
import {writeFile,chmod,readFile} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
test('protected operator CLI applies signed custom DSL and observes exact source without customer execution',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-custom-dsl-cli-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const configPath=join(root,'request.json'),cli=fileURLToPath(new URL('../../scripts/testlab-declarative-dsl.mjs',import.meta.url));
 const config={database:join(root,'registry.sqlite'),workspaceRoot,operatorPublicKeyPem:operator.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'}),action:'apply',request:signed(manifest())};
 await writeFile(configPath,JSON.stringify(config),{mode:0o600});
 const run=()=>spawnSync(process.execPath,[cli,configPath],{encoding:'utf8',timeout:5000});
 let result=run();assert.equal(result.status,0,result.stderr);assert.equal(JSON.parse(result.stdout).status,'REGISTERED');
 const source='record key=demo weight=0 enabled=false label="quoted"';
 await writeFile(configPath,JSON.stringify({...config,action:'analyze',request:{scope,languageId:manifest().languageId,expectedManifestSha256:hash(dslManifestPayload(manifest())),source}}),{mode:0o600});
 result=run();assert.equal(result.status,0,result.stderr);const report=JSON.parse(result.stdout);assert.equal(report.status,'DECLARATIVE_RECORDS_VALID');assert.equal(report.sourceSha256,hash(source));assert.equal(report.executionAuthorized,false);
 await chmod(configPath,0o644);result=run();assert.equal(result.status,1);assert.equal(result.stdout,'');
});

test('externally pinned dual-signed dialect checkpoint detects exact older database restoration and stale anchors',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-dsl-checkpoint-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const options={path:join(root,'registry.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
 const body=manifest(),request={languageId:body.languageId,scope,expectedManifestSha256:hash(dslManifestPayload(body)),source:'record key=alpha weight=1 enabled=true label="valid"'};
 const checkpointSign=body=>({body,operatorSignature:sign(null,dslCheckpointPayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,dslCheckpointPayload(body),reviewer.privateKey).toString('base64')});
 let registry=await openDeclarativeDslRegistry(options),oldBytes,prior,current;
 try{
  registry.apply(signed(body));prior=checkpointSign(registry.checkpoint({languageId:body.languageId,scope}).body);
  assert.equal(registry.analyze(request).checkpointStatus,'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED');
  assert.equal(registry.analyze({...request,checkpoint:prior}).checkpointStatus,'EXACT_SIGNED_CHECKPOINT_MATCHED');
  registry.close();oldBytes=await readFile(options.path);registry=await openDeclarativeDslRegistry(options);
  registry.apply(signed({...body,generation:2,state:'REVOKED'}));current=checkpointSign(registry.checkpoint({languageId:body.languageId,scope}).body);
  assert.equal(registry.analyze({...request,checkpoint:prior}).status,'EXTERNAL_CHECKPOINT_MISMATCH');
  assert.equal(registry.analyze({...request,checkpoint:current}).status,'REVOKED');
 }finally{registry.close();}
 const restored=join(root,'restored.sqlite');await writeFile(restored,oldBytes,{mode:0o600});const old=await openDeclarativeDslRegistry({...options,path:restored});
 try{
  assert.equal(old.analyze({...request,checkpoint:current}).status,'EXTERNAL_CHECKPOINT_MISMATCH');
  assert.equal(old.analyze(request).checkpointStatus,'LOCAL_ONLY_NOT_ROLLBACK_QUALIFIED');
  // The external custodian must retain the current anchor; older signed
  // anchor plus older authentic DB cannot be identified from local data.
  assert.equal(old.analyze({...request,checkpoint:prior}).checkpointStatus,'EXACT_SIGNED_CHECKPOINT_MATCHED');
  assert.equal(old.analyze({...request,checkpoint:{...prior,reviewerSignature:current.reviewerSignature}}).status,'INVALID_REQUEST');
 }finally{old.close();}
});
