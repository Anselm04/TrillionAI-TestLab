import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm,symlink} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {languageRequirementTrace} from '../src/language-requirement-trace.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
const hash=x=>createHash('sha256').update(x).digest('hex');
const digestPath=path=>hash(readFileSync(new URL('../../'+path,import.meta.url)));
const revisionSha256='a'.repeat(64),configurationSha256='b'.repeat(64),toolchainSha256='c'.repeat(64);
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
function manifest(language){
 const profile=language.requirements.find(r=>r.id==='LANG-02').evidence[0];
 return {schemaVersion:1,languageId:language.id,profileId:profile.profileId,generation:1,state:'ACTIVE',
  revisionSha256,implementationSha256:digestPath(profile.implementation),configurationSha256,toolchainSha256,
  dependencyManifest:[{name:'backend-package-lock',sha256:digestPath('backend/package-lock.json')}],scope:'STATIC_ANALYSIS_ONLY'};
}
const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
async function store(t){
 const root=await mkdtemp(join(tmpdir(),'testlab-adapter-trust-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const path=join(root,'adapters.sqlite'),options={path,workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
 return {path,options,db:await openLanguageAdapterGovernance(options)};
}
test('every registered language can bind a reviewed adapter manifest without execution authority',async t=>{
 const {db}=await store(t);
 try{
  const trace=languageRequirementTrace();
  for(const language of trace.languages){
   const body=manifest(language);
   assert.equal(db.assess(body).status,'NOT_ENROLLED');
   assert.equal(db.apply(signed(body)).status,'REGISTERED');
   const result=db.assess(body);
   assert.equal(result.status,'MATCHED_ACTIVE_MANIFEST');
   assert.equal(result.executionAuthorized,false);
   assert.equal(result.deploymentAuthorized,false);
   assert.equal(db.apply(signed(body)).status,'IDEMPOTENT');
   assert.equal(db.assess({...body,toolchainSha256:'d'.repeat(64)}).status,'STALE_OR_CHANGED');
   const row=language.requirements.find(r=>r.id==='LANG-43');
   assert.equal(row.status,'PARTIALLY_IMPLEMENTED');
   assert.equal(row.evidence.find(e=>e.profileId==='signed-language-adapter-governance').qualification,'PARTIAL');
  }
 }finally{db.close();}
});
test('revocation, exact replay, conflict, stale generation and rollback remain fenced after restart',async t=>{
 const {db,path,options}=await store(t);const body=manifest(languageRequirementTrace({languageId:'dart'}).languages[0]);
 try{
  db.apply(signed(body));
  const malicious={...signed(body),reviewerSignature:signed(body).operatorSignature};
  assert.throws(()=>db.apply(malicious),/signature/i);
  assert.throws(()=>db.apply(signed({...body,generation:3})),/generation/i);
  assert.throws(()=>db.apply(signed({...body,configurationSha256:'e'.repeat(64)})),/conflict/i);
  assert.throws(()=>db.apply(signed({...body,generation:2,state:'REVOKED',configurationSha256:'e'.repeat(64)})),/revocation scope/i);
  const revoked={...body,generation:2,state:'REVOKED'};
  assert.equal(db.apply(signed(revoked)).status,'REVOKED');
  assert.equal(db.assess(body).status,'REVOKED');
  assert.throws(()=>db.apply(signed(body)),/generation/i);
  assert.throws(()=>db.apply(signed({...body,generation:3})),/revoked artifact/i);
 }finally{db.close();}
 const reopened=await openLanguageAdapterGovernance(options);
 try{
  assert.equal(reopened.assess(body).status,'REVOKED');
  const replacement={...body,generation:3,toolchainSha256:'d'.repeat(64)};
  assert.equal(reopened.apply(signed(replacement)).status,'REGISTERED');
  assert.equal(reopened.assess(body).status,'STALE_OR_CHANGED');assert.equal(reopened.assess(replacement).status,'MATCHED_ACTIVE_MANIFEST');
 }finally{reopened.close();}
});
test('rejects unknown adapters, malformed digest/scope, duplicate dependencies and same signing authority',async t=>{
 const {db,options}=await store(t);const body=manifest(languageRequirementTrace({languageId:'rust'}).languages[0]);
 try{
  for(const change of [{profileId:'unknown'},{languageId:'unknown'},{scope:'UNRESTRICTED_EXECUTION'},{implementationSha256:'bad'},{dependencyManifest:[...body.dependencyManifest,...body.dependencyManifest]}])assert.throws(()=>adapterGovernancePayload({...body,...change}));
  await assert.rejects(openLanguageAdapterGovernance({...options,reviewerPublicKey:operator.publicKey}),/Distinct/);
 }finally{db.close();}
});

test('protected governance refuses a symlink sidecar and a tampered persisted signature',async t=>{
 const {db,path,options}=await store(t);const body=manifest(languageRequirementTrace({languageId:'typescript'}).languages[0]);
 try{db.apply(signed(body));}finally{db.close();}
 await symlink(options.workspaceRoot,path+'-journal');
 await assert.rejects(openLanguageAdapterGovernance(options),/Unsafe adapter governance sidecar/);
 await rm(path+'-journal');
 const raw=new DatabaseSync(path);
 raw.prepare('UPDATE adapter_governance_history SET reviewer_signature=?').run('A'.repeat(86)+'==');raw.close();
 const reopened=await openLanguageAdapterGovernance(options);
 try{assert.throws(()=>reopened.assess(body),/signature/i);assert.throws(()=>reopened.apply(signed({...body,generation:2})),/signature/i);}
 finally{reopened.close();}
});
