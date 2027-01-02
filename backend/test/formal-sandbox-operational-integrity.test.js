import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtemp,mkdir,readFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openSandboxProviderLifecycle,sandboxProviderLifecyclePayload} from '../src/sandbox-provider-lifecycle.js';
import {verifyFiniteSpecification,signFiniteSpecificationRole,compareFiniteSpecificationObservations} from '../src/finite-specification-coverage.js';
const hash=x=>createHash('sha256').update(x).digest('hex'),scope={sandboxId:'sandbox:finite',provider:'sandbox:provider',tenantId:'sandbox:tenant'};
const config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const variables=['history','counter','mode','ordinary'];
const admitted={op:'and',args:variables.map(name=>({op:'eq',left:{var:name},right:{value:0}}))};
const spec={revisionSha256:'a'.repeat(64),domain:variables.map(name=>({name,min:0,max:1})),assumption:{op:'true'},clauses:[
 {id:'intact',authority:'fixed-operational-integrity-policy',guard:admitted,expect:true},
 {id:'drifted',authority:'fixed-operational-integrity-policy',guard:{op:'not',arg:admitted},expect:false}
]};
test('actual sandbox operational integrity matches the independently reviewed complete 16-state SQLite corruption domain',{skip:!config.library,timeout:90000},async()=>{
 const collector=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),keys={authorPublicKey:collector.publicKey,reviewerPublicKey:reviewer.publicKey};
 const approval={authorSignature:signFiniteSpecificationRole(spec,{role:'author',privateKey:collector.privateKey,...keys}),reviewerSignature:signFiniteSpecificationRole(spec,{role:'reviewer',privateKey:reviewer.privateKey,...keys})};
 const reviewed=await verifyFiniteSpecification(spec,config,{approval,...keys});assert.equal(reviewed.status,'FINITE_SPECIFICATION_COVERED',JSON.stringify(reviewed));assert.equal(reviewed.authority,'DISTINCT_SIGNED_KEYS_VERIFIED');
 assert.equal(reviewed.observations.assumed,16);assert.equal(reviewed.observations.rows[0].applicable,1);
 const signed=body=>({body,collectorSignature:sign(null,sandboxProviderLifecyclePayload(body),collector.privateKey).toString('base64'),reviewerSignature:sign(null,sandboxProviderLifecyclePayload(body),reviewer.privateKey).toString('base64')});
 const base={schemaVersion:1,mode:'DISPOSABLE_SANDBOX',...scope,receiptSha256:hash('synthetic')};
 const initial=signed({...base,transactionId:'renewal',kind:'RENEWAL',entitlement:{eventId:'ent',generation:1,expires:2_000_000_000_000,spendLimit:1000,simultaneous:1},credit:{eventId:'credit',units:100}});
 const topup=signed({...base,transactionId:'topup',kind:'TOPUP',credit:{eventId:'more',units:20}});
 const root=await mkdtemp(join(tmpdir(),'testlab-sandbox-finite-')),observations={audit:[],usage:[],apply:[],reopened:[]};
 try{
  const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
  for(let mask=0;mask<16;mask++){
   const input=Object.fromEntries(variables.map((name,i)=>[name,(mask>>i)&1])),path=join(root,'sandbox-'+mask+'.sqlite');
   const options={path,workspaceRoot,...scope,collectorKey:collector.publicKey,reviewerKey:reviewer.publicKey};
   const s=await openSandboxProviderLifecycle(options);
   try{
    s.apply(initial);
    const raw=new DatabaseSync(path);try{
     if(input.history)raw.prepare("UPDATE api_provider_sandbox_events SET transaction_id='wrong' WHERE event_id='credit'").run();
     if(input.counter)raw.prepare('UPDATE api_credit_accounts SET balance=balance+1').run();
     if(input.mode)raw.exec('DELETE FROM api_credit_mode');
     if(input.ordinary)raw.prepare('INSERT INTO api_ownership VALUES(?,?,?)').run('run','unexpected',scope.tenantId);
    }finally{raw.close();}
    const before=hash(await readFile(path));
    for(const [name,fn] of [['audit',()=>s.audit()],['usage',()=>s.usage()],['apply',()=>s.apply(topup)]]){
     let value;try{fn();value=true;}catch{value=false;}observations[name].push({input,value});
     if(mask)assert.equal(hash(await readFile(path)),before);
    }
   }finally{s.close();}
   let value=false,opened;try{opened=await openSandboxProviderLifecycle(options);value=opened.audit().status==='ATOMIC_JOURNAL_MATCHED';}catch{}finally{opened?.close();}
   observations.reopened.push({input,value});
  }
  for(const [kind,rows] of Object.entries(observations)){
   const compared=compareFiniteSpecificationObservations(spec,rows);
   assert.equal(compared.status,'FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH',kind+': '+JSON.stringify(compared));assert.equal(compared.expected,16);
  }
  // A mutant policy accepting any intact condition is contradicted by
  // actual operation witnesses, and the unchanged signed spec cannot be reused.
  const mutant=structuredClone(spec);mutant.clauses[0].guard.op='or';mutant.clauses[1].guard.arg=mutant.clauses[0].guard;
  assert.equal((await verifyFiniteSpecification(mutant,config,{approval,...keys})).reason,'INDEPENDENT_AUTHORITY_UNCONFIRMED');
  assert.equal(compareFiniteSpecificationObservations(mutant,observations.apply).status,'FINITE_IMPLEMENTATION_MISMATCH');
 }finally{await rm(root,{recursive:true,force:true});}
});
