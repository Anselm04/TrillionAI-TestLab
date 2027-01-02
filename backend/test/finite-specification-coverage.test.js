import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {assessFiniteSpecification,signFiniteSpecificationRole,verifyFiniteSpecification,compareFiniteSpecificationObservations} from '../src/finite-specification-coverage.js';
import {fixedSubmissionSpecification,verifyFixedSubmissionSpecification} from '../src/finite-submission-specification.js';
const revisionSha256='a'.repeat(64),operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
const config={library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
const keys={authorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
const auth=input=>({approval:{authorSignature:signFiniteSpecificationRole(input,{role:'author',privateKey:operator.privateKey,...keys}),reviewerSignature:signFiniteSpecificationRole(input,{role:'reviewer',privateKey:reviewer.privateKey,...keys})},...keys});
const cmp=(op,value)=>({op,left:{var:'x'},right:{value}}),base={revisionSha256,domain:[{name:'x',min:-2,max:2}],assumption:{op:'true'},clauses:[{id:'negative',authority:'policy',guard:cmp('lt',0),expect:false},{id:'nonnegative',authority:'policy',guard:cmp('ge',0),expect:true}]};
test('finite specification detects actual gaps, overlaps, unreachable clauses and contradictory assumption',()=>{
 const r=assessFiniteSpecification(base);assert.equal(r.status,'FINITE_SPECIFICATION_COVERED');assert.equal(r.observations.assumed,5);
 const conflict=structuredClone(base);conflict.clauses[1].guard=cmp('ge',-1);
 assert.equal(assessFiniteSpecification(conflict).status,'SPECIFICATION_CONTRADICTION');assert.deepEqual(assessFiniteSpecification(conflict).observations.conflictingWitness.input,{x:-1});
 const gap=structuredClone(base);gap.clauses[1].guard=cmp('gt',0);assert.deepEqual(assessFiniteSpecification(gap).observations.uncoveredWitness,{x:0});
 const vacuous=structuredClone(base);vacuous.clauses.push({id:'never',authority:'',guard:cmp('lt',-9),expect:true});assert.equal(assessFiniteSpecification(vacuous).observations.rows[2].vacuous,true);
 assert.equal(assessFiniteSpecification({...base,assumption:cmp('gt',3)}).status,'SPECIFICATION_VACUOUS_ASSUMPTION');
 assert.throws(()=>assessFiniteSpecification({...base,domain:[{name:'x',min:-1001,max:2}]}));
 assert.throws(()=>assessFiniteSpecification({...base,assumption:{op:'eq',left:{var:'x) (assert false'},right:{value:1}}}));
});
test('finite conformance checks exact complete assignments and actual values, refuses duplicates or omissions',()=>{
 const rows=[-2,-1,0,1,2].map(x=>({input:{x},value:x>=0}));
 assert.equal(compareFiniteSpecificationObservations(base,rows).status,'FINITE_IMPLEMENTATION_OBSERVATIONS_MATCH');
 const bad=structuredClone(rows);bad[0].value=true;assert.deepEqual(compareFiniteSpecificationObservations(base,bad).firstMismatch,{input:{x:-2},expected:false,actual:true});
 assert.equal(compareFiniteSpecificationObservations(base,rows.slice(1)).reason,'MISSING_ASSIGNMENTS');
 assert.equal(compareFiniteSpecificationObservations(base,[...rows,rows[0]]).reason,'UNEXPECTED_OR_DUPLICATE_ASSIGNMENT');
});
test('actual pinned Z3 independently checks finite gaps, contradictions and vacuity against enumeration plus distinct signed authority',{skip:!config.library,timeout:60000},async()=>{
 const conflict=structuredClone(base);conflict.clauses[1].guard=cmp('ge',-1);const gap=structuredClone(base);gap.clauses[1].guard=cmp('gt',0);const vacuous={...base,assumption:cmp('gt',3)};
 for(const [input,status] of [[base,'FINITE_SPECIFICATION_COVERED'],[conflict,'SPECIFICATION_CONTRADICTION'],[gap,'SPECIFICATION_GAPS'],[vacuous,'SPECIFICATION_VACUOUS_ASSUMPTION']]){
  const r=await verifyFiniteSpecification(input,config,auth(input));assert.equal(r.status,status,JSON.stringify(r));assert.equal(r.authority,'DISTINCT_SIGNED_KEYS_VERIFIED');assert.equal(r.solver.checks.length,5);assert.ok(r.solver.checks.every(c=>c.expected===c.actual));
 }
 assert.equal((await verifyFiniteSpecification(conflict,config,auth(base))).reason,'INDEPENDENT_AUTHORITY_UNCONFIRMED');
 assert.throws(()=>signFiniteSpecificationRole(base,{role:'reviewer',privateKey:operator.privateKey,...keys}));
 assert.throws(()=>signFiniteSpecificationRole(base,{role:'author',privateKey:operator.privateKey,authorPublicKey:operator.publicKey,reviewerPublicKey:operator.publicKey}));
});
for(const mode of ['bytes','counts'])test('actual restored SQLite submission '+mode+' admission matches independently reviewed complete finite specification',{skip:!config.library,timeout:90000},async()=>{
 const spec=fixedSubmissionSpecification(revisionSha256,mode),r=await verifyFixedSubmissionSpecification({revisionSha256,mode,config,...auth(spec)});
 assert.equal(r.status,'FIXED_SUBMISSION_SPECIFICATION_MATCHED',JSON.stringify(r));assert.equal(r.conformance.mismatchCount,0);assert.equal(r.conformance.expected,r.observations.length);
 assert.ok(r.observations.some(x=>x.value)&&r.observations.some(x=>!x.value));assert.equal(r.reviewed.solver.checks.length,5);assert.equal(r.productionReady,false);
});

test('actual restored submission custody corruption agrees with separately signed finite Z3 specification',{skip:!config.library,timeout:90000},async()=>{
 const mode='custody',spec=fixedSubmissionSpecification(revisionSha256,mode),r=await verifyFixedSubmissionSpecification({revisionSha256,mode,config,...auth(spec)});
 assert.equal(r.status,'FIXED_SUBMISSION_SPECIFICATION_MATCHED',JSON.stringify(r));assert.equal(r.conformance.mismatchCount,0);assert.equal(r.observations.length,9);
 assert.deepEqual(r.observations.map(x=>x.value),[true,false,false,false,false,false,false,false,false]);assert.equal(r.reviewed.authority,'DISTINCT_SIGNED_KEYS_VERIFIED');assert.equal(r.productionReady,false);
});
