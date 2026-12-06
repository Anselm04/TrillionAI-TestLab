import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {test} from 'node:test';
import {createPortableAgentQualificationPlan, encodePortableAgentObservation,
 qualifyPortableAgentEvidence} from '../src/portable-agent-qualification.js';

const scope = {
 tenantId:'tenant-a', taskId:'checkpoint-demo', qualificationId:'qualification-1', repositoryId:'example/source',
 baseSha:'a'.repeat(40), headSha:'b'.repeat(40), revisionSha256:'c'.repeat(64), environmentId:'local-simulated'
};
const observer = generateKeyPairSync('ed25519');
const reviewer = generateKeyPairSync('ed25519');
const h = bytes => createHash('sha256').update(bytes).digest('hex');
const tenantFacts = {ownReadSucceeded:true, foreignReadDenied:true, foreignRecords:0};

function fixture() {
 const storage = new Map();
 const evidence = [];
 function record(checkId, facts, artifactScope = scope) {
  const evidenceId = checkId + '-run';
  const bytes = encodePortableAgentObservation(artifactScope, checkId, evidenceId, facts);
  const artifactSha256 = h(bytes);
  storage.set(artifactSha256, bytes);
  const record = {
   checkId, evidenceId, artifactSha256,
   observerSignature:sign(null,bytes,observer.privateKey).toString('base64'),
   reviewerSignature:sign(null,bytes,reviewer.privateKey).toString('base64')
  };
  evidence.push(record);
  return record;
 }
 const evaluate = (overrides = {}) => qualifyPortableAgentEvidence({
  scope, evidence, observerPublicKey:observer.publicKey, reviewerPublicKey:reviewer.publicKey,
  readArtifact: async (sha256, limit) => {
   const content = storage.get(sha256);
   assert.ok(!content || content.length <= limit);
   return content;
  }, ...overrides
 });
 return {record, evaluate, storage, evidence};
}

test('all eight checks bind immutable evidence to a scoped offline qualification', async () => {
 const {record, evaluate} = fixture();
 // Controlled observations stand in for an ecosystem deployment in this
 // fixture. The actual TestLab trust and reporting path is exercised.
 record('PA-TENANT', tenantFacts);
 record('PA-PROVIDER', {approvedDispatches:1, unapprovedDispatches:0});
 record('PA-BUDGET', {checkpointCommitted:true, leaseReleased:true, excessReservations:0});
 record('PA-REPLAY', {currentHandoffSucceeded:true, replayAccepted:false, staleRevisionAccepted:false});
 record('PA-CANCEL', {cancellationObserved:true, workerStopped:true, lateWrites:0});
 record('PA-ISOLATION', {admissionDenied:true, executions:0, unauthorizedWrites:0});
 const first = Buffer.from('immutable artifact produced from the pinned input');
 const second = Buffer.from('immutable artifact produced from the pinned input');
 record('PA-REPRODUCE', {independentRuns:2, matchingArtifactDigests:h(first) === h(second)});
 record('PA-EVIDENCE', {revisionBound:true, originalVerified:true, modifiedCopyRejected:h(first) !== h(Buffer.concat([first,Buffer.of(1)]))});
 const report = await evaluate();
 assert.equal(report.planSha256, createPortableAgentQualificationPlan(scope).traceability.planSha256);
 assert.deepEqual(report.counts, {PASSED:8, FAILED:0, NOT_TESTED:0, PARTIALLY_TESTED:0, UNVERIFIED:0});
 assert.equal(report.productionReady,false);
 assert.equal(report.deploymentAuthorized,false);
});

test('authenticated negative observations fail and missing observations stay untested', async () => {
 const {record, evaluate} = fixture();
 record('PA-REPLAY', {currentHandoffSucceeded:true, replayAccepted:true, staleRevisionAccepted:false});
 record('PA-BUDGET', {checkpointCommitted:false, leaseReleased:false, excessReservations:1});
 const report = await evaluate();
 assert.equal(report.counts.FAILED, 2);
 assert.equal(report.counts.NOT_TESTED, 6);
 assert.deepEqual(report.tests.filter(item => item.status === 'FAILED').map(item => item.testId), ['PA-BUDGET','PA-REPLAY']);
});

test('wrong tenant, challenge and revision, absent review, and tampered bytes cannot become pass', async () => {
 const {record, evaluate, storage, evidence} = fixture();
 record('PA-TENANT', tenantFacts, {...scope, tenantId:'tenant-b'});
 record('PA-REPLAY', {currentHandoffSucceeded:true, replayAccepted:false,staleRevisionAccepted:false},
  {...scope, qualificationId:'other-qualification'});
 record('PA-CANCEL', {cancellationObserved:true, workerStopped:true, lateWrites:0}, {...scope, headSha:'f'.repeat(40)});
 const unreviewed = record('PA-PROVIDER', {approvedDispatches:1,unapprovedDispatches:0});
 unreviewed.reviewerSignature = unreviewed.observerSignature;
 const changed = record('PA-BUDGET', {checkpointCommitted:true,leaseReleased:true,excessReservations:0});
 storage.set(changed.artifactSha256, Buffer.concat([storage.get(changed.artifactSha256),Buffer.of(1)]));
 const report = await evaluate();
 assert.equal(report.counts.UNVERIFIED, 5);
 assert.equal(report.counts.PASSED, 0);
 await assert.rejects(evaluate({reviewerPublicKey:observer.publicKey}), /Independent portable evidence/);
 await assert.rejects(evaluate({evidence:[evidence[0],evidence[0]]}), /duplicate portable evidence/);
 assert.throws(() => encodePortableAgentObservation(scope, 'PA-TENANT', 'forged', {...tenantFacts, foreignRecords:'0'}), /observation fact/);
});
