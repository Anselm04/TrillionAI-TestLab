import {generateKeyPairSync} from 'node:crypto';
import {join} from 'node:path';
import {MobileEvidenceStore} from '../../src/mobile-evidence.js';
import {createReplayProtectedReviewer, ReviewChallengeStore} from '../../src/review-challenges.js';
import {attestMobileRun} from '../../src/signed-mobile-review.js';

// These are offline artifacts. The database, signature, artifact and replay
// checks run exactly as for an operator-configured rack.
export function mobileFixture(t,dir,id='smoke',platform='ios'){
 const worker=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const store=new MobileEvidenceStore(join(dir,'evidence'));
 const challenges=new ReviewChallengeStore(join(dir,'challenges.db'));
 t.after(()=>challenges.close());
 const review=createReplayProtectedReviewer({challenges,store,workerPublicKey:worker.publicKey,reviewerPrivateKey:reviewer.privateKey});
 const profile={id,platform,buildSha256:'1'.repeat(64),flowSha256:'2'.repeat(64)};
 const options={profiles:[profile],workerPublicKey:worker.publicKey,reviewerPublicKey:reviewer.publicKey,issueChallenge:x=>challenges.issue(x)};
 const execute=async ({reviewChallenge,journalRunId,deviceId},submitReview=review)=>{
  const {buildSha256,flowSha256}=profile;
  const signedDevice=platform==='ios'?'ios:'+deviceId:deviceId;
  if(reviewChallenge?.challengeId!==journalRunId||reviewChallenge.deviceId!==signedDevice||
     reviewChallenge.buildSha256!==buildSha256||reviewChallenge.flowSha256!==flowSha256)throw Error('Unexpected dispatch context');
  const manifest=await store.capture({
   deviceId:signedDevice,buildSha256,flowSha256,reviewChallengeId:journalRunId,log:'Offline fixture',
   screenshot:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jZT0AAAAASUVORK5CYII=','base64'),
  });
  const attestation=await attestMobileRun({
   report:{deviceId:signedDevice,buildSha256,flowSha256,status:'COMMAND_SUCCEEDED',evidenceManifest:manifest},
   store,privateKey:worker.privateKey,
  });
  const receipt=await submitReview({challengeId:journalRunId,manifest,attestation});
  const report={cleanupVerified:true,leaseReleased:true};
  if(platform==='android')report.journeyReport={evidenceManifest:manifest};
  return {status:'EVIDENCE_REVIEWED',report,manifest,attestation,review:receipt};
 };
 return {options,execute,review,challenges};
}
