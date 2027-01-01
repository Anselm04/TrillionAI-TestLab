import {createHash} from 'node:crypto';

const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const keys = ['definitionSha256','profileId','revisionSha256','runId'];

// A per-boot nonce keeps the guest challenge unpredictable. The echoed
// challenge must correspond to the exact admission, even when two jobs
// test the same revision. This is a consistency check on signed evidence.
export function nodeBootChallenge(context, nonce) {
  if (!context || Object.keys(context).length !== keys.length ||
      !keys.every(key=>Object.hasOwn(context,key)) ||
      !identifier(context.runId) || !identifier(context.profileId) ||
      ![context.definitionSha256,context.revisionSha256,nonce].every(digest)) {
    throw Error('Invalid VM admission context');
  }
  return createHash('sha256').update(JSON.stringify([
    'testlab-node-admission-v1',context.runId,context.profileId,
    context.definitionSha256,context.revisionSha256,nonce
  ])).digest('hex');
}

export function validNodeBootContext(report, expected, challengeHex) {
  const context=report?.executionContext;
  if (!context || !expected || !keys.every(key=>context[key]===expected[key])) return false;
  try {
    return nodeBootChallenge(context,report.execution?.contextNonce)===challengeHex;
  } catch {return false;}
}
