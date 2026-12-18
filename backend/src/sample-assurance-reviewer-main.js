import {readProtectedConfig} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {sampleAssuranceAdapter} from './sample-assurance-adapters.js';
import {reviewSample, sampleKeyId} from './isolated-sample-assurance.js';

process.umask(0o077);
const config = await readProtectedConfig(process.env.TESTLAB_SAMPLE_ASSURANCE_CONFIG);
if (config.workerPrivateKey !== undefined || config.reviewerPrivateKey === undefined || config.workerPublicKey === undefined) {
  throw Error('Reviewer key configuration required');
}
requireSeparatedServiceIdentity(config, 'reviewer');
const workerPublicKey = await loadServiceKey(config.workerPublicKey, {expectedKeyId: config.workerKeyId});
const reviewerPrivateKey = await loadServiceKey(config.reviewerPrivateKey, {privateKey: true, expectedKeyId: config.reviewerKeyId});
if (sampleKeyId(workerPublicKey) === sampleKeyId(reviewerPrivateKey)) throw Error('Independent signing authorities required');
const adapter = sampleAssuranceAdapter(config.adapter, config.adapterOptions ?? {});
const chunks = [];
let size = 0;
for await (const chunk of process.stdin) {
  size += chunk.length;
  if (size > 3 * 1024 * 1024) throw Error('Request budget exceeded');
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
const sample = {
  path: input?.sample?.path,
  revisionSha256: input?.sample?.revisionSha256,
  source: Buffer.from(input?.sample?.sourceBase64 ?? '', 'base64')
};
const identities = {controllerUid: config.controllerUid, workerUid: config.workerUid, reviewerUid: config.reviewerUid};
const reviewed = await reviewSample({
  adapter, sample, report: input.report, attestation: input.attestation, expected: input.expected,
  workerPublicKey, reviewerPrivateKey, identities,
  rerun: () => adapter.observe(adapter.bind(sample))
});
process.stdout.write(JSON.stringify(reviewed));
