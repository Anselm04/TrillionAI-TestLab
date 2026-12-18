import {readProtectedConfig} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';
import {requireSeparatedServiceIdentity} from './service-identity.js';
import {sampleAssuranceAdapter} from './sample-assurance-adapters.js';
import {attestSample, sampleKeyId} from './isolated-sample-assurance.js';

process.umask(0o077);
const config = await readProtectedConfig(process.env.TESTLAB_SAMPLE_ASSURANCE_CONFIG);
if (config.reviewerPrivateKey !== undefined || config.workerPrivateKey === undefined) throw Error('Worker key configuration required');
requireSeparatedServiceIdentity(config, 'worker');
const workerPrivateKey = await loadServiceKey(config.workerPrivateKey, {privateKey: true, expectedKeyId: config.workerKeyId});
if (sampleKeyId(workerPrivateKey) !== config.workerKeyId) throw Error('Worker key mismatch');
const adapter = sampleAssuranceAdapter(config.adapter, config.adapterOptions ?? {});
const chunks = [];
let size = 0;
for await (const chunk of process.stdin) {
  size += chunk.length;
  if (size > 2 * 1024 * 1024) throw Error('Request budget exceeded');
  chunks.push(chunk);
}
const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
const sample = {
  path: input?.sample?.path,
  revisionSha256: input?.sample?.revisionSha256,
  source: Buffer.from(input?.sample?.sourceBase64 ?? '', 'base64')
};
const bound = adapter.bind(sample);
const report = adapter.canonicalize(await adapter.observe(bound), bound);
if (!report) throw Error('Sample evidence not eligible');
const attestation = attestSample({
  adapter, sample: bound, report, expected: input.expected, workerPrivateKey, workerUid: process.getuid()
});
process.stdout.write(JSON.stringify({report, attestation}));
