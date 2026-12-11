import {createHash, sign, verify} from 'node:crypto';

const sha = /^[a-f0-9]{64}$/;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const fields = [
  'revisionSha256', 'inputsSha256', 'dependenciesSha256', 'configurationSha256', 'toolchainSha256'
];
const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const publicKey = key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519';

function scopeOf(input) {
  if (!matches(input?.target, id) || fields.some(name => !matches(input[name], sha))) {
    throw Error('Registered build inputs and target required');
  }
  return {
    ...Object.fromEntries(fields.map(name => [name, input[name]])),
    target: input.target
  };
}

function observation(scope, artifactSha256, builderId) {
  if (!matches(builderId, id) || !matches(artifactSha256, sha)) throw Error('Build artifact and builder required');
  return {schemaVersion: 1, purpose: 'reproducible-build', builderId, scope, artifactSha256};
}

export function signBuildObservation({scope, artifactSha256, builderId, privateKey} = {}) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw Error('Enrolled build signer required');
  const body = observation(scopeOf(scope), artifactSha256, builderId);
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

function checked(observed, scope, identity) {
  try {
    if (typeof observed?.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(observed.signature)) return null;
    const body = observation(scope, observed.body?.artifactSha256, identity.builderId);
    const serialized = JSON.stringify(body);
    const signature = Buffer.from(observed.signature, 'base64');
    if (JSON.stringify(observed.body) !== serialized || signature.toString('base64') !== observed.signature ||
        !verify(null, Buffer.from(serialized), identity.publicKey, signature)) return null;
    return {artifactSha256: body.artifactSha256, observationSha256: digest(JSON.stringify(observed))};
  } catch {
    return null;
  }
}

export function verifyReproducibleBuild({
  scope: input, artifact, primary, independent, primaryTrust, independentTrust
} = {}) {
  const scope = scopeOf(input);
  const trusts = [primaryTrust, independentTrust];
  if (trusts.some(entry => !matches(entry?.builderId, id) || !publicKey(entry.publicKey)) ||
      primaryTrust.builderId === independentTrust.builderId || primaryTrust.publicKey.equals(independentTrust.publicKey)) {
    throw Error('Distinct enrolled build and reproduction authorities required');
  }
  if (!(artifact instanceof Uint8Array) || !artifact.byteLength || artifact.byteLength > 256 * 1024 * 1024) {
    throw Error('Bounded submitted build artifact required');
  }
  const artifactSha256 = digest(artifact);
  const left = checked(primary, scope, primaryTrust);
  const right = checked(independent, scope, independentTrust);
  const result = {
    schemaVersion: 1, scope, artifactSha256, primary: left, independent: right,
    productionReady: false, deploymentAuthorized: false
  };
  if (!left || !right) return {...result, status: 'INCOMPLETE_SIGNED_EVIDENCE'};
  if (left.artifactSha256 !== artifactSha256) return {...result, status: 'PRIMARY_ARTIFACT_SUBSTITUTED'};
  if (right.artifactSha256 !== artifactSha256) return {...result, status: 'REPRODUCIBILITY_MISMATCH'};
  return {...result, status: 'REPRODUCIBLE_BYTES_OBSERVED'};
}
