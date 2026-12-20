import {createHash} from 'node:crypto';
import {verifyReproducibleBuild} from './reproducible-build-evidence.js';
import {validateSubmissionManifest} from './submission-manifest.js';

const sha = /^[a-f0-9]{64}$/;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function registerGeneratedArtifact({
  tenantId, entries, target, artifactSha256, toolchainSha256, dependencyPaths, configurationPaths, schemaPaths, injectedPaths,
} = {}) {
  if (!valid(target, id) || ![artifactSha256, toolchainSha256].every(value => valid(value, sha))) {
    throw Error('Pinned generated artifact, toolchain and target required');
  }
  const manifest = validateSubmissionManifest({tenantId, entries});
  const paths = new Map(manifest.entries.map(entry => [entry.path, entry]));
  function inputs(list, required) {
    if (!Array.isArray(list) || list.length < Number(required) || list.length > 256 ||
        new Set(list).size !== list.length || !Array.from(list).every(path => paths.has(path))) {
      throw Error('Generated artifact inputs must be present in the admitted manifest');
    }
    return [...list].sort().map(path => paths.get(path));
  }
  const configuration = inputs(configurationPaths, true);
  const dependencies = inputs(dependencyPaths, true);
  const schema = inputs(schemaPaths, false);
  const injected = inputs(injectedPaths, false);
  const scope = {
    revisionSha256: manifest.revisionSha256,
    inputsSha256: digest({version: 1, tenantId, manifestSha256: manifest.revisionSha256, schema, injected}),
    dependenciesSha256: digest(dependencies),
    configurationSha256: digest(configuration),
    toolchainSha256, target,
  };
  return {tenantId, scope, artifactSha256, registrationSha256: digest({scope, artifactSha256})};
}

// Wrap a registered runtime profile. Trusted workload witnesses must inspect
// the artifact actually exercised, independently of the supplied build record.
export function createGeneratedArtifactExecutionProfile({
  artifact, profile, primaryTrust, independentTrust, readBuildEvidence, verifyTestedArtifact,
} = {}) {
  const enrolled = registerGeneratedArtifact(artifact);
  if (!valid(profile?.id, id) || !valid(profile.definitionSha256, sha) ||
      typeof profile.execute !== 'function' || typeof profile.verify !== 'function' ||
      typeof readBuildEvidence !== 'function' || typeof verifyTestedArtifact !== 'function') {
    throw Error('Generated artifact workload and evidence services required');
  }
  const trust = [primaryTrust, independentTrust].map(value => {
    if (!valid(value?.builderId, id) || value.publicKey?.type !== 'public' ||
        value.publicKey.asymmetricKeyType !== 'ed25519') throw Error('Enrolled build authorities required');
    return {builderId: value.builderId, publicKey: value.publicKey};
  });
  if (trust[0].builderId === trust[1].builderId || trust[0].publicKey.equals(trust[1].publicKey)) {
    throw Error('Independent build authorities required');
  }
  const authorities = trust.map(({builderId, publicKey}) => ({
    builderId, keySha256: createHash('sha256').update(publicKey.export({type: 'spki', format: 'der'})).digest('hex'),
  }));
  const inner = {id: profile.id, definitionSha256: profile.definitionSha256};
  const definitionSha256 = digest({version: 1, ...inner, registrationSha256: enrolled.registrationSha256, authorities});
  const bound = context => context?.profileId === inner.id && context.definitionSha256 === definitionSha256 &&
    context.revisionSha256 === enrolled.scope.revisionSha256 && valid(context.runId, id);
  const innerContext = context => ({...context, definitionSha256: inner.definitionSha256});
  const workloadScope = context => ({...context, ...structuredClone(enrolled)});
  async function buildDigest(context, signal) {
    signal?.throwIfAborted();
    const evidence = await readBuildEvidence(workloadScope(context), signal);
    signal?.throwIfAborted();
    const result = verifyReproducibleBuild({
      scope: enrolled.scope, artifact: evidence?.artifact, primary: evidence?.primary, independent: evidence?.independent,
      primaryTrust: trust[0], independentTrust: trust[1],
    });
    if (result.status !== 'REPRODUCIBLE_BYTES_OBSERVED' || result.artifactSha256 !== enrolled.artifactSha256) {
      throw Error('Generated artifact build evidence did not match enrollment');
    }
    return digest(result);
  }
  function registeredObservation(observation, context) {
    return observation?.profileId === inner.id && observation.definitionSha256 === inner.definitionSha256 &&
      observation.runId === context.runId && observation.revisionSha256 === enrolled.scope.revisionSha256 &&
      valid(observation.testId, id) && valid(observation.environmentId, id) &&
      valid(observation.evidenceId, id) && ['PASSED', 'FAILED'].includes(observation.status);
  }

  return Object.freeze({
    id: inner.id, definitionSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Generated artifact execution context mismatch');
      const buildEvidenceSha256 = await buildDigest(context, signal);
      const observation = structuredClone(await profile.execute(innerContext(context), signal));
      if (signal?.aborted || !registeredObservation(observation, context)) throw Error('Unbound generated artifact test');
      const report = {registrationSha256: enrolled.registrationSha256, buildEvidenceSha256, observation};
      return {
        ...context, testId: observation.testId, environmentId: observation.environmentId,
        status: observation.status, report, evidenceId: digest(report),
      };
    },
    async verify(result, context, signal) {
      if (!bound(context) || !bound(result) || result.runId !== context.runId || signal?.aborted) return false;
      const {observation, registrationSha256, buildEvidenceSha256} = result.report ?? {};
      if (registrationSha256 !== enrolled.registrationSha256 || !registeredObservation(observation, context) ||
          result.testId !== observation.testId || result.environmentId !== observation.environmentId ||
          result.status !== observation.status || result.evidenceId !== digest(result.report) ||
          buildEvidenceSha256 !== await buildDigest(context, signal)) return false;
      return await profile.verify(structuredClone(observation), innerContext(context), signal) === true &&
        !signal?.aborted && await verifyTestedArtifact(structuredClone(observation), workloadScope(context), signal) === true &&
        !signal?.aborted;
    },
  });
}
