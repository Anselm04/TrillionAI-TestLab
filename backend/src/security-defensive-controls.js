import {generateKeyPairSync, sign, verify} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {assessSecurityAssurance} from './security-assurance-accounting.js';
import {executeSignatureControls} from './security-signature-controls.js';
import {verifySupplyChain} from './supply-chain-verification.js';
import {authorizeCommand, createSandboxSession} from './sandbox-policy.js';

const artifactSha256 = 'a1'.repeat(32);
const revisionSha256 = 'b2'.repeat(32);
const tools = {
  sbom: 'syft',
  'vulnerability-scan': 'grype',
  'build-provenance': 'builder',
};

function checkedVerify(message, key, signature) {
  try { return verify(null, message, key, signature); }
  catch { return false; }
}

// Disposable Ed25519 rotation. Active verification uses only the current key.
// A retired key can still verify the historical payload and cannot authorize
// the current payload. This is not production custody or a certificate hierarchy.
export function executeRotationControls() {
  const retired = generateKeyPairSync('ed25519');
  const active = generateKeyPairSync('ed25519');
  const stranger = generateKeyPairSync('ed25519');
  const current = Buffer.from('testlab-rotation-current-v1');
  const historical = Buffer.from('testlab-rotation-historical-v1');
  const retiredCurrent = sign(null, current, retired.privateKey);
  const retiredHistorical = sign(null, historical, retired.privateKey);
  const activeCurrent = sign(null, current, active.privateKey);
  const controls = [
    ['active-key-current', 'ACCEPT', checkedVerify(current, active.publicKey, activeCurrent) ? 'ACCEPT' : 'REJECT'],
    ['retired-key-on-current', 'REJECT', checkedVerify(current, active.publicKey, retiredCurrent) ? 'ACCEPT' : 'REJECT'],
    ['unknown-key', 'REJECT', checkedVerify(current, stranger.publicKey, activeCurrent) ? 'ACCEPT' : 'REJECT'],
    ['historical-retired-key', 'ACCEPT', checkedVerify(historical, retired.publicKey, retiredHistorical)
      && !checkedVerify(current, active.publicKey, retiredCurrent) ? 'ACCEPT' : 'REJECT'],
  ];
  return pack('ROTATION', controls);
}

function envelope(privateKey, kind, body) {
  const payload = Buffer.from(JSON.stringify({
    schemaVersion: 1, kind, tool: tools[kind], toolVersion: 'local-fixture', ...body,
  }));
  return {kind, keyId: 'fixture', payload, signature: sign(null, payload, privateKey)};
}

function supplyEvidence(privateKey, {criticalCount = 0, tamper = false, artifact = artifactSha256} = {}) {
  const nowMs = 1_700_000_000_000;
  const common = {artifactSha256: artifact, revisionSha256, evidenceId: '', createdAtMs: nowMs};
  const evidence = [
    envelope(privateKey, 'sbom', {
      ...common, evidenceId: 'sbom-evidence', packageCount: 1, reportSha256: 'c3'.repeat(32),
    }),
    envelope(privateKey, 'vulnerability-scan', {
      ...common, evidenceId: 'scan-evidence', reportSha256: 'd4'.repeat(32), databaseSha256: 'e5'.repeat(32),
      databaseUpdatedAtMs: nowMs, criticalCount, highCount: 0, complete: true,
    }),
    envelope(privateKey, 'build-provenance', {
      ...common, evidenceId: 'provenance-evidence', buildDefinitionSha256: 'f6'.repeat(32),
      builderId: 'local-fixture', complete: true,
    }),
  ];
  if (tamper) evidence[0] = {...evidence[0], signature: Buffer.alloc(64)};
  return evidence;
}

function supplyPolicy(publicKey) {
  return {
    maxAgeMs: 86_400_000,
    requiredTools: tools,
    keys: {fixture: {publicKey: publicKey.export({type: 'spki', format: 'pem'}), kinds: Object.keys(tools)}},
  };
}

function supplyStatus(evidence, publicKey) {
  return verifySupplyChain({
    artifactSha256, revisionSha256, nowMs: 1_700_000_000_000, policy: supplyPolicy(publicKey), evidence,
  }).status;
}

// Executes the existing Ed25519 supply-chain verifier on disposable envelopes.
// A verified finding is a rejection for this control, not a deployment approval.
export function executeSupplyChainControls() {
  const {privateKey, publicKey} = generateKeyPairSync('ed25519');
  const clean = supplyStatus(supplyEvidence(privateKey), publicKey);
  const tampered = supplyStatus(supplyEvidence(privateKey, {tamper: true}), publicKey);
  const findings = supplyStatus(supplyEvidence(privateKey, {criticalCount: 1}), publicKey);
  const substituted = supplyStatus(supplyEvidence(privateKey, {artifact: '9a'.repeat(32)}), publicKey);
  const controls = [
    ['clean-signed-evidence', 'ACCEPT', clean === 'DECLARED_SIGNED_EVIDENCE_VERIFIED' ? 'ACCEPT' : 'REJECT'],
    ['tampered-sbom-signature', 'REJECT', tampered === 'INCOMPLETE' ? 'REJECT' : 'ACCEPT'],
    ['critical-vulnerability', 'REJECT', findings === 'VERIFIED_FINDINGS' ? 'REJECT' : 'ACCEPT'],
    ['substituted-artifact', 'REJECT', substituted === 'INCOMPLETE' ? 'REJECT' : 'ACCEPT'],
  ];
  return pack('SUPPLY_CHAIN', controls);
}

// Bounded disposable heap. An out-of-bounds access, use-after-free or double
// free is rejected. This is not ASan, CBMC, or a memory-safety proof.
export function executeMemorySafetyControls() {
  const interpret = operations => {
    const heap = new Map();
    for (const operation of operations) {
      const block = heap.get(operation.id);
      if (operation.op === 'alloc') {
        if (heap.has(operation.id) || !Number.isInteger(operation.size) || operation.size < 1 || operation.size > 64) return false;
        heap.set(operation.id, {size: operation.size, freed: false});
      } else if (operation.op === 'read' || operation.op === 'write') {
        if (!block || block.freed || !Number.isInteger(operation.offset) || operation.offset < 0 || operation.offset >= block.size) return false;
      } else if (operation.op === 'free') {
        if (!block || block.freed) return false;
        block.freed = true;
      } else return false;
    }
    return true;
  };
  const safe = [{op: 'alloc', id: 'buffer', size: 4}, {op: 'write', id: 'buffer', offset: 3}, {op: 'read', id: 'buffer', offset: 0}, {op: 'free', id: 'buffer'}];
  const controls = [
    ['in-bounds-access', 'ACCEPT', interpret(safe) ? 'ACCEPT' : 'REJECT'],
    ['out-of-bounds-write', 'REJECT', interpret([{op: 'alloc', id: 'buffer', size: 4}, {op: 'write', id: 'buffer', offset: 4}]) ? 'ACCEPT' : 'REJECT'],
    ['use-after-free', 'REJECT', interpret([...safe, {op: 'read', id: 'buffer', offset: 0}]) ? 'ACCEPT' : 'REJECT'],
    ['double-free', 'REJECT', interpret([...safe, {op: 'free', id: 'buffer'}]) ? 'ACCEPT' : 'REJECT'],
  ];
  return pack('MEMORY_SAFETY', controls);
}

function childSecret(env) {
  const result = spawnSync(process.execPath, ['-e', 'process.stdout.write(process.env.TESTLAB_PRODUCTION_SECRET===undefined?"absent":"present")'], {
    env, timeout: 3000, encoding: 'utf8',
  });
  if (result.error || result.status !== 0) return 'INFRASTRUCTURE_ERROR';
  return result.stdout === 'absent' ? 'ACCEPT' : 'REJECT';
}

function policyResult(run) {
  try { return run(); }
  catch { return 'REJECT'; }
}

// Real child-process environment stripping plus the existing sandbox policy.
// This is not a container, VM, device, or cross-tenant boundary.
export function executeIsolationControls() {
  const stripped = childSecret({});
  const secretRefused = policyResult(() => {
    createSandboxSession({project: 'fixture', policy: {allowProductionSecrets: true}});
    return 'ACCEPT';
  });
  const shellRefused = policyResult(() => {
    const decision = authorizeCommand(createSandboxSession({project: 'fixture'}), {tool: 'bash'});
    return decision.authorized ? 'ACCEPT' : 'REJECT';
  });
  const nodeTool = policyResult(() => {
    const decision = authorizeCommand(createSandboxSession({project: 'fixture'}), {tool: 'node-test'});
    return decision.authorized ? 'ACCEPT' : 'REJECT';
  });
  const networkRefused = policyResult(() => {
    createSandboxSession({project: 'fixture', policy: {network: 'open'}});
    return 'ACCEPT';
  });
  const controls = [
    ['stripped-child-environment', 'ACCEPT', stripped],
    ['production-secret-refused', 'REJECT', secretRefused],
    ['host-shell-refused', 'REJECT', shellRefused],
    ['approved-node-tool', 'ACCEPT', nodeTool],
    ['network-relaxation-refused', 'REJECT', networkRefused],
  ];
  return pack('ISOLATED_SCENARIO', controls);
}

function pack(domain, controls) {
  return {
    cases: controls.map(([id, expected]) => ({id, expected, domain})),
    observations: controls.map(([id, , actual]) => ({
      id,
      actual: actual === true ? 'ACCEPT' : actual === false ? 'REJECT' : actual,
    })),
  };
}

export function executeDefensiveAssurance() {
  const parts = [
    executeRotationControls(),
    (() => {
      const signature = executeSignatureControls();
      return {cases: signature.cases, observations: signature.observations};
    })(),
    executeSupplyChainControls(),
    executeMemorySafetyControls(),
    executeIsolationControls(),
  ];
  const cases = parts.flatMap(part => part.cases);
  const observations = parts.flatMap(part => part.observations);
  const report = assessSecurityAssurance(cases, observations);
  return {
    schemaVersion: 1,
    scope: 'Disposable local rotation, signature, supply-chain, bounded-memory and process-policy controls',
    cases, observations, report,
    defensiveControlsPassed: report.status === 'SECURITY_ASSURANCE_RECORDED' && report.missingDomains.length === 0,
    memorySafetyProof: false,
    containerIsolation: false,
    independentQualification: 'NOT_PERFORMED',
    productionReady: false,
    deploymentAuthorized: false,
  };
}
