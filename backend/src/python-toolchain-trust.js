import {createHash, createPublicKey, sign, verify} from 'node:crypto';

const sha = /^[a-f0-9]{64}$/;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const manifestFields = ['analyzerSha256', 'grammarSha256', 'runtimeSha256', 'kernelSha256', 'initrdSha256'];
const maximumValidity = 90 * 24 * 60 * 60 * 1000;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const publicDigest = key => digest(key.export({type: 'spki', format: 'der'}));

function manifestBody(manifest) {
  if (manifest?.schemaVersion !== 1 || manifest.pythonVersion !== '3.12.8' ||
      typeof manifest.baseImage !== 'string' || !/^python@sha256:[a-f0-9]{64}$/.test(manifest.baseImage) ||
      manifestFields.some(field => typeof manifest[field] !== 'string' || !sha.test(manifest[field]))) {
    throw Error('Pinned Python VM manifest required');
  }
  const body = {
    schemaVersion: 1, pythonVersion: manifest.pythonVersion, baseImage: manifest.baseImage,
    ...Object.fromEntries(manifestFields.map(name => [name, manifest[name]]))
  };
  if (Object.hasOwn(manifest, 'flowAnalyzerSha256')) {
    if (typeof manifest.flowAnalyzerSha256 !== 'string' || !sha.test(manifest.flowAnalyzerSha256)) {
      throw Error('Pinned Python VM manifest required');
    }
    body.flowAnalyzerSha256 = manifest.flowAnalyzerSha256;
  }
  for (const field of ['exceptionAnalyzerSha256', 'sameScopeAnalyzerSha256', 'lexicalAnalyzerSha256', 'straightLineAnalyzerSha256']) {
    if (!Object.hasOwn(manifest, field)) continue;
    if (typeof manifest[field] !== 'string' || !sha.test(manifest[field])) throw Error('Pinned Python VM manifest required');
    body[field] = manifest[field];
  }
  return body;
}

function approvalBody(manifest, {approvalId, notBefore, notAfter} = {}, publicKey) {
  if (typeof approvalId !== 'string' || !id.test(approvalId) ||
      !Number.isSafeInteger(notBefore) || !Number.isSafeInteger(notAfter) || notBefore < 0 ||
      notAfter <= notBefore || notAfter - notBefore > maximumValidity) {
    throw Error('Bounded Python toolchain approval required');
  }
  return {
    schemaVersion: 1, purpose: 'qemu-python-ast', approvalId, notBefore, notAfter,
    signerId: publicDigest(publicKey), manifestSha256: digest(JSON.stringify(manifestBody(manifest)))
  };
}

export function signPythonToolchainApproval({manifest, privateKey, approvalId, notBefore, notAfter} = {}) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw Error('Python toolchain signing key required');
  const body = approvalBody(manifest, {approvalId, notBefore, notAfter}, createPublicKey(privateKey));
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

export function createPythonToolchainTrust({publicKey, revokedApprovalIds = [], clock = Date.now} = {}) {
  if (publicKey?.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519' ||
      !Array.isArray(revokedApprovalIds) || revokedApprovalIds.length > 10000 ||
      [...revokedApprovalIds].some(value => typeof value !== 'string' || !id.test(value)) ||
      typeof clock !== 'function') throw Error('Invalid Python toolchain trust configuration');
  const revoked = new Set(revokedApprovalIds);
  return function authorize(manifest, approval) {
    if (typeof approval?.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(approval.signature)) return false;
    try {
      const body = approvalBody(manifest, approval.body, publicKey);
      const window = clock();
      const bytes = Buffer.from(JSON.stringify(body));
      const signature = Buffer.from(approval.signature, 'base64');
      return Number.isSafeInteger(window) && window >= body.notBefore && window < body.notAfter &&
        !revoked.has(body.approvalId) && JSON.stringify(approval.body) === bytes.toString('utf8') &&
        signature.toString('base64') === approval.signature && verify(null, bytes, publicKey, signature);
    } catch {
      return false;
    }
  };
}
