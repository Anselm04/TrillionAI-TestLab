import {createPublicKey} from 'node:crypto';
import {EvidenceLedger} from './evidence-ledger.js';
import {inspectFormalEvidence} from './formal-evidence.js';
import {formalDigest, normalizeFormalModel} from './formal-model.js';

export function createFormalAuditExporter({database, privateKey, workerPublicKey, reviewerPublicKey} = {}) {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519' ||
      [workerPublicKey, reviewerPublicKey].some(key => key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519')) {
    throw Error('Protected Audit and formal evidence keys required');
  }
  const auditPublicKey = createPublicKey(privateKey);
  if (auditPublicKey.equals(workerPublicKey) || auditPublicKey.equals(reviewerPublicKey) ||
      workerPublicKey.equals(reviewerPublicKey)) throw Error('Distinct Audit, worker and reviewer signing roles required');
  const ledger = new EvidenceLedger(database, {privateKey});
  return Object.freeze({
    retain({model, scope, bundle}) {
      const checked = inspectFormalEvidence({model, scope, bundle, workerPublicKey, reviewerPublicKey});
      if (!checked || !/^[a-f0-9]{64}$/.test(checked.report.querySha256 ?? '')) {
        throw Error('Authenticated formal query evidence required');
      }
      const registered = normalizeFormalModel(model);
      const auditId = 'formal-' + formalDigest([scope.tenantId, scope.runId]);
      const envelope = {
        schemaVersion: 1, auditId, tenantId: scope.tenantId, runId: scope.runId,
        modelId: registered.id, revisionSha256: registered.revisionSha256,
        modelSha256: formalDigest(registered), requirementIds: registered.requirements,
        solverSha256: scope.solverSha256, status: checked.status, review: checked.review,
        observedStatus: checked.report.status,
        querySha256: checked.report.querySha256, bundleSha256: formalDigest(bundle)
      };
      const receipt = ledger.appendOnce({
        runId: auditId,
        manifestSha256: formalDigest(envelope),
        reviewSha256: envelope.bundleSha256
      });
      return {envelope, receipt, checkpoint: ledger.checkpoint()};
    },
    close() { ledger.close(); }
  });
}
