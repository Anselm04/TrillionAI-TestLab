import {verify} from 'node:crypto';
import {validCreditQuantity} from './execution-credits.js';

const id = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === keys;
const prefix = 'TestLab reviewed normalized provider credits v1\0';

function normalize(body) {
  if (!exact(body, 'entries,provider,schemaVersion,snapshotSha256,statementSha256,tenantId') ||
      body.schemaVersion !== 1 || !id(body.provider) || !id(body.tenantId) ||
      !digest(body.snapshotSha256) || !digest(body.statementSha256) ||
      !Array.isArray(body.entries) || body.entries.length > 512) {
    throw Error('Invalid normalized provider credit statement');
  }
  const eventIds = new Set(), transactions = new Set();
  const entries = [...body.entries].map(entry => {
    if (!exact(entry, 'eventId,transactionId,units') || !id(entry.eventId) ||
        !id(entry.transactionId) || !validCreditQuantity(entry.units) ||
        eventIds.has(entry.eventId) || transactions.has(entry.transactionId)) {
      throw Error('Invalid or duplicate normalized provider credit');
    }
    eventIds.add(entry.eventId);
    transactions.add(entry.transactionId);
    return {eventId: entry.eventId, transactionId: entry.transactionId, units: entry.units};
  }).sort((a, b) => a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0);
  return {schemaVersion: 1, provider: body.provider, tenantId: body.tenantId,
    snapshotSha256: body.snapshotSha256, statementSha256: body.statementSha256, entries};
}

export function providerCreditStatementPayload(body) {
  return Buffer.from(prefix + JSON.stringify(normalize(body)));
}

export function compareReviewedProviderCredits(evidence, {tenantId, snapshotSha256, credits}) {
  const body = normalize(evidence?.body);
  const {expectedProvider, collectorKey, reviewerKey, collectorSignature, reviewerSignature} = evidence;
  if (body.provider !== expectedProvider || body.tenantId !== tenantId || body.snapshotSha256 !== snapshotSha256) {
    throw Error('Provider credit statement scope does not match the restored ledger');
  }
  if (![collectorKey, reviewerKey].every(key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519') ||
      collectorKey.equals(reviewerKey)) throw Error('Provider credit review requires two distinct public keys');
  const payload = Buffer.from(prefix + JSON.stringify(body));
  for (const [key, signature] of [[collectorKey, collectorSignature], [reviewerKey, reviewerSignature]]) {
    if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature) ||
        !verify(null, payload, key, Buffer.from(signature, 'base64'))) {
      throw Error('Provider credit statement signature is invalid');
    }
  }

  let matchedCredits = 0, missingLedgerCredits = 0, amountMismatches = 0;
  const covered = new Set();
  for (const entry of body.entries) {
    covered.add(entry.eventId);
    if (!credits.has(entry.eventId)) missingLedgerCredits++;
    else if (credits.get(entry.eventId) !== entry.units) amountMismatches++;
    else matchedCredits++;
  }
  const unlistedLedgerCredits = [...credits.keys()].filter(eventId => !covered.has(eventId)).length;
  const mismatch = missingLedgerCredits || amountMismatches || unlistedLedgerCredits;
  return {
    status: mismatch ? 'REVIEWED_NORMALIZED_STATEMENT_MISMATCH' : 'MATCHED_REVIEWED_NORMALIZED_STATEMENT',
    statementSha256: body.statementSha256, matchedCredits, missingLedgerCredits, amountMismatches, unlistedLedgerCredits
  };
}
