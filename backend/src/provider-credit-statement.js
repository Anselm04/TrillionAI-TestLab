import {verify} from 'node:crypto';
import {validCreditQuantity} from './execution-credits.js';

const id = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === keys;
const prefixes = {1: 'TestLab reviewed normalized provider credits v1\0', 2: 'TestLab reviewed normalized provider lifecycle v2\0'};

function normalize(body) {
  if (!exact(body, 'entries,provider,schemaVersion,snapshotSha256,statementSha256,tenantId') ||
      ![1, 2].includes(body.schemaVersion) || !id(body.provider) || !id(body.tenantId) ||
      !digest(body.snapshotSha256) || !digest(body.statementSha256) ||
      !Array.isArray(body.entries) || body.entries.length > 512) {
    throw Error('Invalid normalized provider credit statement');
  }
  if (body.schemaVersion === 2) return normalizeLifecycle(body);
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

// V2 is an explicitly complete, normalized lifecycle statement. A renewal
// has both reviewed credit and entitlement event references. Plan-only
// changes and topups can be represented without inventing a payment. The
// ledger does not persist provider transaction IDs: signatures attest the
// pairing, not atomicity or authenticity of a raw provider statement.
function normalizeLifecycle(body) {
  const eventIds = new Set(), transactions = new Set();
  const event = value => {
    if (!id(value) || eventIds.has(value)) throw Error('Invalid or duplicate normalized lifecycle event');
    eventIds.add(value);
    return value;
  };
  const entries = body.entries.map(entry => {
    const kind = entry?.kind;
    const expectedKeys = kind === 'RENEWAL' ? 'credit,entitlement,kind,transactionId' :
      kind === 'TOPUP' ? 'credit,kind,transactionId' :
      kind === 'PLAN_CHANGE' ? 'entitlement,kind,transactionId' : null;
    if (!expectedKeys || !exact(entry, expectedKeys) || !id(entry.transactionId) ||
        transactions.has(entry.transactionId)) throw Error('Invalid or duplicate normalized lifecycle transaction');
    transactions.add(entry.transactionId);
    const result = {kind, transactionId: entry.transactionId};
    if (kind !== 'PLAN_CHANGE') {
      const credit = entry.credit;
      if (!exact(credit, 'eventId,units') || !validCreditQuantity(credit.units)) {
        throw Error('Invalid normalized lifecycle credit');
      }
      result.credit = {eventId: event(credit.eventId), units: credit.units};
    }
    if (kind !== 'TOPUP') {
      const entitlement = entry.entitlement;
      if (!exact(entitlement, 'eventId,expires,generation,simultaneous,spendLimit') ||
          !validCreditQuantity(entitlement.generation) || !Number.isSafeInteger(entitlement.expires) ||
          entitlement.expires < 0 || !validCreditQuantity(entitlement.spendLimit) ||
          !validCreditQuantity(entitlement.simultaneous) || entitlement.simultaneous > 100) {
        throw Error('Invalid normalized lifecycle entitlement');
      }
      result.entitlement = {eventId: event(entitlement.eventId), generation: entitlement.generation,
        expires: entitlement.expires, spendLimit: entitlement.spendLimit, simultaneous: entitlement.simultaneous};
    }
    return result;
  }).sort((a, b) => a.transactionId < b.transactionId ? -1 : a.transactionId > b.transactionId ? 1 : 0);
  return {schemaVersion: 2, provider: body.provider, tenantId: body.tenantId,
    snapshotSha256: body.snapshotSha256, statementSha256: body.statementSha256, entries};
}

function payload(body) {
  return Buffer.from(prefixes[body.schemaVersion] + JSON.stringify(body));
}

export function providerCreditStatementPayload(body) {
  return payload(normalize(body));
}

export function compareReviewedProviderCredits(evidence, {tenantId, snapshotSha256, credits, entitlements}) {
  const body = normalize(evidence?.body);
  const {expectedProvider, collectorKey, reviewerKey, collectorSignature, reviewerSignature} = evidence;
  if (body.provider !== expectedProvider || body.tenantId !== tenantId || body.snapshotSha256 !== snapshotSha256) {
    throw Error('Provider credit statement scope does not match the restored ledger');
  }
  if (![collectorKey, reviewerKey].every(key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519') ||
      collectorKey.equals(reviewerKey)) throw Error('Provider credit review requires two distinct public keys');
  const signedPayload = payload(body);
  for (const [key, signature] of [[collectorKey, collectorSignature], [reviewerKey, reviewerSignature]]) {
    if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature) ||
        !verify(null, signedPayload, key, Buffer.from(signature, 'base64'))) {
      throw Error('Provider credit statement signature is invalid');
    }
  }

  if (body.schemaVersion === 2) return compareLifecycle(body, credits, entitlements);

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


// Compare every credit and entitlement event, including superseded generations.
// Internal VM usage refunds are not provider monetary refunds; they remain
// subject to the existing local ledger/job reconciliation.
function compareLifecycle(body, credits, entitlements) {
  if (!(credits instanceof Map) || !(entitlements instanceof Map)) {
    throw Error('Lifecycle comparison requires complete ledger event maps');
  }
  const coveredCredits = new Set(), coveredEntitlements = new Set();
  let matchedCredits = 0, missingLedgerCredits = 0, amountMismatches = 0;
  let matchedEntitlements = 0, missingLedgerEntitlements = 0, entitlementMismatches = 0;
  let reviewedRenewals = 0, matchedRenewals = 0;
  for (const entry of body.entries) {
    let creditMatched = false, entitlementMatched = false;
    if (entry.credit) {
      const {eventId, units} = entry.credit;
      coveredCredits.add(eventId);
      if (!credits.has(eventId)) missingLedgerCredits++;
      else if (credits.get(eventId) !== units) amountMismatches++;
      else { matchedCredits++; creditMatched = true; }
    }
    if (entry.entitlement) {
      const {eventId, ...fields} = entry.entitlement;
      coveredEntitlements.add(eventId);
      const recorded = entitlements.get(eventId);
      if (!recorded) missingLedgerEntitlements++;
      else if (Object.keys(fields).some(key => recorded[key] !== fields[key])) entitlementMismatches++;
      else { matchedEntitlements++; entitlementMatched = true; }
    }
    if (entry.kind === 'RENEWAL') {
      reviewedRenewals++;
      if (creditMatched && entitlementMatched) matchedRenewals++;
    }
  }
  const unlistedLedgerCredits = [...credits.keys()].filter(eventId => !coveredCredits.has(eventId)).length;
  const unlistedLedgerEntitlements = [...entitlements.keys()].filter(eventId => !coveredEntitlements.has(eventId)).length;
  const mismatch = missingLedgerCredits || amountMismatches || unlistedLedgerCredits ||
    missingLedgerEntitlements || entitlementMismatches || unlistedLedgerEntitlements;
  return {
    status: mismatch ? 'REVIEWED_NORMALIZED_STATEMENT_MISMATCH' : 'MATCHED_REVIEWED_NORMALIZED_STATEMENT',
    statementSha256: body.statementSha256, scope: 'REVIEWED_NORMALIZED_CREDIT_AND_ENTITLEMENT_EVENTS',
    transactionPairing: 'REVIEWED_NOT_LEDGER_BOUND', matchedCredits, missingLedgerCredits, amountMismatches, unlistedLedgerCredits,
    matchedEntitlements, missingLedgerEntitlements, entitlementMismatches, unlistedLedgerEntitlements,
    reviewedRenewals, matchedRenewals
  };
}
