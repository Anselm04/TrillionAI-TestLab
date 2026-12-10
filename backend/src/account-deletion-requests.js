import {randomUUID} from 'node:crypto';
import {AccessError, requirePermission} from './api-access.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const valid = value => typeof value === 'string' && id.test(value);

export function requireAccountDeletionAccess(principal) {
  requirePermission(principal, 'account:erasure');
  if (principal.local || principal.aal2 !== true || ![principal.tenantId, principal.userId].every(valid)) {
    throw new AccessError(403, 'ACCOUNT_MFA_REQUIRED');
  }
}

export class AccountDeletionRequests {
  #db;
  constructor(database) {
    this.#db = database;
    database.exec(`
      CREATE TABLE IF NOT EXISTS api_account_deletion_requests(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL, request_key TEXT NOT NULL,
        requested INTEGER NOT NULL, cancelled INTEGER,
        UNIQUE(tenant,subject,request_key)
      );
      CREATE UNIQUE INDEX IF NOT EXISTS api_account_deletion_request_active
        ON api_account_deletion_requests(tenant,subject) WHERE cancelled IS NULL;
    `);
  }

  latest(principal) {
    requireAccountDeletionAccess(principal);
    return this.#db.prepare(`
      SELECT id,requested AS requestedAt,cancelled AS cancelledAt,
        CASE WHEN cancelled IS NULL THEN 'REQUESTED' ELSE 'CANCELLED' END AS status
      FROM api_account_deletion_requests WHERE tenant=? AND subject=? ORDER BY rowid DESC LIMIT 1
    `).get(principal.tenantId, principal.userId) ?? null;
  }

  request(principal, requestId) {
    requireAccountDeletionAccess(principal);
    if (!valid(requestId)) throw new AccessError(400, 'INVALID_ACCOUNT_REQUEST');
    this.#db.prepare(`
      INSERT OR IGNORE INTO api_account_deletion_requests(id,tenant,subject,request_key,requested)
      VALUES (?,?,?,?,?)
    `).run(randomUUID(), principal.tenantId, principal.userId, requestId, Date.now());
    const request = this.#db.prepare(`
      SELECT id,requested AS requestedAt,cancelled AS cancelledAt,
        CASE WHEN cancelled IS NULL THEN 'REQUESTED' ELSE 'CANCELLED' END AS status
      FROM api_account_deletion_requests WHERE tenant=? AND subject=? AND request_key=?
    `).get(principal.tenantId, principal.userId, requestId);
    if (!request) {
      throw new AccessError(409, 'ACCOUNT_REQUEST_ALREADY_PENDING');
    }
    return request;
  }

  cancel(principal, requestId) {
    requireAccountDeletionAccess(principal);
    if (!valid(requestId)) throw new AccessError(400, 'INVALID_ACCOUNT_REQUEST');
    return this.#db.prepare(`
      UPDATE api_account_deletion_requests SET cancelled=COALESCE(cancelled,?)
      WHERE id=? AND tenant=? AND subject=? RETURNING id,requested AS requestedAt,
        cancelled AS cancelledAt,'CANCELLED' AS status
    `).get(Date.now(), requestId, principal.tenantId, principal.userId) ?? null;
  }
}
