# Commercial sandbox session and prepaid continuity

`backend/src/commercial-sandbox-journey.js` retains the nine-step version 1 contract and definition digest when `prepaid` is omitted. To enroll version 2, supply `prepaid: {grantedUnits, usageUnits}` and the ordered steps below. Both units must be positive safe integers and usage cannot exceed the grant. The version, fixture, environment, revision, routes, amounts and credit policy are bound into the definition.

Both trusted openers must allocate separate disposable loopback HTTP fixtures. Each role retains a stable journey token and uses independent backing state. Every POST body includes the journey token and the sandbox payment marker. GET requests carry the journey token as a query parameter. The fixture must return JSON. All paths remain inside its registered origin.

Keep register, verify, signIn, plans, subscribe, invoice and deliver in their original order. Registration returns an opaque fixture `accountRef`. Sign-in must echo that reference and return a fresh `sessionRef`. The collector sends this synthetic reference as `x-sandbox-session` while authenticated. Insert the following before refund and cancellation.

| Step | Request | Required observation |
| --- | --- | --- |
| balance | GET | 200 BALANCE_RECORDED, enrolled grant, zero usage |
| useCredits | POST with enrolled `units` | 200 USAGE_SETTLED, grant minus usage, exact usage |
| signOut | POST | 200 SIGNED_OUT |
| signedOutBalance | GET balance with revoked session | 401 with only `{"state":"SESSION_DENIED"}` |
| reauthenticate | POST signIn without the old session | 200 SIGNED_IN, original account, fresh session |
| revokedBalance | GET balance with revoked session | Same denial after reauthentication |
| restoredBalance | GET balance with fresh session | 200 BALANCE_RECORDED, post-debit balance and usage |

Each balance and settlement document includes the original `accountRef`, subscription `orderRef`, `balanceUnits` and `usedUnits`. The findings retain only approved values, fixed issue codes and execution status. Failure stops later requests. Independent replay must agree on the full report, including negative findings. A verified failed observation remains failed.

Run `node --test backend/test/commercial-sandbox-journey.test.js backend/test/durable-execution.test.js backend/test/http-contract-profile.test.js` with loopback enabled. The operator fixtures use synthetic session references, credits and purchases. They do not authenticate with a real Identity provider, settle actual VM usage, qualify a customer product or enable live payments.

Local Node 22.24.0 ran all 29 tests across those suites with no failures or skips. The original profile digest is pinned by a regression against main at `512a29c`.

## Version 3 — exhaustion, renewal and resumption

To enroll the optional version 3 contract, set `prepaid.usageUnits` equal to `prepaid.grantedUnits` and supply `renewal: {resumeUsageUnits}` with a positive safe integer no greater than the grant. Insert these steps after `restoredBalance` and before refund and cancellation:

| Step | Request | Required observation |
| --- | --- | --- |
| exhaustedUsage | POST usage, one additional unit | 429 USAGE_PAUSED; zero balance, unchanged usage, paused project |
| failedRenewal | POST renewal, FAILED synthetic event | 402 RENEWAL_UNPAID; no refill, paused project |
| paidRenewal | POST renewal, PAID synthetic event | 200 RENEWAL_PAID; exactly one grant, zero new usage, resumable project |
| duplicateRenewal | POST same renewal, same request reference | Same invoice, balance and usage; no duplicate grant |
| resumeProject | POST resume | 200 PROJECT_RESUMED; same project and checkpoint, running |
| useRenewedCredits | POST usage with enrolled units | 200 USAGE_SETTLED; exact debit and running project |

Delivery enrolls the original opaque project reference. The pause enrolls its checkpoint. All six steps bind the original account, order, project and checkpoint; paid and repeated renewal additionally bind the same invoice. The sanitized evidence contains only expected values and match indicators. The independent fixture reproduces the entire result. This is a local, synthetic lifecycle testing contract, not a live billing or entitlement implementation. No Stripe or Identity connection is opened, and no customer payment is made.
