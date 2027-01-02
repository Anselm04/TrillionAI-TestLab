# Formal evidence custody across independent runtime review

Whole-system runtime review may take appreciable time. An initial
protected catalog lookup authorizes the formal receipt before any
dispatch. It is not sufficient to close a property when the receipt
has been corrupted, removed, or otherwise changed while the runtime
reviewer is operating.

Both the journal-driven and read-only stored-runtime assurance paths
now re-open the protected formal catalog after runtime review. The
same enrolled scope, project/component/cycle, property, revision,
receipt digest and two independent signatures must verify at both
assessment boundaries. If the result changes, the component is
marked `FORMAL_REVALIDATION_FAILED` and its positive model status,
bound and implementation witness claims are withheld. Its initial
and final statuses are retained for diagnostic context. A known
independently reproduced counterexample observed at either boundary
still records a reviewed finding, explicitly identified as an
observation before custody changed, not a currently valid proof.

A formal receipt restored during the review does not close the
property; a new review must validate the same receipt at both
boundaries. An intact previously reviewed runtime result is retained
as such without claiming complete property evidence. The existing
journal can re-review those observations under its original
project/cycle, without launching duplicate execution jobs.

These checks strengthen evidence propagation at the review boundary,
not continuous file monitoring, a transaction spanning independent
evidence stores, or permanent availability of external evidence after
the report is returned. They do not grant universal or production
assurance, and do not authorize any deployment.

Qualification:

- Actual pinned Z3, independently signed formal worker/reviewer receipts,
  JavaScript HTTP fixture and SQLite reference checks: corruption
  during the HTTP reviewer operation prevents property closure, repair
  midway also prevents closure, and a subsequent intact review closes
  the declared checks without new execution. A known counterexample
  remains a reviewed finding after a custody fault.
- Protected recovered Python controller bundle and separately signed
  finite formal fixture: corruption during stored runtime verification
  prevents closure; restoration and fresh review close declared checks
  without another guest execution. This is a stored receipt regression,
  not additional real VM qualification.

Run the focused tests using the existing pinned Z3 environment:

```sh
node --test backend/test/whole-system-workflow.test.js \
  backend/test/whole-system-assurance.test.js \
  backend/test/python-project-runtime.test.js \
  backend/test/formal-results-catalog.test.js \
  backend/test/formal-evidence.test.js
```
