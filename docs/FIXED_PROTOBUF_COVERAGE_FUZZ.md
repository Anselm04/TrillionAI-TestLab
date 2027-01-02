# Coverage-driven fixed protobuf data-flow fuzzing

Each isolated Node process uses actual V8 precise block coverage to
retain synthetic mutation seeds when they reach new decoder ranges.
No customer bytes, schemas, programs or commands are accepted. A
bounded deterministic campaign mutates fixed known positive and
malformed cases with bit flips, insertions, deletions and byte
substitutions. Every accepted fixed-profile message is compared to
the independent locked protobufjs decoder and exact contiguous byte
spans/payload digests. Rejected messages distinguish a decoder
rejection from reference acceptance outside the deliberately closed
profile; an unknown field is not silently counted as a mismatch.

A real reference discrepancy was reproduced: the platform UTF-8
decoder stripped a leading U+FEFF from a valid string field, while
protobufjs retained it. The fixed reader now preserves that scalar
and a regression covers its exact bytes. The fixed non-negative
int32 delta domain also rejects noncanonical five-byte negative
forms rather than implying general signed wire support.

Three separately initialized precise-coverage campaigns (256 cases
each) produced 768 actual synthetic cases, 31 fixed-profile
acceptances, 737 rejections (633 shared reference rejections and
104 outside-profile), zero accepted-reference mismatches, and
38–39 distinct observed V8 coverage ranges per campaign. The
fresh-process boundary is required because restarting precise
coverage in an already optimized process can underreport branches;
insufficient observed novelty is blocked, not accepted as fuzz
qualification.

This is scoped LANG-31/LANG-32 evidence. It is not a universal
protobuf decoder proof, a general native fuzzing service or
production readiness.
