# Native Dart Future intelligence

The actual pinned Dart analysis server, SDK core and async library
inventory, and fixed analyzer options supply Future<T> types, source and
target navigation ranges, and native unawaited_futures/discarded_futures
diagnostics. The capability distinguishes the analyzer's actual lint
findings from calls that had no lint reported. Absence of a lint is not a
proof of awaiting, correct scheduling or concurrency safety. Unmatched
findings and empty observations remain partial.

Only bounded closed ASCII submitted functions and literal relative
submitted imports are admitted; outside SDK members, external imports,
packages, suppression directives and language overrides are refused.
Actual analyzer argument type errors are retained. No submitted source is
compiled or executed, no customer runtime or independent production host
qualification is claimed. LANG-11 is scoped partial for Dart only.
