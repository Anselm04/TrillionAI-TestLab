# Bounded declared framework and library inventory

The internal inventory accepts only exact revision and source digests,
canonical in-project paths and bounded manifest bytes. It recognizes
eleven manifest ecosystems: npm, Flutter/Dart pubspec, pip requirements,
Go modules, Rust Cargo, Composer, Ruby Gemfile, Julia Project, R
DESCRIPTION, MSBuild package references and Maven dependencies. The
registered candidate identities cover fourteen shared language
families. Declared versions remain constraints, never confirmed
installed versions. Unrecognized, conflicting, dynamic, external,
inherited or conditional declarations stay explicitly unresolved.

JSON/YAML parsing checks ambiguity and duplicate keys; closed text and
XML profiles do not evaluate code or expand entities. Native pinned
TypeScript AST analysis independently observes direct JS/TS imports
and reexports, associates them with the closest manifest in a nested
project, and withholds undeclared or dynamic dependency claims.
Source and manifest byte spans, exact identities and evidence links
are preserved. No dependencies are fetched, installed or executed
and no framework runtime or general compatibility is claimed.

This is partial registered language identification and framework
intelligence (LANG-01/12).

The native C/C++ declaration profiles cover vcpkg JSON, Conan literal
requires and closed CMake find-package declarations. They retain explicit
version constraints and unpinned declarations without inferring resolved
versions. Feature/platform conditions, overrides, dynamic build scripts
and ambiguous nearest package-manager context remain partial or blocked.
Literal external header candidates bind to the nearest unambiguous
manifest; raw strings, comments, line splices and conditional context
cannot be represented as verified native imports. The inventory never
executes CMake, installs packages, or loads or verifies framework runtime.
