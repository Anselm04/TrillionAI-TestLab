# Fixed Dart kernel and AOT snapshot provenance

The ordinary Dart AOT compiler over two different absolute private
source paths produced different bytes during qualification. The fixed
qualification now uses the native SDK kernel front end and snapshot
compiler directly, with a closed empty package configuration and an
explicit virtual root URI. This makes the fixed source path identity
stable without sharing writable build directories. The native compiler
dependency file must contain only the exact fixed source and package
configuration. The SDK runner, kernel front end, platform kernel,
snapshot compiler and readelf tool are pinned and rechecked.

Two private clean builds reproduce the same kernel digest and native
Linux x64 AOT ELF digest. The bounded parser checks the kernel magic
and format version (the kernel body remains opaque), the ELF dynamic
symbol table and snapshot text, read-only data and build identifier
section bounds and permissions. GNU readelf independently confirms
the snapshot symbols and extents. Signed independent replay binds the
exact source, revision, toolchain and both artifact digests. The
reviewed static-artifact evidence profile is not a runtime execution
or customer source certification.

No Dart artifact is loaded or executed; no packages are resolved or
downloaded. The profile does not prove arbitrary kernel interpretation,
source equivalence, complete compiler trust, or intended-host acceptance.
Dart LANG-26, LANG-27 and LANG-28 remain partial.
