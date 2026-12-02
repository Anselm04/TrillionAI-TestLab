# Pinned VM Node execution

The QEMU Node profile executes a fixed `node --test --test-reporter=tap`
command in a disposable Linux guest. It reuses HCIE's immutable source capture
and the API's Identity grants, tenant ownership and durable run/storage budgets.
It replaces a boot-only fixture with a complete input/execution/result path.

## Boundaries

- The kernel and initramfs are operator-provisioned, canonical read-only files
  with mandatory SHA-256 pins. Their paths, acceleration and deadlines never
  come from request bodies.
- Source is captured and checked against an approved content manifest. A
  read-only ISO carries the source and manifest into the guest. The guest
  independently enumerates files and verifies every byte digest before running.
- QEMU has no guest NIC, host directory share, monitor, display server or
  writable disk. Its seccomp sandbox is enabled. The guest has one virtual CPU,
  1 GiB memory, a 64 MiB temporary filesystem and an unprivileged test UID/GID.
  Setuid/setgid file bits are removed while constructing the guest filesystem.
- A trusted guest supervisor captures stdout/stderr separately, limits each
  to 32 KiB, enforces the test deadline and owns the serial console. Customer
  output is encoded inside a single challenge-bound result frame. A forged
  line in customer output is not parsed as an outer result.
- The host rejects missing, duplicate, replayed, malformed or truncated frames,
  wrong revisions, wrong identities, unknown versions and unconfirmed process
  cleanup. Host deadlines and cancellation terminate the entire QEMU process
  group. Temporary source/ISO material is removed before acknowledging a report.

These are executable controls, not a claim that hypervisors or guest kernels
have no vulnerabilities. Public hostile uploads remain disabled. Before public
activation, qualify a dedicated worker account isolated from the API/reviewer
accounts, apply host filesystem and outbound-network containment, pin and scan
the production toolchain, and verify durable queue/reviewer integration and
operations on the intended host. The in-process API profile is an internal
qualification path, not approval to run hostile public code as the API account.

## Configuration

Build guest files with `bash scripts/build-node-guest.sh /absolute/output`.
The build records the resolved base-image digest, installed package versions
and kernel/initramfs checksums. The image build uses only the reviewed VM build
context. It does not incorporate customer projects, repository credentials,
private service keys or deployment configuration. No generated guest image is
published or redistributed by these workflows.

Select `engine: "qemu-node"` in an operator-owned trusted-project profile,
retaining its `project` and `revisionSha256`. Configure:

- `TESTLAB_VM_KERNEL` and `TESTLAB_VM_KERNEL_SHA256`;
- `TESTLAB_VM_INITRD` and `TESTLAB_VM_INITRD_SHA256`;
- `TESTLAB_VM_ACCELERATION` (`tcg` by default, or explicitly configured `kvm`);
- `TESTLAB_VM_TEST_TIMEOUT_MS` (30,000 by default, bounded to 100–120,000);
- the existing private `TESTLAB_SNAPSHOT_ROOT` and report storage.

The API checks guest pins at startup and again for each run. VM admission uses
the existing host capacity gate with at least 2 GiB free memory and 3 GiB free
disk. The worker requires unprivileged Linux x64, QEMU and genisoimage. Missing
tools, unsupported host policy or failed pins refuse execution.

## Direct qualification

The VM workflow builds reviewed guest source and executes named passing,
intentionally failing, timeout, excessive-output, cancellation and fresh-guest
fixtures with real QEMU. The fixture verifies non-root UID/GID, no root group,
read-only source, inaccessible host-only files, protected serial output and
absence of a guest NIC. It also drives approved VM execution through an actual
HTTPS Identity fixture and HTTP API for two tenants and rejects source drift
and cross-tenant report reads. These fixtures establish their named observations;
they do not substitute for production host hardening, workload-specific tests,
physical-device testing or a complete penetration assessment.

Direct Linux boot uses QEMU's documented kernel/initrd interface:
https://www.qemu.org/docs/master/system/linuxboot.html
