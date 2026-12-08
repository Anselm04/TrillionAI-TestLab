# HCIE evidence-volume acceptance

The evidence-volume backend refuses ordinary directories and requires a private,
dedicated Linux filesystem mount. Its hard capacity boundary is the filesystem
itself: when available blocks fall below the configured reserve, the coordinator
must pause rather than spill evidence onto another path.

## Automated loopback qualification

Run from the repository root on Ubuntu or another Linux host with ext4 tools,
loop-device support, sudo, and Node.js 22:

    cd backend
    npm install
    cd ..
    bash scripts/acceptance/hcie-volume-loopback.sh

The script must be run as an unprivileged user. It uses sudo only to create,
mount and unmount a temporary 16 MiB ext4 image. It does not format or mount an
existing disk or partition. A cleanup trap unmounts the loop device and removes
the temporary image on exit.

The qualification performs these checks:

1. Mounts a new ext4 loopback filesystem with private mount options and transfers
   ownership of its root to the invoking user.
2. Runs the hcie-evidence-volume.test.js suite against the actual mounted filesystem.
3. Fills the filesystem until the kernel returns ENOSPC; verifies that the
   volume reserve becomes unavailable and HCIE pauses rather than spilling data.
4. Removes the pressure file, verifies ingestion can proceed, and reaches the
   analysis phase.
5. Unmounts and remounts the same filesystem image.
6. Reopens the volume and a new run for the same tenant, proving the owner marker
   survives remount and that another tenant cannot silently take ownership.

The test uses the filesystem's reported capacity rather than assuming that the
nominal image size equals usable filesystem capacity.

## Interpreting the result

A PASS proves the tested kernel/filesystem combination enforced the loopback
volume's actual capacity, HCIE paused under reserve pressure, and ownership
metadata survived remount. CI runs this qualification on an Ubuntu 24.04 runner.

This is not a substitute for TL-S3-VOL production acceptance on the actual
dedicated evidence volume, intended storage controller, mount options, backup
path and recovery hardware. Before production acceptance, run the same evidence
checks on the approved storage mount and preserve its filesystem, quota,
remount, recovery and checksum evidence. Never point the script at an existing
customer-data or production mount; it creates and formats only its own temporary
image.
