#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This acceptance runner requires Linux." >&2
  exit 2
fi
if [[ "$(id -u)" -eq 0 ]]; then
  echo "Run as an unprivileged user; sudo is used only for filesystem creation and mounting." >&2
  exit 2
fi
for command in sudo truncate mkfs.ext4 mount mountpoint node; do
  command -v "$command" >/dev/null 2>&1 || { echo "Missing required command: $command" >&2; exit 2; }
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
backend="$repo_root/backend"
if [[ ! -f "$backend/package.json" ]]; then
  echo "Backend package manifest is missing." >&2
  exit 2
fi
node_major="$(node -p 'Number(process.versions.node.split(".")[0])')"
if (( node_major < 22 )); then
  echo "Node.js 22 or newer is required." >&2
  exit 2
fi

workdir="$(mktemp -d "${TMPDIR:-/tmp}/testlab-hcie-volume.XXXXXX")"
image="$workdir/evidence-volume.img"
mount_dir="$workdir/mount"
mkdir -m 700 "$mount_dir"
mounted=0

cleanup() {
  if [[ "$mounted" -eq 1 ]] && mountpoint -q "$mount_dir"; then
    sudo umount "$mount_dir" || true
  fi
  rm -rf "$workdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

truncate -s 16M "$image"
sudo mkfs.ext4 -F -b 1024 -m 0 -O ^has_journal "$image" >/dev/null
sudo mount -o loop,nosuid,nodev,noexec "$image" "$mount_dir"
mounted=1
sudo chown "$(id -u):$(id -g)" "$mount_dir"
chmod 700 "$mount_dir"

cd "$backend"
echo "Running real ext4 loopback capacity and quota-pressure qualification..."
TESTLAB_HCIE_VOLUME="$mount_dir" node --test test/hcie-evidence-volume.test.js

echo "Unmounting and remounting the same filesystem image..."
sudo umount "$mount_dir"
mounted=0
sudo mount -o loop,nosuid,nodev,noexec "$image" "$mount_dir"
mounted=1
sudo chown "$(id -u):$(id -g)" "$mount_dir"
chmod 700 "$mount_dir"

echo "Verifying evidence-volume identity and tenant ownership after remount..."
TESTLAB_HCIE_VOLUME="$mount_dir" node --input-type=module <<'NODE'
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openHcieEvidenceVolume, openQuotaBoundHcieRun} from './src/hcie-evidence-volume.js';
import {HcieRunAdmission} from './src/hcie-run-admission.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const root = process.env.TESTLAB_HCIE_VOLUME;
const volume = {root, maxBytes: 16 * 1024 * 1024, minFreeBytes: 128 * 1024};
const opened = await openHcieEvidenceVolume(volume);
const inspection = await opened.inspect();
assert.equal(inspection.ready, true);
assert.equal(await readFile(join(root, '.testlab-tenant'), 'utf8'), 'fixture-tenant');

const local = await mkdtemp(join(tmpdir(), 'testlab-hcie-remount-'));
const budgets = {runs: 1, sourceBytes: 1024, tasks: 4, workers: 1, storageBytes: volume.maxBytes};
const admission = new HcieRunAdmission(join(local, 'admission.sqlite'), {tenant: budgets, global: budgets});
let run;
try {
  run = await openQuotaBoundHcieRun({
    volume, runId: 'remount-check', runAdmission: admission, maxActive: 1,
    options: {
      tenantId: 'fixture-tenant', revisionSha256: hash('remount-revision'),
      policySha256: hash('remount-policy'), expectedInventoryDigest: hash('remount-inventory'),
      expectedFileCount: 1, maxSourceBytes: 1024, maxTasks: 4
    },
    workers: [{workerId: 'remount-worker', token: 'b'.repeat(64)}],
    checkCapacity: () => true, review: () => null
  });
  assert.equal(run.status().phase, 'INDEX');
  console.log(JSON.stringify({
    status: 'PASS', remounted: true, capacityBytes: String(inspection.capacity),
    tenantMarker: 'preserved', sameTenantReopen: true
  }));
} finally {
  run?.close();
  admission.close();
  await rm(local, {recursive: true, force: true});
}
NODE
