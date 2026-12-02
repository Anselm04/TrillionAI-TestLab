#!/usr/bin/env bash
set -euo pipefail
output=${1:?Supply an absolute guest output directory}
case "$output" in /*) ;; *) exit 2;; esac
mkdir -p "$output"
stage=$(mktemp -d)
container_id=''
cleanup() {
  if [ -n "$container_id" ]; then docker rm -f "$container_id" >/dev/null; fi
  rm -rf "$stage"
}
trap cleanup EXIT
docker pull node:22-alpine
base=$(docker image inspect node:22-alpine --format '{{index .RepoDigests 0}}')
case "$base" in node@sha256:*) ;; *) exit 3;; esac
mkdir -p "$stage/context/vm"
cp vm/Dockerfile vm/init vm/guest-runner.mjs "$stage/context/vm/"
docker build --build-arg "NODE_IMAGE=$base" -f "$stage/context/vm/Dockerfile" -t testlab-node-guest:qualification "$stage/context"
container_id=$(docker create testlab-node-guest:qualification)
docker export "$container_id" -o "$stage/rootfs.tar"
mkdir "$stage/rootfs"
tar --no-same-owner -xf "$stage/rootfs.tar" -C "$stage/rootfs"
cp "$stage/rootfs/boot/vmlinuz-virt" "$output/vmlinuz"
rm -rf "$stage/rootfs/boot"
find "$stage/rootfs" -type f -perm /6000 -exec chmod a-s {} +
find "$stage/rootfs" -exec touch -h -d @0 {} +
(
  node scripts/guest-devices-cpio.mjs
  (
    cd "$stage/rootfs"
    find . -path './dev/*' -prune -o -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --owner=0:0 --reproducible
  )
) | gzip -n -6 > "$output/initrd.gz"
chmod 444 "$output/vmlinuz" "$output/initrd.gz"
printf '%s\n' "$base" > "$output/base-image.txt"
docker run --rm testlab-node-guest:qualification apk info -vv > "$output/packages.txt"
sha256sum "$output/vmlinuz" "$output/initrd.gz" > "$output/SHA256SUMS"
