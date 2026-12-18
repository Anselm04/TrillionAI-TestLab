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
docker pull python:3.12.8-alpine3.21
base_ref=$(docker image inspect python:3.12.8-alpine3.21 --format '{{index .RepoDigests 0}}')
digest=${base_ref##*@}
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 3
base="python@$digest"
mkdir -p "$stage/context/vm/python" "$stage/context/backend/tools" "$stage/context/backend/grammars/python/3.12.8"
cp vm/python/Dockerfile "$stage/context/vm/python/Dockerfile"
cp vm/python-init vm/python-ast-guest-runner.py "$stage/context/vm/"
cp backend/tools/python-ast-worker.py backend/tools/python-bounded-flow.py \
  backend/tools/python-exception-flow.py backend/tools/python-same-scope-loads.py \
  backend/tools/python-lexical-scopes.py backend/tools/python-straight-line-definitions.py "$stage/context/backend/tools/"
cp backend/grammars/python/3.12.8/python.gram backend/grammars/python/3.12.8/LICENSE "$stage/context/backend/grammars/python/3.12.8/"
docker build --build-arg "PYTHON_IMAGE=$base" -f "$stage/context/vm/python/Dockerfile" -t testlab-python-ast-guest:qualification "$stage/context"
container_id=$(docker create testlab-python-ast-guest:qualification /bin/sh -c true)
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
docker run --rm testlab-python-ast-guest:qualification /usr/local/bin/python3 -c '
import importlib.util,json
p="/testlab/backend/tools/python-ast-worker.py"
f="/testlab/backend/tools/python-bounded-flow.py"
e="/testlab/backend/tools/python-exception-flow.py"
scope="/testlab/backend/tools/python-same-scope-loads.py"
lexical="/testlab/backend/tools/python-lexical-scopes.py"
straight="/testlab/backend/tools/python-straight-line-definitions.py"
s=importlib.util.spec_from_file_location("testlab_python_ast_worker",p)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
r=m.runtime_manifest()
print(json.dumps({"pythonVersion":r["version"],"analyzerSha256":m.file_sha256(p),
 "grammarSha256":m.file_sha256(m.GRAMMAR_PATH),"runtimeSha256":r["runtimeSha256"],
 "flowAnalyzerSha256":m.file_sha256(f),"exceptionAnalyzerSha256":m.file_sha256(e),
 "sameScopeAnalyzerSha256":m.file_sha256(scope),"lexicalAnalyzerSha256":m.file_sha256(lexical),
 "straightLineAnalyzerSha256":m.file_sha256(straight),
 "pythonExecutableSha256":r["executableSha256"],"pythonLibrarySha256":r["librarySha256"]},
 separators=(",",":")))
' > "$stage/toolchain.json"
python3 - "$stage/toolchain.json" "$output/toolchain-manifest.json" "$base" "$output/vmlinuz" "$output/initrd.gz" <<'PY'
import hashlib,json,sys
source,destination,base,kernel,initrd=sys.argv[1:]
with open(source,encoding="utf-8") as stream: manifest=json.load(stream)
def sha(path):
 h=hashlib.sha256()
 with open(path,"rb") as stream:
  for block in iter(lambda:stream.read(1024*1024),b""): h.update(block)
 return h.hexdigest()
manifest.update({"schemaVersion":1,"baseImage":base,"kernelSha256":sha(kernel),"initrdSha256":sha(initrd)})
with open(destination,"w",encoding="utf-8") as stream: json.dump(manifest,stream,separators=(",",":"))
PY
docker run --rm testlab-python-ast-guest:qualification apk info -vv > "$output/packages.txt"
sha256sum "$output/vmlinuz" "$output/initrd.gz" "$output/toolchain-manifest.json" > "$output/SHA256SUMS"
