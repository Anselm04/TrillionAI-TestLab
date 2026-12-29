#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || $1 != /* || -e $1 || $(uname -sm) != 'Linux x86_64' ]]; then
  printf '%s\n' 'Expected an unused absolute destination on x86-64 Linux' >&2
  exit 2
fi

destination=$1
stage=$(mktemp -d "${destination}.build.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
pack=https://github.com/xberg-io/tree-sitter-language-pack/releases/download/v2.3.0
tree_revision=7f534862c3ec939c3a6ee147f7600ef5c1bf900f
worker=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/worker.c

download() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --max-time 120 --output "$stage/$2" "$1"
  printf '%s  %s\n' "$3" "$stage/$2" | sha256sum --check -
}

download "$pack/parsers-linux-x86_64.tar.zst" pack.tar.zst \
  3b38e44ebed7db13be74ce8985fa9bf8216bf1417f3ac12299efc9cd932a03e8
download "$pack/GRAMMAR_NOTICES-2.3.0.md" GRAMMAR_NOTICES.md \
  fe0dd7d49752f7983b636ebdcc7e605bfc1c4cff59a0eed1213e724fe3832803
download 'https://github.com/vyperlang/vyper/releases/download/v0.4.3/vyper.0.4.3%2Bcommit.bff19ea2.linux' vyper \
  c986ec370f18d20ee8f8607b25c504c2795d73211662a05c3a1114a6320db0db
download 'https://raw.githubusercontent.com/vyperlang/vyper/bff19ea204059290da652854cd634abef10f6c43/LICENSE' VYPER_LICENSE \
  ba0081957be6d4c459e66c07891761bec9e37c95bc618081cc265673604eb07b

git init -q "$stage/core"
git -C "$stage/core" fetch -q --depth=1 https://github.com/tree-sitter/tree-sitter.git "$tree_revision"
git -C "$stage/core" checkout -q --detach "$tree_revision"
test "$(git -C "$stage/core" rev-parse HEAD)" = "$tree_revision"

install -d -m 0755 "$stage/out/grammars"
languages=(julia r matlab powershell swift objc haskell elixir erlang ocaml fsharp clojure hcl solidity fortran cobol verilog vhdl)
members=()
for language in "${languages[@]}"; do
  members+=("./libtree_sitter_$language.so")
done
tar --zstd -xf "$stage/pack.tar.zst" --no-same-owner --no-same-permissions -C "$stage/out/grammars" "${members[@]}"
chmod 0644 "$stage/out/grammars/"*.so
install -m 0755 "$stage/vyper" "$stage/out/vyper"
install -m 0644 "$stage/VYPER_LICENSE" "$stage/out/VYPER_LICENSE"
install -m 0644 "$stage/GRAMMAR_NOTICES.md" "$stage/out/GRAMMAR_NOTICES.md"
install -m 0644 "$stage/core/LICENSE" "$stage/out/TREE_SITTER_LICENSE"
cc -std=c11 -O2 -D_DEFAULT_SOURCE -I"$stage/core/lib/include" -I"$stage/core/lib/src" \
  "$worker" "$stage/core/lib/src/lib.c" -ldl -o "$stage/out/grammar-worker"
chmod 0755 "$stage/out/grammar-worker"
mv -T --no-clobber "$stage/out" "$destination"
test ! -e "$stage/out"
