#!/bin/sh
# Packs a release build into dist/rbw-ng-VERSION-TARGET.tar.gz, with shell
# completions and man pages, and writes its SHA-256 next to it.
#
# usage: packaging/archive.sh TARGET
# Run from the repository root after `cargo build --release --target TARGET`.
# The packed rbw prints the completions and writes the man pages, so it has
# to run on this machine; when it can't (an x86_64 Mac build on an arm64 Mac
# without Rosetta), set COMPLETIONS_RBW to another build of the same version
# and features that can.
set -eu

target="$1"
version="$(cargo pkgid | sed 's/.*[#@]//')"
name="rbw-ng-$version-$target"
release="target/$target/release"
completions_rbw="${COMPLETIONS_RBW:-$release/rbw}"

# The completion files and man pages also go where the cargo-deb assets
# expect them.
mkdir -p "$release/completion"
for shell in bash zsh fish; do
    "$completions_rbw" gen-completions "$shell" > "$release/completion/$shell"
done
# man/man1, so that the unpacked archive's man folder works with man -M
rm -rf "$release/man"
"$completions_rbw" gen-man "$release/man/man1"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
cp "$release/rbw" "$release/rbw-agent" README.md LICENSE CHANGELOG.md "$stage/$name/"
cp -R "$release/completion" "$release/man" "$stage/$name/"

mkdir -p dist
tar -czf "dist/$name.tar.gz" -C "$stage" "$name"
(cd dist && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
echo "dist/$name.tar.gz"
