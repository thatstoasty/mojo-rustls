#!/bin/sh
# Build build/rustls-static/librustls_ffi.a, the archive that scripts/test_static.sh links.
#
# The rustls-ffi conda package only has the shared library, so this builds the same release from
# source. The version and checksum come from rustls-ffi/recipe.yaml. Needs cargo and a C compiler.
#
# Usage: scripts/build_static_rustls.sh
set -eu

recipe=rustls-ffi/recipe.yaml
version="$(sed -n 's/^  version: "\(.*\)"$/\1/p' "$recipe")"
sha256="$(sed -n 's/^  sha256: \([0-9a-f]*\)$/\1/p' "$recipe")"
: "${version:?no version found in $recipe}" "${sha256:?no sha256 found in $recipe}"

out=build/rustls-static
mkdir -p "$out"
archive="$out/rustls-ffi-$version.tar.gz"

curl -fsSL --retry 3 -o "$archive" "https://github.com/rustls/rustls-ffi/archive/refs/tags/v$version.tar.gz"
if command -v sha256sum >/dev/null; then
    actual="$(sha256sum "$archive" | cut -d ' ' -f 1)"
else
    actual="$(shasum -a 256 "$archive" | cut -d ' ' -f 1)"
fi
if [ "$actual" != "$sha256" ]; then
    echo "checksum mismatch for $archive: expected $sha256, got $actual" >&2
    exit 1
fi

tar -xzf "$archive" -C "$out"
(cd "$out/rustls-ffi-$version" && CARGO_TARGET_DIR=target cargo build --release --locked --package rustls-ffi)
cp "$out/rustls-ffi-$version/target/release/librustls_ffi.a" "$out/librustls_ffi.a"
echo "Built $out/librustls_ffi.a from rustls-ffi $version"
