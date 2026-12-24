#!/bin/sh
# Build every test with rustls-ffi linked statically (`-D RUSTLS_STATIC`) and run it.
#
# `mojo run` cannot link an archive, so each test is built with `mojo build`. The binaries run
# without `CONDA_PREFIX` or `RUSTLS_LIB_PATH`, so a call that still went through `dlopen` would
# abort instead of silently using the shared library.
#
# The rustls-ffi conda package only has the shared library. scripts/build_static_rustls.sh builds
# an archive.
#
# Usage: RUSTLS_STATIC_LIB=/path/to/librustls_ffi.a scripts/test_static.sh
set -eu

lib="${RUSTLS_STATIC_LIB:?set RUSTLS_STATIC_LIB to the path of a rustls-ffi archive (see the top of this script)}"
out=build/test-static
mkdir -p "$out"

# The archive's own dependencies, which a shared librustls would have brought in itself.
case "$(uname -s)" in
    Darwin) sys_libs="-Xlinker -framework -Xlinker Security -Xlinker -framework -Xlinker CoreFoundation" ;;
    *) sys_libs="-Xlinker -lgcc_s -Xlinker -lm -Xlinker -lpthread -Xlinker -ldl" ;;
esac

failed=""
for test in test/test_*.mojo; do
    name="$(basename "$test" .mojo)"
    echo "== $name"
    # shellcheck disable=SC2086
    if ! mojo build -D RUSTLS_STATIC -D ASSERT=all -I . -I test "$test" -o "$out/$name" -Xlinker "$lib" $sys_libs; then
        failed="$failed $name(build)"
        continue
    fi
    if ! env -u CONDA_PREFIX -u RUSTLS_LIB_PATH "$out/$name"; then
        failed="$failed $name"
    fi
done

if [ -n "$failed" ]; then
    echo "Failed:$failed"
    exit 1
fi
