#!/usr/bin/env bash
set -euo pipefail
arch=$1
target=$2
version=$3
python3 .github/scripts/verify-macos-target.py "$arch" "$target" \
    /openssl/lib/lib{crypto,ssl}.3.dylib /openssl/bin/openssl
CYRUS_REPOSITORY=$4 CYRUS_COMMIT=$5 bash .github/scripts/prepare-cyrus-source.sh "$version" --autoreconf
source /opt/ci-toolkit/osxcross/environment.sh
osxcross_environment "$arch" "$target"
export CPPFLAGS="-I/openssl/include" CFLAGS="-mmacosx-version-min=$target"
export LDFLAGS="-L/openssl/lib -mmacosx-version-min=$target"
export LIBS=/openssl/lib/libcrypto.3.dylib
export PKG_CONFIG_LIBDIR=/openssl/lib/pkgconfig
bash .github/scripts/build-cyrus-unix.sh "cyrus-sasl-$version" "$PWD/bundle" "$OSXCROSS_HOST"
"$CC" "-mmacosx-version-min=$target" .github/scripts/verify-cyrus.c \
    -Ibundle/include bundle/lib/libsasl2.a "$LIBS" -o verify-cyrus
python3 .github/scripts/verify-macos-target.py "$arch" "$target" bundle/lib/libsasl2.a verify-cyrus
