#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
uname -a
export CCACHE_DIR="$PWD/.portability-ccache"
export CCACHE_BASEDIR="$PWD"
# Hash compiler contents rather than VM-specific installation timestamps.
export CCACHE_COMPILERCHECK=content
ccache --version
ccache --max-size=250M
ccache --zero-stats
trap 'ccache --show-stats || true' 0
# OpenBSD's base system uses LibreSSL. Do not accidentally select OpenSSL
# from /usr/local, even if another package installs it as a dependency.
if [ "$(uname -s)" = OpenBSD ]; then
    grep -E '^#[[:space:]]*define[[:space:]]+LIBRESSL_VERSION_NUMBER' /usr/include/openssl/opensslv.h
    set -- /usr/lib/libssl.so.*
    test "$#" = 1
    test -f "$1"
    ssl="$1"
    set -- /usr/lib/libcrypto.so.*
    test "$#" = 1
    test -f "$1"
    set -- -DOPENSSL_ROOT_DIR=/usr -DOPENSSL_INCLUDE_DIR=/usr/include \
        "-DOPENSSL_SSL_LIBRARY=$ssl" "-DOPENSSL_CRYPTO_LIBRARY=$1"
else
    set --
fi
cmake -S . -B build-portability -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_WITH_QT6=ON \
    -DCMAKE_C_COMPILER_LAUNCHER=ccache -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
    -DBUILD_SHARED_LIBS=ON -DBUILD_PLUGINS=ossl \
    -DBUILD_OSSL_STATIC_PROVIDER=OFF -DBUILD_TOOLS=ON -DBUILD_TESTS=ON "$@"
cmake --build build-portability --parallel 2
plugin=$(find build-portability -type f -name '*qca-ossl*.so*' -print | head -n 1)
test -n "$plugin"
if [ "$(uname -s)" = OpenBSD ]; then
    ldd "$plugin" > build-portability/ossl-ldd.txt
    cat build-portability/ossl-ldd.txt
    grep -F /usr/lib/libssl.so. build-portability/ossl-ldd.txt
    grep -F /usr/lib/libcrypto.so. build-portability/ossl-ldd.txt
    if grep -E '/usr/local/lib/lib(ssl|crypto)\.so' build-portability/ossl-ldd.txt; then
        exit 1
    fi
fi
# Haiku normally opens a crash dialog for an aborted process. The allocator
# death tests must terminate unattended; keep the override scoped to them.
if [ "$(uname -s)" = Haiku ]; then
    settings="$HOME/config/settings/system/debug_server/settings"
    mkdir -p "$(dirname "$settings")"
    printf 'default_action user\nexecutable_actions {\n    securearrayunittest kill\n}\n' > "$settings"
fi
export QT_QPA_PLATFORM=offscreen
ctest --test-dir build-portability --output-on-failure --no-tests=error --timeout 180
