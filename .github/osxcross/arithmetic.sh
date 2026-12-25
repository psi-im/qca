#!/usr/bin/env bash
set -euo pipefail
target=$(python3 cmake/modules/json_get.py dependencies.lock.json macos_openssl deployment_target)
tests=(bigintunittest bigintmodunittest securearrayunittest)
for arch in x86_64 arm64; do
    bash /opt/ci-toolkit/osxcross/configure.sh "$arch" "$target" \
        -DQT_FORCE_FIND_TOOLS=ON -DBUILD_WITH_QT6=ON -DBUILD_SHARED_LIBS=ON \
        -DBUILD_PLUGINS=none -DBUILD_OSSL_STATIC_PROVIDER=OFF \
        -DBUILD_TOOLS=OFF -DBUILD_TESTS=ON -DOSX_FRAMEWORK=OFF
    build="build-osxcross-$arch"
    cmake --build "$build" --parallel 2 --target "${tests[@]}"
    for name in "${tests[@]}"; do
        binary=$(find "$build" -type f -name "$name" -print -quit)
        test -n "$binary"
        python3 .github/scripts/verify-macos-target.py "$arch" "$target" "$binary"
    done
done
