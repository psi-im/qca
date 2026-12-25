#!/usr/bin/env bash
# Build the exact revision being validated without mounting Git credentials.
set -euo pipefail
revision=$(git rev-parse --verify "$1^{commit}")
echo "Cross-building Windows x64 from $revision"
version=${2:-$(git describe --tags --abbrev=0 --match "v[0-9]*" "$revision")}
git archive "$revision" | docker run --rm -i -e QCA_VERSION="${version#v}" fedora:44 bash -euc '
    dnf -y install cmake ninja-build tar mingw64-gcc-c++ mingw64-qt6-qtbase </dev/null
    mkdir /src
    tar -xf - -C /src
    x86_64-w64-mingw32-qt6-cmake -S /src -B /build -G Ninja \
        -DQCA_VERSION="$QCA_VERSION" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/sdk \
        -DCMAKE_CXX_FLAGS=-Werror=narrowing \
        -DBUILD_WITH_QT6=ON -DBUILD_SHARED_LIBS=ON \
        "-DBUILD_PLUGINS=wincrypto;wingss" -DBUILD_TESTS=OFF -DBUILD_TOOLS=OFF
    cmake --build /build --parallel 4 --target qca-wincrypto qca-wingss
    cmake --install /build
    dll=$(find /sdk -iname "*qca-wincrypto.dll" -print -quit)
    test -n "$dll"
    x86_64-w64-mingw32-objdump -f "$dll" | grep "file format pei-x86-64"
'
