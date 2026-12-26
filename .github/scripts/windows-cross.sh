#!/usr/bin/env bash
# Build the exact revision being validated without mounting Git credentials.
set -euo pipefail
revision=$(git rev-parse --verify "$1^{commit}")
echo "Cross-building Windows x64 from $revision"
version=${2:-$(git describe --tags --abbrev=0 --match "v[0-9]*" "$revision")}
cache_dir="$HOME/.cache/qca-mingw64"
mkdir -p "$cache_dir"
git archive "$revision" | docker run --rm -i -e QCA_VERSION="${version#v}" \
    --mount "type=bind,src=$cache_dir,dst=/ccache" \
    -e CCACHE_DIR=/ccache -e CCACHE_COMPILERCHECK=content -e CCACHE_MAXSIZE=500M \
    fedora:44 bash -euc '
    dnf -y --setopt=install_weak_deps=False install ccache cmake ninja-build tar mingw64-gcc-c++ mingw64-qt6-qtbase </dev/null
    ccache --zero-stats
    mkdir /src
    tar -xf - -C /src
    target=x86_64-w64-mingw32
    sdk=/usr/$target/sys-root/mingw
    test -f "$sdk/lib/cmake/Qt6/Qt6Config.cmake"
    cmake -S /src -B /build -G Ninja \
        -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
        -DCMAKE_C_COMPILER=$target-gcc -DCMAKE_CXX_COMPILER=$target-g++ \
        -DCMAKE_RC_COMPILER=$target-windres -DCMAKE_FIND_ROOT_PATH="$sdk" \
        -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
        -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY \
        -DQt6_DIR="$sdk/lib/cmake/Qt6" -DQT_HOST_PATH=/usr -DQT_HOST_PATH_CMAKE_DIR=/usr/lib64/cmake \
        -DQCA_VERSION="$QCA_VERSION" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/sdk \
        -DCMAKE_C_COMPILER_LAUNCHER=ccache -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
        -DCMAKE_CXX_FLAGS=-Werror=narrowing \
        -DBUILD_WITH_QT6=ON -DBUILD_SHARED_LIBS=ON \
        "-DBUILD_PLUGINS=wincrypto;wingss" -DBUILD_TESTS=OFF -DBUILD_TOOLS=OFF
    cmake --build /build --parallel 4 --target qca-wincrypto qca-wingss
    ccache --show-stats
    cmake --install /build
    dll=$(find /sdk -iname "*qca-wincrypto.dll" -print -quit)
    test -n "$dll"
    x86_64-w64-mingw32-objdump -f "$dll" | grep "file format pei-x86-64"
'
