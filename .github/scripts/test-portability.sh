#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
uname -a
cmake -S . -B build-portability -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_WITH_QT6=ON \
    -DBUILD_SHARED_LIBS=ON -DBUILD_PLUGINS=ossl \
    -DBUILD_OSSL_STATIC_PROVIDER=OFF -DBUILD_TOOLS=ON -DBUILD_TESTS=ON
cmake --build build-portability --parallel 2
test -n "$(find build-portability -type f -name '*qca-ossl*.so*' -print -quit)"
export QT_QPA_PLATFORM=offscreen
ctest --test-dir build-portability --output-on-failure --no-tests=error --timeout 180
