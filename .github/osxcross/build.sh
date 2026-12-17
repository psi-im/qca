#!/usr/bin/env bash
set -euo pipefail
arch=$1
work=$PWD/_osxcross/$arch
openssl=$work/openssl
cyrus=$work/cyrus
sdk=$work/sdk
target=$(python3 cmake/modules/json_get.py dependencies.lock.json macos_openssl deployment_target)
qt=$(python3 cmake/modules/json_get.py dependencies.lock.json qt version)
case "$arch" in
  x86_64) compiler=$(command -v o64-clang); triple=x86_64 ;;
  arm64) compiler=$(command -v oa64-clang); triple=aarch64 ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
sysroot=$(find /osxcross/SDK -maxdepth 1 -name 'MacOSX*.sdk' -print -quit)
test -d "$sysroot"
ar=$(find /osxcross/bin -maxdepth 1 -name "$triple-apple-darwin*-ar" -print -quit)
if [[ -z "$ar" && "$arch" == arm64 ]]; then
    ar=$(find /osxcross/bin -maxdepth 1 -name "arm64-apple-darwin*-ar" -print -quit)
fi
test -n "$ar"
tool_prefix=${ar%-ar}
echo "Target $arch, minimum macOS $target; sysroot $sysroot; compiler $compiler"
"$compiler" --version
file /opt/qt-host/current/libexec/moc
python3 .github/scripts/verify-macos-target.py "$arch" "$target" \
    "$openssl/lib/libcrypto.a" "$openssl/lib/libssl.a" "$openssl/bin/openssl" "$cyrus/lib/libsasl2.a"
rm -rf "$work/build" "$sdk" "$work/relocated-sdk" "$work/consumer" "$work/consumer-build"
common=(
  -G Ninja
  "-DCMAKE_TOOLCHAIN_FILE=$PWD/.github/osxcross/toolchain.cmake"
  "-DQCA_OSXCROSS_ARCH=$arch"
  "-DQCA_OSXCROSS_TARGET=$target"
  "-DQCA_OSXCROSS_SYSROOT=$sysroot"
  "-DQCA_OSXCROSS_COMPILER=$compiler"
  "-DQCA_OSXCROSS_TOOL_PREFIX=$tool_prefix"
  "-DCMAKE_PREFIX_PATH=/opt/qt-target/current"
  "-DQt6_DIR=/opt/qt-target/current/lib/cmake/Qt6"
  "-DQT_HOST_PATH=/opt/qt-host/current"
  -DQT_FORCE_FIND_TOOLS=ON
  "-DOPENSSL_ROOT_DIR=$openssl" "-DSasl2_ROOT=$cyrus"
)
cmake -S . -B "$work/build" "${common[@]}" \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  "-DCMAKE_INSTALL_PREFIX=$sdk" -DCMAKE_INSTALL_NAME_DIR='@rpath' \
  -DOPENSSL_USE_STATIC_LIBS=TRUE \
  "-DOPENSSL_CRYPTO_LIBRARY=$openssl/lib/libcrypto.a" \
  "-DOPENSSL_SSL_LIBRARY=$openssl/lib/libssl.a" \
  "-DOPENSSL_INCLUDE_DIR=$openssl/include" \
  -DSASL2_USE_STATIC_LIBS=ON \
  -DOSX_FRAMEWORK=OFF -DUSE_RELATIVE_PATHS=ON \
  -DBUILD_WITH_QT6=ON -DBUILD_TESTS=OFF -DBUILD_TOOLS=ON \
  '-DBUILD_PLUGINS=ossl;cyrus-sasl'
cmake --build "$work/build" --parallel "$(nproc)"
cmake --install "$work/build"
mkdir -p "$sdk/share/licenses/qca3/"{openssl,cyrus-sasl}
cp "$openssl/licenses/OpenSSL-LICENSE.txt" "$sdk/share/licenses/qca3/openssl/"
cp "$cyrus/licenses/COPYING" "$sdk/share/licenses/qca3/cyrus-sasl/"
printf '%s\n' "$qt" > "$sdk/QT-SDK-VERSION.txt"
for plugin in ossl cyrus-sasl; do
    path=$(find "$sdk" -type f -name "*qca-$plugin*.dylib" -print -quit)
    test -n "$path"
    deps=$(otool -L "$path")
    printf '%s\n' "$deps"
    if grep -Ei '[/ ]lib(crypto|ssl|sasl2)[^ ]*\.dylib' <<< "$deps"; then
        echo "Unexpected shared dependency in $path" >&2
        exit 1
    fi
done
# Produce the same separate dSYM tree as the native macOS release SDK.
# Strip before signing because strip also changes Mach-O contents.
symbols="$work/symbols"
rm -rf "$symbols"
mkdir -p "$symbols"
test -x "$tool_prefix-strip"
command -v dsymutil
command -v llvm-dwarfdump
while IFS= read -r -d '' binary; do
    [[ $(file -b "$binary") == *Mach-O* ]] || continue
    rel=${binary#"$sdk/"}
    dsym="$symbols/$rel.dSYM"
    mkdir -p "$(dirname "$dsym")"
    dsymutil "$binary" -o "$dsym"
    test -s "$dsym/Contents/Resources/DWARF/$(basename "$binary")"
    "$tool_prefix-strip" -S "$binary"
    # UUID must continue to match the separately packaged debug information.
    binary_uuid=$(llvm-dwarfdump --uuid "$binary" | awk '{print $2}')
    dsym_uuid=$(llvm-dwarfdump --uuid "$dsym/Contents/Resources/DWARF/$(basename "$binary")" | awk '{print $2}')
    test -n "$binary_uuid"
    test "$binary_uuid" = "$dsym_uuid"
done < <(find "$sdk" -type f -print0)
test -n "$(find "$symbols" -type d -name '*.dSYM' -print -quit)"
# CMake's install_name_tool edits invalidate linker-generated signatures.
# Sign the installed files, not symlinks, after all binary modifications.
verify_signature() {
    local binary=$1 verification status
    if verification=$(rcodesign verify "$binary"); then
        printf '%s\n' "$verification"
        return 0
    else
        status=$?
    fi
    printf '%s\n' "$verification"
    # rcodesign 0.29.0 deliberately creates an empty CMS blob when signing
    # ad-hoc, but its verifier tries to decode that blob as a CMS signature.
    # Accept ONLY the standalone known diagnostic; additional digest or
    # Mach-O errors (including multi-line output) must still fail.
    if [[ "$status" == 1 && ( "$verification" == "no cryptographic signature present" ||
          "$verification" == "CMS error: missing further values (at position 0)" ) ]]; then
        return 0
    fi
    echo "Signature verification failed for $binary" >&2
    return 1
}

signed=0
while IFS= read -r -d '' binary; do
    if [[ $(file -b "$binary") != *Mach-O* ]]; then
        continue
    fi
    echo "Ad-hoc signing $binary"
    rcodesign sign "$binary"
    verify_signature "$binary"
    echo "Verified ad-hoc signature: $binary"
    if [[ "$signed" == 0 ]]; then
        # Regression check: a change to signed bytes must still fail.
        tampered="$work/tampered-macho"
        cp "$binary" "$tampered"
        python3 - "$tampered" <<'PY'
import struct
import sys
from pathlib import Path

p = Path(sys.argv[1])
data = bytearray(p.read_bytes())
assert data[:4] == b'\xcf\xfa\xed\xfe'  # thin little-endian Mach-O 64
end_of_commands = 32 + struct.unpack_from('<I', data, 20)[0]
assert end_of_commands < len(data)
data[end_of_commands] ^= 1
p.write_bytes(data)
PY
        if verify_signature "$tampered"; then
            echo "Verification unexpectedly accepted a modified signed binary" >&2
            exit 1
        fi
        rm -f "$tampered"
        echo "Tampered signature correctly rejected"
    fi
    signed=$((signed + 1))
done < <(find "$sdk" -type f -print0)
test "$signed" -gt 0
python3 .github/scripts/verify-macos-target.py "$arch" "$target" "$sdk"
# Cross-link a real consumer after relocation, but never attempt to execute it on Linux.
mv "$sdk" "$work/relocated-sdk"
mkdir "$work/consumer"
cat > "$work/consumer/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.21)
project(qca_consumer LANGUAGES CXX)
find_package(Qca3-qt6 CONFIG REQUIRED)
add_executable(qca-consumer main.cpp)
target_link_libraries(qca-consumer PRIVATE Qca3::Qca)
CMAKE
cat > "$work/consumer/main.cpp" <<'CPP'
#include <QtCrypto>
int main() { QCA::Initializer init; return 0; }
CPP
cmake -S "$work/consumer" -B "$work/consumer-build" "${common[@]}" \
    "-DQca3-qt6_DIR=$work/relocated-sdk/lib/cmake/Qca3-qt6" \
    "-DQCA_OSXCROSS_EXTRA_ROOT=$work/relocated-sdk"
cmake --build "$work/consumer-build" --parallel "$(nproc)"
python3 .github/scripts/verify-macos-target.py "$arch" "$target" "$work/consumer-build/qca-consumer"
mv "$work/relocated-sdk" "$sdk"
