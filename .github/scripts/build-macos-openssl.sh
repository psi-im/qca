#!/usr/bin/env bash
# Build a relocatable, architecture-specific shared OpenSSL bundle from a verified source archive.
set -euo pipefail

version=$1
sha256=$2
target=$3
arch=$4
bundle=$5
source /opt/ci-toolkit/osxcross/environment.sh
osxcross_environment "$arch" "$target"
source "$(dirname "$0")/../osxcross/signature.sh"
script_dir="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$bundle"
bundle="$(cd "$bundle" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
curl --fail --location --retry 3 --max-time 300 \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" \
    -o openssl.tar.gz
printf '%s  %s\n' "$sha256" openssl.tar.gz | sha256sum -c -
tar -xzf openssl.tar.gz
cd "openssl-$version"
# Retain the built-in legacy provider, including in the shared libcrypto.
./Configure "darwin64-$arch-cc" shared no-module no-tests \
    "-mmacosx-version-min=$target" -Wl,-headerpad_max_install_names \
    --prefix="$work/install" --libdir=lib --openssldir=/etc/ssl
make -s -j"$(nproc)"
make -s install_sw

mkdir -p "$bundle/lib" "$bundle/bin" "$bundle/licenses"
cp -R "$work/install/include" "$bundle/include"
for name in crypto ssl; do
    cp "$work/install/lib/lib$name.3.dylib" "$bundle/lib/"
    ln -s "lib$name.3.dylib" "$bundle/lib/lib$name.dylib"
done
cp "$work/install/bin/openssl" "$bundle/bin/"
cp LICENSE.txt "$bundle/licenses/OpenSSL-LICENSE.txt"

# Change install IDs and dependency paths, not runtime search environment.
crypto="$bundle/lib/libcrypto.3.dylib"
ssl="$bundle/lib/libssl.3.dylib"
cli="$bundle/bin/openssl"
crypto_id="$(otool -D "$crypto" | tail -n 1)"
ssl_id="$(otool -D "$ssl" | tail -n 1)"
"$INSTALL_NAME_TOOL" -id @rpath/libcrypto.3.dylib "$crypto"
"$INSTALL_NAME_TOOL" -id @rpath/libssl.3.dylib "$ssl"
"$INSTALL_NAME_TOOL" -change "$crypto_id" @loader_path/libcrypto.3.dylib "$ssl"
"$INSTALL_NAME_TOOL" -change "$crypto_id" @loader_path/../lib/libcrypto.3.dylib \
    -change "$ssl_id" @loader_path/../lib/libssl.3.dylib "$cli"

for binary in "$crypto" "$ssl" "$cli"; do
    otool -L "$binary"
    if otool -L "$binary" | tail -n +2 | grep -E '^[[:space:]]+(/(usr/local|opt/homebrew|private/var|var/folders)/|.*install/lib/lib(ssl|crypto))'; then
        echo "Non-relocatable library dependency in $binary" >&2
        exit 1
    fi
    rcodesign sign "$binary"
    verify_signature "$binary"
done
python3 "$script_dir/verify-macos-target.py" "$arch" "$target" "$crypto" "$ssl" "$cli"
printf 'openssl=%s\narch=%s\nmacos-deployment-target=%s\nsource-sha256=%s\nlinkage=shared\n' \
    "$version" "$arch" "$target" "$sha256" > "$bundle/openssl-bundle.txt"
