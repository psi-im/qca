#!/usr/bin/env bash
# Build one relocatable, architecture-specific, static OpenSSL bundle from a verified source archive.
set -euo pipefail

version=$1
sha256=$2
target=$3
arch=$4
bundle=$5
test "$(uname -s)" = Darwin
case "$arch" in arm64|x86_64) ;; *) exit 1 ;; esac
script_dir="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$bundle"
bundle="$(cd "$bundle" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"
curl --fail --location --retry 3 --max-time 300 \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" \
    -o openssl.tar.gz
printf '%s  %s\n' "$sha256" openssl.tar.gz | shasum -a 256 -c -
tar -xzf openssl.tar.gz
cd "openssl-$version"
export MACOSX_DEPLOYMENT_TARGET="$target"
# Keep the legacy provider built in rather than requiring an external module.
# No dynamic libraries or Homebrew paths. The darwin64 target selects the
# corresponding clang -arch option even when cross-compiling.
./Configure "darwin64-$arch-cc" no-shared no-module no-tests \
    "-mmacosx-version-min=$target" --prefix="$work/install" --libdir=lib --openssldir=/etc/ssl
make -s -j3
make -s install_sw
mkdir -p "$bundle/lib" "$bundle/bin" "$bundle/licenses"
cp -R "$work/install/include" "$bundle/include"
cp "$work/install/lib/libcrypto.a" "$work/install/lib/libssl.a" "$bundle/lib/"
cp "$work/install/bin/openssl" "$bundle/bin/"
cp LICENSE.txt "$bundle/licenses/OpenSSL-LICENSE.txt"
printf 'openssl=%s\narch=%s\nmacos-deployment-target=%s\nsource-sha256=%s\n' \
    "$version" "$arch" "$target" "$sha256" > "$bundle/openssl-bundle.txt"
python3 "$script_dir/verify-macos-target.py" "$arch" "$target" \
    "$bundle/lib/libcrypto.a" "$bundle/lib/libssl.a" "$bundle/bin/openssl"
if [[ "$(uname -m)" == "$arch" ]]; then
    "$bundle/bin/openssl" version | grep -F "OpenSSL $version "
    "$bundle/bin/openssl" list -providers -provider default -provider legacy
else
    echo "Cross-built $arch on $(uname -m); native provider validation occurs on installation."
fi
if otool -L "$bundle/bin/openssl" | grep -E 'lib(ssl|crypto).*\.dylib'; then
    echo 'OpenSSL CLI unexpectedly links shared OpenSSL' >&2
    exit 1
fi
