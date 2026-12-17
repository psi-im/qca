#!/usr/bin/env bash
# Stage one shared OpenSSL runtime into a QCA SDK and make both providers relocatable.
# Call after debug symbol extraction and before final SDK signing.
set -euo pipefail
openssl=$1
sdk=$2
install_name_tool=$3

mkdir -p "$sdk/lib" "$sdk/share/licenses/qca3/openssl"
for name in crypto ssl; do
    install -m 755 "$openssl/lib/lib$name.3.dylib" "$sdk/lib/"
done
cp "$openssl/licenses/OpenSSL-LICENSE.txt" "$sdk/share/licenses/qca3/openssl/"

for name in ossl cyrus-sasl; do
    plugin=$(find "$sdk" -type f -name "*qca-$name*.dylib" -print -quit)
    test -n "$plugin"
    deps=$(otool -L "$plugin")
    printf '%s\n' "$deps"
    if grep -Ei '[/ ]lib(sasl2)[^ ]*\.dylib' <<< "$deps"; then
        echo "Unexpected shared Cyrus SASL in $plugin" >&2
        exit 1
    fi
    if [[ "$name" == ossl ]]; then
        grep -F '@rpath/libcrypto.3.dylib' <<< "$deps"
        grep -F '@rpath/libssl.3.dylib' <<< "$deps"
    fi
    # SDK plugins live in lib/qca3-qt6/crypto; application plugins may live
    # in Contents/PlugIns/crypto. The executable's rpath handles other layouts.
    if grep -Eq '@rpath/lib(ssl|crypto)\.3\.dylib' <<< "$deps"; then
        for rpath in '@loader_path/../..' '@loader_path/../../Frameworks'; do
            if ! otool -l "$plugin" | grep -F "path $rpath (offset" >/dev/null; then
                "$install_name_tool" -add_rpath "$rpath" "$plugin"
            fi
        done
    fi
done
