#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail
apk=$(find "$1" -path '*/outputs/apk/*' -name '*.apk' -print -quit)
test -n "$apk"
# Verify the test APK really has no separately deployed OpenSSL library.
if unzip -Z1 "$apk" | grep -E '(^|/)(libcrypto|libssl|lib.*qca.ossl)[^/]*\.so$'; then
  echo "Unexpected OpenSSL library in native-only APK" >&2
  exit 1
fi
adb install -r "$apk"
adb logcat -c
adb shell am start -W -n org.qtproject.qca.native_test/org.qtproject.qt.android.bindings.QtActivity
for i in $(seq 1 60); do
  adb logcat -d > android-native.log
  if grep -q QCA_ANDROID_NATIVE_FAIL android-native.log; then
    cat android-native.log
    exit 1
  fi
  if grep -q QCA_ANDROID_NATIVE_PASS android-native.log; then
    grep QCA_ANDROID_NATIVE_PASS android-native.log
    exit 0
  fi
  sleep 2
done
cat android-native.log
echo "Android native smoke test did not report success" >&2
exit 1
