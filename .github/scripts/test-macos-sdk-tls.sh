#!/usr/bin/env bash
# Prove that a relocated macOS application uses one bundled OpenSSL for QCA and QtNetwork.
set -euo pipefail
sdk="$(cd "$1" && pwd)"
version=$2
target=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.21)
project(QcaTlsProbe LANGUAGES CXX)
find_package(Qt6 REQUIRED COMPONENTS Core Network)
find_package(Qca3-qt6 CONFIG REQUIRED)
add_executable(QcaTlsProbe MACOSX_BUNDLE main.cpp)
target_link_libraries(QcaTlsProbe PRIVATE Qca3::Qca Qt6::Core Qt6::Network)
CMAKE
cat > "$work/main.cpp" <<'CPP'
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QSslSocket>
#include <QtCrypto>
#include <mach-o/dyld.h>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (argc != 2)
        return 1;

    QCA::Initializer init;
    const bool qcaOssl = QCA::isSupported("sha256", "qca-ossl");
    qInfo() << "QCA OpenSSL provider supports SHA-256:" << qcaOssl;
    const QString expected = QString("OpenSSL ") + QString::fromUtf8(argv[1]) + " ";
    qInfo() << "Qt TLS backends:" << QSslSocket::availableBackends();
    qInfo() << "Qt active TLS backend:" << QSslSocket::activeBackend();
    qInfo() << "Qt SSL build version:" << QSslSocket::sslLibraryBuildVersionString();
    qInfo() << "Qt SSL runtime version:" << QSslSocket::sslLibraryVersionString();
    qInfo() << "Qt TLS 1.3 supported:" << QSslSocket::isProtocolSupported(QSsl::TlsV1_3);

    const QString frameworks = QDir(app.applicationDirPath() + "/../Frameworks").canonicalPath();
    int sslCount = 0;
    int cryptoCount = 0;
    bool foreignOpenSsl = false;
    for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
        const QFileInfo image(QString::fromUtf8(_dyld_get_image_name(i)));
        const QString name = image.fileName();
        if (name != "libssl.3.dylib" && name != "libcrypto.3.dylib")
            continue;
        const QString path = image.canonicalFilePath();
        qInfo().noquote() << "OpenSSL image:" << path;
        foreignOpenSsl |= path != frameworks + "/" + name;
        if (name == "libssl.3.dylib")
            ++sslCount;
        else
            ++cryptoCount;
    }

    const bool ok = qcaOssl && QSslSocket::activeBackend() == "openssl"
        && QSslSocket::supportsSsl() && QSslSocket::isProtocolSupported(QSsl::TlsV1_3)
        && QSslSocket::sslLibraryVersionString().startsWith(expected)
        && !foreignOpenSsl && sslCount == 1 && cryptoCount == 1;
    qInfo() << "Shared QCA/Qt OpenSSL acceptance:" << ok;
    return ok ? 0 : 2;
}
CPP

cmake -S "$work" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    "-DCMAKE_OSX_DEPLOYMENT_TARGET=$target" "-DCMAKE_OSX_ARCHITECTURES=$(uname -m)" \
    "-DCMAKE_PREFIX_PATH=$QT_ROOT_DIR" "-DQca3-qt6_DIR=$sdk/lib/cmake/Qca3-qt6"
cmake --build "$work/build"

app="$work/Relocated QCA TLS Probe.app"
ditto "$work/build/QcaTlsProbe.app" "$app"
mkdir -p "$app/Contents/Frameworks" "$app/Contents/PlugIns/crypto"
cp "$sdk/lib/libcrypto.3.dylib" "$sdk/lib/libssl.3.dylib" "$app/Contents/Frameworks/"
plugin=$(find "$sdk" -type f -name '*qca-ossl*.dylib' -print -quit)
test -n "$plugin"
cp "$plugin" "$app/Contents/PlugIns/crypto/"
plugin="$app/Contents/PlugIns/crypto/$(basename "$plugin")"
macdeployqt "$app" "-executable=$plugin" -codesign=- -verbose=2
codesign --verify --deep --strict "$app"
otool -L "$plugin"
# Move the completed bundle again, so no install-time paths can explain success.
mv "$app" "$work/Final QCA TLS Probe.app"
app="$work/Final QCA TLS Probe.app"
env -u QT_PLUGIN_PATH -u QT_QPA_PLATFORM_PLUGIN_PATH -u DYLD_LIBRARY_PATH \
    -u DYLD_FALLBACK_LIBRARY_PATH -u DYLD_FRAMEWORK_PATH \
    -u DYLD_FALLBACK_FRAMEWORK_PATH -u DYLD_INSERT_LIBRARIES \
    QCA_PLUGIN_PATH="$app/Contents/PlugIns" \
    "$app/Contents/MacOS/QcaTlsProbe" "$version"
