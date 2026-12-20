# Build and exercise QCA against the locked native Qt 5 SDK.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string] $Program, [string[]] $Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed (exit $LASTEXITCODE)" }
}

# Compile with the same Windows 7 API macro baseline as the previous toolchain.
# This is a compile-time check, not proof of Windows 7 runtime compatibility.
@'
#include <windows.h>
static_assert(_WIN32_WINNT == 0x0601, "Unexpected _WIN32_WINNT");
static_assert(WINVER == 0x0601, "Unexpected WINVER");
'@ | Set-Content "$env:RUNNER_TEMP/qca-win7-baseline.cpp" -Encoding ascii
Invoke-Checked cl.exe @('/nologo','/c','/D_WIN32_WINNT=0x0601','/DWINVER=0x0601',
    "/Fo$env:RUNNER_TEMP/qca-win7-baseline.obj","$env:RUNNER_TEMP/qca-win7-baseline.cpp")

$root = (Get-Location).Path
$common = @(
    '-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
    '-DCMAKE_C_COMPILER=cl','-DCMAKE_CXX_COMPILER=cl',
    '-DCMAKE_C_FLAGS_INIT=/D_WIN32_WINNT=0x0601 /DWINVER=0x0601',
    '-DCMAKE_CXX_FLAGS_INIT=/D_WIN32_WINNT=0x0601 /DWINVER=0x0601',
    "-DCMAKE_PREFIX_PATH=$env:QT_ROOT_DIR;$env:OPENSSL_ROOT_DIR",
    "-DQt5_DIR=$env:QT_ROOT_DIR/lib/cmake/Qt5",
    "-DOPENSSL_ROOT_DIR=$env:OPENSSL_ROOT_DIR",
    '-DBUILD_WITH_QT6=OFF','-DBUILD_SHARED_LIBS=ON','-DBUILD_TESTS=ON','-DBUILD_TOOLS=OFF'
)
Invoke-Checked cmake (@('-S','.','-B','build') + $common + @(
    "-DCMAKE_INSTALL_PREFIX=$root/sdk",
    '-DBUILD_PLUGINS=ossl;wincrypto;wingss',
    '-DLOAD_SHARED_PLUGINS=ON','-DQCA_SUFFIX=qt5','-DUSE_RELATIVE_PATHS=ON'
))
# Automatic OpenSSL interop remains enabled with the pinned OpenSSL SDK.
if (-not (Select-String -Path build/CMakeCache.txt -Pattern '^WINCRYPTO_TEST_OPENSSL_INTEROP:BOOL=ON$' -Quiet)) {
    throw 'WinCrypto OpenSSL interop was not enabled automatically'
}
if (-not (Select-String -Path build/unittest/wincryptounittest/CTestTestfile.cmake -Pattern 'WinCryptoOpenSSL' -Quiet)) {
    throw 'WinCrypto OpenSSL test is missing'
}
# Explicit OFF wins even though the OpenSSL SDK is installed.
Invoke-Checked cmake (@('-S','.','-B','build-no-interop') + $common + @(
    '-DBUILD_PLUGINS=wincrypto;wingss','-DWINCRYPTO_TEST_OPENSSL_INTEROP=OFF'
))
if (-not (Select-String -Path build-no-interop/CMakeCache.txt -Pattern '^WINCRYPTO_TEST_OPENSSL_INTEROP:BOOL=OFF$' -Quiet)) {
    throw 'Explicit OFF did not disable WinCrypto OpenSSL interop'
}
if (Select-String -Path build-no-interop/unittest/wincryptounittest/CTestTestfile.cmake -Pattern 'WinCryptoOpenSSL' -Quiet) {
    throw 'WinCrypto OpenSSL test was registered despite explicit OFF'
}

$env:QT_FORCE_STDERR_LOGGING = '1'
Invoke-Checked cmake @('--build','build','--parallel','2')
# A stale install directory must exist when testing the path list, otherwise
# canonicalPath() would hide the old compiled-in fallback.
New-Item -ItemType Directory -Force sdk/lib/qca3-qt5/crypto | Out-Null
Invoke-Checked ctest @('--test-dir','build','--output-on-failure','--no-tests=error')

# Exercise WinCrypto alone; otherwise qca-ossl can hide missing algorithms.
$plugin = Get-ChildItem build/lib -Recurse -File -Filter '*qca-wincrypto*.dll' | Select-Object -First 1
if (-not $plugin) { throw 'qca-wincrypto DLL not found under build/lib' }
New-Item -ItemType Directory -Force wincrypto-only/crypto | Out-Null
Copy-Item $plugin.FullName wincrypto-only/crypto
$env:QCA_PLUGIN_PATH = "$root/wincrypto-only"
$failed = $false
Push-Location build/bin
try {
    foreach ($test in @('hashunittest','kdfunittest','cipherunittest')) {
        $log = (& "./$test.exe" 2>&1 | Out-String)
        $status = $LASTEXITCODE
        $problem = ''
        if ($status -ne 0) { $problem = "exit status $status" }
        elseif ($log -notmatch '"qca-wincrypto"') { $problem = 'qca-wincrypto not loaded' }
        elseif ($log -match '"qca-ossl"') { $problem = 'qca-ossl loaded too' }
        elseif ($log -match 'NONE of the providers supports (MD5|SHA1|SHA256|SHA384|SHA512|PBKDF version 2|HKDF|AES)') {
            $problem = 'an algorithm of qca-wincrypto reported as unsupported'
        }
        if ($problem) {
            $failed = $true
            Write-Host $log
            $details = @($log -split '\r?\n' | Where-Object { $_ -match 'FAIL!|Loc:|Actual|Expected|NONE of the providers supports|^Totals' } | Select-Object -First 80)
            if (-not $details) { $details = @($log -split '\r?\n' | Select-Object -Last 40) }
            $annotation = ($problem + "`n" + ($details -join "`n")).Replace('%','%25').Replace("`r",'%0D').Replace("`n",'%0A')
            Write-Host "::error title=$test with qca-wincrypto alone::$annotation"
        } else {
            $log -split '\r?\n' | Where-Object { $_ -match '^Totals' } | Write-Host
        }
    }
} finally {
    Pop-Location
    Remove-Item Env:QCA_PLUGIN_PATH -ErrorAction SilentlyContinue
}
if ($failed) { throw 'Isolated WinCrypto tests failed' }

Invoke-Checked cmake @('--install','build')
foreach ($file in @('sdk/lib/cmake/Qca3-qt5/Qca3-qt5Config.cmake','sdk/include/Qca3-qt5/QtCrypto/qca_securefile.h')) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
}
$core = Get-ChildItem sdk/bin -File -Filter '*qca3-qt5*.dll' | Select-Object -First 1
if (-not $core) { throw 'QCA Qt5 DLL missing' }
foreach ($provider in @('ossl','wincrypto','wingss')) {
    if (-not (Get-ChildItem sdk -Recurse -File -Filter "*qca-$provider*.dll")) { throw "Missing qca-$provider DLL" }
}
$headers = (& dumpbin.exe /HEADERS $core.FullName | Out-String)
if ($LASTEXITCODE -ne 0 -or $headers -notmatch '8664 machine \(x64\)') { throw 'QCA Qt5 is not x64 PE' }
$imports = (& dumpbin.exe /DEPENDENTS $core.FullName | Out-String)
if ($LASTEXITCODE -ne 0 -or $imports -match '(?i)(libgcc|libstdc\+\+|vcruntime\d+d\.dll|msvcp\d+d\.dll)') {
    throw 'Unexpected QCA runtime dependencies'
}

# Verify the installed SDK after relocating it, including the public API.
Move-Item sdk relocated-sdk
New-Item -ItemType Directory consumer | Out-Null
@'
cmake_minimum_required(VERSION 3.16)
project(qca_consumer LANGUAGES CXX)
find_package(Qca3-qt5 CONFIG REQUIRED)
add_executable(qca-consumer main.cpp)
target_link_libraries(qca-consumer PRIVATE Qca3::Qca)
'@ | Set-Content consumer/CMakeLists.txt -Encoding ascii
@'
#include <QtCrypto>
int main()
{
    QCA::Initializer init;
    QCA::SecureFile file(QStringLiteral("unused"));
    return file.maximumSize() > 0 ? 0 : 1;
}
'@ | Set-Content consumer/main.cpp -Encoding ascii
Invoke-Checked cmake @('-S','consumer','-B','consumer-build','-G','Ninja',
    '-DCMAKE_BUILD_TYPE=Release','-DCMAKE_CXX_COMPILER=cl',
    "-DCMAKE_PREFIX_PATH=$root/relocated-sdk;$env:QT_ROOT_DIR;$env:OPENSSL_ROOT_DIR",
    "-DQca3-qt5_DIR=$root/relocated-sdk/lib/cmake/Qca3-qt5")
Invoke-Checked cmake @('--build','consumer-build','--parallel','2')
$env:PATH = "$root/relocated-sdk/bin;$env:PATH"
Invoke-Checked "$root/consumer-build/qca-consumer.exe" @()
Move-Item relocated-sdk sdk
