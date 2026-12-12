# Initial Fedora package-review candidate; see packaging/README.md.
Name:           qca3
Version:        3.5.0
Release:        1%{?dist}
Summary:        Qt Cryptographic Architecture, ABI major 3
License:        LGPL-2.1-or-later AND BSD-2-Clause AND (CC0-1.0 OR Apache-2.0)
URL:            https://github.com/psi-im/qca
Source0:        %{url}/archive/refs/tags/v%{version}/qca-%{version}.tar.gz

BuildRequires:  gcc-c++
BuildRequires:  gcc
BuildRequires:  cmake
BuildRequires:  ninja-build
BuildRequires:  pkgconfig(Qt6Core)
BuildRequires:  pkgconfig(Qt6Test)
BuildRequires:  pkgconfig(openssl)
BuildRequires:  pkgconfig(libsasl2)
BuildRequires:  ca-certificates
BuildRequires:  cyrus-sasl-scram
BuildRequires:  openssl

Requires:       ca-certificates
# Private Botan arithmetic snapshot, not the public Botan API.
Provides:       bundled(botan)

%description
QCA3 provides a provider-based cryptographic API for Qt applications.
Its ABI, headers, tools and provider directories are distinct from QCA2.

%package devel
Summary:        Development files for QCA3
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       qt6-qtbase-devel%{?_isa}

%description devel
Headers, CMake and pkg-config metadata for QCA3.

%package plugins
Summary:        OpenSSL and Cyrus SASL providers for QCA3
Requires:       %{name}%{?_isa} = %{version}-%{release}
Recommends:     cyrus-sasl-plain
Recommends:     cyrus-sasl-scram

%description plugins
Loadable OpenSSL and Cyrus SASL providers for QCA3.

%package utils
Summary:        Command-line utilities for QCA3
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       %{name}-plugins%{?_isa} = %{version}-%{release}

%description utils
Command-line utilities for inspecting and using QCA3.

%prep
%autosetup -n qca-%{version}

%build
export QC_CERTSTORE_PATH=%{_sysconfdir}/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
test -s "$QC_CERTSTORE_PATH"
%cmake -G Ninja \
    -DQCA_VERSION=%{version} \
    -DQCA_INSTALL_IN_QT_PREFIX=OFF \
    -DLIB_INSTALL_DIR=%{_libdir} \
    -DBUILD_WITH_QT6=ON \
    -DBUILD_SHARED_LIBS=ON \
    -DBUILD_TESTS=ON \
    -DBUILD_TOOLS=ON \
    -DBUILD_PLUGINS='ossl;cyrus-sasl'
%cmake_build

%install
%cmake_install

%check
export QCA_PLUGIN_PATH="$PWD/%{_vpath_builddir}/lib/qca3-qt6"
# Keep the system policy for modern tests. Historical fixtures explicitly
# exercise SHA-1 signatures and 1024-bit DSA/RSA. Fedora documents the
# process-local SHA-1 opt-in for package tests; never ship it at runtime.
%ctest --timeout 120 -E '^(Certificate|DigitalSignatureAlgorithm|PublicKeyInfrastructure|CryptographicMessageSyntax)

%files
%license COPYING
%doc README.md CHANGELOG.md
%{_libdir}/libqca3-qt6.so.3*
%{_datadir}/qca3-qt6/

%files devel
%{_includedir}/Qca3-qt6/
%{_libdir}/libqca3-qt6.so
%{_libdir}/cmake/Qca3-qt6/
%{_libdir}/pkgconfig/qca3-qt6.pc

%files plugins
%license plugins/portable/argon2id/upstream/LICENSE
%dir %{_libdir}/qca3-qt6
%dir %{_libdir}/qca3-qt6/crypto
%{_libdir}/qca3-qt6/crypto/*.so

%files utils
%{_bindir}/qcatool3-qt6
%{_bindir}/mozcerts3-qt6
%{_mandir}/man1/qcatool3-qt6.1*

OPENSSL_ENABLE_SHA1_SIGNATURES=1 %ctest --timeout 120 -R '^(Certificate|DigitalSignatureAlgorithm|PublicKeyInfrastructure|CryptographicMessageSyntax)

%files
%license COPYING
%doc README.md CHANGELOG.md
%{_libdir}/libqca3-qt6.so.3*
%{_datadir}/qca3-qt6/

%files devel
%{_includedir}/Qca3-qt6/
%{_libdir}/libqca3-qt6.so
%{_libdir}/cmake/Qca3-qt6/
%{_libdir}/pkgconfig/qca3-qt6.pc

%files plugins
%license plugins/portable/argon2id/upstream/LICENSE
%dir %{_libdir}/qca3-qt6
%dir %{_libdir}/qca3-qt6/crypto
%{_libdir}/qca3-qt6/crypto/*.so

%files utils
%{_bindir}/qcatool3-qt6
%{_bindir}/mozcerts3-qt6
%{_mandir}/man1/qcatool3-qt6.1*


%files
%license COPYING
%doc README.md CHANGELOG.md
%{_libdir}/libqca3-qt6.so.3*
%{_datadir}/qca3-qt6/

%files devel
%{_includedir}/Qca3-qt6/
%{_libdir}/libqca3-qt6.so
%{_libdir}/cmake/Qca3-qt6/
%{_libdir}/pkgconfig/qca3-qt6.pc

%files plugins
%license plugins/portable/argon2id/upstream/LICENSE
%dir %{_libdir}/qca3-qt6
%dir %{_libdir}/qca3-qt6/crypto
%{_libdir}/qca3-qt6/crypto/*.so

%files utils
%{_bindir}/qcatool3-qt6
%{_bindir}/mozcerts3-qt6
%{_mandir}/man1/qcatool3-qt6.1*

%changelog
* Sat Dec 12 2026 QCA3 maintainers <rion4ik@gmail.com> - 3.5.0-1
- Initial Fedora packaging candidate.
