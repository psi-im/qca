// SPDX-License-Identifier: LGPL-2.1-or-later
#pragma once

#include <QtCrypto>
#include <windows.h>
#include <bcrypt.h>
#include <memory>

namespace wincryptoQCAPlugin {

// In-memory CNG DSA-1024 key. No storage-provider keys or software signing
// implementation. The native handles and any exported private blobs have
// independent lifetimes; callers must retain exported blobs in SecureArray.
class NativeDsaKey
{
public:
    ~NativeDsaKey();
    NativeDsaKey(const NativeDsaKey &) = delete;
    NativeDsaKey &operator=(const NativeDsaKey &) = delete;

    // The optional public parameter blob uses BCRYPT_DSA_PARAMETER_HEADER.
    static std::unique_ptr<NativeDsaKey> generate(const QByteArray &parameters = {});
    static std::unique_ptr<NativeDsaKey> importBlob(const QCA::SecureArray &blob, bool privateKey);

    QCA::SecureArray exportBlob(bool privateKey) const;
    QByteArray signDigest(const QCA::SecureArray &digest) const;
    bool verifyDigest(const QCA::SecureArray &digest, const QByteArray &signature) const;

private:
    NativeDsaKey() = default;
    static std::unique_ptr<NativeDsaKey> open();

    BCRYPT_ALG_HANDLE _algorithm = nullptr;
    BCRYPT_KEY_HANDLE _key = nullptr;
    bool _private = false;
};

} // namespace wincryptoQCAPlugin
