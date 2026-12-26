/*
 * Copyright (C) 2004  Justin Karneges <justin@affinix.com>
 * Copyright (C) 2004-2006  Brad Hards <bradh@frogmouth.net>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA
 *
 */
#include <QDebug>
#include <QtCrypto>
#include <QtPlugin>

#include <qstringlist.h>

#include <botan/auto_rng.h>
#include <botan/block_cipher.h>
#include <botan/exceptn.h>
#include <botan/cipher_mode.h>
#include <botan/hash.h>
#include <botan/kdf.h>
#include <botan/pwdhash.h>

#include <chrono>
#include <climits>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <memory>
#include <utility>

//-----------------------------------------------------------
class botanRandomContext : public QCA::RandomContext
{
    Q_OBJECT
public:
    botanRandomContext(QCA::Provider *p)
        : RandomContext(p)
    {
    }

    Context *clone() const override
    {
        // A detached context must acquire its own independently seeded RNG.
        return new botanRandomContext(provider());
    }

    QCA::SecureArray nextBytes(int size) override
    {
        if (size <= 0)
            return {};
        QCA::SecureArray buf(size);
        try {
            // Retain Botan's seeded state and let it handle periodic
            // reseeding and fork detection. Never copy the RNG state.
            if (!m_rng)
                m_rng = std::make_unique<Botan::AutoSeeded_RNG>();
            m_rng->randomize(reinterpret_cast<uint8_t *>(buf.data()), buf.size());
        } catch (const Botan::Exception &) {
            m_rng.reset();
            qWarning("qca-botan: native random generation failed");
            return {};
        }
        return buf;
    }

private:
    std::unique_ptr<Botan::AutoSeeded_RNG> m_rng;
};

// Algorithm names are ASCII literals. Match the complete QCA name without
// allocating substrings or converting a QString back to a narrow string.
static const char *qcaHashToBotanHash(const QString &type)
{
    if (type == QLatin1String("md2"))
        return "MD2";
    if (type == QLatin1String("md4"))
        return "MD4";
    if (type == QLatin1String("md5") || type == QLatin1String("hmac(md5)"))
        return "MD5";
    if (type == QLatin1String("sha1") || type == QLatin1String("hmac(sha1)"))
        return "SHA-1";
    if (type == QLatin1String("sha224") || type == QLatin1String("hmac(sha224)"))
        return "SHA-224";
    if (type == QLatin1String("sha256") || type == QLatin1String("hmac(sha256)"))
        return "SHA-256";
    if (type == QLatin1String("sha384") || type == QLatin1String("hmac(sha384)"))
        return "SHA-384";
    if (type == QLatin1String("sha512") || type == QLatin1String("hmac(sha512)"))
        return "SHA-512";
    if (type == QLatin1String("ripemd160") || type == QLatin1String("hmac(ripemd160)"))
        return "RIPEMD-160";
    return "";
}

//-----------------------------------------------------------
class BotanHashContext : public QCA::HashContext
{
    Q_OBJECT
public:
    BotanHashContext(QCA::Provider *p, const QString &type, bool initialize = true)
        : QCA::HashContext(p, type)
    {
        if (initialize)
            clear();
    }

    bool isOk() const
    {
        return bool(m_hashObj);
    }

    Context *clone() const override
    {
        // copy_state() constructs the native hash; do not create one first.
        auto copy = std::make_unique<BotanHashContext>(provider(), type(), false);
        try {
            copy->m_hashObj = m_hashObj ? m_hashObj->copy_state() : nullptr;
        } catch (const Botan::Exception &) {
            copy->m_hashObj.reset();
        }
        return copy.release();
    }

    void clear() override
    {
        try {
            if (m_hashObj)
                m_hashObj->clear();
            else
                m_hashObj = Botan::HashFunction::create(qcaHashToBotanHash(type()));
        } catch (const Botan::Exception &) {
            m_hashObj.reset();
        }
    }

    void update(const QCA::MemoryRegion &a) override
    {
        if (!m_hashObj || a.isEmpty())
            return;
        try {
            m_hashObj->update(reinterpret_cast<const uint8_t *>(a.constData()), a.size());
        } catch (const Botan::Exception &) {
            m_hashObj.reset();
        }
    }

    QCA::MemoryRegion final() override
    {
        if (!m_hashObj)
            return {};
        try {
            QCA::SecureArray a(m_hashObj->output_length());
            m_hashObj->final(reinterpret_cast<uint8_t *>(a.data()));
            return a;
        } catch (const Botan::Exception &) {
            m_hashObj.reset();
            return {};
        }
    }

private:
    std::unique_ptr<Botan::HashFunction> m_hashObj;
};

// Botan's MAC interface creates an unkeyed object when cloned and does not
// expose a state-copy operation. Compose RFC 2104 HMAC using native hash
// states, which Botan can copy, rather than retaining the input message.
class BotanHMACContext : public QCA::MACContext
{
    Q_OBJECT
public:
    BotanHMACContext(QCA::Provider *p, const QString &type)
        : QCA::MACContext(p, type)
    {
    }

    void setup(const QCA::SymmetricKey &key) override
    {
        m_ready = false;
        try {
            // Native hash objects can be reused after
            // clearing. Do not recreate them for every MAC::clear().
            if (!m_inner || !m_outer) {
                m_inner = Botan::HashFunction::create(qcaHashToBotanHash(type()));
                if (!m_inner)
                    return;
                m_outer = m_inner->copy_state();
                if (!m_outer) {
                    reset();
                    return;
                }
            } else {
                m_inner->clear();
                m_outer->clear();
            }
            const auto blockSize = m_inner->hash_block_size();
            const auto digestSize = m_inner->output_length();
            if (!blockSize || !digestSize || digestSize > blockSize) {
                reset();
                return;
            }

            QCA::SecureArray normalized;
            const QCA::SecureArray *effectiveKey = &key;
            if (size_t(key.size()) > blockSize) {
                m_inner->update(reinterpret_cast<const uint8_t *>(key.constData()), key.size());
                if (!normalized.resize(int(digestSize))) {
                    reset();
                    return;
                }
                m_inner->final(reinterpret_cast<uint8_t *>(normalized.data()));
                effectiveKey = &normalized;
            }
            QCA::SecureArray pad(int(blockSize), char(0x36));
            auto *padData = reinterpret_cast<uint8_t *>(pad.data());
            const auto *keyData = reinterpret_cast<const uint8_t *>(effectiveKey->constData());
            for (int i = 0; i < effectiveKey->size(); ++i)
                padData[i] ^= keyData[i];
            m_inner->update(padData, blockSize);
            for (size_t i = 0; i < blockSize; ++i)
                padData[i] ^= 0x36 ^ 0x5c;
            m_outer->update(padData, blockSize);
            m_ready = true;
        } catch (const Botan::Exception &) {
            reset();
        }
    }

    Context *clone() const override
    {
        auto copy = std::make_unique<BotanHMACContext>(provider(), type());
        if (m_ready) {
            try {
                copy->m_inner = m_inner->copy_state();
                copy->m_outer = m_outer->copy_state();
                copy->m_ready = copy->m_inner && copy->m_outer;
                if (!copy->m_ready)
                    copy->reset();
            } catch (const Botan::Exception &) {
                copy->reset();
            }
        }
        return copy.release();
    }

    QCA::KeyLength keyLength() const override
    {
        return anyKeyLength();
    }

    void update(const QCA::MemoryRegion &a) override
    {
        if (!m_ready || a.isEmpty())
            return;
        try {
            m_inner->update(reinterpret_cast<const uint8_t *>(a.constData()), a.size());
        } catch (const Botan::Exception &) {
            reset();
        }
    }

    void final(QCA::MemoryRegion *out) override
    {
        *out = QCA::SecureArray();
        if (!m_ready)
            return;
        m_ready = false;
        try {
            // The inner and outer digest sizes are identical. The outer
            // hash consumes the inner digest before overwriting its buffer.
            QCA::SecureArray result(m_inner->output_length());
            auto *data = reinterpret_cast<uint8_t *>(result.data());
            m_inner->final(data);
            m_outer->update(data, result.size());
            m_outer->final(data);
            *out = result;
        } catch (const Botan::Exception &) {
            reset();
        }
    }

private:
    void reset()
    {
        m_ready = false;
        m_inner.reset();
        m_outer.reset();
    }

    std::unique_ptr<Botan::HashFunction> m_inner, m_outer;
    bool m_ready = false;
};

static const char *pbkdfName(const QString &type)
{
    if (type == QLatin1String("pbkdf2(sha1)"))
        return "PBKDF2(SHA-1)";
    if (type == QLatin1String("pbkdf2(sha256)"))
        return "PBKDF2(SHA-256)";
    return "";
}

class BotanPBKDFContext : public QCA::KDFContext
{
    Q_OBJECT
public:
    BotanPBKDFContext(QCA::Provider *p, const QString &type)
        : KDFContext(p, type)
    {
        try {
            family = Botan::PasswordHashFamily::create(pbkdfName(type));
        } catch (const Botan::Exception &) {
        }
    }

    bool isOk() const { return bool(family); }
    Context *clone() const override { return new BotanPBKDFContext(provider(), type()); }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              unsigned length, unsigned iterations) override
    {
        if (!family || !iterations || !length || length > unsigned(INT_MAX))
            return {};
        try {
            const auto params = family->from_params(iterations);
            if (params && params->iterations() == iterations)
                return derive(*params, secret, salt, length);
        } catch (const Botan::Exception &) {
        }
        return {};
    }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              unsigned length, int msec, unsigned *iterations) override
    {
        if (iterations)
            *iterations = 0;
        if (!family || !length || length > unsigned(INT_MAX))
            return {};
        try {
            const auto tune = [length, msec = qMax(1, msec)](const auto &factory) {
                if constexpr (requires { factory.tune_params(length, uint64_t(msec)); })
                    return factory.tune_params(length, uint64_t(msec));
                else
                    return factory.tune(length, std::chrono::milliseconds(msec));
            };
            const auto params = tune(*family);
            if (!params || !params->iterations() || params->iterations() > UINT_MAX)
                return {};
            auto key = derive(*params, secret, salt, length);
            if (iterations && !key.isEmpty())
                *iterations = unsigned(params->iterations());
            return key;
        } catch (const Botan::Exception &) {
            return {};
        }
    }

private:
    static QCA::SymmetricKey derive(const Botan::PasswordHash &params, const QCA::SecureArray &secret,
                                    const QCA::InitializationVector &salt, unsigned length)
    {
        QCA::SecureArray output;
        if (!output.resize(int(length)))
            return {};
        params.derive_key(reinterpret_cast<uint8_t *>(output.data()), length, secret.constData(), secret.size(),
                          reinterpret_cast<const uint8_t *>(salt.constData()), salt.size());
        return QCA::SymmetricKey(output);
    }
    std::unique_ptr<Botan::PasswordHashFamily> family;
};

class BotanHKDFContext : public QCA::HKDFContext
{
    Q_OBJECT
public:
    BotanHKDFContext(QCA::Provider *p, const QString &type)
        : HKDFContext(p, type)
    {
        try {
            hkdf = Botan::KDF::create("HKDF(SHA-256)");
        } catch (const Botan::Exception &) {
        }
    }

    bool isOk() const { return bool(hkdf); }
    Context *clone() const override { return new BotanHKDFContext(provider(), type()); }

    QCA::SymmetricKey makeKey(const QCA::SecureArray &secret, const QCA::InitializationVector &salt,
                              const QCA::InitializationVector &info, unsigned length) override
    {
        QCA::SecureArray output;
        if (!hkdf || !length || length > 255 * 32 || !output.resize(int(length)))
            return {};
        try {
            const auto bytes = [](const QCA::SecureArray &a) {
                return std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(a.constData()), size_t(a.size()));
            };
            hkdf->derive_key({reinterpret_cast<uint8_t *>(output.data()), size_t(length)},
                             bytes(secret), bytes(salt), bytes(info));
            return QCA::SymmetricKey(output);
        } catch (const Botan::Exception &) {
            return {};
        }
    }

private:
    std::unique_ptr<Botan::KDF> hkdf;
};

struct BotanCipherName
{
    const char *name;
    const char *spec;
    bool ofb = false;
};

static BotanCipherName qcaCipherToBotanCipher(const QString &type)
{
    if (type == QLatin1String("aes128-cbc"))
        return {"AES-128", "AES-128/CBC/NoPadding"};
    if (type == QLatin1String("aes128-cfb"))
        return {"AES-128", "AES-128/CFB"};
    if (type == QLatin1String("aes128-ofb"))
        return {"AES-128", "OFB(AES-128)", true};
    if (type == QLatin1String("aes192-cbc"))
        return {"AES-192", "AES-192/CBC/NoPadding"};
    if (type == QLatin1String("aes192-cfb"))
        return {"AES-192", "AES-192/CFB"};
    if (type == QLatin1String("aes192-ofb"))
        return {"AES-192", "OFB(AES-192)", true};
    if (type == QLatin1String("aes256-cbc"))
        return {"AES-256", "AES-256/CBC/NoPadding"};
    if (type == QLatin1String("aes256-cfb"))
        return {"AES-256", "AES-256/CFB"};
    if (type == QLatin1String("aes256-ofb"))
        return {"AES-256", "OFB(AES-256)", true};
    if (type == QLatin1String("blowfish-cbc"))
        return {"Blowfish", "Blowfish/CBC/NoPadding"};
    if (type == QLatin1String("blowfish-cbc-pkcs7"))
        return {"Blowfish", "Blowfish/CBC/PKCS7"};
    if (type == QLatin1String("blowfish-cfb"))
        return {"Blowfish", "Blowfish/CFB"};
    if (type == QLatin1String("blowfish-ofb"))
        return {"Blowfish", "OFB(Blowfish)", true};
    if (type == QLatin1String("des-cbc"))
        return {"DES", "DES/CBC/NoPadding"};
    if (type == QLatin1String("des-cbc-pkcs7"))
        return {"DES", "DES/CBC/PKCS7"};
    if (type == QLatin1String("des-cfb"))
        return {"DES", "DES/CFB"};
    if (type == QLatin1String("des-ofb"))
        return {"DES", "OFB(DES)", true};
    return {"", ""};
}

class BotanCipherContext : public QCA::CipherContext
{
    Q_OBJECT
public:
    BotanCipherContext(QCA::Provider *p, const QString &type)
        : CipherContext(p, type), algorithm(qcaCipherToBotanCipher(type))
    {
        try {
            if (auto block = Botan::BlockCipher::create(algorithm.name)) {
                blockBytes = int(block->block_size());
                const auto spec = block->key_spec();
                lengths.emplace(spec.minimum_keylength(), spec.maximum_keylength(), spec.keylength_multiple());
            }
        } catch (const Botan::Exception &) {
            blockBytes = 0;
        }
    }

    void setup(QCA::Direction dir, const QCA::SymmetricKey &key, const QCA::InitializationVector &iv,
               const QCA::AuthTag &) override
    {
        discard();
        if (blockBytes <= 0 || iv.size() != blockBytes || (dir != QCA::Encode && dir != QCA::Decode))
            return;
        try {
            auto candidate = Botan::Cipher_Mode::create(algorithm.spec, dir == QCA::Encode
                                                            ? Botan::Cipher_Dir::Encryption
                                                            : Botan::Cipher_Dir::Decryption);
            if (!candidate || !candidate->valid_keylength(key.size()) || !candidate->valid_nonce_length(iv.size())
                || !candidate->update_granularity() || size_t(blockBytes) % candidate->update_granularity() != 0)
                return;
            candidate->set_key(reinterpret_cast<const uint8_t *>(key.constData()), key.size());
            candidate->start(reinterpret_cast<const uint8_t *>(iv.constData()), iv.size());
            direction = dir;
            savedKey = key;
            feedback = iv;
            mode = std::move(candidate);
        } catch (const Botan::Exception &) {
            discard();
        }
    }

    Context *clone() const override
    {
        auto copy = std::make_unique<BotanCipherContext>(provider(), type());
        if (mode) {
            copy->setup(direction, savedKey, feedback, {});
            if (copy->mode)
                copy->pending = pending;
        }
        return copy.release();
    }

    int blockSize() const override { return blockBytes; }
    QCA::KeyLength keyLength() const override { return lengths.value_or(QCA::KeyLength(1, 0, 1)); }
    QCA::AuthTag tag() const override { return {}; }

    bool update(const QCA::SecureArray &in, QCA::SecureArray *out) override
    {
        out->clear();
        if (!mode || in.size() > INT_MAX - pending.size())
            return fail(out);
        if (in.isEmpty())
            return true;

        // Leave the last block for modes that need it to check padding.
        // Only whole blocks are processed so a copy needs one feedback
        // block and the bounded tail, never a replay of earlier input.
        const int total = pending.size() + in.size();
        const int keep = int(mode->minimum_final_size());
        const int bytes = total > keep ? (total - keep) / blockBytes * blockBytes : 0;
        if (!bytes) {
            pending += in;
            if (pending.size() != total)
                return fail(out);
            return true;
        }
        const int prefix = qMin(bytes, pending.size());
        const int fromInput = bytes - prefix;
        if (!out->resize(bytes))
            return fail(out);
        auto *data = reinterpret_cast<uint8_t *>(out->data());
        if (prefix)
            std::memcpy(data, pending.constData(), prefix);
        if (fromInput)
            std::memcpy(data + prefix, in.constData(), fromInput);
        QCA::SecureArray tail;
        if (total > bytes) {
            if (!tail.resize(total - bytes))
                return fail(out);
            const int retained = pending.size() - prefix;
            if (retained)
                std::memcpy(tail.data(), pending.constData() + prefix, retained);
            if (in.size() > fromInput)
                std::memcpy(tail.data() + retained, in.constData() + fromInput, in.size() - fromInput);
        }
        pending = tail;
        auto *last = data + bytes - blockBytes;
        auto *next = reinterpret_cast<uint8_t *>(feedback.data());
        const bool ofb = algorithm.ofb;
        if (ofb || direction == QCA::Decode)
            std::memcpy(next, last, blockBytes);
        try {
            if (mode->process(data, size_t(bytes)) != size_t(bytes))
                return fail(out);
        } catch (const Botan::Exception &) {
            return fail(out);
        }
        // CBC and full-block CFB resume from the last ciphertext block.
        // OFB resumes from the last keystream block.
        if (ofb) {
            for (int i = 0; i < blockBytes; ++i)
                next[i] ^= last[i];
        } else if (direction == QCA::Encode) {
            std::memcpy(next, last, blockBytes);
        }
        return true;
    }

    bool final(QCA::SecureArray *out) override
    {
        out->clear();
        if (!mode)
            return false;
        try {
            Botan::secure_vector<uint8_t> tail(pending.size());
            if (!pending.isEmpty())
                std::memcpy(tail.data(), pending.constData(), pending.size());
            mode->finish(tail);
            if (!tail.empty()) {
                if (!out->resize(int(tail.size())))
                    return fail(out);
                std::memcpy(out->data(), tail.data(), tail.size());
            }
            discard();
            return true;
        } catch (const Botan::Exception &) {
            return fail(out);
        }
    }

private:
    void discard()
    {
        mode.reset();
        pending.clear();
        feedback.clear();
        savedKey.clear();
    }
    bool fail(QCA::SecureArray *out)
    {
        out->clear();
        discard();
        return false;
    }

    BotanCipherName algorithm;
    int blockBytes = 0;
    std::optional<QCA::KeyLength> lengths;
    QCA::Direction direction = QCA::Encode;
    QCA::SymmetricKey savedKey;
    QCA::InitializationVector feedback;
    QCA::SecureArray pending;
    std::unique_ptr<Botan::Cipher_Mode> mode;
};

class botanProvider : public QCA::Provider
{
public:
    void init() override {}
    int qcaVersion() const override { return QCA_VERSION; }
    QString name() const override { return QStringLiteral("qca-botan"); }

    QStringList features() const override
    {
        // Build the immutable list once, including only algorithms present
        // in the installed Botan configuration.
        static const QStringList supported = [] {
            QStringList list {QStringLiteral("random")};
            for (const auto &hash : {QStringLiteral("md2"),
                                     QStringLiteral("md4"),
                                     QStringLiteral("md5"),
                                     QStringLiteral("sha1"),
                                     QStringLiteral("sha224"),
                                     QStringLiteral("sha256"),
                                     QStringLiteral("sha384"),
                                     QStringLiteral("sha512"),
                                     QStringLiteral("ripemd160")}) {
                if (!BotanHashContext(nullptr, hash).isOk())
                    continue;
                list += hash;
                if (hash != QLatin1String("md2") && hash != QLatin1String("md4"))
                    list += QStringLiteral("hmac(") + hash + QLatin1Char(')');
            }
            for (const auto &type : {QStringLiteral("pbkdf2(sha1)"), QStringLiteral("pbkdf2(sha256)")}) {
                if (BotanPBKDFContext(nullptr, type).isOk())
                    list += type;
            }
            const auto hkdf = QStringLiteral("hkdf(sha256)");
            if (BotanHKDFContext(nullptr, hkdf).isOk())
                list += hkdf;
            for (const auto &type : {QStringLiteral("aes128-cbc"),
                                     QStringLiteral("aes128-cfb"),
                                     QStringLiteral("aes128-ofb"),
                                     QStringLiteral("aes192-cbc"),
                                     QStringLiteral("aes192-cfb"),
                                     QStringLiteral("aes192-ofb"),
                                     QStringLiteral("aes256-cbc"),
                                     QStringLiteral("aes256-cfb"),
                                     QStringLiteral("aes256-ofb"),
                                     QStringLiteral("blowfish-cbc"),
                                     QStringLiteral("blowfish-cbc-pkcs7"),
                                     QStringLiteral("blowfish-cfb"),
                                     QStringLiteral("blowfish-ofb"),
                                     QStringLiteral("des-cbc"),
                                     QStringLiteral("des-cbc-pkcs7"),
                                     QStringLiteral("des-cfb"),
                                     QStringLiteral("des-ofb")}) {
                const auto algorithm = qcaCipherToBotanCipher(type);
                try {
                    if (Botan::BlockCipher::create(algorithm.name)
                        && Botan::Cipher_Mode::create(algorithm.spec, Botan::Cipher_Dir::Encryption)
                        && Botan::Cipher_Mode::create(algorithm.spec, Botan::Cipher_Dir::Decryption))
                        list += type;
                } catch (const Botan::Exception &) {
                    // This mode is absent in the current Botan build.
                }
            }
            return list;
        }();
        return supported;
    }

    Context *createContext(const QString &type) override
    {
        if (!features().contains(type))
            return nullptr;
        if (type == QLatin1String("random"))
            return new botanRandomContext(this);
        if (type.startsWith(QLatin1String("hmac(")))
            return new BotanHMACContext(this, type);
        if (type.startsWith(QLatin1String("pbkdf2(")))
            return new BotanPBKDFContext(this, type);
        if (type == QLatin1String("hkdf(sha256)"))
            return new BotanHKDFContext(this, type);
        if (*qcaHashToBotanHash(type))
            return new BotanHashContext(this, type);
        return new BotanCipherContext(this, type);
    }
};

class qca_botan : public QObject, public QCAPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID QCA_PLUGIN_IID)
    Q_INTERFACES(QCAPlugin)
public:
    QCA::Provider *createProvider() override
    {
        return new botanProvider;
    }
};

#include "qca-botan.moc"
