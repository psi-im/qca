// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCrypto>
#include <QtPlugin>
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
#include <QJniEnvironment>
#else
#include <QAndroidJniEnvironment>
#endif
#include <algorithm>
#include <cstring>
#include <mutex>

using namespace QCA;

namespace {

// Use only boot-class-path JCA classes. A Qt JNI environment attaches native
// threads; no Java companion library or application class loader is needed.
class Jni
{
public:
    Jni()
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
        : env(environment.jniEnv())
#else
        : env(environment)
#endif
    {
        if (env) {
            frame = env->PushLocalFrame(32) == JNI_OK;
            check();
            good = good && frame;
        } else {
            good = false;
        }
    }
    ~Jni()
    {
        if (frame)
            env->PopLocalFrame(nullptr);
    }
    bool check()
    {
        if (env && env->ExceptionCheck()) {
            env->ExceptionClear();
            good = false;
        }
        return good;
    }
    jclass find(const char *name)
    {
        auto value = good ? env->FindClass(name) : nullptr;
        return check() ? value : nullptr;
    }
    jmethodID method(jclass cls, const char *name, const char *signature)
    {
        auto value = good && cls ? env->GetMethodID(cls, name, signature) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    jobject create(jclass cls, const char *signature, Args... args)
    {
        auto id = method(cls, "<init>", signature);
        auto value = id ? env->NewObject(cls, id, args...) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    jobject call(jobject object, jclass cls, const char *name, const char *signature, Args... args)
    {
        auto id = method(cls, name, signature);
        auto value = id && object ? env->CallObjectMethod(object, id, args...) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    bool invoke(jobject object, jclass cls, const char *name, const char *signature, Args... args)
    {
        auto id = method(cls, name, signature);
        if (!id || !object)
            return false;
        env->CallVoidMethod(object, id, args...);
        return check();
    }
    jobject instance(jclass cls, const char *algorithm, const char *signature)
    {
        auto id = good && cls ? env->GetStaticMethodID(cls, "getInstance", signature) : nullptr;
        if (!check() || !id)
            return nullptr;
        auto name = env->NewStringUTF(algorithm);
        if (!check() || !name)
            return nullptr;
        auto value = env->CallStaticObjectMethod(cls, id, name);
        return check() ? value : nullptr;
    }
    jobject retain(jobject object)
    {
        auto value = good && object ? env->NewGlobalRef(object) : nullptr;
        return check() ? value : nullptr;
    }

#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    QJniEnvironment environment;
#else
    QAndroidJniEnvironment environment;
#endif
    JNIEnv *env;
    bool good = true;
private:
    bool frame = false;
};

// Erase the byte arrays owned by this bridge, including failed operations.
// Copies inside a Java provider or the VM are outside QCA's control.
class JavaBytes
{
public:
    JavaBytes(Jni &jni, int size)
        : j(jni), value(j.good && size >= 0 ? j.env->NewByteArray(size) : nullptr)
    {
        j.check();
    }
    JavaBytes(Jni &jni, jbyteArray array) : j(jni), value(array) {}
    ~JavaBytes()
    {
        if (!value)
            return;
        auto env = j.env;
        const jsize size = env->GetArrayLength(value);
        const jbyte zeros[4096] = {};
        for (jsize offset = 0; offset < size;) {
            const auto count = std::min<jsize>(size - offset, sizeof(zeros));
            env->SetByteArrayRegion(value, offset, count, zeros);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                break;
            }
            offset += count;
        }
        env->DeleteLocalRef(value);
    }
    JavaBytes(const JavaBytes &) = delete;
    JavaBytes &operator=(const JavaBytes &) = delete;
    bool write(const char *data, int size, int offset = 0)
    {
        if (!j.good || !value)
            return false;
        if (size)
            j.env->SetByteArrayRegion(value, offset, size, reinterpret_cast<const jbyte *>(data));
        return j.check();
    }
    bool read(SecureArray &out, int size, int offset = 0)
    {
        if (!j.good || !value || !out.resize(size))
            return false;
        if (size)
            j.env->GetByteArrayRegion(value, offset, size, reinterpret_cast<jbyte *>(out.data()));
        if (!j.check()) {
            out.clear();
            return false;
        }
        return true;
    }
    int size() const
    {
        if (!j.good || !value)
            return -1;
        auto size = j.env->GetArrayLength(value);
        return j.check() ? size : -1;
    }
    Jni &j;
    jbyteArray value;
};

class Digest
{
public:
    Digest() = default;
    Digest(const Digest &other)
    {
        Jni j;
        auto cls = j.find("java/security/MessageDigest");
        state = j.retain(j.call(other.state, cls, "clone", "()Ljava/lang/Object;"));
    }
    Digest &operator=(const Digest &) = delete;
    ~Digest() { clear(); }
    void clear()
    {
        if (state) {
            Jni j;
            release(j);
        }
    }
    bool setup(const char *algorithm)
    {
        clear();
        Jni j;
        auto cls = j.find("java/security/MessageDigest");
        state = j.retain(j.instance(cls, algorithm, "(Ljava/lang/String;)Ljava/security/MessageDigest;"));
        return state != nullptr;
    }
    bool update(const MemoryRegion &input)
    {
        if (!state)
            return false;
        Jni j;
        auto cls = j.find("java/security/MessageDigest");
        for (int offset = 0; offset < input.size();) {
            const int size = std::min(65536, input.size() - offset);
            JavaBytes bytes(j, size);
            if (!bytes.write(input.constData() + offset, size)
                || !j.invoke(state, cls, "update", "([B)V", bytes.value)) {
                release(j);
                return false;
            }
            offset += size;
        }
        if (!j.good || !cls) {
            release(j);
            return false;
        }
        return true;
    }
    SecureArray final()
    {
        if (!state)
            return {};
        Jni j;
        auto cls = j.find("java/security/MessageDigest");
        JavaBytes bytes(j, static_cast<jbyteArray>(j.call(state, cls, "digest", "()[B")));
        SecureArray out;
        const int size = bytes.size();
        if (size <= 0 || !bytes.read(out, size))
            out.clear();
        release(j);
        return out;
    }
private:
    void release(Jni &j)
    {
        if (state && j.env)
            j.env->DeleteGlobalRef(state);
        state = nullptr;
    }
    jobject state = nullptr;
};

struct HashSpec {
    const char *qca;
    const char *java;
    int size;
    int block;
};
constexpr HashSpec hashes[] = {
    {"md5", "MD5", 16, 64},
    {"sha1", "SHA-1", 20, 64},
    {"sha224", "SHA-224", 28, 64},
    {"sha256", "SHA-256", 32, 64},
    {"sha384", "SHA-384", 48, 128},
    {"sha512", "SHA-512", 64, 128},
};

QString macName(const HashSpec &spec)
{
    return QStringLiteral("hmac(%1)").arg(QLatin1String(spec.qca));
}

class AndroidHash : public HashContext
{
public:
    AndroidHash(Provider *p, const QString &type, HashSpec spec) : HashContext(p, type), spec(spec) { clear(); }
    Context *clone() const override { return new AndroidHash(*this); }
    void clear() override { digest.setup(spec.java); }
    void update(const MemoryRegion &input) override { digest.update(input); }
    MemoryRegion final() override
    {
        auto result = digest.final();
        clear();
        return result;
    }
private:
    HashSpec spec;
    Digest digest;
};

// JCA Mac implementations need not support clone(). Construct RFC 2104 HMAC
// from the cloneable native MessageDigest instead of retaining a message log.
class AndroidMac : public MACContext
{
public:
    AndroidMac(Provider *p, const QString &type, HashSpec spec) : MACContext(p, type), spec(spec) {}
    Context *clone() const override { return new AndroidMac(*this); }
    KeyLength keyLength() const override { return anyKeyLength(); }
    void setup(const SymmetricKey &key) override
    {
        inner.clear();
        outer.clear();
        SecureArray normalized(key);
        if (key.size() > spec.block) {
            Digest digest;
            if (!digest.setup(spec.java) || !digest.update(key))
                return;
            normalized = digest.final();
            if (normalized.size() != spec.size)
                return;
        }
        SecureArray ipad(spec.block, 0x36), opad(spec.block, 0x5c);
        for (int i = 0; i < normalized.size(); ++i) {
            ipad[i] ^= normalized.at(i);
            opad[i] ^= normalized.at(i);
        }
        if (!inner.setup(spec.java) || !outer.setup(spec.java) || !inner.update(ipad) || !outer.update(opad)) {
            inner.clear();
            outer.clear();
        }
    }
    void update(const MemoryRegion &input) override { inner.update(input); }
    void final(MemoryRegion *out) override
    {
        *out = SecureArray();
        auto value = inner.final();
        if (value.size() == spec.size && outer.update(value))
            *out = outer.final();
        outer.clear();
    }
private:
    HashSpec spec;
    Digest inner, outer;
};

class AndroidRandom : public RandomContext
{
public:
    explicit AndroidRandom(Provider *p) : RandomContext(p) {}
    Context *clone() const override { return new AndroidRandom(*this); }
    SecureArray nextBytes(int size) override
    {
        if (size <= 0)
            return {};
        Jni j;
        auto cls = j.find("java/security/SecureRandom");
        auto random = j.create(cls, "()V");
        SecureArray result(size);
        if (!random)
            return {};
        for (int offset = 0; offset < size;) {
            const int count = std::min(size - offset, 65536);
            JavaBytes bytes(j, count);
            if (!bytes.value || !j.invoke(random, cls, "nextBytes", "([B)V", bytes.value))
                return {};
            j.env->GetByteArrayRegion(bytes.value, 0, count, reinterpret_cast<jbyte *>(result.data() + offset));
            if (!j.check())
                return {};
            offset += count;
        }
        return result;
    }
};

bool gcm(bool encode, const SymmetricKey &key, const InitializationVector &iv,
         AuthTag &tag, const char *data, int size, SecureArray &out)
{
    out.clear();
    Jni j;
    auto cipherClass = j.find("javax/crypto/Cipher");
    auto keyClass = j.find("javax/crypto/spec/SecretKeySpec");
    auto paramsClass = j.find("javax/crypto/spec/GCMParameterSpec");
    auto cipher = j.instance(cipherClass, "AES/GCM/NoPadding", "(Ljava/lang/String;)Ljavax/crypto/Cipher;");
    JavaBytes keyBytes(j, key.size()), ivBytes(j, iv.size());
    if (!cipher || !keyBytes.write(key.constData(), key.size()) || !ivBytes.write(iv.constData(), iv.size()))
        return false;
    auto aes = j.env->NewStringUTF("AES");
    if (!j.check() || !aes)
        return false;
    auto keyObject = j.create(keyClass, "([BLjava/lang/String;)V", keyBytes.value, aes);
    auto params = j.create(paramsClass, "(I[B)V", jint(tag.size() * 8), ivBytes.value);
    if (!keyObject || !params
        || !j.invoke(cipher, cipherClass, "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
                     jint(encode ? 1 : 2), keyObject, params))
        return false;
    JavaBytes input(j, size + (encode ? 0 : tag.size()));
    if (!input.write(data, size) || (!encode && !input.write(tag.constData(), tag.size(), size)))
        return false;
    JavaBytes result(j, static_cast<jbyteArray>(j.call(cipher, cipherClass, "doFinal", "([B)[B", input.value)));
    if (result.size() != size + (encode ? tag.size() : 0))
        return false;
    if (!result.read(out, size))
        return false;
    if (encode) {
        SecureArray auth;
        if (!result.read(auth, tag.size(), size)) {
            out.clear();
            return false;
        }
        tag = AuthTag(auth);
    }
    return true;
}

class AndroidGcm : public CipherContext
{
public:
    AndroidGcm(Provider *p, const QString &type, int keyBytes) : CipherContext(p, type), keyBytes(keyBytes) {}
    Context *clone() const override { return new AndroidGcm(*this); }
    KeyLength keyLength() const override { return KeyLength(keyBytes, keyBytes, 1); }
    int blockSize() const override { return 1; }
    AuthTag tag() const override { return authTag; }
    void setup(Direction direction, const SymmetricKey &newKey, const InitializationVector &newIv,
               const AuthTag &newTag) override
    {
        discard();
        authTag = newTag;
        encode = direction == Encode;
        if (newKey.size() != keyBytes || newIv.isEmpty() || newTag.size() < 12 || newTag.size() > 16)
            return;
        key = newKey;
        iv = newIv;
        active = true;
    }
    bool update(const SecureArray &in, SecureArray *out) override
    {
        out->clear();
        if (!active || in.size() > maxMessage - used) {
            discard();
            return false;
        }
        if (in.isEmpty())
            return true;
        const int required = used + in.size();
        if (required > buffer.size() && !buffer.resize(std::max(required, std::min(maxMessage, std::max(4096, buffer.size() * 2))))) {
            discard();
            return false;
        }
        std::memcpy(buffer.data() + used, in.constData(), in.size());
        used = required;
        return true;
    }
    bool final(SecureArray *out) override
    {
        out->clear();
        const bool ok = active && gcm(encode, key, iv, authTag, buffer.constData(), used, *out);
        discard();
        if (!ok)
            out->clear();
        return ok;
    }
private:
    void discard()
    {
        active = false;
        key.clear();
        iv.clear();
        buffer.clear();
        used = 0;
    }
    // Cipher is not cloneable in JCA. Bound the copy-on-write replay buffer
    // and never release GCM plaintext before authentication succeeds.
    static constexpr int maxMessage = 16 * 1024 * 1024;
    int keyBytes;
    int used = 0;
    bool encode = false, active = false;
    SymmetricKey key;
    InitializationVector iv;
    AuthTag authTag;
    SecureArray buffer;
};

QString gcmName(int bytes)
{
    return QStringLiteral("aes%1-gcm").arg(bytes * 8);
}

class AndroidProvider : public Provider
{
public:
    int qcaVersion() const override { return QCA_VERSION; }
    QString name() const override { return QStringLiteral("qca-android"); }
    QStringList features() const override
    {
        // Aggregate feature queries can precede Provider::init(). Probe once
        // on the first query, with synchronization for concurrent callers.
        std::call_once(probed, [this] { const_cast<AndroidProvider *>(this)->probe(); });
        return available;
    }
    void init() override { features(); }
private:
    void probe()
    {
        AndroidRandom random(this);
        if (random.nextBytes(1).size() == 1)
            available << QStringLiteral("random");
        for (const auto &spec : hashes) {
            Digest digest;
            if (!digest.setup(spec.java))
                continue;
            Digest copy(digest);
            if (copy.final().size() == spec.size && digest.final().size() == spec.size)
                available << QLatin1String(spec.qca) << macName(spec);
        }
        for (int size : {16, 24, 32}) {
            SymmetricKey key{SecureArray(size)};
            InitializationVector iv{SecureArray(12)};
            AuthTag tag(16);
            SecureArray encrypted, decrypted;
            if (gcm(true, key, iv, tag, "", 0, encrypted)
                && gcm(false, key, iv, tag, "", 0, decrypted))
                available << gcmName(size);
        }
    }
public:
    Context *createContext(const QString &type) override
    {
        if (!features().contains(type))
            return nullptr;
        if (type == QLatin1String("random"))
            return new AndroidRandom(this);
        for (const auto &spec : hashes) {
            if (type == QLatin1String(spec.qca))
                return new AndroidHash(this, type, spec);
            if (type == macName(spec))
                return new AndroidMac(this, type, spec);
        }
        for (int size : {16, 24, 32})
            if (type == gcmName(size))
                return new AndroidGcm(this, type, size);
        return nullptr;
    }
private:
    mutable std::once_flag probed;
    QStringList available;
};

} // namespace

class qca_android : public QObject, public QCAPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID QCA_PLUGIN_IID)
    Q_INTERFACES(QCAPlugin)
public:
    Provider *createProvider() override { return new AndroidProvider; }
};

#include "qca-android.moc"
