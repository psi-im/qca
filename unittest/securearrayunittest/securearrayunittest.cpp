/**
 * Copyright (C)  2004-2006  Brad Hards <bradh@frogmouth.net>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <QTest>
#include <QtCrypto>
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <random>
#include <thread>
#include <vector>
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
#endif


#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

class SecureArrayUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void testAll();
    void rawAllocation();
    void inPlaceResize();
    void fragmentedAllocations();
    void concurrentAllocation();
    void initializerLifetime();
    void lockFailure();
    void partialLockBudget();

private:
    QCA::Initializer *m_init;
};

void SecureArrayUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void SecureArrayUnitTest::cleanupTestCase()
{
    delete m_init;
}

void SecureArrayUnitTest::testAll()
{
    QCA::SecureArray emptyArray;
    QCOMPARE(emptyArray.size(), 0);
    QVERIFY(emptyArray.isEmpty());

    QCA::SecureArray testArray(10);
    QCOMPARE(testArray.size(), 10);
    QCOMPARE(testArray.isEmpty(), false);

    QCA::SecureArray testArray64(64);
    QCOMPARE(testArray64.size(), 64);
    QCOMPARE(testArray64.isEmpty(), false);

    // testArray.fill( 'a' );
    for (int i = 0; i < testArray.size(); i++) {
        testArray[i] = 0x61;
    }
    QCOMPARE(QCA::arrayToHex(testArray.toByteArray()), QStringLiteral("61616161616161616161"));

    testArray.fill('b');
    testArray[7] = 0x00;
    QCOMPARE(QCA::arrayToHex(testArray.toByteArray()), QStringLiteral("62626262626262006262"));

    QByteArray       byteArray(10, 'c');
    QCA::SecureArray secureArray(byteArray);
    QCOMPARE(secureArray.size(), 10);
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    byteArray.fill('d');
    // it should be a copy, so no effect
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));

    QCA::SecureArray copyArray(secureArray);
    QCOMPARE(QCA::arrayToHex(copyArray.toByteArray()), QStringLiteral("63636363636363636363"));
    copyArray.fill(0x64);
    QCOMPARE(QCA::arrayToHex(copyArray.toByteArray()), QStringLiteral("64646464646464646464"));
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));

    // test for detaching
    QCA::SecureArray detachArray1 = secureArray; // currently the same
    QCOMPARE(QCA::arrayToHex(detachArray1.toByteArray()), QStringLiteral("63636363636363636363"));
    for (int i = 0; i < detachArray1.size(); i++) {
        detachArray1[i] = 0x66; // implicit detach
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray1.toByteArray()), QStringLiteral("66666666666666666666"));

    QCA::SecureArray detachArray2 = secureArray; // currently the same
    QCOMPARE(QCA::arrayToHex(detachArray2.toByteArray()), QStringLiteral("63636363636363636363"));
    // implicit detach
    for (int i = 0; i < detachArray2.size(); i++) {
        detachArray2.data()[i] = 0x67;
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray2.toByteArray()), QStringLiteral("67676767676767676767"));

    QCA::SecureArray detachArray3 = secureArray; // implicitly shared copy
    QCOMPARE(QCA::arrayToHex(detachArray3.toByteArray()), QStringLiteral("63636363636363636363"));
    for (int i = 0; i < detachArray3.size(); i++) {
        detachArray3.data()[i] = 0x68;
    }
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(detachArray3.toByteArray()), QStringLiteral("68686868686868686868"));

    // test for resizing
    QCA::SecureArray resizeArray = emptyArray;
    QCOMPARE(resizeArray.size(), 0);
    resizeArray.resize(20);
    QCOMPARE(resizeArray.size(), 20);
    resizeArray.resize(40);
    QCOMPARE(resizeArray.size(), 40);
    resizeArray.resize(10);
    QCOMPARE(resizeArray.size(), 10);

    // test for append
    QCA::SecureArray appendArray = secureArray;
    appendArray.append(QCA::SecureArray());
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QCA::arrayToHex(appendArray.toByteArray()));
    appendArray.append(secureArray);
    QCOMPARE(QCA::arrayToHex(secureArray.toByteArray()), QStringLiteral("63636363636363636363"));
    QCOMPARE(QCA::arrayToHex(appendArray.toByteArray()), QStringLiteral("6363636363636363636363636363636363636363"));
    QCA::SecureArray appendArray2 = secureArray;
    QCOMPARE(QCA::arrayToHex(appendArray2.append(secureArray).toByteArray()),
             QStringLiteral("6363636363636363636363636363636363636363"));

    // test for a possible problem with operator[]
    QVERIFY((secureArray[0] == (char)0x63));
}

void SecureArrayUnitTest::rawAllocation()
{
    qca_secure_free(nullptr);
    QVERIFY(qca_secure_alloc(-1) == nullptr);
    auto *p = static_cast<unsigned char *>(qca_secure_alloc(37));
    QVERIFY(p);
    QCOMPARE(reinterpret_cast<quintptr>(p) % alignof(std::max_align_t), quintptr(0));
    for (int i = 0; i < 37; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0));
    std::memset(p, 0xa5, 37);
    QVERIFY(qca_secure_realloc(p, -1) == nullptr);
    p = static_cast<unsigned char *>(qca_secure_realloc(p, 131073));
    QVERIFY(p);
    for (int i = 0; i < 37; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0xa5));
    QCOMPARE(p[37], static_cast<unsigned char>(0));
    QCOMPARE(p[131072], static_cast<unsigned char>(0));
    p = static_cast<unsigned char *>(qca_secure_realloc(p, 17));
    QVERIFY(p);
    for (int i = 0; i < 17; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0xa5));
    qca_secure_free(p);
    p = static_cast<unsigned char *>(qca_secure_alloc(17));
    QVERIFY(p);
    for (int i = 0; i < 17; ++i)
        QCOMPARE(p[i], static_cast<unsigned char>(0));
    qca_secure_free(p);

    QCA::SecureArray a(19, 's');
    QVERIFY(a.resize(71));
    QCOMPARE(a.toByteArray(), QByteArray(19, 's') + QByteArray(52, '\0'));
    QCOMPARE(a.constData()[a.size()], '\0');
    QVERIFY(a.resize(3));
    QCOMPARE(a.toByteArray(), QByteArray(3, 's'));
    QCOMPARE(a.constData()[a.size()], '\0');
}

void SecureArrayUnitTest::inPlaceResize()
{
    // A shrink must not need new pages, even for a dedicated mapping.
    for (const int size : { 1024, 128 * 1024 }) {
        auto *p = static_cast<unsigned char *>(qca_secure_alloc(size));
        std::memset(p, 0xa5, size);
        auto *resized = static_cast<unsigned char *>(qca_secure_realloc(p, 17));
        const bool same = resized == p;
        const bool prefix = resized[0] == 0xa5 && resized[16] == 0xa5;
        resized = static_cast<unsigned char *>(qca_secure_realloc(resized, size));
        const bool cleared = std::all_of(resized + 17, resized + size, [](unsigned char b) { return b == 0; });
        qca_secure_free(resized);
        QVERIFY(same);
        QVERIFY(prefix);
        QVERIFY(cleared);
    }

    // Verify expansion both with free adjacent slots and with a live
    // neighbour that must not be overwritten.
    auto *first = static_cast<unsigned char *>(qca_secure_alloc(128));
    auto *second = static_cast<unsigned char *>(qca_secure_alloc(128));
    std::memset(first, 0x5a, 128);
    std::memset(second, 0xa5, 128);
    auto *grown = static_cast<unsigned char *>(qca_secure_realloc(first, 256));
    const bool preserved = std::all_of(grown, grown + 128, [](unsigned char b) { return b == 0x5a; })
        && std::all_of(grown + 128, grown + 256, [](unsigned char b) { return b == 0; })
        && std::all_of(second, second + 128, [](unsigned char b) { return b == 0xa5; });
    qca_secure_free(second);
    qca_secure_free(grown);
    QVERIFY(preserved);

    QCA::SecureArray a(1024, 'x');
    const char *original = a.constData();
    QVERIFY(a.resize(17));
    QCOMPARE(a.constData(), original);
    QCOMPARE(a.toByteArray(), QByteArray(17, 'x'));
    QCOMPARE(a.constData()[17], '\0');
    QVERIFY(a.resize(1024));
    QCOMPARE(a.constData(), original);
    QCOMPARE(a.toByteArray(), QByteArray(17, 'x') + QByteArray(1007, '\0'));
}

void SecureArrayUnitTest::fragmentedAllocations()
{
    struct Block {
        unsigned char *data = nullptr;
        int size = 0;
        unsigned char value = 0;
        ~Block() { qca_secure_free(data); }
    };
    Block blocks[32];
    std::mt19937 random(0x514341);
    for (int step = 0; step < 1500; ++step) {
        auto &block = blocks[random() % 32];
        const int size = static_cast<int>(random() % 4097);
        if (block.data && random() % 4 == 0) {
            qca_secure_free(block.data);
            block.data = nullptr;
            block.size = 0;
        } else {
            const int preserved = std::min(block.size, size);
            block.data = static_cast<unsigned char *>(qca_secure_realloc(block.data, size));
            QVERIFY(block.data);
            QCOMPARE(reinterpret_cast<quintptr>(block.data) % alignof(std::max_align_t), quintptr(0));
            QVERIFY(std::all_of(block.data, block.data + preserved,
                                [&block](unsigned char b) { return b == block.value; }));
            QVERIFY(std::all_of(block.data + preserved, block.data + size,
                                [](unsigned char b) { return b == 0; }));
            block.size = size;
            block.value = static_cast<unsigned char>(1 + random() % 255);
            std::memset(block.data, block.value, block.size);
        }

        // A resize or free must never damage another live allocation.
        for (const auto &other : blocks) {
            if (other.data)
                QVERIFY(std::all_of(other.data, other.data + other.size,
                                    [&other](unsigned char b) { return b == other.value; }));
        }
    }
}

void SecureArrayUnitTest::concurrentAllocation()
{
    std::atomic<bool> ok { true };
    std::vector<std::thread> workers;
    for (int worker = 0; worker < 4; ++worker) {
        workers.emplace_back([worker, &ok] {
            for (int round = 0; round < 300; ++round) {
                const int size = 1 + (round * 37 + worker) % 4096;
                QCA::SecureArray a(size, char('a' + worker));
                QCA::SecureArray copy(a);
                copy.resize(size + 7);
                if (a.size() != size || copy.constData()[size - 1] != char('a' + worker)
                    || copy.constData()[size] != 0 || copy.constData()[size + 7] != 0)
                    ok = false;
                QCA::BigInteger n(1234);
                n *= QCA::BigInteger(5678);
                if (n != QCA::BigInteger(7006652))
                    ok = false;
            }
        });
    }
    for (auto &worker : workers)
        worker.join();
    QVERIFY(ok.load());
}

void SecureArrayUnitTest::initializerLifetime()
{
    QCA::SecureArray a(33, 'x');
    QCA::BigInteger n("123456789012345678901234567890");
    void *p = qca_secure_alloc(20);
    std::memset(p, 0x5a, 20);
    delete m_init;
    m_init = nullptr;

    QCOMPARE(a.toByteArray(), QByteArray(33, 'x'));
    QCOMPARE(n.toString(), QStringLiteral("123456789012345678901234567890"));
    QCOMPARE(static_cast<unsigned char *>(p)[19], static_cast<unsigned char>(0x5a));

    m_init = new QCA::Initializer;
    a.resize(40);
    QCOMPARE(a.toByteArray(), QByteArray(33, 'x') + QByteArray(7, '\0'));
    n += QCA::BigInteger(1);
    QCOMPARE(n.toString(), QStringLiteral("123456789012345678901234567891"));
    qca_secure_free(p);
}

void SecureArrayUnitTest::lockFailure()
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    struct rlimit original {};
    if (getrlimit(RLIMIT_MEMLOCK, &original) != 0)
        QSKIP("Cannot read memory locking limit");

    // Lower only the soft limit and restore it before any assertion/skip.
    // Existing locked pages remain locked; a fresh mapping must fail mlock
    // unless the process has CAP_IPC_LOCK.
    const bool initiallyLocked = QCA::haveSecureMemory();
    struct rlimit limited = original;
    limited.rlim_cur = 0;
    if (setrlimit(RLIMIT_MEMLOCK, &limited) != 0)
        QSKIP("Cannot lower memory locking limit");

    const long pageSize = sysconf(_SC_PAGESIZE);
    const auto page = static_cast<std::size_t>(pageSize > 0 ? pageSize : 4096);
    void *probe = mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bool denied = false;
    if (probe != MAP_FAILED) {
        denied = mlock(probe, page) != 0;
        munmap(probe, page);
    }
    bool during = true;
    bool after = false;
    bool fresh = true;
    bool zeroed = false;
    bool shrinkStayedLocked = true;
    if (denied) {
        // Nearly fill the 64 KiB reserve with two allocations. Shrinking
        // either must not request a new page under the zero soft limit.
        {
            QCA::SecureArray first(32736, 'a');
            QCA::SecureArray second(32736, 'b');
            const bool before = QCA::haveSecureMemory();
            const char *address = first.constData();
            const bool resized = first.resize(16368);
            shrinkStayedLocked = resized && first.constData() == address
                && QCA::haveSecureMemory() == before
                && first.constData()[16368] == '\0'
                && second.constData()[32735] == 'b';
        }
        // Exceed the preallocated slab, forcing an additional mapping.
        {
            QCA::SecureArray large(256 * 1024);
            during = QCA::haveSecureMemory();
            zeroed = large[0] == 0 && large[large.size() - 1] == 0;
            large.fill('x');
        }
        after = QCA::haveSecureMemory();
        delete m_init;
        m_init = new QCA::Initializer;
        fresh = QCA::haveSecureMemory();
        delete m_init;
        m_init = nullptr;
    }
    const bool restored = setrlimit(RLIMIT_MEMLOCK, &original) == 0;
    if (!m_init)
        m_init = new QCA::Initializer;
    QVERIFY(restored);
    if (!denied)
        QSKIP("The runner can lock memory despite the zero soft limit");
    QVERIFY(!during);
    QCOMPARE(after, initiallyLocked);
    QVERIFY(!fresh);
    QVERIFY(zeroed);
    QVERIFY(shrinkStayedLocked);
#else
    QSKIP("RLIMIT_MEMLOCK test requires native Linux");
#endif
}

void SecureArrayUnitTest::partialLockBudget()
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    struct rlimit original {};
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > 16384 || getrlimit(RLIMIT_MEMLOCK, &original) != 0)
        QSKIP("Cannot set up a partial memory locking budget");
    const auto budget = static_cast<rlim_t>(page) * 2;
    if (original.rlim_max < budget)
        QSKIP("Hard memory locking limit is too small");

    delete m_init;
    m_init = nullptr;
    struct rlimit limited = original;
    limited.rlim_cur = budget;
    if (setrlimit(RLIMIT_MEMLOCK, &limited) != 0) {
        m_init = new QCA::Initializer;
        QSKIP("Cannot set partial memory locking budget");
    }

    // Confirm that the OS allows the small mapping, but refuses the full
    // reserve. Skip rather than assuming the runner's privileges or other
    // existing locked mappings.
    const auto probeLock = [](std::size_t size) {
        void *ptr = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ptr == MAP_FAILED)
            return false;
        const bool locked = mlock(ptr, size) == 0;
        munmap(ptr, size);
        return locked;
    };
    const bool partial = probeLock(static_cast<std::size_t>(budget)) && !probeLock(64 * 1024);
    bool available = false;
    bool during = false;
    if (partial) {
        m_init = new QCA::Initializer;
        available = QCA::haveSecureMemory();
        {
            QCA::SecureArray small(128, 'x');
            during = QCA::haveSecureMemory();
        }
        delete m_init;
        m_init = nullptr;
    }
    const bool restored = setrlimit(RLIMIT_MEMLOCK, &original) == 0;
    m_init = new QCA::Initializer;
    QVERIFY(restored);
    if (!partial)
        QSKIP("Runner does not enforce the expected partial locking budget");
    QVERIFY(available);
    QVERIFY(during);
#else
    QSKIP("RLIMIT_MEMLOCK test requires native Linux");
#endif
}

QTEST_MAIN(SecureArrayUnitTest)

#include "securearrayunittest.moc"
