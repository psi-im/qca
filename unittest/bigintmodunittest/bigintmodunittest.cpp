#include <QTest>
#include <QtCrypto>

class BigIntegerModUnitTest : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();
    void modularPower();
    void modularInverse();
    void edgeCases();
    void benchmarkPower();
    void benchmarkInverse();

private:
    QCA::Initializer *initializer_ = nullptr;
};

void BigIntegerModUnitTest::initTestCase()
{
    initializer_ = new QCA::Initializer;
}

void BigIntegerModUnitTest::cleanupTestCase()
{
    delete initializer_;
}

void BigIntegerModUnitTest::modularPower()
{
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(4), QCA::BigInteger(13), QCA::BigInteger(497)),
             QCA::BigInteger(445));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(2), QCA::BigInteger(256), QCA::BigInteger(1000000007)),
             QCA::BigInteger(792845266));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger("12345678901234567890"),
                                         QCA::BigInteger(12345),
                                         QCA::BigInteger("98765432109876543210987654321")),
             QCA::BigInteger("46424977923491832562457887692"));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(123), QCA::BigInteger(0), QCA::BigInteger(17)),
             QCA::BigInteger(1));
    QCOMPARE(QCA::BigIntegerMath::modPow(QCA::BigInteger(123), QCA::BigInteger(-1), QCA::BigInteger(17)),
             QCA::BigInteger(0));
}

void BigIntegerModUnitTest::modularInverse()
{
    QCA::BigInteger inverse;

    QVERIFY(QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(11), &inverse));
    QCOMPARE(inverse, QCA::BigInteger(4));

    QVERIFY(QCA::BigIntegerMath::modInverse(QCA::BigInteger(-3), QCA::BigInteger(11), &inverse));
    QCOMPARE(inverse, QCA::BigInteger(7));

    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(6), QCA::BigInteger(9), &inverse));
    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(1), &inverse));
    QVERIFY(!QCA::BigIntegerMath::modInverse(QCA::BigInteger(3), QCA::BigInteger(11), nullptr));
}

void BigIntegerModUnitTest::edgeCases()
{
    using QCA::BigInteger;
    using namespace QCA::BigIntegerMath;
    QCOMPARE(modPow(BigInteger(-4), BigInteger(3), BigInteger(17)), BigInteger(4));
    QCOMPARE(modPow(BigInteger(7), BigInteger(5), BigInteger(10)), BigInteger(7));
    QCOMPARE(modPow(BigInteger(0), BigInteger(0), BigInteger(17)), BigInteger(1));
    QCOMPARE(modPow(BigInteger(123), BigInteger(0), BigInteger(1)), BigInteger(0));
    QCOMPARE(modPow(BigInteger(4), BigInteger(2), BigInteger(0)), BigInteger(0));
    BigInteger value(3);
    QVERIFY(modInverse(value, BigInteger(10), &value));
    QCOMPARE(value, BigInteger(7));
    QVERIFY(!modInverse(BigInteger(5), BigInteger(10), &value));
    QCOMPARE(value, BigInteger(7));
}

void BigIntegerModUnitTest::benchmarkPower()
{
    if (!qEnvironmentVariableIsSet("QCA_BIGINT_BENCHMARK"))
        QSKIP("Opt-in comparative benchmark");
    const QCA::BigInteger base(7);
    const QCA::BigInteger exponent("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff43");
    const QCA::BigInteger modulus("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61");
    const QCA::BigInteger expected("0x3f00432c7ef4bf0cdb4b0540e7d20d2a9c2355ffac3f873f1326a33bd6a13461eca4de209e7b159ae258d2e1077c69e94a12f302ead3b54db0ad386e481818bdfe3f21fe95cd6ab4e41aeeb88d58046177698fcb5db14701abf1289f9400fed9fbbdfd63a7b0e4969dbfe76da9e69373d54fe91b405b00f02350e7b33f0780115b6df7d1047659c6191dffa8609dec6bfb39769c61c8bb37f35df524d576806d3f541eb859bed88d8b9fafde5cdcf8d85366511ffc5178ca5bed2a1bbb3a9d42c8b97b8127d71290330b14e489a741835267ef17ca2c6fd8fb750b7aa69855952c8f1a0381b0497a7802275c854941eab1462ec8dae323de257afc96d755ca87");
    QCA::BigInteger result;
    QBENCHMARK {
        result = QCA::BigIntegerMath::modPow(base, exponent, modulus);
    }
    QCOMPARE(result, expected);
}

void BigIntegerModUnitTest::benchmarkInverse()
{
    if (!qEnvironmentVariableIsSet("QCA_BIGINT_BENCHMARK"))
        QSKIP("Opt-in comparative benchmark");
    const QCA::BigInteger value(7);
    const QCA::BigInteger modulus("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff61");
    const QCA::BigInteger expected("0x2492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492492490e");
    QCA::BigInteger result;
    bool ok = false;
    QBENCHMARK {
        ok = QCA::BigIntegerMath::modInverse(value, modulus, &result);
    }
    QVERIFY(ok);
    QCOMPARE(result, expected);
}

QTEST_GUILESS_MAIN(BigIntegerModUnitTest)
#include "bigintmodunittest.moc"
