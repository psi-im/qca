/**
 * Copyright (C) 2006  Brad Hards <bradh@frogmouth.net>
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
#include "filewatchunittest.h"

#include <QSignalSpy>
#include <QFile>
#include <QTemporaryDir>

#ifdef QT_STATICPLUGIN
#include "import_plugins.h"
#endif

void FileWatchUnitTest::initTestCase()
{
    m_init = new QCA::Initializer;
}

void FileWatchUnitTest::cleanupTestCase()
{
    delete m_init;
}

void FileWatchUnitTest::filewatchTest()
{
    qWarning("Unittest will take about 10 seconds. Please wait.");

    QCA::FileWatch watcher;
    QCOMPARE(watcher.fileName(), QString());

    QSignalSpy spy(&watcher, &QCA::FileWatch::changed);
    QVERIFY(spy.isValid());
    QCOMPARE(spy.count(), 0);

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile file(directory.filePath(QStringLiteral("watched")));
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.close();

    watcher.setFileName(file.fileName());
    QCOMPARE(watcher.fileName(), file.fileName());
    QVERIFY(!spy.wait(2000));
    QCOMPARE(spy.count(), 0);

    // Append distinct data so polling backends can observe every change,
    // even when consecutive writes share the same timestamp.
    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Append));
    QCOMPARE(file.write("foo"), qint64(3));
    QVERIFY(file.flush());
    QVERIFY(spy.wait(5000));
    QCOMPARE(spy.count(), 1);
    file.close();
    QVERIFY(!spy.wait(2000));
    QCOMPARE(spy.count(), 1);

    QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Append));
    QCOMPARE(file.write("foo"), qint64(3));
    QVERIFY(file.flush());
    QVERIFY(spy.wait(5000));
    QCOMPARE(spy.count(), 2);

    QCOMPARE(file.write("bar"), qint64(3));
    QVERIFY(file.flush());
    QVERIFY(spy.wait(5000));
    QCOMPARE(spy.count(), 3);
    file.close();
    QVERIFY(!spy.wait(2000));
    QCOMPARE(spy.count(), 3);

    QVERIFY(file.remove());
    QVERIFY(spy.wait(5000));
    QCOMPARE(spy.count(), 4);
}

QTEST_MAIN(FileWatchUnitTest)
