/*
 * Copyright (C) 2007 Brad Hards <bradh@frogmouth.net>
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301  USA
 *
 */

#include "qca_support.h"

#include <QPointer>

namespace QCA {

AbstractLogDevice::AbstractLogDevice(const QString &name, QObject *parent)
    : QObject(parent)
    , m_name(name)
{
}

AbstractLogDevice::~AbstractLogDevice()
{
}

QString AbstractLogDevice::name() const
{
    return m_name;
}

void AbstractLogDevice::logTextMessage(const QString &message, Logger::Severity severity)
{
    Q_UNUSED(message);
    Q_UNUSED(severity);
}

void AbstractLogDevice::logBinaryMessage(const QByteArray &blob, Logger::Severity severity)
{
    Q_UNUSED(blob);
    Q_UNUSED(severity);
}

Logger::Logger()
{
    m_logLevel = Logger::Notice;
}

Logger::~Logger()
{
    for (auto *device : m_loggers)
        disconnect(device, &QObject::destroyed, this, nullptr);
}

QStringList Logger::currentLogDevices() const
{
    return m_loggerNames;
}

void Logger::registerLogDevice(AbstractLogDevice *logger)
{
    if (!logger || m_loggers.contains(logger))
        return;
    m_loggers.append(logger);
    m_loggerNames.append(logger->name());

    // Logger has no thread affinity, so the cleanup must be synchronous.
    connect(logger, &QObject::destroyed, this, [this, logger] {
        const auto index = m_loggers.indexOf(logger);
        if (index >= 0) {
            m_loggers.removeAt(index);
            m_loggerNames.removeAt(index);
        }
    }, Qt::DirectConnection);
}

void Logger::unregisterLogDevice(const QString &loggerName)
{
    for (auto i = m_loggers.size(); i > 0; --i) {
        const auto index = i - 1;
        if (m_loggerNames.at(index) == loggerName) {
            disconnect(m_loggers.at(index), &QObject::destroyed, this, nullptr);
            m_loggers.removeAt(index);
            m_loggerNames.removeAt(index);
        }
    }
}

void Logger::setLevel(Severity level)
{
    m_logLevel = level;
}

namespace {
template<typename Deliver>
void deliverToDevices(const QList<AbstractLogDevice *> &registered, Deliver deliver)
{
    // A callback may unregister or destroy another device. Snapshot weak
    // references before invoking user code and skip removed devices.
    QList<QPointer<AbstractLogDevice>> snapshot;
    snapshot.reserve(registered.size());
    for (auto *device : registered)
        snapshot.append(QPointer<AbstractLogDevice>(device));
    for (const auto &device : snapshot) {
        if (device && registered.contains(device.data()))
            deliver(device.data());
    }
}
} // namespace

void Logger::logTextMessage(const QString &message, Severity severity)
{
    if (severity <= level())
        deliverToDevices(m_loggers, [&](AbstractLogDevice *device) { device->logTextMessage(message, severity); });
}

void Logger::logBinaryMessage(const QByteArray &blob, Severity severity)
{
    if (severity <= level())
        deliverToDevices(m_loggers, [&](AbstractLogDevice *device) { device->logBinaryMessage(blob, severity); });
}

}
