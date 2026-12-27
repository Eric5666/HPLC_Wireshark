/// @file serialportwatcher.cpp
/// @brief 串口拔插轮询监视实现
#include "serialportwatcher.h"

#include <QSerialPortInfo>
#include <QTimer>
#include <QtConcurrent>

SerialPortWatcher::SerialPortWatcher(QObject* parent) : QObject(parent) {
    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &SerialPortWatcher::poll);
}

SerialSnapshot SerialPortWatcher::enumerate() {
    SerialSnapshot out;
    const QList<QSerialPortInfo> ports = QSerialPortInfo::availablePorts();
    out.reserve(ports.size());
    for (const QSerialPortInfo& info : ports) {
        QString description = info.description().trimmed();
        if (description.isEmpty())
            description = info.manufacturer().trimmed();
        out.append({info.portName(), description});
    }
    return serial_watch::normalized(out);
}

void SerialPortWatcher::start(int interval_ms) {
    m_running = true;
    poll();  // 启动快照:防抖器首喂作基线,不通知
    m_timer->start(interval_ms);
}

void SerialPortWatcher::stop() {
    m_running = false;
    m_timer->stop();
}

void SerialPortWatcher::poll() {
    // 枚举移后台线程:Windows 上 availablePorts 同步调用可能卡 GUI;
    // 上一轮未回跳过本轮,结果按发起顺序到达,不乱序喂防抖器
    if (m_poll_in_flight) return;
    m_poll_in_flight = true;
    (void)QtConcurrent::run([this] {
        const SerialSnapshot snap = enumerate();
        QMetaObject::invokeMethod(this, [this, snap] {
            m_poll_in_flight = false;
            if (m_running) apply_snapshot(snap);
        }, Qt::QueuedConnection);
    });
}

void SerialPortWatcher::apply_snapshot(const SerialSnapshot& snap) {
    const bool raw_changed = !m_has_snapshot || snap != m_snapshot;
    m_snapshot = snap;
    m_has_snapshot = true;
    if (raw_changed)
        emit snapshot_changed(m_snapshot);
    const serial_watch::SerialDebouncer::Result result = m_debouncer.feed(snap);
    if (result.confirmed && (!result.added.isEmpty() || !result.removed.isEmpty()))
        emit ports_changed(result.added, result.removed);
}
