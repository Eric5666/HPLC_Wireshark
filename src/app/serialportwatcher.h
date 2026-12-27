/// @file serialportwatcher.h
/// @brief 串口拔插轮询监视(Win/Linux 通用:QSerialPortInfo 枚举差集)
/// @details 每 1.75 s 枚举一次可用串口,判定走 serialwatch.h 纯逻辑:
///          启动快照不通知,变化连续两次枚举一致才确认上报(防抖)。
///          原始快照变化另发 snapshot_changed,供通讯设置对话框开着时
///          自动刷新口列表(不经防抖,刷新要及时;通知才防抖)。
#ifndef BPLC_SERIALPORTWATCHER_H
#define BPLC_SERIALPORTWATCHER_H

#include <QObject>
#include "serialwatch.h"

class QTimer;

class SerialPortWatcher : public QObject {
    Q_OBJECT
public:
    explicit SerialPortWatcher(QObject* parent = nullptr);

    /// @brief 开始轮询(立即枚举一次作基线,其后每 interval_ms 一次)
    void start(int interval_ms = 1750);
    /// @brief 停止轮询
    void stop();
    /// @brief 最近一次枚举的原始快照
    SerialSnapshot snapshot() const { return m_snapshot; }
    /// @brief 立即枚举一次当前可用串口(静态,供对话框初始填充等)
    static SerialSnapshot enumerate();

signals:
    /// @brief 原始快照变化(口名或描述变;对话框列表刷新用,不防抖)
    void snapshot_changed(const SerialSnapshot& snapshot);
    /// @brief 防抖确认的拔插变化(added/removed 至少一非空;系统通知用)
    void ports_changed(const SerialSnapshot& added, const SerialSnapshot& removed);

private slots:
    void poll();
    void apply_snapshot(const SerialSnapshot& snap);

private:
    QTimer* m_timer = nullptr;
    bool m_poll_in_flight = false;  ///< 上一轮后台枚举未回,本轮跳过保时序
    bool m_running = false;
    SerialSnapshot m_snapshot;
    bool m_has_snapshot = false;
    serial_watch::SerialDebouncer m_debouncer;
};

#endif  // BPLC_SERIALPORTWATCHER_H
