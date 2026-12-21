/// @file plugin_host.h
/// @brief bplc-plugin-host:插件宿主进程(加载插件,经 IPC 服务主程序)
/// @details 支持多种 runtime(native/js/lua),通过 IPluginBackend 抽象。
#ifndef BPLC_PLUGIN_HOST_H
#define BPLC_PLUGIN_HOST_H

#include <QObject>
#include <QLocalSocket>
#include <QByteArray>

#include "plugin_manifest.h"
#include "plugin_ipc.h"

class IPluginBackend;

/// @brief 插件宿主:加载一个插件,处理主程序的 IPC 请求
class PluginHost : public QObject {
    Q_OBJECT
public:
    explicit PluginHost(const QString& socket_name, const QString& plugin_dir,
                        QObject* parent = nullptr);
    ~PluginHost() override;

    /// @brief 启动:加载插件 + 连接主程序。false=启动失败(调用方退出非0)
    bool start(QString* err);
    /// @brief 运行事件循环直到退出
    int exec();
    /// @brief manager 在 HelloAck 里给的注册唯一 id(空 = 未注册外置解析器);
    ///        A-1 MsduInfo feed 接入时用它标识本次注册
    QString registration_id() const { return m_registration_id; }

private slots:
    void on_connected();
    void on_ready_read();
    void on_disconnected();
    void on_socket_error(QLocalSocket::LocalSocketError e);

private:
    void send_message(plugin_ipc::MsgType t, const QByteArray& payload);
    /// @brief 分发一帧。payload 为 plugin_wire.proto 对应 message 字节。
    void handle_message(plugin_ipc::MsgType t, const QByteArray& payload);
    void handle_parse_request(const QByteArray& payload);
    void handle_render_request(const QByteArray& payload);
    void handle_graphics_event(const QByteArray& payload);
    /// @brief A-1 feed:解 protobuf MsduInfoFeed,调后端 on_msdu_info
    void handle_msdu_feed(const QByteArray& payload);

    QString            m_socket_name;
    PluginManifest     m_manifest;
    IPluginBackend*    m_backend = nullptr;  ///< 拥有
    QLocalSocket       m_socket;
    QByteArray         m_rx_buf;
    qint64             m_rx_discard_remaining = 0;  ///< 超帧上限帧待丢弃字节
    bool               m_hello_done = false;
    quint64            m_unknown_message = 0;  ///< 未知 MsgType 忽略计数(诊断)
    QString            m_registration_id;  ///< HelloAck 回的注册唯一 id(空 = 未注册)
};

#endif // BPLC_PLUGIN_HOST_H
