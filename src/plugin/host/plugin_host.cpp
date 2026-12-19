/// @file plugin_host.cpp
/// @brief bplc-plugin-host 实现(多 backend)
#include "plugin_host.h"

#include <QCoreApplication>
#include <QDataStream>
#include <QTimer>
#include <QThread>

#include <exception>

#include "plugin_backend.h"
#include "plugin_feed.h"
#include "plugin_serialization.h"

namespace {

/// @brief A-10:后端通知类入口的异常隔离
/// @details native 插件的回调抛 C++ 异常时若不接住,会穿过 host 事件
///          循环 std::terminate 杀掉整个 host 进程(插件被停用、帧丢失)。
///          通知类入口无回复可带错误,接住后告警即可,host 继续存活。
///          请求类入口(parse/render/图形事件)有回复帧,在各自 handler
///          内接住并以失败回复,不走本 helper。
template <typename F>
void guard_backend(const char* what, F&& fn) {
    try {
        fn();
    } catch (const std::exception& e) {
        qWarning() << "PluginHost:" << what << "threw:" << e.what();
    } catch (...) {
        qWarning() << "PluginHost:" << what << "threw unknown exception";
    }
}

}  // namespace

PluginHost::PluginHost(const QString& socket_name, const QString& plugin_dir,
                       QObject* parent)
    : QObject(parent), m_socket_name(socket_name) {
    m_manifest = read_plugin_manifest(plugin_dir);
}

PluginHost::~PluginHost() {
    delete m_backend;
    m_backend = nullptr;
}

bool PluginHost::start(QString* err) {
    if (!m_manifest.valid) {
        *err = QStringLiteral("bad manifest: %1").arg(m_manifest.error);
        return false;
    }
    if (m_manifest.api_version != plugin_ipc::kApiVersion) {
        *err = QStringLiteral("api_version mismatch: plugin=%1 host=%2")
                   .arg(m_manifest.api_version).arg(plugin_ipc::kApiVersion);
        return false;
    }

    m_backend = create_backend(m_manifest.runtime);
    if (!m_backend) {
        *err = QStringLiteral("unsupported runtime '%1'")
                   .arg(m_manifest.runtime);
        return false;
    }
    if (!m_backend->initialize(m_manifest, err)) {
        delete m_backend;
        m_backend = nullptr;
        return false;
    }
    // 插件主动请求重绘 → 发 RequestRedraw 给主进程
    PluginHost* self = this;
    m_backend->set_redraw_callback([self]() {
        self->send_message(plugin_ipc::MsgType::RequestRedraw, QByteArray());
    });
    // 插件间通讯:插件发出 → PluginMessage 给主进程总线中转
    // (from 填自己的清单名;manager 侧还会按运行时清单名覆写)
    m_backend->set_bus_send_callback(
        [self](const QString& to, const QString& topic,
               const QByteArray& payload) {
            // 装帧核算先行:payload 上限与帧上限同为 1 MiB,近上限
            // payload 加头部必然超帧;本地拒绝告警,不进 encode 失败
            // 路径(更不断开连接)。
            if (!plugin_ipc::plugin_message_fits_frame(
                    self->m_manifest.name, to, topic, payload.size())) {
                qWarning() << "PluginHost: bus message to" << to << "topic"
                           << topic << "payload" << payload.size()
                           << "bytes does not fit IPC frame, dropped";
                return;
            }
            QByteArray p;
            QDataStream ds(&p, QIODevice::WriteOnly);
            ds.setVersion(plugin_ipc::kStreamVersion);
            ds << self->m_manifest.name << to << topic << payload;
            self->send_message(plugin_ipc::MsgType::PluginMessage, p);
        });
    // 后端协议 id 须与清单一致
    if (m_backend->protocol_id() != m_manifest.protocol_id) {
        *err = QStringLiteral("protocolId mismatch: manifest=%1 backend=%2")
                   .arg(m_manifest.protocol_id, m_backend->protocol_id());
        delete m_backend;
        m_backend = nullptr;
        return false;
    }

    connect(&m_socket, &QLocalSocket::connected, this, &PluginHost::on_connected);
    connect(&m_socket, &QLocalSocket::readyRead, this, &PluginHost::on_ready_read);
    connect(&m_socket, &QLocalSocket::disconnected,
            qApp, &QCoreApplication::quit);
    connect(&m_socket, &QLocalSocket::errorOccurred,
            this, &PluginHost::on_socket_error);
    m_socket.connectToServer(m_socket_name);
    if (!m_socket.waitForConnected(10000)) {
        *err = QStringLiteral("connect to main app failed: %1")
                   .arg(m_socket.errorString());
        return false;
    }
    return true;
}

int PluginHost::exec() {
    return QCoreApplication::exec();
}

void PluginHost::on_connected() {
    // 握手:第 5 字段为能力位(见 plugin_ipc::kCapability*),由清单声明;
    // 老版主程序只读前 4 个字段,多余字段忽略,兼容。
    quint32 caps = 0;
    if (m_manifest.has_parser) caps |= plugin_ipc::kCapabilityHasParser;
    if (m_manifest.subscribe_msdu_info) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
    if (m_manifest.provides_windows) caps |= plugin_ipc::kCapabilityProvidesWindows;
    QByteArray p;
    QDataStream ds(&p, QIODevice::WriteOnly);
    ds.setVersion(plugin_ipc::kStreamVersion);
    ds << plugin_ipc::kApiVersion << m_manifest.name << m_manifest.protocol_id
       << plugin_ipc::kWireFormatVersion << caps;
    send_message(plugin_ipc::MsgType::Hello, p);
}

void PluginHost::on_ready_read() {
    m_rx_buf.append(m_socket.readAll());
    for (;;) {
        // 超帧上限帧流式丢弃、不断开(同 manager 侧口径)。
        if (m_rx_discard_remaining > 0) {
            const qint64 take = qMin<qint64>(m_rx_discard_remaining, m_rx_buf.size());
            m_rx_buf.remove(0, int(take));
            m_rx_discard_remaining -= take;
            if (m_rx_discard_remaining > 0) return;
            continue;
        }
        if (m_rx_buf.size() >= 4) {
            const auto* hp = reinterpret_cast<const uchar*>(m_rx_buf.constData());
            const qint64 flen = (qint64(hp[0]) << 24) | (qint64(hp[1]) << 16) |
                                (qint64(hp[2]) << 8) | qint64(hp[3]);
            if (flen > plugin_ipc::kMaxIpcFrame && flen <= 64 * 1024 * 1024) {
                m_rx_buf.remove(0, 4);
                m_rx_discard_remaining = flen;
                qWarning() << "PluginHost: dropping oversize frame" << flen;
                continue;
            }
        }
        QByteArray frame;
        const auto took = plugin_ipc::try_take_frame(m_rx_buf, frame);
        if (took == plugin_ipc::FrameTake::NeedMore) break;  // 等更多数据
        if (took == plugin_ipc::FrameTake::Bad) {
            // 帧长非法:流已失步,断开并退出(主程序会把插件标为断开)
            m_rx_buf.clear();
            m_socket.abort();
            QCoreApplication::exit(3);
            return;
        }

        quint8 t = 0;
        QByteArray payload;
        QString decode_error;
        if (!plugin_ipc::decode_frame(frame, &t, &payload, &decode_error)) {
            m_rx_buf.clear();
            m_socket.abort();
            QCoreApplication::exit(3);
            return;
        }
        QDataStream ds(payload);
        ds.setVersion(plugin_ipc::kStreamVersion);
        handle_message(static_cast<plugin_ipc::MsgType>(t), ds, payload);
    }
}

void PluginHost::on_disconnected() {
    QCoreApplication::quit();  // 主程序断开 → 退出
}

void PluginHost::on_socket_error(QLocalSocket::LocalSocketError e) {
    if (e != QLocalSocket::PeerClosedError)
        QCoreApplication::exit(2);
}

void PluginHost::send_message(plugin_ipc::MsgType t, const QByteArray& payload) {
    // 后端回调(总线发送/请求重绘)可能在插件自己的线程触发:socket
    // 只在 host 线程写,跨线程一律排队过来。
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this, t, payload]() {
            send_message(t, payload);
        }, Qt::QueuedConnection);
        return;
    }
    const QByteArray frame = plugin_ipc::encode_frame(static_cast<quint8>(t), payload);
    if (frame.isEmpty()) {
        // encode 失败几乎只因载荷超帧上限。通知类(总线/重绘)丢帧
        // 即可,连接保留——旧行为一律 abort,一条近上限总线消息就
        // 让插件断开被停用。请求-响应类(ParseResponse 等)丢帧会让
        // 主进程等到超时,仍 abort 快速失败。
        qWarning() << "PluginHost: failed to encode protobuf frame, type"
                   << int(t) << "payload" << payload.size() << "bytes";
        if (t == plugin_ipc::MsgType::PluginMessage ||
            t == plugin_ipc::MsgType::RequestRedraw)
            return;
        m_socket.abort();
        return;
    }
    m_socket.write(frame);
    m_socket.flush();
}

void PluginHost::handle_message(plugin_ipc::MsgType t, QDataStream& ds,
                                const QByteArray& payload) {
    switch (t) {
    case plugin_ipc::MsgType::MsduInfoFeed:
        handle_msdu_feed(payload);
        break;
    case plugin_ipc::MsgType::ParserActivated: {
        // A-2:窗口显示在选择协议并应用时确定,不等首帧。只发给已完成
        // 握手的插件;与 HelloAck 同 socket 按序到达,正常情况下
        // m_hello_done 恒真。载荷损坏时丢弃 + 告警(不误关窗口)。
        bool active = false;
        ds >> active;
        if (ds.status() != QDataStream::Ok) {
            qWarning() << "PluginHost: dropping malformed ParserActivated";
            break;
        }
        if (m_hello_done && m_backend)
            guard_backend("on_parser_activated",
                          [&] { m_backend->on_parser_activated(active); });
        break;
    }
    case plugin_ipc::MsgType::ResetDissector:
        // A-9:新采集/回放等重建分发器时广播;只发给已完成握手的插件,
        // 与 HelloAck 同 socket 按序到达,正常情况下 m_hello_done 恒真。
        if (m_hello_done && m_backend)
            guard_backend("on_dissect_reset",
                          [&] { m_backend->on_dissect_reset(); });
        break;
    case plugin_ipc::MsgType::PluginMessage: {
        // 总线投递:主进程中转来的其他插件消息。载荷损坏丢弃 + 告警;
        // 后端回调异常经 guard_backend 隔离(A-10),不杀 host。
        QString from, to, topic; QByteArray mp;
        ds >> from >> to >> topic >> mp;
        if (ds.status() != QDataStream::Ok) {
            qWarning() << "PluginHost: dropping malformed PluginMessage";
            break;
        }
        if (m_hello_done && m_backend)
            guard_backend("on_plugin_message", [&] {
                m_backend->on_plugin_message(from, topic, mp);
            });
        break;
    }
    case plugin_ipc::MsgType::HelloAck: {
        bool ok = false; QString reason;
        ds >> ok >> reason;
        // 第 3 字段:注册唯一 id(manager 握手时赋予;空 = 未注册外置解析器)。
        // 老版主程序只发 2 个字段,无 id,按空对待。
        if (!ds.atEnd()) ds >> m_registration_id;
        m_hello_done = ok;
        if (!ok) QCoreApplication::exit(3);
        break;
    }
    case plugin_ipc::MsgType::ParseRequest:
        handle_parse_request(ds);
        break;
    case plugin_ipc::MsgType::RenderRequest:
        handle_render_request(ds);
        break;
    case plugin_ipc::MsgType::GraphicsEventMsg:
        handle_graphics_event(ds);
        break;
    case plugin_ipc::MsgType::Ping: {
        quint64 seq = 0; ds >> seq;
        QByteArray p; QDataStream o(&p, QIODevice::WriteOnly);
        o.setVersion(plugin_ipc::kStreamVersion); o << seq;
        send_message(plugin_ipc::MsgType::Pong, p);
        break;
    }
    case plugin_ipc::MsgType::Shutdown:
        QCoreApplication::quit();
        break;
    default:
        break;
    }
}

void PluginHost::handle_msdu_feed(const QByteArray& payload) {
    // feed 只发给已完成握手的插件;HelloAck 与 feed 走同一 socket、按序
    // 到达,正常情况下 m_hello_done 恒真。万一竞态先到(worker 线程的 feed
    // 排队抢在 HelloAck 之前),丢弃该帧即可(best-effort,不补发)。
    if (!m_hello_done || !m_backend) return;
    MsduInfo msdu;
    plugin_ipc::MsduFeedMeta meta;
    if (!plugin_feed::decode_msdu_feed(payload, &msdu, &meta)) {
        // 解码失败:丢弃 + 告警,不回复、不停用插件(feed 由 manager 生成,
        // 损坏是 manager 侧 bug,不是插件 bug)。
        qWarning() << "PluginHost: dropping malformed MsduInfoFeed";
        return;
    }
    guard_backend("on_msdu_info",
                  [&] { m_backend->on_msdu_info(msdu, meta); });
}

void PluginHost::handle_parse_request(QDataStream& ds) {
    quint64 seq = 0;
    BplcFrame frame; MsduState msdu; ParseFilter filter;
    ds >> seq >> frame >> msdu >> filter;

    // 统一布局 {seq, ok, r, msdu}:ok 只表示 host 正常应答(正常拒帧
    // accept=false 也 ok=true,accept/reject_reason 在 r 内);异常/
    // 未就绪 ok=false 且 r 带原因、msdu 回传输入状态。旧布局正常
    // 路径写 {seq, accept, r, msdu}、异常路径写 {seq, false, QString},
    // manager 按 ok=false 读 QString,正常拒帧被读成乱码并误判协议
    // 错误停用插件。布局变更已升 wire version 至 10,旧 host 握手即拒。
    bool ok = true;
    ParseResult r;
    if (!m_hello_done || !m_backend) {
        ok = false;
        r.accept = false;
        r.reject_reason = QStringLiteral("not ready");
    } else {
        // A-10:native 插件 parse() 抛 C++ 异常时接住,以 accept=false +
        // 异常文本回复(manager 侧 reject_reason),host 存活、后续请求
        // 照常应答;不接住则异常穿过事件循环杀 host、帧丢失且插件被
        // 当崩溃停用。Lua 已有 protected entry、JS 错误是 QJSValue,
        // 本层一处覆盖全部后端。
        try {
            QString err;
            r = m_backend->parse(frame, msdu, filter, &err);
            // JS 等脚本后端可能置 err:accept=false 时 reject_reason 已填
            Q_UNUSED(err);
        } catch (const std::exception& e) {
            qWarning() << "PluginHost: parse threw:" << e.what();
            ok = false;
            r = ParseResult();
            r.accept = false;
            r.reject_reason = QStringLiteral("plugin exception: %1")
                                  .arg(QString::fromUtf8(e.what()));
        } catch (...) {
            qWarning() << "PluginHost: parse threw unknown exception";
            ok = false;
            r = ParseResult();
            r.accept = false;
            r.reject_reason = QStringLiteral("plugin exception: unknown");
        }
    }
    // 先序列化到临时缓冲,成功再拼 seq:序列化中途失败不发出半截
    // 响应让 manager 误判损坏停用。
    QByteArray body;
    {
        QDataStream bo(&body, QIODevice::WriteOnly);
        bo.setVersion(plugin_ipc::kStreamVersion);
        bo << ok << r << msdu;
        if (bo.status() != QDataStream::Ok) {
            qWarning() << "PluginHost: ParseResponse serialize failed";
            body.clear();
            QDataStream fo(&body, QIODevice::WriteOnly);
            fo.setVersion(plugin_ipc::kStreamVersion);
            ParseResult fr;
            fr.accept = false;
            fr.reject_reason = QStringLiteral("plugin response serialize failed");
            fo << false << fr << MsduState();
        }
    }
    QByteArray resp;
    QDataStream o(&resp, QIODevice::WriteOnly);
    o.setVersion(plugin_ipc::kStreamVersion);
    o << seq;
    resp.append(body);
    send_message(plugin_ipc::MsgType::ParseResponse, resp);
}

void PluginHost::handle_render_request(QDataStream& ds) {
    quint64 seq = 0; int w = 0, h = 0;
    ds >> seq >> w >> h;

    QByteArray resp;
    QDataStream o(&resp, QIODevice::WriteOnly);
    o.setVersion(plugin_ipc::kStreamVersion);
    o << seq;
    // A-10:has_graphics/render_graphics 同 parse 一样隔离异常,
    // 以失败回复代替杀 host。
    bool graphics = false;
    guard_backend("has_graphics",
                  [&] { graphics = m_backend && m_backend->has_graphics(); });
    if (!m_hello_done || !m_backend || !graphics) {
        o << false << QImage();
    } else {
        try {
            QString err;
            const QImage img = m_backend->render_graphics(w, h, &err);
            o << !img.isNull() << img;
            Q_UNUSED(err);
        } catch (const std::exception& e) {
            qWarning() << "PluginHost: render_graphics threw:" << e.what();
            o << false << QImage();
        } catch (...) {
            qWarning() << "PluginHost: render_graphics threw unknown exception";
            o << false << QImage();
        }
    }
    send_message(plugin_ipc::MsgType::RenderResponse, resp);
}

void PluginHost::handle_graphics_event(QDataStream& ds) {
    quint64 seq = 0; GraphicsEvent e;
    ds >> seq >> e;

    QByteArray resp;
    QDataStream o(&resp, QIODevice::WriteOnly);
    o.setVersion(plugin_ipc::kStreamVersion);
    o << seq;
    // A-10:同 render,异常隔离后以 false 回复。
    bool graphics = false;
    guard_backend("has_graphics",
                  [&] { graphics = m_backend && m_backend->has_graphics(); });
    if (!m_hello_done || !m_backend || !graphics) {
        o << false;
    } else {
        try {
            QString err;
            o << m_backend->handle_graphics_event(e, &err);
            Q_UNUSED(err);
        } catch (const std::exception& ex) {
            qWarning() << "PluginHost: handle_graphics_event threw:" << ex.what();
            o << false;
        } catch (...) {
            qWarning() << "PluginHost: handle_graphics_event threw unknown exception";
            o << false;
        }
    }
    send_message(plugin_ipc::MsgType::EventAck, resp);
}
