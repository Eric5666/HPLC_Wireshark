/// @file plugin_host.cpp
/// @brief bplc-plugin-host 实现(多 backend)
#include "plugin_host.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QTimer>
#include <QThread>

#include <exception>

#include "plugin_backend.h"
#include "plugin_feed.h"
#include "plugin_proto_convert.h"

namespace pbmsg = ::bplc::plugin::ipc;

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
    // api_version/min_wire_version 是插件要求的最低宿主版本:宿主 >=
    // 声明值即加载。min_app_version 由主进程 manager 把关(host 子进程
    // 不知道主程序版本,此处传空跳过该项)。
    if (const QString r =
            plugin_ipc::api_version_rejection(m_manifest.api_version);
        !r.isEmpty()) {
        *err = r;
        return false;
    }
    if (const QString r = plugin_manifest_min_rejection(
            m_manifest, QString(), plugin_ipc::kWireFormatVersion);
        !r.isEmpty()) {
        *err = r;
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
            // 装帧核算先行:payload 上限 512 KiB、帧上限 1 MiB,近上限
            // payload 加头部必然超帧;本地拒绝告警,不进 encode 失败
            // 路径(更不断开连接)。
            if (!plugin_ipc::plugin_message_fits_frame(
                    self->m_manifest.name, to, topic, payload.size())) {
                qWarning() << "PluginHost: bus message to" << to << "topic"
                           << topic << "payload" << payload.size()
                           << "bytes does not fit IPC frame, dropped";
                return;
            }
            pbmsg::PluginMessage msg;
            msg.set_from(self->m_manifest.name.toStdString());
            msg.set_to(to.toStdString());
            msg.set_topic(topic.toStdString());
            msg.set_payload(payload.constData(), size_t(payload.size()));
            self->send_message(plugin_ipc::MsgType::PluginMessage,
                               plugin_ipc::serialize_message(msg));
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
    // 握手:api_version/min_host_wire 声明本插件要求的最低宿主版本,
    // 宿主 >= 声明值即加载(最小支持口径);能力位由清单声明。
    quint32 caps = 0;
    if (m_manifest.has_parser) caps |= plugin_ipc::kCapabilityHasParser;
    if (m_manifest.subscribe_msdu_info) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
    if (m_manifest.provides_windows) caps |= plugin_ipc::kCapabilityProvidesWindows;
    pbmsg::Hello hello;
    hello.set_api_version(uint32_t(m_manifest.api_version));
    hello.set_name(m_manifest.name.toStdString());
    hello.set_protocol_id(m_manifest.protocol_id.toStdString());
    hello.set_wire_version(uint32_t(plugin_ipc::kWireFormatVersion));
    hello.set_capabilities(caps);
    // min_host_wire 声明清单 min_wire_version 与最小支持的较大者:
    // manager 侧 hello_version_rejection 据此再把关一次(双方版本文案)。
    hello.set_min_host_wire(uint32_t(qMax(plugin_ipc::kMinSupportedWireVersion,
                                          m_manifest.min_wire_version)));
    send_message(plugin_ipc::MsgType::Hello,
                 plugin_ipc::serialize_message(hello));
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
        handle_message(static_cast<plugin_ipc::MsgType>(t), payload);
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

void PluginHost::handle_message(plugin_ipc::MsgType t,
                                const QByteArray& payload) {
    switch (t) {
    case plugin_ipc::MsgType::MsduInfoFeed:
        handle_msdu_feed(payload);
        break;
    case plugin_ipc::MsgType::ParserActivated: {
        // A-2:窗口显示在选择协议并应用时确定,不等首帧。只发给已完成
        // 握手的插件;与 HelloAck 同 socket 按序到达,正常情况下
        // m_hello_done 恒真。载荷损坏时丢弃 + 告警(不误关窗口)。
        pbmsg::ParserActivated msg;
        if (!plugin_ipc::parse_message(payload, &msg)) {
            qWarning() << "PluginHost: dropping malformed ParserActivated";
            break;
        }
        if (m_hello_done && m_backend)
            guard_backend("on_parser_activated",
                          [&] { m_backend->on_parser_activated(msg.active()); });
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
        pbmsg::PluginMessage msg;
        if (!plugin_ipc::parse_message(payload, &msg)) {
            qWarning() << "PluginHost: dropping malformed PluginMessage";
            break;
        }
        if (m_hello_done && m_backend)
            guard_backend("on_plugin_message", [&] {
                m_backend->on_plugin_message(
                    QString::fromStdString(msg.from()),
                    QString::fromStdString(msg.topic()),
                    QByteArray(msg.payload().data(),
                               int(msg.payload().size())));
            });
        break;
    }
    case plugin_ipc::MsgType::HelloAck: {
        pbmsg::HelloAck ack;
        if (!plugin_ipc::parse_message(payload, &ack)) {
            qWarning() << "PluginHost: malformed HelloAck";
            QCoreApplication::exit(3);
            break;
        }
        // registration_id:manager 握手时赋予的注册唯一 id(空 = 未注册)
        m_registration_id = QString::fromStdString(ack.registration_id());
        m_hello_done = ack.ok();
        if (!ack.ok()) {
            qWarning() << "PluginHost: handshake rejected:"
                       << QString::fromStdString(ack.reason());
            QCoreApplication::exit(3);
        }
        break;
    }
    case plugin_ipc::MsgType::ParseRequest:
        handle_parse_request(payload);
        break;
    case plugin_ipc::MsgType::RenderRequest:
        handle_render_request(payload);
        break;
    case plugin_ipc::MsgType::GraphicsEventMsg:
        handle_graphics_event(payload);
        break;
    case plugin_ipc::MsgType::Ping: {
        pbmsg::Ping ping;
        if (!plugin_ipc::parse_message(payload, &ping)) break;
        pbmsg::Pong pong;
        pong.set_seq(ping.seq());
        send_message(plugin_ipc::MsgType::Pong,
                     plugin_ipc::serialize_message(pong));
        break;
    }
    case plugin_ipc::MsgType::Shutdown:
        QCoreApplication::quit();
        break;
    default:
        // 未知类型(新宿主的新消息):忽略并计数,不停用插件
        ++m_unknown_message;
        qWarning() << "PluginHost: ignoring unknown message type" << int(t);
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

void PluginHost::handle_parse_request(const QByteArray& payload) {
    pbmsg::ParseRequest req;
    if (!plugin_ipc::parse_message(payload, &req)) {
        // 请求载荷损坏是宿主(manager)侧问题:无 seq 可回,丢弃告警,
        // manager 侧按超时处理,不杀 host。
        qWarning() << "PluginHost: dropping malformed ParseRequest";
        return;
    }
    BplcFrame frame;
    MsduState msdu;
    ParseFilter filter;
    DisplayContext display;
    plugin_proto::from_proto(req.frame(), &frame);
    plugin_proto::from_proto(req.msdu_state(), &msdu);
    plugin_proto::from_proto(req.filter(), &filter);
    plugin_proto::from_proto(req.display_context(), &display);

    // ParseResponse{seq, ok, result, msdu_state}:ok 只表示 host 正常
    // 应答(正常拒帧 accept=false 也 ok=true,accept/reject_reason 在
    // result 内);异常/未就绪 ok=false 且 result 带原因、msdu_state
    // 回传输入状态。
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
            m_backend->set_display_context(display);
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
    pbmsg::ParseResponse resp;
    resp.set_seq(req.seq());
    resp.set_ok(ok);
    if (!plugin_proto::to_proto(r, resp.mutable_result())) {
        // 字段树超预算等转换失败:回失败响应,不发出半截帧让 manager
        // 误判损坏停用。
        qWarning() << "PluginHost: ParseResponse convert failed";
        resp.Clear();
        resp.set_seq(req.seq());
        resp.set_ok(false);
        ParseResult fr;
        fr.accept = false;
        fr.reject_reason = QStringLiteral("plugin response serialize failed");
        plugin_proto::to_proto(fr, resp.mutable_result());
        plugin_proto::to_proto(MsduState(), resp.mutable_msdu_state());
    } else {
        plugin_proto::to_proto(msdu, resp.mutable_msdu_state());
    }
    send_message(plugin_ipc::MsgType::ParseResponse,
                 plugin_ipc::serialize_message(resp));
}

void PluginHost::handle_render_request(const QByteArray& payload) {
    pbmsg::RenderRequest req;
    if (!plugin_ipc::parse_message(payload, &req)) {
        qWarning() << "PluginHost: dropping malformed RenderRequest";
        return;
    }
    pbmsg::RenderResponse resp;
    resp.set_seq(req.seq());
    // A-10:has_graphics/render_graphics 同 parse 一样隔离异常,
    // 以失败回复代替杀 host。
    bool graphics = false;
    guard_backend("has_graphics",
                  [&] { graphics = m_backend && m_backend->has_graphics(); });
    if (m_hello_done && m_backend && graphics) {
        try {
            QString err;
            const QImage img =
                m_backend->render_graphics(req.width(), req.height(), &err);
            Q_UNUSED(err);
            if (!img.isNull()) {
                // 显式 PNG 字节(契约 image_png),替代 QDataStream<<QImage
                // 私有布局。
                QByteArray png;
                QBuffer buf(&png);
                if (buf.open(QIODevice::WriteOnly) && img.save(&buf, "PNG")) {
                    resp.set_ok(true);
                    resp.set_image_png(png.constData(), size_t(png.size()));
                }
            }
        } catch (const std::exception& e) {
            qWarning() << "PluginHost: render_graphics threw:" << e.what();
        } catch (...) {
            qWarning() << "PluginHost: render_graphics threw unknown exception";
        }
    }
    send_message(plugin_ipc::MsgType::RenderResponse,
                 plugin_ipc::serialize_message(resp));
}

void PluginHost::handle_graphics_event(const QByteArray& payload) {
    pbmsg::GraphicsEventMsg msg;
    if (!plugin_ipc::parse_message(payload, &msg)) {
        qWarning() << "PluginHost: dropping malformed GraphicsEventMsg";
        return;
    }
    GraphicsEvent e;
    plugin_proto::from_proto(msg.event(), &e);
    pbmsg::EventAck ack;
    ack.set_seq(msg.seq());
    // A-10:同 render,异常隔离后以 false 回复。
    bool graphics = false;
    guard_backend("has_graphics",
                  [&] { graphics = m_backend && m_backend->has_graphics(); });
    if (m_hello_done && m_backend && graphics) {
        try {
            QString err;
            ack.set_needs_redraw(m_backend->handle_graphics_event(e, &err));
            Q_UNUSED(err);
        } catch (const std::exception& ex) {
            qWarning() << "PluginHost: handle_graphics_event threw:" << ex.what();
        } catch (...) {
            qWarning() << "PluginHost: handle_graphics_event threw unknown exception";
        }
    }
    send_message(plugin_ipc::MsgType::EventAck,
                 plugin_ipc::serialize_message(ack));
}
