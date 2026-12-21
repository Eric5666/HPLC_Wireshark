/// @file native_backend.cpp
#include "native_backend.h"
#include "plugin_ipc.h"
#include <QDir>
#include <QImage>
#include <QPainter>

NativeBackend::~NativeBackend() {
    shutdown();
}

bool NativeBackend::initialize(const PluginManifest& m, QString* err) {
    // api_version 是插件要求的最低宿主 api:宿主 >= 声明值即加载
    if (m.api_version > plugin_ipc::kApiVersion) {
        *err = QStringLiteral("api_version too new: plugin requires >= %1, host api %2")
                   .arg(m.api_version).arg(plugin_ipc::kApiVersion);
        return false;
    }
    const QString lib_path = plugin_contained_entry_path(m.dir_path, m.runtime, m.entry);
    if (lib_path.isEmpty()) {
        *err = QStringLiteral("entry outside plugin dir: %1").arg(m.entry);
        return false;
    }
    m_loader.setFileName(lib_path);
    QObject* inst = m_loader.instance();
    if (!inst) {
        *err = QStringLiteral("load failed: %1").arg(m_loader.errorString());
        return false;
    }
    m_instance = inst;   // 根实例由本后端拥有,shutdown 时先删后卸库
    // 解析器接口(可选:纯图形插件可不实现)
    m_plugin = qobject_cast<IProtocolParserPlugin*>(inst);
    // 图形接口(可选)
    m_graphics = qobject_cast<IGraphicsPlugin*>(inst);
    // A-1 feed 接口(可选:与解析器/图形能力正交,纯面板插件也可实现)
    m_feed = qobject_cast<IMsduFeedPlugin*>(inst);
    // A-2 激活接口(可选:外置解析器自带窗口时实现,开/关窗通知)
    m_activated = qobject_cast<IParserActivatedPlugin*>(inst);
    // A-9 重置接口(可选:持有跨帧状态时实现,新采集/回放时清状态)
    m_reset = qobject_cast<IDissectResetPlugin*>(inst);
    // 插件间通讯接口(可选:实现后宿主注入发送函数,消息经总线中转)
    m_bus_aware = qobject_cast<IPluginBusAware*>(inst);
    // 进程内引擎 reset_all 会 shutdown+initialize 同一后端:总线发送
    // 函数须在重新 initialize 后补注入(首次注入在 set_bus_send_callback,
    // 那时 m_bus_send_cb 尚空则跳过)。
    if (m_bus_aware && m_bus_send_cb)
        m_bus_aware->set_bus_sender(
            [this](const QString& to, const QString& topic,
                   const QByteArray& payload) {
                if (m_bus_send_cb) m_bus_send_cb(to, topic, payload);
            });

    if (!m_plugin && !m_graphics) {
        *err = QStringLiteral("implements neither IProtocolParserPlugin nor IGraphicsPlugin");
        return false;
    }
    if (m_plugin) {
        if (!m_plugin->initialize()) {
            *err = QStringLiteral("plugin initialize() failed");
            return false;
        }
        m_parser = m_plugin->create_parser();
        if (!m_parser) {
            *err = QStringLiteral("create_parser() returned null");
            return false;
        }
        m_protocol_id = m_plugin->protocol_id();
    } else {
        // 纯图形插件:protocol_id 取清单
        m_protocol_id = m.protocol_id;
    }
    if (m.graphics && !m_graphics) {
        *err = QStringLiteral("manifest graphics=true but plugin has no IGraphicsPlugin");
        return false;
    }
    if (m_graphics) {
        // 注入重绘回调(经 backend 的 m_redraw_cb 转发)
        m_graphics->set_redraw_callback([this]() {
            if (m_redraw_cb) m_redraw_cb();
        });
    }
    return true;
}

void NativeBackend::shutdown() {
    delete m_parser;
    m_parser = nullptr;
    if (m_plugin) { m_plugin->shutdown(); m_plugin = nullptr; }
    m_graphics = nullptr;
    m_feed = nullptr;
    m_activated = nullptr;
    m_reset = nullptr;
    m_bus_aware = nullptr;
    // 先删插件根实例再卸库:实例的虚表/回调驻留在 DLL 内,实例存活时
    // unload 即使成功也会留下悬空指针(渲染回调等会踩已卸载代码)。
    delete m_instance;
    m_instance = nullptr;
    if (m_loader.isLoaded() && !m_loader.unload())
        qWarning("NativeBackend: plugin unload failed: %s",
                 qPrintable(m_loader.errorString()));
}

QString NativeBackend::protocol_id() const {
    return m_protocol_id;
}

void NativeBackend::set_display_context(const DisplayContext& ctx) {
    if (m_parser) m_parser->set_display_context(ctx);
}

ParseResult NativeBackend::parse(const BplcFrame& frame, MsduState& msdu,
                                 const ParseFilter& filter, QString* err) {
    if (!m_parser) {
        *err = QStringLiteral("no parser");
        return ParseResult();
    }
    Q_UNUSED(err);
    return m_parser->parse(frame, msdu, filter);
}

void NativeBackend::on_msdu_info(const MsduInfo& msdu,
                                 const plugin_ipc::MsduFeedMeta& meta) {
    if (m_feed) m_feed->on_msdu_info(msdu, meta);
}

void NativeBackend::on_parser_activated(bool active) {
    if (m_activated) m_activated->on_parser_activated(active);
}

void NativeBackend::on_dissect_reset() {
    if (m_reset) m_reset->dissect_reset();
}

void NativeBackend::set_bus_send_callback(BusSendCallback cb) {
    IPluginBackend::set_bus_send_callback(cb);
    if (m_bus_aware) {
        m_bus_aware->set_bus_sender(
            [this](const QString& to, const QString& topic,
                   const QByteArray& payload) {
                if (m_bus_send_cb) m_bus_send_cb(to, topic, payload);
            });
    }
}

void NativeBackend::on_plugin_message(const QString& from, const QString& topic,
                                      const QByteArray& payload) {
    if (m_bus_aware) m_bus_aware->on_plugin_message(from, topic, payload);
}

bool NativeBackend::has_graphics() const {
    return m_graphics && m_graphics->has_graphics();
}

QSize NativeBackend::graphics_preferred_size() const {
    if (m_graphics) return m_graphics->preferred_size();
    return QSize(400, 300);
}

QImage NativeBackend::render_graphics(int w, int h, QString* err) {
    if (!m_graphics || !m_graphics->has_graphics()) {
        *err = QStringLiteral("no graphics");
        return QImage();
    }
    if (w <= 0 || h <= 0 || w > 4096 || h > 4096) {
        *err = QStringLiteral("bad size");
        return QImage();
    }
    QImage img(w, h, QImage::Format_ARGB32);
    img.fill(Qt::white);
    QPainter p(&img);
    p.setRenderHint(QPainter::Antialiasing);
    m_graphics->render(&p, w, h);
    p.end();
    return img;
}

bool NativeBackend::handle_graphics_event(const GraphicsEvent& e, QString* err) {
    if (!m_graphics || !m_graphics->has_graphics()) {
        *err = QStringLiteral("no graphics");
        return false;
    }
    return m_graphics->handle_event(e);
}

void NativeBackend::set_ui_dark(bool dark) {
    IPluginBackend::set_ui_dark(dark);
    if (m_graphics) m_graphics->set_dark(dark);
}
