/// @file native_backend.cpp
/// @brief NativeBackend 实现:工厂符号加载 + protobuf 字节适配
#include "native_backend.h"

#include <QImage>

#include "plugin_ipc.h"
#include "plugin_proto_convert.h"

namespace {
namespace pbmsg = ::bplc::plugin::ipc;
using bplc_plugin::InterfaceKind;

template <typename T>
T* query(bplc_plugin::IPlugin* root, InterfaceKind kind) {
    return static_cast<T*>(root->query_interface(kind));
}
}  // namespace

NativeBackend::~NativeBackend() { shutdown(); }

bool NativeBackend::initialize(const PluginManifest& m, QString* err) {
    // api_version/min_wire_version 是插件要求的最低宿主版本:宿主 >=
    // 声明值即加载(min_app_version 由主进程 manager 把关)。
    if (const QString r =
            plugin_ipc::api_version_rejection(m.api_version);
        !r.isEmpty()) {
        *err = r;
        return false;
    }
    if (const QString r = plugin_manifest_min_rejection(
            m, QString(), plugin_ipc::kWireFormatVersion);
        !r.isEmpty()) {
        *err = r;
        return false;
    }
    const QString lib_path =
        plugin_contained_entry_path(m.dir_path, m.runtime, m.entry);
    if (lib_path.isEmpty()) {
        *err = QStringLiteral("entry outside plugin dir: %1").arg(m.entry);
        return false;
    }
    m_lib.setFileName(lib_path);
    if (!m_lib.load()) {
        *err = QStringLiteral("load failed: %1").arg(m_lib.errorString());
        return false;
    }
    auto create = reinterpret_cast<bplc_plugin::CreatePluginFn>(
        m_lib.resolve(BPLC_PLUGIN_CREATE_SYMBOL));
    m_destroy = reinterpret_cast<bplc_plugin::DestroyPluginFn>(
        m_lib.resolve(BPLC_PLUGIN_DESTROY_SYMBOL));
    if (!create) {
        // 旧架构插件(QPluginLoader/IID/结构体直传)不兼容:明确拒绝,
        // 不静默尝试旧加载路径。
        *err = QStringLiteral(
                   "missing %1 export: not a byte-interface native plugin "
                   "(old struct-interface plugins are incompatible)")
                   .arg(QStringLiteral(BPLC_PLUGIN_CREATE_SYMBOL));
        m_lib.unload();
        return false;
    }
    m_root = create();
    if (!m_root) {
        *err = QStringLiteral("%1 returned null")
                   .arg(QStringLiteral(BPLC_PLUGIN_CREATE_SYMBOL));
        m_lib.unload();
        return false;
    }
    m_plugin = query<bplc_plugin::IProtocolParserPlugin>(m_root,
                                                         InterfaceKind::Parser);
    m_graphics = query<bplc_plugin::IGraphicsPlugin>(m_root,
                                                     InterfaceKind::Graphics);
    m_feed = query<bplc_plugin::IMsduFeedPlugin>(m_root,
                                                 InterfaceKind::MsduFeed);
    m_activated = query<bplc_plugin::IParserActivatedPlugin>(
        m_root, InterfaceKind::ParserActivated);
    m_reset = query<bplc_plugin::IDissectResetPlugin>(
        m_root, InterfaceKind::DissectReset);
    m_bus_aware = query<bplc_plugin::IPluginBusAware>(m_root,
                                                      InterfaceKind::Bus);
    inject_bus_sender();

    if (!m_plugin && !m_graphics) {
        *err = QStringLiteral(
            "implements neither parser nor graphics interface");
        shutdown();
        return false;
    }
    if (!m_root->initialize()) {
        *err = QStringLiteral("plugin initialize() failed");
        shutdown();
        return false;
    }
    if (m_plugin) {
        m_parser = m_plugin->create_parser();
        if (!m_parser) {
            *err = QStringLiteral("create_parser() returned null");
            shutdown();
            return false;
        }
        m_protocol_id = QString::fromStdString(m_plugin->protocol_id());
    } else {
        m_protocol_id = m.protocol_id;  // 纯图形插件取清单
    }
    if (m.graphics && !m_graphics) {
        *err = QStringLiteral(
            "manifest graphics=true but plugin has no graphics interface");
        shutdown();
        return false;
    }
    if (m_graphics) {
        m_graphics->set_redraw_callback([this]() {
            if (m_redraw_cb) m_redraw_cb();
        });
    }
    return true;
}

void NativeBackend::shutdown() {
    delete m_parser;
    m_parser = nullptr;
    if (m_root) {
        m_root->shutdown();
        // 先销毁根实例再卸库:虚表/回调驻留在库内。
        if (m_destroy)
            m_destroy(m_root);
        else
            delete m_root;
        m_root = nullptr;
    }
    m_plugin = nullptr;
    m_graphics = nullptr;
    m_feed = nullptr;
    m_activated = nullptr;
    m_reset = nullptr;
    m_bus_aware = nullptr;
    m_destroy = nullptr;
    if (m_lib.isLoaded() && !m_lib.unload())
        qWarning("NativeBackend: plugin unload failed: %s",
                 qPrintable(m_lib.errorString()));
}

QString NativeBackend::protocol_id() const { return m_protocol_id; }

void NativeBackend::set_display_context(const DisplayContext& ctx) {
    m_display = ctx;  // 随 ParseRequest.display_context 过字节接口
}

ParseResult NativeBackend::parse(const BplcFrame& frame, MsduState& msdu,
                                 const ParseFilter& filter, QString* err) {
    if (!m_parser) {
        *err = QStringLiteral("no parser");
        return ParseResult();
    }
    pbmsg::ParseRequest req;
    req.set_seq(0);  // 进程内适配层无线上 seq,插件回填 0 即可
    plugin_proto::to_proto(frame, req.mutable_frame());
    plugin_proto::to_proto(msdu, req.mutable_msdu_state());
    plugin_proto::to_proto(filter, req.mutable_filter());
    plugin_proto::to_proto(m_display, req.mutable_display_context());
    std::string req_bytes;
    if (!req.SerializeToString(&req_bytes)) {
        *err = QStringLiteral("ParseRequest serialize failed");
        return ParseResult();
    }
    std::string resp_bytes;
    std::string perr;
    if (!m_parser->parse(
            reinterpret_cast<const uint8_t*>(req_bytes.data()),
            req_bytes.size(), &resp_bytes, &perr)) {
        *err = QString::fromStdString(perr);
        if (err->isEmpty()) *err = QStringLiteral("plugin parse failed");
        return ParseResult();
    }
    pbmsg::ParseResponse resp;
    if (!resp.ParseFromArray(resp_bytes.data(), int(resp_bytes.size()))) {
        *err = QStringLiteral("plugin ParseResponse is not valid protobuf");
        return ParseResult();
    }
    if (!resp.ok()) {
        *err = QStringLiteral("plugin ParseResponse ok=false");
        return ParseResult();
    }
    ParseResult r;
    if (!plugin_proto::from_proto(resp.result(), &r)) {
        *err = QStringLiteral("plugin ParseResult exceeds tree budget");
        return ParseResult();
    }
    plugin_proto::from_proto(resp.msdu_state(), &msdu);
    return r;
}

void NativeBackend::on_msdu_info(const MsduInfo& msdu,
                                 const plugin_ipc::MsduFeedMeta& meta) {
    if (!m_feed) return;
    pbmsg::MsduInfoFeed feed;
    pbmsg::FrameMeta* fm = feed.mutable_meta();
    fm->set_epoch_ms(meta.epoch_ms);
    fm->set_ntb_timestamp(meta.ntb_timestamp);
    fm->set_arrival_us(meta.arrival_us);
    fm->set_net_id(meta.net_id);
    fm->set_channel(meta.channel);
    fm->set_is_rf(meta.is_rf);
    fm->set_protocol(meta.protocol);
    fm->set_accepted(meta.accepted);
    fm->set_sof_kind(meta.sof_kind);
    plugin_proto::MsduConvertOptions opt;
    opt.include_tree = false;  // A-1 定版:feed 不带 tree/原始体
    if (!plugin_proto::to_proto(msdu, feed.mutable_msdu(), opt)) return;
    std::string bytes;
    if (!feed.SerializeToString(&bytes)) return;
    m_feed->on_msdu_info(reinterpret_cast<const uint8_t*>(bytes.data()),
                         bytes.size());
}

void NativeBackend::on_parser_activated(bool active) {
    if (m_activated) m_activated->on_parser_activated(active);
}

void NativeBackend::on_dissect_reset() {
    if (m_reset) m_reset->dissect_reset();
}

void NativeBackend::inject_bus_sender() {
    if (!m_bus_aware || !m_bus_send_cb) return;
    m_bus_aware->set_bus_sender(
        [this](const std::string& to, const std::string& topic,
               const std::string& payload) {
            if (m_bus_send_cb)
                m_bus_send_cb(QString::fromStdString(to),
                              QString::fromStdString(topic),
                              QByteArray(payload.data(),
                                         int(payload.size())));
        });
}

void NativeBackend::set_bus_send_callback(BusSendCallback cb) {
    IPluginBackend::set_bus_send_callback(std::move(cb));
    inject_bus_sender();
}

void NativeBackend::on_plugin_message(const QString& from,
                                      const QString& topic,
                                      const QByteArray& payload) {
    if (m_bus_aware)
        m_bus_aware->on_plugin_message(
            from.toStdString(), topic.toStdString(),
            reinterpret_cast<const uint8_t*>(payload.constData()),
            size_t(payload.size()));
}

bool NativeBackend::has_graphics() const {
    return m_graphics && m_graphics->has_graphics();
}

QSize NativeBackend::graphics_preferred_size() const {
    if (m_graphics) {
        int w = 400, h = 300;
        m_graphics->preferred_size(&w, &h);
        return QSize(w, h);
    }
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
    std::string png;
    std::string perr;
    if (!m_graphics->render_png(w, h, &png, &perr)) {
        *err = QString::fromStdString(perr);
        if (err->isEmpty()) *err = QStringLiteral("plugin render failed");
        return QImage();
    }
    QImage img;
    if (!img.loadFromData(reinterpret_cast<const uchar*>(png.data()),
                          int(png.size()), "PNG")) {
        *err = QStringLiteral("plugin render did not return valid PNG");
        return QImage();
    }
    return img;
}

bool NativeBackend::handle_graphics_event(const GraphicsEvent& e,
                                          QString* err) {
    if (!m_graphics || !m_graphics->has_graphics()) {
        *err = QStringLiteral("no graphics");
        return false;
    }
    Q_UNUSED(err);
    pbmsg::GraphicsEvent pe;
    plugin_proto::to_proto(e, &pe);
    std::string bytes;
    if (!pe.SerializeToString(&bytes)) return false;
    return m_graphics->handle_event(
        reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

void NativeBackend::set_ui_dark(bool dark) {
    IPluginBackend::set_ui_dark(dark);
    if (m_graphics) m_graphics->set_dark(dark);
}
