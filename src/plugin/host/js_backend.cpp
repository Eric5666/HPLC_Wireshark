/// @file js_backend.cpp
#include "js_backend.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QImage>
#include <QPainter>

#include "plugin_env.h"
#include "plugin_ipc.h"
#include "plugin_proto_convert.h"
#include "plugin_wire.pb.h"
#include "script_painter.h"
#include "script_proto_bridge.h"

namespace {
// QByteArray → JS 数字数组
QJSValue byte_array_to_js(QJSEngine& e, const QByteArray& b) {
    QJSValue arr = e.newArray(b.size());
    for (int i = 0; i < b.size(); ++i)
        arr.setProperty(i, static_cast<quint8>(b[i]));
    return arr;
}


// TopoEventKind → JS 可读字符串
QString topo_kind_name(TopoEventKind k) {
    switch (k) {
    case TopoEventKind::DiscoverList:  return QStringLiteral("discoverList");
    case TopoEventKind::AssocReq:      return QStringLiteral("assocReq");
    case TopoEventKind::AssocCnf:      return QStringLiteral("assocCnf");
    case TopoEventKind::AssocGatherInd:return QStringLiteral("assocGatherInd");
    case TopoEventKind::AssocInd:      return QStringLiteral("assocInd");
    case TopoEventKind::ChangeProxyReq:return QStringLiteral("changeProxyReq");
    case TopoEventKind::ChangeProxyCnf:return QStringLiteral("changeProxyCnf");
    case TopoEventKind::LeaveInd:      return QStringLiteral("leaveInd");
    case TopoEventKind::SuccessRate:   return QStringLiteral("successRate");
    case TopoEventKind::CcoRestart:    return QStringLiteral("ccoRestart");
    case TopoEventKind::StaRestart:    return QStringLiteral("staRestart");
    case TopoEventKind::ChannelInfo:   return QStringLiteral("channelInfo");
    case TopoEventKind::PowerOff:      return QStringLiteral("powerOff");
    case TopoEventKind::PowerOn:       return QStringLiteral("powerOn");
    default:                          return QStringLiteral("other");
    }
}

// MAC 48-bit → "aa:bb:cc:dd:ee:ff"(帧内字节序,与原版 TopoWindow 一致)
QString format_mac_evt(quint64 v) {
    QString s;
    for (int i = 0; i < 6; ++i) {
        s += QStringLiteral("%1").arg((v >> (8 * i)) & 0xFF, 2, 16, QChar('0'));
        if (i < 5) s += QLatin1Char(':');
    }
    return s;
}
} // namespace

// HostHelper::showTable 实现:QJSValue 数组 → QStringList,再经 table_cb 转发宿主
void HostHelper::showTable(const QString& title, const QJSValue& columns,
                           const QJSValue& rows) {
    if (!table_cb) return;
    QStringList cols;
    if (columns.isArray()) {
        const quint32 n = columns.property(QStringLiteral("length")).toUInt();
        for (quint32 i = 0; i < n; ++i)
            cols << columns.property(i).toString();
    }
    QList<QStringList> data;
    if (rows.isArray()) {
        const quint32 rn = rows.property(QStringLiteral("length")).toUInt();
        for (quint32 r = 0; r < rn; ++r) {
            const QJSValue row = rows.property(r);
            QStringList cells;
            if (row.isArray()) {
                const quint32 cn = row.property(QStringLiteral("length")).toUInt();
                for (quint32 c = 0; c < cn; ++c)
                    cells << row.property(c).toString();
            }
            data << cells;
        }
    }
    table_cb(title, cols, data);
}

// TopoEvent → JS 对象(供 frame.topoEvent)。定义在 namespace 外,parse 先用。
static QJSValue build_topo_event_object(QJSEngine& eng, const TopoEvent& e);

bool JsBackend::check_error(const QJSValue& v, QString* err,
                            const QString& ctx) const {
    // 先判返回值,再判 interrupted:脚本在超时边界上正常返回时,
    // m_engine.isInterrupted() 可能仍为 true(看门狗刚置位、引擎尚未复位),
    // 先判 interrupted 会把一个合法结果误报成"超时"——所以非错误返回值一律放行。
    // 但被看门狗打断时,引擎返回的本身就是一个 Error("Error: Interrupted"),
    // 这时必须报成超时(调用方/探针按 "time limit" 识别),不能当普通脚本错误。
    if (v.isError()) {
        if (m_engine.isInterrupted()) {
            *err = QStringLiteral("%1: script exceeded %2 ms time limit, interrupted")
                       .arg(ctx).arg(m_watchdog.timeout_ms());
        } else {
            *err = QStringLiteral("%1: %2").arg(ctx, v.toString());
        }
        return false;
    }
    return true;
}

// ---- JsWatchdog(M10) ----
JsWatchdog::JsWatchdog(QJSEngine* engine) : m_engine(engine) {
    bool ok = false;
    const int v = qEnvironmentVariableIntValue("BPLC_JS_CALL_TIMEOUT_MS", &ok);
    if (ok && v > 0) m_timeout_ms = v;
    m_thread = std::thread([this] { run(); });
}

JsWatchdog::~JsWatchdog() {
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_quit = true;
    }
    m_cv.notify_all();
    m_thread.join();
}

void JsWatchdog::arm() {
    {
        std::lock_guard<std::mutex> lk(m_mu);
        m_armed = true;
        m_fired = false;
        ++m_gen;
    }
    m_cv.notify_all();
}

bool JsWatchdog::disarm() {
    std::lock_guard<std::mutex> lk(m_mu);
    m_armed = false;
    const bool fired = m_fired;
    if (fired) m_engine->setInterrupted(false);  // 复位,后续调用可正常执行
    m_fired = false;
    m_cv.notify_all();
    return fired;
}

void JsWatchdog::run() {
    std::unique_lock<std::mutex> lk(m_mu);
    while (!m_quit) {
        m_cv.wait(lk, [this] { return m_quit || m_armed; });
        if (m_quit) break;
        const quint64 gen = m_gen;
        const auto deadline = std::chrono::steady_clock::now()
                              + std::chrono::milliseconds(m_timeout_ms);
        const bool ended = m_cv.wait_until(lk, deadline, [this, gen] {
            return m_quit || !m_armed || m_gen != gen;
        });
        if (!ended && m_armed && m_gen == gen && !m_fired) {
            m_fired = true;
            // L13:跨线程调 setInterrupted 是 Qt 文档明确允许的用法(见
            // js_backend.h 的 JsWatchdog 说明),不要改成排队到引擎线程。
            m_engine->setInterrupted(true);
        }
        // 已打断:等本次调用 disarm(或下一次 arm)再继续
        m_cv.wait(lk, [this, gen] { return m_quit || !m_armed || m_gen != gen; });
    }
}

bool JsBackend::initialize(const PluginManifest& m, QString* err) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    // api_version 是插件要求的最低宿主 api:宿主 >= 声明值即加载
    if (m.api_version > plugin_ipc::kApiVersion) {
        *err = QStringLiteral("api_version too new: plugin requires >= %1, host api %2")
                   .arg(m.api_version).arg(plugin_ipc::kApiVersion);
        return false;
    }
    const QString js_path = plugin_contained_entry_path(m.dir_path, m.runtime, m.entry);
    if (js_path.isEmpty()) {
        *err = QStringLiteral("entry outside plugin dir: %1").arg(m.entry);
        return false;
    }
    QFile f(js_path);
    if (!f.open(QIODevice::ReadOnly)) {
        *err = QStringLiteral("cannot open %1").arg(m.entry);
        return false;
    }
    m_plugin_dir = m.dir_path;
    const QString code = QString::fromUtf8(f.readAll());
    const QJSValue r = m_engine.evaluate(code, js_path);
    if (!check_error(r, err, QStringLiteral("evaluate"))) return false;

    // 全局 request_redraw():脚本主动请求重绘(QObject 桥)
    m_redraw_helper = new RedrawHelper();
    m_redraw_helper->cb = [this]() {
        if (m_redraw_cb) m_redraw_cb();
    };
    m_engine.globalObject().setProperty(
        QStringLiteral("__bplc_redraw"),
        m_engine.newQObject(m_redraw_helper));
    m_engine.evaluate(
        QStringLiteral("function request_redraw(){__bplc_redraw.request();}"));

    // host 界面控制对象:host.jumpToFrame(frameIndex)
    // + 插件设置 host.getSetting(key, defaultValue)
    // + 公共环境变量 host.getEnv(name)
    m_host_helper = new HostHelper();
    m_host_helper->jump_cb = [this](qint64 idx) {
        if (m_host_jump_cb) m_host_jump_cb(idx);
    };
    m_host_helper->setting_cb = [this](const QString& key,
                                       const QVariant& def) {
        return plugin_setting_value(m_plugin_dir, key, def);
    };
    m_host_helper->env_cb = [this](const QString& name) {
        return plugin_env_value(name, m_plugin_dir, m_ui_english, m_ui_dark);
    };
    m_host_helper->bus_send_cb = [this](const QString& to,
                                        const QString& topic,
                                        const QByteArray& payload) {
        if (m_bus_send_cb) m_bus_send_cb(to, topic, payload);
    };
    m_host_helper->table_cb = [this](const QString& title,
                                     const QStringList& cols,
                                     const QList<QStringList>& rows) {
        if (m_host_table_cb) m_host_table_cb(title, cols, rows);
    };
    m_engine.globalObject().setProperty(
        QStringLiteral("host"),
        m_engine.newQObject(m_host_helper));

    // get_info()
    QJSValue get_info = m_engine.globalObject().property("get_info");
    if (!get_info.isCallable()) {
        *err = QStringLiteral("missing function get_info()");
        return false;
    }
    const QJSValue info = get_info.call();
    if (!check_error(info, err, QStringLiteral("get_info"))) return false;
    m_protocol_id = info.property("protocolId").toString();
    m_display_name = info.property("displayName").toString();
    if (m_protocol_id.isEmpty()) {
        *err = QStringLiteral("get_info() missing protocolId");
        return false;
    }
    // 清单与脚本声明一致性校验
    if (m_protocol_id != m.protocol_id) {
        *err = QStringLiteral("protocolId mismatch: manifest=%1 script=%2")
                   .arg(m.protocol_id, m_protocol_id);
        return false;
    }

    m_parse_fn = m_engine.globalObject().property("parse");
    if (!m_parse_fn.isCallable()) {
        *err = QStringLiteral("missing function parse(frame)");
        return false;
    }

    // 图形函数(可选,manifest graphics=true 时必需)
    m_render_fn = m_engine.globalObject().property("render");
    m_on_event_fn = m_engine.globalObject().property("on_event");
    m_has_graphics = m_render_fn.isCallable();
    if (m.graphics && !m_has_graphics) {
        *err = QStringLiteral("manifest graphics=true but missing function render(p,w,h)");
        return false;
    }
    return true;
}

void JsBackend::shutdown() {
    m_parse_fn = QJSValue();
    m_render_fn = QJSValue();
    m_on_event_fn = QJSValue();
    m_has_graphics = false;
    // m_redraw_helper/m_host_helper 由 engine 拥有(newQObject),engine 析构时清理
    m_redraw_helper = nullptr;
    m_host_helper = nullptr;
    // engine 析构自动清理
}

QString JsBackend::protocol_id() const {
    return m_protocol_id;
}

bool JsBackend::has_graphics() const {
    return m_has_graphics;
}

QSize JsBackend::graphics_preferred_size() const {
    return QSize(400, 300);
}

QImage JsBackend::render_graphics(int w, int h, QString* err) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    if (!m_has_graphics) {
        *err = QStringLiteral("no graphics");
        return QImage();
    }
    if (w <= 0 || h <= 0 || w > 4096 || h > 4096) {
        *err = QStringLiteral("bad size");
        return QImage();
    }
    QImage img(w, h, QImage::Format_ARGB32);
    img.fill(Qt::white);
    QPainter painter(&img);
    painter.setRenderHint(QPainter::Antialiasing);
    ScriptPainter bridge(&painter);
    // bridge 是栈对象,而 newQObject() 默认把 JS 引擎当作它的 owner:
    // 引擎析构/GC 时会 delete 一个栈地址 → 堆栈破坏。显式声明 CppOwnership,
    // 让引擎只持有引用、不负责释放。
    QJSEngine::setObjectOwnership(&bridge, QJSEngine::CppOwnership);
    QJSValue js_painter = m_engine.newQObject(&bridge);
    const QJSValue r = m_render_fn.call(
        QJSValueList{js_painter, QJSValue(w), QJSValue(h)});
    painter.end();
    if (!check_error(r, err, QStringLiteral("render"))) return QImage();
    return img;
}

bool JsBackend::handle_graphics_event(const GraphicsEvent& e, QString* err) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    if (!m_has_graphics || !m_on_event_fn.isCallable()) return false;
    const QJSValue r = m_on_event_fn.call(QJSValueList{
        QJSValue(static_cast<int>(e.type)), QJSValue(e.x), QJSValue(e.y),
        QJSValue(e.button), QJSValue(e.modifiers), QJSValue(e.delta_y),
        QJSValue(e.width), QJSValue(e.height)});
    if (!check_error(r, err, QStringLiteral("on_event"))) return false;
    return r.toBool();
}

bool JsBackend::convert_fields(const QJSValue& js_fields,
                              QVector<MsduFieldNode>* out, QString* err,
                              int depth) {
    // 深度上限与 Lua/转换层一致(64):无上限递归可被深嵌套 fields 撑爆栈
    if (depth >= script_proto::kMaxScriptFieldDepth) {
        *err = QStringLiteral("fields nested too deep (max %1 levels)")
                   .arg(script_proto::kMaxScriptFieldDepth);
        return false;
    }
    if (!js_fields.isArray()) {
        *err = QStringLiteral("fields must be an array");
        return false;
    }
    const quint32 n = js_fields.property("length").toUInt();
    for (quint32 i = 0; i < n; ++i) {
        const QJSValue jf = js_fields.property(i);
        MsduFieldNode node;
        node.name = jf.property("name").toString();
        node.value = jf.property("value").toString();
        const QJSValue rs = jf.property("relStart");
        node.rel_start = rs.isNumber() ? rs.toInt() : -1;
        const QJSValue rl = jf.property("relLen");
        node.rel_len = rl.isNumber() ? rl.toInt() : 0;
        const QJSValue sev = jf.property("severity");
        node.severity = sev.isNumber() ? static_cast<quint8>(sev.toUInt()) : 0;
        const QJSValue children = jf.property("children");
        if (!children.isUndefined()) {
            if (!convert_fields(children, &node.children, err, depth + 1)) return false;
        }
        out->append(node);
    }
    return true;
}

ParseResult JsBackend::parse(const BplcFrame& frame, MsduState& msdu,
                             const ParseFilter& filter, QString* err) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    ParseResult r;
    r.meta = frame.meta;
    r.raw_wire = frame.raw_wire;
    r.arrival_us = frame.arrival_us;
    r.payload_for_log = frame.data;

    // 构造 frame 对象(旧字段形状不变;js/lua 统一阶段新增 proto 契约
    // 全量字段:meta/mpdu 全字段/msduState/filter/displayContext,
    // 形状由 plugin_wire.proto descriptor 驱动,camelCase 键)
    QJSValue js_frame = m_engine.newObject();
    js_frame.setProperty("data", byte_array_to_js(m_engine, frame.data));
    js_frame.setProperty("rawWire", byte_array_to_js(m_engine, frame.raw_wire));
    js_frame.setProperty("arrivalUs",
                         QJSValue(static_cast<double>(frame.arrival_us)));
    {
        namespace pb = bplc::plugin::ipc;
        pb::PhysicalMeta meta;
        plugin_proto::to_proto(frame.meta, &meta);
        js_frame.setProperty("meta", script_proto::to_js(m_engine, meta));
        pb::MpduInfo mpdu;
        plugin_proto::to_proto(frame.mpdu, &mpdu);
        QJSValue js_mpdu = script_proto::to_js(m_engine, mpdu);
        js_mpdu.setProperty("ok", QJSValue(true));  // 旧形状保留
        js_frame.setProperty("mpdu", js_mpdu);
        pb::MsduState state;
        plugin_proto::to_proto(msdu, &state);
        js_frame.setProperty("msduState", script_proto::to_js(m_engine, state));
        pb::ParseFilter flt;
        plugin_proto::to_proto(filter, &flt);
        js_frame.setProperty("filter", script_proto::to_js(m_engine, flt));
        pb::DisplayContext ctx;
        plugin_proto::to_proto(m_display, &ctx);
        js_frame.setProperty("displayContext",
                             script_proto::to_js(m_engine, ctx));
    }

    // 标量透传:接受状态/丢弃原因/MSDU 摘要
    js_frame.setProperty("accepted", QJSValue(frame.accepted));
    js_frame.setProperty("rejectReason", QJSValue(frame.error_reason));
    js_frame.setProperty("msduPresent", QJSValue(frame.msdu_present));
    js_frame.setProperty("msduSummary", QJSValue(frame.msdu_summary));

    // 主程序解码信息(单入口):帧序号/时间戳/本帧拓扑事件(无事件=null)
    js_frame.setProperty("index",
                         QJSValue(static_cast<double>(frame.decoded_index)));
    js_frame.setProperty("epochMs",
                         QJSValue(static_cast<double>(frame.decoded_epoch_ms)));
    if (frame.topo_event.kind != TopoEventKind::Other)
        js_frame.setProperty("topoEvent",
                             build_topo_event_object(m_engine, frame.topo_event));
    else
        js_frame.setProperty("topoEvent",
                             QJSValue(QJSValue::NullValue));

    const QJSValue res = m_parse_fn.call(QJSValueList{js_frame});
    if (!check_error(res, err, QStringLiteral("parse"))) {
        r.accept = false;
        r.reject_reason = *err;
        return r;
    }
    if (!res.isObject()) {
        *err = QStringLiteral("parse() must return an object");
        r.accept = false;
        r.reject_reason = *err;
        return r;
    }

    r.accept = res.property("accept").toBool();
    if (!r.accept) {
        r.reject_reason = res.property("rejectReason").toString();
        if (r.reject_reason.isEmpty())
            r.reject_reason = QStringLiteral("rejected by plugin");
        return r;
    }

    // MPDU 字段(可选;proto 全字段可填,旧四字段形状不变)
    const QJSValue mpdu = res.property("mpdu");
    if (mpdu.isObject()) {
        namespace pb = bplc::plugin::ipc;
        pb::MpduInfo proto_mpdu;
        plugin_proto::to_proto(r.mpdu, &proto_mpdu);
        if (!script_proto::from_js(mpdu, &proto_mpdu, err)) {
            r.accept = false;
            r.reject_reason = *err;
            return r;
        }
        plugin_proto::from_proto(proto_mpdu, &r.mpdu);
    } else if (!frame.data.isEmpty()) {
        r.mpdu.frame_type = 1;
    }

    // MSDU:旧 summary/fields 形状 + 新 msdu 对象(proto MsduInfo 全字段,
    // 含 topoEvent/topoExtraEvents/学习对,回 TOPO 与列表学习)。
    // 先以 C++ 默认预填 proto(哨兵值),脚本未填字段保留哨兵不读 0。
    r.msdu.present = true;
    r.msdu.summary = res.property("summary").toString();
    const QJSValue msdu_obj = res.property("msdu");
    const QJSValue topo_obj = res.property("topoEvent");
    if (msdu_obj.isObject() || topo_obj.isObject()) {
        namespace pb = bplc::plugin::ipc;
        pb::MsduInfo proto_msdu;
        if (!plugin_proto::to_proto(r.msdu, &proto_msdu)) {
            *err = QStringLiteral("msdu defaults encode failed");
            r.accept = false;
            r.reject_reason = *err;
            return r;
        }
        if (msdu_obj.isObject()
            && !script_proto::from_js(msdu_obj, &proto_msdu, err)) {
            r.accept = false;
            r.reject_reason = *err;
            return r;
        }
        if (topo_obj.isObject()) {
            // 顶层 topoEvent 便捷入口:等价 msdu.topoEvent
            if (!script_proto::from_js(topo_obj,
                                       proto_msdu.mutable_topo_event(),
                                       err)) {
                r.accept = false;
                r.reject_reason = *err;
                return r;
            }
        }
        MsduInfo decoded;
        if (!plugin_proto::from_proto(proto_msdu, &decoded)) {
            *err = QStringLiteral("msdu result exceeds field-tree budget");
            r.accept = false;
            r.reject_reason = *err;
            return r;
        }
        const QString summary = r.msdu.summary;
        r.msdu = decoded;
        if (!summary.isEmpty()) r.msdu.summary = summary;
        r.msdu.present = true;
    }
    const QJSValue fields = res.property("fields");
    if (!fields.isUndefined()) {
        if (!convert_fields(fields, &r.msdu.tree, err)) {
            r.accept = false;
            r.reject_reason = *err;
            r.msdu.tree.clear();
            return r;
        }
    }
    // 跨帧重组状态回传(可选):脚本改 frame.msduState 后原样回或新对象
    const QJSValue state_obj = res.property("msduState");
    if (state_obj.isObject()) {
        namespace pb = bplc::plugin::ipc;
        pb::MsduState proto_state;
        plugin_proto::to_proto(msdu, &proto_state);
        if (!script_proto::from_js(state_obj, &proto_state, err)) {
            r.accept = false;
            r.reject_reason = *err;
            return r;
        }
        plugin_proto::from_proto(proto_state, &msdu);
    }
    return r;
}

/// @brief TopoEvent → JS 对象(供 frame.topoEvent)
static QJSValue build_topo_event_object(QJSEngine& eng, const TopoEvent& e) {
    QJSValue evt = eng.newObject();
    evt.setProperty(QStringLiteral("kind"), QJSValue(topo_kind_name(e.kind)));
    evt.setProperty(QStringLiteral("nid"), QJSValue(e.nid));
    // ccoMac:只有携带 CCO 的事件(discoverList 类)才有值,无 CCO 时为 null
    // (零 MAC 发 "00:.." 空字符串会误触发脚本侧 if(evt.ccoMac) 守卫)
    if (e.cco_mac != 0)
        evt.setProperty(QStringLiteral("ccoMac"),
                        QJSValue(format_mac_evt(e.cco_mac)));
    else
        evt.setProperty(QStringLiteral("ccoMac"),
                        QJSValue(QJSValue::NullValue));
    QJSValue js_nodes = eng.newArray(e.nodes.size());
    for (int i = 0; i < e.nodes.size(); ++i) {
        QJSValue n = eng.newObject();
        n.setProperty(QStringLiteral("tei"), QJSValue(e.nodes[i].tei));
        n.setProperty(QStringLiteral("mac"),
                      QJSValue(format_mac_evt(e.nodes[i].mac)));
        js_nodes.setProperty(i, n);
    }
    evt.setProperty(QStringLiteral("nodes"), js_nodes);
    QJSValue js_routes = eng.newArray(e.routes.size());
    for (int i = 0; i < e.routes.size(); ++i) {
        QJSValue r = eng.newObject();
        r.setProperty(QStringLiteral("child"), QJSValue(e.routes[i].first));
        r.setProperty(QStringLiteral("parent"), QJSValue(e.routes[i].second));
        js_routes.setProperty(i, r);
    }
    evt.setProperty(QStringLiteral("routes"), js_routes);
    // upRoutes:发现列表上行路由,解析层已只保留 RouteType=3(代理主路径)
    QJSValue js_up = eng.newArray(e.up_routes.size());
    for (int i = 0; i < e.up_routes.size(); ++i) {
        QJSValue r = eng.newObject();
        r.setProperty(QStringLiteral("sta"), QJSValue(e.up_routes[i].first));
        r.setProperty(QStringLiteral("nextHop"), QJSValue(e.up_routes[i].second));
        js_up.setProperty(i, r);
    }
    evt.setProperty(QStringLiteral("upRoutes"), js_up);
    evt.setProperty(QStringLiteral("discoverSrcTei"),
                    QJSValue(e.discover_src_tei));
    QJSValue js_nb = eng.newArray(e.neighbor_teis.size());
    for (int i = 0; i < e.neighbor_teis.size(); ++i)
        js_nb.setProperty(i, QJSValue(e.neighbor_teis[i]));
    evt.setProperty(QStringLiteral("neighborTeis"), js_nb);
    QJSValue js_leaves = eng.newArray(e.leaves.size());
    for (int i = 0; i < e.leaves.size(); ++i)
        js_leaves.setProperty(i, QJSValue(format_mac_evt(e.leaves[i])));
    evt.setProperty(QStringLiteral("leaves"), js_leaves);
    QJSValue js_cr = eng.newArray(e.comm_rates.size());
    for (int i = 0; i < e.comm_rates.size(); ++i) {
        QJSValue c = eng.newObject();
        c.setProperty(QStringLiteral("tei"), QJSValue(e.comm_rates[i].tei));
        c.setProperty(QStringLiteral("down"), QJSValue(e.comm_rates[i].down));
        c.setProperty(QStringLiteral("up"), QJSValue(e.comm_rates[i].up));
        js_cr.setProperty(i, c);
    }
    evt.setProperty(QStringLiteral("commRates"), js_cr);
    evt.setProperty(QStringLiteral("isRf"), QJSValue(e.is_rf));
    evt.setProperty(QStringLiteral("restartCount"), QJSValue(e.restart_count));
    evt.setProperty(QStringLiteral("desc"), QJSValue(e.desc));
    evt.setProperty(QStringLiteral("epochMs"),
                    QJSValue(static_cast<double>(e.epoch_ms)));
    evt.setProperty(QStringLiteral("frameIndex"),
                    QJSValue(static_cast<double>(e.frame_index)));
    return evt;
}

// ---- A-1 feed 转换:与 parse() 的 topoEvent 转换分开 ----
// feed 须携带完整 TopoEvent(proto 全字段,含 Qt 编解码丢的那些),而
// build_topo_event_object 只转 parse() 展示用的子集;共用会改 parse()
// 的脚本可见形状(超出 A-1 范围),故 feed 用独立转换,字段全量。
// MAC 惯例与 topoEvent 一致:0 值置 null,否则 "aa:bb:cc:dd:ee:ff"。

static void set_mac_prop(QJSValue& o, const QString& key, quint64 mac) {
    if (mac == 0)
        o.setProperty(key, QJSValue(QJSValue::NullValue));
    else
        o.setProperty(key, QJSValue(format_mac_evt(mac)));
}

static QJSValue tei_mac_pairs_to_js(QJSEngine& eng, const QVector<TeiMacPair>& pairs) {
    QJSValue arr = eng.newArray(pairs.size());
    for (int i = 0; i < pairs.size(); ++i) {
        QJSValue p = eng.newObject();
        p.setProperty(QStringLiteral("tei"), QJSValue(pairs[i].tei));
        set_mac_prop(p, QStringLiteral("mac"), pairs[i].mac);
        arr.setProperty(i, p);
    }
    return arr;
}

template <typename T>
static QJSValue tei_value_pairs_to_js(QJSEngine& eng,
                               const QVector<QPair<quint16, T>>& pairs) {
    QJSValue arr = eng.newArray(pairs.size());
    for (int i = 0; i < pairs.size(); ++i) {
        QJSValue p = eng.newObject();
        p.setProperty(QStringLiteral("tei"), QJSValue(pairs[i].first));
        p.setProperty(QStringLiteral("value"), QJSValue(int(pairs[i].second)));
        arr.setProperty(i, p);
    }
    return arr;
}

/// @brief TopoEvent(全字段) → JS 对象(供 feed 的 topoEvent/topoExtraEvents)
static QJSValue build_feed_topo_event_object(QJSEngine& eng, const TopoEvent& e) {
    QJSValue evt = eng.newObject();
    evt.setProperty(QStringLiteral("kind"), QJSValue(topo_kind_name(e.kind)));
    evt.setProperty(QStringLiteral("nid"), QJSValue(e.nid));
    set_mac_prop(evt, QStringLiteral("ccoMac"), e.cco_mac);
    evt.setProperty(QStringLiteral("nodes"), tei_mac_pairs_to_js(eng, e.nodes));
    QJSValue js_routes = eng.newArray(e.routes.size());
    for (int i = 0; i < e.routes.size(); ++i) {
        QJSValue r = eng.newObject();
        r.setProperty(QStringLiteral("child"), QJSValue(e.routes[i].first));
        r.setProperty(QStringLiteral("parent"), QJSValue(e.routes[i].second));
        js_routes.setProperty(i, r);
    }
    evt.setProperty(QStringLiteral("routes"), js_routes);
    QJSValue js_up = eng.newArray(e.up_routes.size());
    for (int i = 0; i < e.up_routes.size(); ++i) {
        QJSValue r = eng.newObject();
        r.setProperty(QStringLiteral("sta"), QJSValue(e.up_routes[i].first));
        r.setProperty(QStringLiteral("nextHop"), QJSValue(e.up_routes[i].second));
        js_up.setProperty(i, r);
    }
    evt.setProperty(QStringLiteral("upRoutes"), js_up);
    evt.setProperty(QStringLiteral("discoverSrcTei"),
                    QJSValue(e.discover_src_tei));
    QJSValue js_nb = eng.newArray(e.neighbor_teis.size());
    for (int i = 0; i < e.neighbor_teis.size(); ++i)
        js_nb.setProperty(i, QJSValue(e.neighbor_teis[i]));
    evt.setProperty(QStringLiteral("neighborTeis"), js_nb);
    evt.setProperty(QStringLiteral("neighborTeisPresent"),
                    QJSValue(e.neighbor_teis_present));
    QJSValue js_leaves = eng.newArray(e.leaves.size());
    for (int i = 0; i < e.leaves.size(); ++i)
        js_leaves.setProperty(i, QJSValue(format_mac_evt(e.leaves[i])));
    evt.setProperty(QStringLiteral("leaves"), js_leaves);
    QJSValue js_cr = eng.newArray(e.comm_rates.size());
    for (int i = 0; i < e.comm_rates.size(); ++i) {
        QJSValue c = eng.newObject();
        c.setProperty(QStringLiteral("tei"), QJSValue(e.comm_rates[i].tei));
        c.setProperty(QStringLiteral("down"), QJSValue(e.comm_rates[i].down));
        c.setProperty(QStringLiteral("up"), QJSValue(e.comm_rates[i].up));
        js_cr.setProperty(i, c);
    }
    evt.setProperty(QStringLiteral("commRates"), js_cr);
    evt.setProperty(QStringLiteral("isRf"), QJSValue(e.is_rf));
    evt.setProperty(QStringLiteral("isRfKnown"), QJSValue(e.is_rf_known));
    evt.setProperty(QStringLiteral("rssiEntries"),
                    tei_value_pairs_to_js(eng, e.rssi_entries));
    evt.setProperty(QStringLiteral("neighborRates"),
                    tei_value_pairs_to_js(eng, e.neighbor_rates));
    evt.setProperty(QStringLiteral("neighborSnrs"),
                    tei_value_pairs_to_js(eng, e.neighbor_snrs));
    evt.setProperty(QStringLiteral("proxyTei"), QJSValue(e.proxy_tei));
    evt.setProperty(QStringLiteral("proxyUpRate"), QJSValue(e.proxy_up_rate));
    evt.setProperty(QStringLiteral("proxyDownRate"), QJSValue(e.proxy_down_rate));
    evt.setProperty(QStringLiteral("minLinkRate"), QJSValue(e.min_link_rate));
    evt.setProperty(QStringLiteral("rfHop"), QJSValue(e.rf_hop));
    evt.setProperty(QStringLiteral("rfRole"), QJSValue(e.rf_role));
    evt.setProperty(QStringLiteral("linkType"), QJSValue(e.link_type));
    evt.setProperty(QStringLiteral("moduleType"), QJSValue(e.module_type));
    evt.setProperty(QStringLiteral("nodeLinkTypes"),
                    tei_value_pairs_to_js(eng, e.node_link_types));
    evt.setProperty(QStringLiteral("proxyCommRate"), QJSValue(e.proxy_comm_rate));
    evt.setProperty(QStringLiteral("proxyDownCommRate"),
                    QJSValue(e.proxy_down_comm_rate));
    evt.setProperty(QStringLiteral("minCommRate"), QJSValue(e.min_comm_rate));
    QJSValue js_child = eng.newArray(e.child_teis.size());
    for (int i = 0; i < e.child_teis.size(); ++i)
        js_child.setProperty(i, QJSValue(e.child_teis[i]));
    evt.setProperty(QStringLiteral("childTeis"), js_child);
    evt.setProperty(QStringLiteral("restartCount"), QJSValue(e.restart_count));
    set_mac_prop(evt, QStringLiteral("senderMac"), e.sender_mac);
    evt.setProperty(QStringLiteral("desc"), QJSValue(e.desc));
    evt.setProperty(QStringLiteral("epochMs"),
                    QJSValue(static_cast<double>(e.epoch_ms)));
    evt.setProperty(QStringLiteral("frameIndex"),
                    QJSValue(static_cast<double>(e.frame_index)));
    return evt;
}

/// @brief MsduInfo + feed 元信息 → JS 对象(供 on_msdu_info(msdu))
/// @details 元信息挂 msdu.meta(关联键 epochMs/ntbTimestamp/arrivalUs);
///          0xFF 类哨兵按原值透传(255/65535,不断言);字段树与原始 MSDU 体
///          不在 feed 里,对象里也没有这两个属性。
static QJSValue build_msdu_info_object(QJSEngine& eng, const MsduInfo& m,
                                       const plugin_ipc::MsduFeedMeta& meta) {
    QJSValue o = eng.newObject();
    o.setProperty(QStringLiteral("present"), QJSValue(m.present));
    o.setProperty(QStringLiteral("simpleHead"), QJSValue(m.simple_head));
    o.setProperty(QStringLiteral("msduSeq"), QJSValue(m.msdu_seq));
    o.setProperty(QStringLiteral("srcTei"), QJSValue(m.msdu_src_tei));
    o.setProperty(QStringLiteral("dstTei"), QJSValue(m.msdu_dst_tei));
    o.setProperty(QStringLiteral("sendType"), QJSValue(m.msdu_send_type));
    set_mac_prop(o, QStringLiteral("srcMac"), m.msdu_src_mac);
    set_mac_prop(o, QStringLiteral("dstMac"), m.msdu_dst_mac);
    set_mac_prop(o, QStringLiteral("staMac"), m.sta_mac);
    o.setProperty(QStringLiteral("vlanTag"), QJSValue(m.vlan_tag));
    o.setProperty(QStringLiteral("msduType"), QJSValue(m.msdu_type));
    o.setProperty(QStringLiteral("restartCount"), QJSValue(m.restart_count));
    o.setProperty(QStringLiteral("broadcastDirection"),
                  QJSValue(m.broadcast_direction));
    o.setProperty(QStringLiteral("routeHopsLeft"), QJSValue(m.route_hops_left));
    o.setProperty(QStringLiteral("businessId"), QJSValue(m.business_id));
    o.setProperty(QStringLiteral("appPacketType"), QJSValue(m.app_packet_type));
    o.setProperty(QStringLiteral("mmeType"), QJSValue(m.mme_type));
    o.setProperty(QStringLiteral("transDirectionFlag"),
                  QJSValue(m.trans_direction_flag));
    o.setProperty(QStringLiteral("totalLen"), QJSValue(m.total_len));
    o.setProperty(QStringLiteral("cascade"), QJSValue(m.cascade));
    o.setProperty(QStringLiteral("cascadeBreakLen"),
                  QJSValue(m.cascade_break_len));
    o.setProperty(QStringLiteral("summary"), QJSValue(m.summary));
    o.setProperty(QStringLiteral("teiMacPairs"),
                  tei_mac_pairs_to_js(eng, m.tei_mac_pairs));
    o.setProperty(QStringLiteral("origSrcs"),
                  tei_mac_pairs_to_js(eng, m.orig_srcs));
    o.setProperty(QStringLiteral("origDsts"),
                  tei_mac_pairs_to_js(eng, m.orig_dsts));
    if (m.topo_event.kind != TopoEventKind::Other)
        o.setProperty(QStringLiteral("topoEvent"),
                      build_feed_topo_event_object(eng, m.topo_event));
    else
        o.setProperty(QStringLiteral("topoEvent"),
                      QJSValue(QJSValue::NullValue));
    QJSValue js_extra = eng.newArray(m.topo_extra_events.size());
    for (int i = 0; i < m.topo_extra_events.size(); ++i)
        js_extra.setProperty(
            i, build_feed_topo_event_object(eng, m.topo_extra_events[i]));
    o.setProperty(QStringLiteral("topoExtraEvents"), js_extra);
    QJSValue js_meta = eng.newObject();
    js_meta.setProperty(QStringLiteral("epochMs"),
                        QJSValue(static_cast<double>(meta.epoch_ms)));
    js_meta.setProperty(QStringLiteral("ntbTimestamp"),
                        QJSValue(meta.ntb_timestamp));
    js_meta.setProperty(QStringLiteral("arrivalUs"),
                        QJSValue(static_cast<double>(meta.arrival_us)));
    js_meta.setProperty(QStringLiteral("netId"), QJSValue(meta.net_id));
    js_meta.setProperty(QStringLiteral("channel"), QJSValue(meta.channel));
    js_meta.setProperty(QStringLiteral("isRf"), QJSValue(meta.is_rf));
    js_meta.setProperty(QStringLiteral("protocol"), QJSValue(meta.protocol));
    js_meta.setProperty(QStringLiteral("accepted"), QJSValue(meta.accepted));
    js_meta.setProperty(QStringLiteral("sofKind"), QJSValue(meta.sof_kind));
    o.setProperty(QStringLiteral("meta"), js_meta);
    return o;
}

QString JsBackend::call_text_function(const char* name, QString* err) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QString::fromLatin1(name));
    if (!fn.isCallable()) {
        *err = QStringLiteral("function %1 not found").arg(QLatin1String(name));
        return QString();
    }
    const QJSValue r = fn.call();
    if (!check_error(r, err, QLatin1String(name))) return QString();
    if (r.isArray()) {  // 数组按行拼接(如 get_replay_data 返回字符串数组)
        QStringList parts;
        const quint32 n = r.property(QStringLiteral("length")).toUInt();
        for (quint32 i = 0; i < n; ++i)
            parts.append(r.property(i).toString());
        return parts.join(QLatin1Char('\n'));
    }
    return r.toString();
}

void JsBackend::notify_frame_selected(qint64 frameIndex, bool force_history) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QStringLiteral("on_frame_selected"));
    if (!fn.isCallable()) return;  // 脚本不关心帧选中:静默忽略
    const QJSValue r = fn.call(QJSValueList{
        QJSValue(static_cast<double>(frameIndex)), QJSValue(force_history)});
    QString err;
    if (!check_error(r, &err, QStringLiteral("on_frame_selected")))
        qWarning() << "JsBackend::notify_frame_selected:" << err;
}

void JsBackend::on_msdu_info(const MsduInfo& msdu,
                             const plugin_ipc::MsduFeedMeta& meta) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QStringLiteral("on_msdu_info"));
    if (!fn.isCallable()) return;  // 脚本不订阅 feed:静默忽略
    const QJSValue r =
        fn.call(QJSValueList{build_msdu_info_object(m_engine, msdu, meta)});
    QString err;
    if (!check_error(r, &err, QStringLiteral("on_msdu_info")))
        qWarning() << "JsBackend::on_msdu_info:" << err;
}

void JsBackend::on_dissect_reset() {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QStringLiteral("on_dissect_reset"));
    if (!fn.isCallable()) return;  // 脚本不关心重置:静默忽略
    const QJSValue r = fn.call();
    QString err;
    if (!check_error(r, &err, QStringLiteral("on_dissect_reset")))
        qWarning() << "JsBackend::on_dissect_reset:" << err;
}

void JsBackend::on_parser_activated(bool active) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QStringLiteral("on_parser_activated"));
    if (!fn.isCallable()) return;  // 脚本不关心激活:静默忽略
    const QJSValue r = fn.call(QJSValueList{QJSValue(active)});
    QString err;
    if (!check_error(r, &err, QStringLiteral("on_parser_activated")))
        qWarning() << "JsBackend::on_parser_activated:" << err;
}

void JsBackend::on_plugin_message(const QString& from, const QString& topic,
                                  const QByteArray& payload) {
    CallGuard guard(m_watchdog);  // M10:超时打断死循环
    const QJSValue fn =
        m_engine.globalObject().property(QStringLiteral("on_plugin_message"));
    if (!fn.isCallable()) return;  // 脚本未定义回调:静默忽略
    const QJSValue r = fn.call(QJSValueList{
        QJSValue(from), QJSValue(topic),
        QJSValue(QString::fromUtf8(payload))});
    QString err;
    if (!check_error(r, &err, QStringLiteral("on_plugin_message")))
        qWarning() << "JsBackend::on_plugin_message:" << err;
}
