/// @file msdu_feed_probe.cpp
/// @brief A-1 回归:MsduInfo feed(manager → 订阅插件,protobuf,最佳努力)
/// @details 机制:可执行文件自复制为 bplc-plugin-host(同 hello-capabilities
///          探针的做法),--socket 参数进入 fake-host 模式。fake host 按清单
///          声明发 Hello(含 subscribe_msdu_info 能力位);收到 MsduInfoFeed
///          后用 plugin_feed::decode_msdu_feed 解码并把整条 MsduInfo +
///          FrameMeta 写进插件目录的 feed.jsonl(每帧一行 JSON)。
///          主程序侧:起真实 PluginManager,加载两个夹具——
///          feed-subscriber(subscribe_msdu_info: true,has_parser: false)
///          与 feed-nonsubscriber(对照,不订阅);再用真实 DispatcherWorker
///          直接驱动内置解析器,同步喂帧。喂完后把 feed.jsonl 的每一行与
///          同帧同序直接走内置解析得到的“期望”逐字段比对(即重定向的 A-11)。
///          两个场景:
///          - NW_2021:串口抓包 nw_frame_20261022_full.bin(present==true,
///            应用层报文 BID=0x02)与 nw_frame_20261022.bin(present==false);
///            断言只收到 1 条(粒度 b②:present==false 不发)。
///          - NW_2026:手造帧 craft_gather.bin(AssocGatherInd 拓扑事件,
///            tei_mac_pairs=2)与 craft_cascade.bin(级联,tei_mac_pairs=4,
///            orig_srcs=1,orig_dsts=2,cascade=true);断言 pairs/topo/
///            orig/cascade 六个 Qt 编解码会丢的字段(级联、orig_srcs/dsts、
///            topo_extra_events、trans_direction_flag 随整条比对)逐字段
///            往返一致。NW_2021 的入库抓包里没有带 pairs/topo 的帧(已扫过
///            全部 frame-probe .bin),故富字段场景改走 NW_2026 手造帧;
///            两个解析器都是内置,feed 挂点对两者一视同仁。
///          对照夹具必须收到 0 条。旧代码跑本探针:无 feed 挂点,订阅者
///          收到 0 条,条数断言 FAIL。
///          - Ext 场景(用户 2026-12-22 定版):第三夹具 ext-parser
///            (has_parser + subscribe_msdu_info)作生效外置解析器,回
///            带学习对/拓扑事件/sof_kind 的 ParseResult;断言订阅者
///            照常收到广播且字段与外置结果一致、meta.protocol 带插件
///            位、解析器自己订阅也收到自己帧的广播、present=false 的
///            外置结果不发。恢复代理跳过(旧行为)时本场景 FAIL。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
///          必须以 ASan+UBSan 构建运行(build.sh 已加)。
///          用法: msdu_feed_probe <nw_full.bin> <nw_empty.bin>
///                 <craft_gather.bin> <craft_cascade.bin>

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <cstdio>

#include "bplcframe.h"
#include "framedispatcher.h"
#include "plugin_feed.h"
#include "plugin_ipc.h"
#include "../fake_host_proto.h"
#include "plugin_manager.h"
#include "plugin_parser_proxy.h"
#include "protocolfactory.h"
#include "serialreader.h"

namespace {

int g_checks = 0;
int g_fails = 0;

void check(const char* name, bool ok) {
    ++g_checks;
    if (!ok) ++g_fails;
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
}

void spin_for(int ms) {
    QEventLoop loop;
    QTimer::singleShot(ms, &loop, &QEventLoop::quit);
    loop.exec();
}

template <typename Pred>
bool spin_until(Pred&& pred, int timeout_ms) {
    QElapsedTimer t;
    t.start();
    while (!pred()) {
        if (t.elapsed() > timeout_ms) return pred();
        spin_for(20);
    }
    return true;
}

bool write_file(const QString& path, const QByteArray& data) {
    QFile f(path);
    return f.open(QIODevice::WriteOnly | QIODevice::Truncate) && f.write(data) == data.size();
}

bool append_file(const QString& path, const QByteArray& data) {
    QFile f(path);
    return f.open(QIODevice::WriteOnly | QIODevice::Append) && f.write(data) == data.size();
}

QString read_file(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromUtf8(f.readAll());
}

// ---- JSON:与生产编解码无关的独立映射,供期望值与实测值双向比对 ----

QJsonArray tei_mac_pairs_json(const QVector<TeiMacPair>& pairs) {
    QJsonArray a;
    for (const TeiMacPair& p : pairs) {
        QJsonObject o;
        o[QStringLiteral("tei")] = p.tei;
        o[QStringLiteral("mac")] = static_cast<qint64>(p.mac);
        a.append(o);
    }
    return a;
}

QJsonArray tei_value_pairs_json_u16_int(const QVector<QPair<quint16, int>>& pairs) {
    QJsonArray a;
    for (const auto& p : pairs) {
        QJsonObject o;
        o[QStringLiteral("tei")] = p.first;
        o[QStringLiteral("value")] = p.second;
        a.append(o);
    }
    return a;
}

QJsonArray tei_value_pairs_json_u16_u8(const QVector<QPair<quint16, quint8>>& pairs) {
    QJsonArray a;
    for (const auto& p : pairs) {
        QJsonObject o;
        o[QStringLiteral("tei")] = p.first;
        o[QStringLiteral("value")] = p.second;
        a.append(o);
    }
    return a;
}

QJsonArray tei_value_pairs_json_u16_i16(const QVector<QPair<quint16, qint16>>& pairs) {
    QJsonArray a;
    for (const auto& p : pairs) {
        QJsonObject o;
        o[QStringLiteral("tei")] = p.first;
        o[QStringLiteral("value")] = p.second;
        a.append(o);
    }
    return a;
}

QJsonArray u16_pairs_json(const QVector<QPair<quint16, quint16>>& pairs) {
    QJsonArray a;
    for (const auto& p : pairs) {
        QJsonObject o;
        o[QStringLiteral("a")] = p.first;
        o[QStringLiteral("b")] = p.second;
        a.append(o);
    }
    return a;
}

QJsonArray u16_list_json(const QVector<quint16>& v) {
    QJsonArray a;
    for (quint16 x : v) a.append(x);
    return a;
}

QJsonArray u64_list_json(const QVector<quint64>& v) {
    QJsonArray a;
    for (quint64 x : v) a.append(static_cast<qint64>(x));
    return a;
}

QJsonObject topo_event_json(const TopoEvent& e) {
    QJsonObject o;
    o[QStringLiteral("kind")] = static_cast<int>(e.kind);
    o[QStringLiteral("nid")] = static_cast<qint64>(e.nid);
    o[QStringLiteral("cco_mac")] = static_cast<qint64>(e.cco_mac);
    o[QStringLiteral("nodes")] = tei_mac_pairs_json(e.nodes);
    o[QStringLiteral("routes")] = u16_pairs_json(e.routes);
    o[QStringLiteral("up_routes")] = u16_pairs_json(e.up_routes);
    o[QStringLiteral("discover_src_tei")] = e.discover_src_tei;
    o[QStringLiteral("neighbor_teis")] = u16_list_json(e.neighbor_teis);
    o[QStringLiteral("neighbor_teis_present")] = e.neighbor_teis_present;
    o[QStringLiteral("leaves")] = u64_list_json(e.leaves);
    QJsonArray rates;
    for (const CommRateInfo& c : e.comm_rates) {
        QJsonObject co;
        co[QStringLiteral("tei")] = c.tei;
        co[QStringLiteral("down")] = c.down;
        co[QStringLiteral("up")] = c.up;
        rates.append(co);
    }
    o[QStringLiteral("comm_rates")] = rates;
    o[QStringLiteral("is_rf")] = e.is_rf;
    o[QStringLiteral("is_rf_known")] = e.is_rf_known;
    o[QStringLiteral("rssi_entries")] = tei_value_pairs_json_u16_int(e.rssi_entries);
    o[QStringLiteral("neighbor_rates")] = tei_value_pairs_json_u16_u8(e.neighbor_rates);
    o[QStringLiteral("neighbor_snrs")] = tei_value_pairs_json_u16_i16(e.neighbor_snrs);
    o[QStringLiteral("proxy_tei")] = e.proxy_tei;
    o[QStringLiteral("proxy_up_rate")] = e.proxy_up_rate;
    o[QStringLiteral("proxy_down_rate")] = e.proxy_down_rate;
    o[QStringLiteral("min_link_rate")] = e.min_link_rate;
    o[QStringLiteral("rf_hop")] = e.rf_hop;
    o[QStringLiteral("rf_role")] = e.rf_role;
    o[QStringLiteral("link_type")] = e.link_type;
    o[QStringLiteral("module_type")] = e.module_type;
    o[QStringLiteral("node_link_types")] = tei_value_pairs_json_u16_u8(e.node_link_types);
    o[QStringLiteral("proxy_comm_rate")] = e.proxy_comm_rate;
    o[QStringLiteral("proxy_down_comm_rate")] = e.proxy_down_comm_rate;
    o[QStringLiteral("min_comm_rate")] = e.min_comm_rate;
    o[QStringLiteral("child_teis")] = u16_list_json(e.child_teis);
    o[QStringLiteral("restart_count")] = e.restart_count;
    o[QStringLiteral("sender_mac")] = static_cast<qint64>(e.sender_mac);
    o[QStringLiteral("desc")] = e.desc;
    o[QStringLiteral("epoch_ms")] = e.epoch_ms;
    o[QStringLiteral("frame_index")] = e.frame_index;
    return o;
}

/// @brief 一条 feed 的期望/实测 JSON(字段树与原始 MSDU 体不在 feed 内,不比)
QJsonObject feed_json(const MsduInfo& m, const plugin_ipc::MsduFeedMeta& meta) {
    QJsonObject o;
    QJsonObject mo;
    mo[QStringLiteral("epoch_ms")] = meta.epoch_ms;
    mo[QStringLiteral("ntb_timestamp")] = static_cast<qint64>(meta.ntb_timestamp);
    mo[QStringLiteral("arrival_us")] = meta.arrival_us;
    mo[QStringLiteral("net_id")] = static_cast<qint64>(meta.net_id);
    mo[QStringLiteral("channel")] = static_cast<qint64>(meta.channel);
    mo[QStringLiteral("is_rf")] = meta.is_rf;
    mo[QStringLiteral("protocol")] = static_cast<qint64>(meta.protocol);
    mo[QStringLiteral("accepted")] = meta.accepted;
    mo[QStringLiteral("sof_kind")] = static_cast<qint64>(meta.sof_kind);
    o[QStringLiteral("meta")] = mo;
    QJsonObject ms;
    ms[QStringLiteral("present")] = m.present;
    ms[QStringLiteral("simple_head")] = m.simple_head;
    ms[QStringLiteral("msdu_seq")] = m.msdu_seq;
    ms[QStringLiteral("msdu_src_tei")] = m.msdu_src_tei;
    ms[QStringLiteral("msdu_dst_tei")] = m.msdu_dst_tei;
    ms[QStringLiteral("msdu_send_type")] = m.msdu_send_type;
    ms[QStringLiteral("msdu_src_mac")] = static_cast<qint64>(m.msdu_src_mac);
    ms[QStringLiteral("msdu_dst_mac")] = static_cast<qint64>(m.msdu_dst_mac);
    ms[QStringLiteral("sta_mac")] = static_cast<qint64>(m.sta_mac);
    ms[QStringLiteral("vlan_tag")] = static_cast<qint64>(m.vlan_tag);
    ms[QStringLiteral("msdu_type")] = m.msdu_type;
    ms[QStringLiteral("restart_count")] = m.restart_count;
    ms[QStringLiteral("broadcast_direction")] = m.broadcast_direction;
    ms[QStringLiteral("route_hops_left")] = m.route_hops_left;
    ms[QStringLiteral("business_id")] = m.business_id;
    ms[QStringLiteral("app_packet_type")] = m.app_packet_type;
    ms[QStringLiteral("mme_type")] = m.mme_type;
    ms[QStringLiteral("trans_direction_flag")] = m.trans_direction_flag;
    ms[QStringLiteral("total_len")] = m.total_len;
    ms[QStringLiteral("cascade")] = m.cascade;
    ms[QStringLiteral("cascade_break_len")] = m.cascade_break_len;
    ms[QStringLiteral("summary")] = m.summary;
    ms[QStringLiteral("tei_mac_pairs")] = tei_mac_pairs_json(m.tei_mac_pairs);
    ms[QStringLiteral("orig_srcs")] = tei_mac_pairs_json(m.orig_srcs);
    ms[QStringLiteral("orig_dsts")] = tei_mac_pairs_json(m.orig_dsts);
    ms[QStringLiteral("topo_event")] = topo_event_json(m.topo_event);
    QJsonArray extras;
    for (const TopoEvent& e : m.topo_extra_events) extras.append(topo_event_json(e));
    ms[QStringLiteral("topo_extra_events")] = extras;
    o[QStringLiteral("msdu")] = ms;
    return o;
}

/// @brief 期望元信息:与 plugin_feed::encode_msdu_feed 同映射(独立手写)
plugin_ipc::MsduFeedMeta meta_from_result(const ParseResult& r) {
    plugin_ipc::MsduFeedMeta meta;
    meta.epoch_ms = r.meta.epoch_ms;
    meta.ntb_timestamp = r.meta.timestamp;
    meta.arrival_us = r.arrival_us;
    meta.net_id = r.mpdu.net_id;
    meta.channel = r.meta.channel;
    meta.is_rf = r.meta.is_rf;
    meta.protocol = entry_protocol_id(r.protocol);
    meta.accepted = r.accept;
    meta.sof_kind = quint32(r.mpdu.sof_kind);
    return meta;
}

/// @brief fake-host 模式:按清单声明发 Hello,收到的 feed 解码后写 feed.jsonl
int fake_host_main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QStringList a = QCoreApplication::arguments();
    const int si = a.indexOf(QStringLiteral("--socket"));
    const int pi = a.indexOf(QStringLiteral("--plugin"));
    if (si < 0 || pi < 0 || si + 1 >= a.size() || pi + 1 >= a.size()) return 2;
    const QString dir = a.at(pi + 1);
    QFile mf(dir + QStringLiteral("/plugin.json"));
    if (!mf.open(QIODevice::ReadOnly)) return 2;
    const QJsonObject m = QJsonDocument::fromJson(mf.readAll()).object();
    const QString feed_path = dir + QStringLiteral("/feed.jsonl");

    QLocalSocket s;
    QByteArray rx;
    auto send = [&](plugin_ipc::MsgType t, const QByteArray& p) {
        const QByteArray f = plugin_ipc::encode_frame(static_cast<quint8>(t), p);
        if (f.isEmpty()) { app.exit(3); return; }
        s.write(f);
        s.flush();
    };
    QObject::connect(&s, &QLocalSocket::disconnected, &app, &QCoreApplication::quit);
    QObject::connect(&s, &QLocalSocket::readyRead, [&]() {
        rx.append(s.readAll());
        for (;;) {
            QByteArray fr;
            const auto took = plugin_ipc::try_take_frame(rx, fr);
            if (took != plugin_ipc::FrameTake::Ok) {
                if (took == plugin_ipc::FrameTake::Bad) app.exit(3);
                return;
            }
            quint8 type = 0;
            QByteArray payload;
            QString err;
            if (!plugin_ipc::decode_frame(fr, &type, &payload, &err)) { app.exit(3); return; }
            const auto mt = static_cast<plugin_ipc::MsgType>(type);
            if (mt == plugin_ipc::MsgType::Ping) {
                send(plugin_ipc::MsgType::Pong, fake_host::make_pong(payload));
            } else if (mt == plugin_ipc::MsgType::HelloAck) {
                write_file(dir + QStringLiteral("/helloack.txt"), QByteArray());
            } else if (mt == plugin_ipc::MsgType::MsduInfoFeed) {
                MsduInfo msdu;
                plugin_ipc::MsduFeedMeta meta;
                if (!plugin_feed::decode_msdu_feed(payload, &msdu, &meta)) { app.exit(3); return; }
                const QByteArray line =
                    QJsonDocument(feed_json(msdu, meta)).toJson(QJsonDocument::Compact) + "\n";
                if (!append_file(feed_path, line)) { app.exit(3); return; }
            } else if (mt == plugin_ipc::MsgType::ParseRequest) {
                // Ext 夹具:回带富字段 MsduInfo 的 ParseResult;请求帧
                // 首字节 0xEE 时 present=false(断言不发 feed)。
                fake_host::pb::ParseRequest req;
                quint64 seq = 0;
                bool absent = false;
                if (plugin_ipc::parse_message(payload, &req)) {
                    seq = req.seq();
                    absent = !req.frame().data().empty() &&
                             quint8(req.frame().data()[0]) == 0xEE;
                }
                fake_host::pb::ParseResponse resp;
                resp.set_seq(seq);
                resp.set_ok(true);
                auto* r = resp.mutable_result();
                r->set_protocol(quint32(ProtocolVariant::NW_2026));
                r->set_accept(true);
                r->mutable_meta()->set_epoch_ms(1780000002000LL);
                r->mutable_meta()->set_timestamp(424242);
                r->mutable_meta()->set_channel(7);
                r->mutable_meta()->set_is_rf(true);
                r->mutable_mpdu()->set_net_id(0x123456);
                r->mutable_mpdu()->set_sof_kind(6);  // NwUlOfdmaDataNeedsTrigger
                r->set_arrival_us(2002000);
                r->set_msdu_body("ext-body-not-in-feed");
                auto* msdu = r->mutable_msdu();
                msdu->set_present(!absent);
                msdu->set_summary("ext-feed");
                msdu->set_msdu_src_tei(0x111);
                msdu->set_msdu_dst_tei(0x222);
                msdu->set_cascade(true);
                msdu->set_cascade_break_len(33);
                auto* pair = msdu->add_tei_mac_pairs();
                pair->set_tei(0x0ABC);
                pair->set_mac(0x010203040506ull);
                auto* orig = msdu->add_orig_srcs();
                orig->set_tei(0x0DEF);
                orig->set_mac(0x0A0B0C0D0E0Full);
                auto* topo = msdu->mutable_topo_event();
                topo->set_kind(fake_host::pb::TOPO_EVENT_KIND_ASSOC_IND);
                topo->set_nid(0x123456);
                topo->set_desc("ext-topo");
                auto* node = topo->add_nodes();
                node->set_tei(0x0ABC);
                node->set_mac(0x010203040506ull);
                auto* extra = msdu->add_topo_extra_events();
                extra->set_kind(fake_host::pb::TOPO_EVENT_KIND_OTHER);
                extra->set_desc("ext-extra");
                auto* root = msdu->add_tree();  // feed 必须剥掉
                root->set_name("ext-root");
                send(plugin_ipc::MsgType::ParseResponse,
                     plugin_ipc::serialize_message(resp));
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
            // 其余帧直接丢弃
        }
    });
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
        quint32 caps = 0;
    if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
    if (m.value(QStringLiteral("subscribe_msdu_info")).toBool()) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
    if (m.value(QStringLiteral("provides_windows")).toBool()) caps |= plugin_ipc::kCapabilityProvidesWindows;
    send(plugin_ipc::MsgType::Hello,
         fake_host::make_hello(m.value(QStringLiteral("name")).toString(), m.value(QStringLiteral("protocol_id")).toString(), caps));
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- A-1 probe stub: never executed\n"));
}

/// @brief 用 SerialReader 回放一个串口抓包文件,收集全部 BplcFrame(按序)
QVector<BplcFrame> collect_serial_frames(const QString& path) {
    QVector<BplcFrame> frames;
    SerialReader reader;
    QEventLoop loop;
    QObject::connect(&reader, &SerialReader::frame_ready,
                     [&](const BplcFrame& f) { frames.append(f); });
    QObject::connect(&reader, &SerialReader::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(30000, &loop, &QEventLoop::quit);
    ReaderConfig cfg;
    cfg.mode = ReaderMode::FilePlayback;
    cfg.file_path = path;
    reader.start(cfg);
    loop.exec();
    return frames;
}

/// @brief 读一个原始 MPDU 文件,包成 BplcFrame(同 learn-probe 的 files 模式)
BplcFrame frame_from_raw_mpdu(const QString& path, qint64 local_rx_ms, qint64 arrival_us) {
    QFile f(path);
    BplcFrame in;
    if (f.open(QIODevice::ReadOnly)) {
        in.data = QByteArray(1, char(0)) + f.readAll();
        in.meta.from_raw = true;
    }
    in.meta.local_rx_ms = local_rx_ms;  // 固定值:worker 与期望解析的显示时间锚一致
    in.arrival_us = arrival_us;
    return in;
}

/// @brief 一个场景:worker 与期望解析同序同态喂帧,期望 JSON 追加进 expected
/// @details worker 与 oracle 各用独立解析器 + 独立 MsduState,同序喂同帧;
///          显示上下文(row_index + local_rx_ms)两侧镜像,保证 epoch_ms 一致。
void run_scenario(const QString& protocol_id, const QVector<BplcFrame>& frames,
                  QVector<QJsonObject>& expected) {
    DispatcherWorker worker(make_builtin_parser_by_id(protocol_id));
    auto oracle = make_builtin_parser_by_id(protocol_id);
    MsduState oracle_state;
    qint64 row = 0;
    for (const BplcFrame& frame : frames) {
        worker.on_frame(frame, 0);
        ++row;
        DisplayContext ctx;
        ctx.row_index = row;
        ctx.now_ms = frame.meta.local_rx_ms > 0
            ? frame.meta.local_rx_ms
            : QDateTime::currentMSecsSinceEpoch();
        oracle->set_display_context(ctx);
        ParseResult r = oracle->parse(frame, oracle_state, ParseFilter{});
        r.meta.seg_start = frame.meta.seg_start;
        r.meta.replay_time_tag = frame.meta.replay_time_tag;
        if (r.accept && r.msdu.present)
            expected.append(feed_json(r.msdu, meta_from_result(r)));
    }
}

QVector<QJsonObject> read_feed_jsonl(const QString& path) {
    QVector<QJsonObject> lines;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return lines;
    while (!f.atEnd()) {
        const QByteArray line = f.readLine().trimmed();
        if (line.isEmpty()) continue;
        const QJsonDocument d = QJsonDocument::fromJson(line);
        if (d.isObject()) lines.append(d.object());
    }
    return lines;
}

} // namespace

// prepare_entry 桩:本探针不跑 GUI,解析线程的预构建条目只须非空
// (on_frame 会写 prepared->credit_gen 并 emit parsed,无接收者)。
// 真实现在 src/app/entrybuilder.cpp(拉 topo/插件引擎,探针不链接)。
PreparedEntryPtr prepare_entry(ParseResult&&) { return PreparedEntryPtr::create(); }

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (qstrcmp(argv[i], "--socket") == 0) return fake_host_main(argc, argv);

    if (argc < 5) {
        std::fprintf(stderr, "usage: msdu_feed_probe <nw_full.bin> <nw_empty.bin> "
                             "<craft_gather.bin> <craft_cascade.bin>\n");
        return 2;
    }
    qRegisterMetaType<BplcFrame>("BplcFrame");
    qRegisterMetaType<ReaderConfig>("ReaderConfig");

    QApplication app(argc, argv);
    const QString host = QCoreApplication::applicationDirPath() + QStringLiteral("/bplc-plugin-host");
    QFile::remove(host);
    check("fake host installed as bplc-plugin-host",
          QFile::copy(QCoreApplication::applicationFilePath(), host));
    QFile(host).setPermissions(QFile(host).permissions() | QFileDevice::ExeOwner);

    QTemporaryDir tmp;
    check("temp dir valid", tmp.isValid());
    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const QString sub_dir = plugins + QStringLiteral("/feed-subscriber");
    const QString ctrl_dir = plugins + QStringLiteral("/feed-nonsubscriber");
    check("subscriber fixture written", make_fixture(sub_dir,
          R"({"api_version":1,"name":"feed-subscriber","protocol_id":"FEED_SUB","display_name":"Feed 订阅者","display_name_en":"Feed Subscriber","entry":"parser.lua","runtime":"lua","version":"1.0.0","subscribe_msdu_info":true})"));
    check("nonsubscriber fixture written", make_fixture(ctrl_dir,
          R"({"api_version":1,"name":"feed-nonsubscriber","protocol_id":"FEED_CTRL","display_name":"Feed 对照","display_name_en":"Feed Control","entry":"parser.lua","runtime":"lua","version":"1.0.0"})"));
    const QString ext_dir = plugins + QStringLiteral("/ext-parser");
    check("ext parser fixture written", make_fixture(ext_dir,
          R"({"api_version":1,"name":"ext-parser","protocol_id":"EXT_FEED","display_name":"Ext 解析器","display_name_en":"Ext Parser","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"subscribe_msdu_info":true})"));

    auto& pm = PluginManager::instance();
    pm.load_all(plugins);
    // 两插件都握手完成(HelloAck 先到才落盘:等 helloack.txt 出现再断言)
    check("all plugins handshook",
          spin_until([&] { return QFile::exists(sub_dir + QStringLiteral("/helloack.txt")) &&
                                  QFile::exists(ctrl_dir + QStringLiteral("/helloack.txt")) &&
                                  QFile::exists(ext_dir + QStringLiteral("/helloack.txt")); }, 20000));
    check("subscriber capabilities = subscribe bit only",
          pm.plugin_capabilities(QStringLiteral("FEED_SUB")) == plugin_ipc::kCapabilitySubscribeMsduInfo);
    check("nonsubscriber capabilities = 0",
          pm.plugin_capabilities(QStringLiteral("FEED_CTRL")) == 0);

    // ---- 输入帧 ----
    const QVector<BplcFrame> nw_frames = collect_serial_frames(QString::fromLocal8Bit(argv[1])) +
                                         collect_serial_frames(QString::fromLocal8Bit(argv[2]));
    check("NW_2021 scenario: 2 serial frames collected", nw_frames.size() == 2);
    QVector<BplcFrame> nw26_frames;
    nw26_frames.append(frame_from_raw_mpdu(QString::fromLocal8Bit(argv[3]), 1780000000000LL, 1000000));
    nw26_frames.append(frame_from_raw_mpdu(QString::fromLocal8Bit(argv[4]), 1780000001000LL, 1001000));

    // ---- 驱动 worker + 期望解析 ----
    QVector<QJsonObject> expected;
    run_scenario(QStringLiteral("NW_2021"), nw_frames, expected);
    run_scenario(QStringLiteral("NW_2026"), nw26_frames, expected);
    check("expected feeds: 3 (NW_2021 present==true x1 + NW_2026 x2)",
          expected.size() == 3);

    // ---- 等 feed 落盘(经 manager IPC 线程 + socket,最佳努力,须自旋等) ----
    const QString sub_feed = sub_dir + QStringLiteral("/feed.jsonl");
    const QString ctrl_feed = ctrl_dir + QStringLiteral("/feed.jsonl");
    check("subscriber received exactly 3 feeds",
          spin_until([&] { return read_feed_jsonl(sub_feed).size() == 3; }, 20000));
    const QVector<QJsonObject> got = read_feed_jsonl(sub_feed);
    for (int i = 0; i < expected.size() && i < got.size(); ++i) {
        if (got[i] != expected[i]) {
            std::printf("  feed #%d mismatch:\n    got:      %s\n    expected: %s\n", i,
                        qPrintable(QString::fromUtf8(QJsonDocument(got[i]).toJson(QJsonDocument::Compact))),
                        qPrintable(QString::fromUtf8(QJsonDocument(expected[i]).toJson(QJsonDocument::Compact))));
        }
        char name[64];
        std::snprintf(name, sizeof(name), "feed #%d field-for-field == direct parse", i);
        check(name, got[i] == expected[i]);
    }
    check("nonsubscriber received nothing",
          !QFile::exists(ctrl_feed) || read_feed_jsonl(ctrl_feed).isEmpty());

    // ---- Ext 场景:生效外置解析器的 ParseResult.MsduInfo 照常广播 ----
    auto ext_parser = make_plugin_parser(QStringLiteral("EXT_FEED"));
    check("ext parser proxy created", ext_parser != nullptr);
    if (ext_parser) {
        DispatcherWorker ext_worker(std::move(ext_parser));
        BplcFrame ext_frame;
        ext_frame.data = QByteArray::fromHex("3c000102");
        ext_frame.meta.local_rx_ms = 1780000002000LL;
        ext_frame.arrival_us = 2002000;
        ext_worker.on_frame(ext_frame, 0);
        check("subscriber received ext feed (4th)",
              spin_until([&] { return read_feed_jsonl(sub_feed).size() == 4; }, 20000));
        const QVector<QJsonObject> got_ext = read_feed_jsonl(sub_feed);
        if (got_ext.size() == 4) {
            const QJsonObject meta = got_ext[3].value(QStringLiteral("meta")).toObject();
            const QJsonObject msdu = got_ext[3].value(QStringLiteral("msdu")).toObject();
            check("ext feed meta.protocol carries plugin bit",
                  meta.value(QStringLiteral("protocol")).toInt() ==
                      (kProtocolNw2026 | kProtocolPluginBit));
            check("ext feed meta.sof_kind roundtrips",
                  meta.value(QStringLiteral("sof_kind")).toInt() == 6);
            check("ext feed meta net_id/epoch/arrival/channel/is_rf",
                  meta.value(QStringLiteral("net_id")).toInt() == 0x123456 &&
                  meta.value(QStringLiteral("epoch_ms")).toVariant().toLongLong() == 1780000002000LL &&
                  meta.value(QStringLiteral("arrival_us")).toVariant().toLongLong() == 2002000 &&
                  meta.value(QStringLiteral("channel")).toInt() == 7 &&
                  meta.value(QStringLiteral("is_rf")).toBool());
            check("ext feed msdu summary/tei/cascade",
                  msdu.value(QStringLiteral("summary")).toString() == QStringLiteral("ext-feed") &&
                  msdu.value(QStringLiteral("msdu_src_tei")).toInt() == 0x111 &&
                  msdu.value(QStringLiteral("msdu_dst_tei")).toInt() == 0x222 &&
                  msdu.value(QStringLiteral("cascade")).toBool() &&
                  msdu.value(QStringLiteral("cascade_break_len")).toInt() == 33);
            const QJsonArray pairs = msdu.value(QStringLiteral("tei_mac_pairs")).toArray();
            check("ext feed learning pair roundtrips",
                  pairs.size() == 1 &&
                  pairs[0].toObject().value(QStringLiteral("tei")).toInt() == 0x0ABC &&
                  pairs[0].toObject().value(QStringLiteral("mac")).toVariant().toLongLong() ==
                      0x010203040506LL);
            const QJsonArray orig = msdu.value(QStringLiteral("orig_srcs")).toArray();
            check("ext feed orig_srcs roundtrips",
                  orig.size() == 1 &&
                  orig[0].toObject().value(QStringLiteral("tei")).toInt() == 0x0DEF);
            const QJsonObject topo = msdu.value(QStringLiteral("topo_event")).toObject();
            check("ext feed topo event roundtrips",
                  topo.value(QStringLiteral("kind")).toInt() ==
                      static_cast<int>(TopoEventKind::AssocInd) &&
                  topo.value(QStringLiteral("desc")).toString() == QStringLiteral("ext-topo") &&
                  topo.value(QStringLiteral("nodes")).toArray().size() == 1);
            check("ext feed topo_extra_events roundtrips",
                  msdu.value(QStringLiteral("topo_extra_events")).toArray().size() == 1);
        }
        // 解析器自己订阅:收到自己帧的广播(不特判来源);内置场景的
        // 3 条它同样收到,故 ext 自身 feed.jsonl 应为 4 条。
        const QString ext_feed = ext_dir + QStringLiteral("/feed.jsonl");
        check("ext parser received own broadcast too",
              spin_until([&] { return read_feed_jsonl(ext_feed).size() == 4; }, 20000));
        // present=false 的外置结果不发
        BplcFrame absent_frame = ext_frame;
        absent_frame.data = QByteArray::fromHex("ee000102");
        ext_worker.on_frame(absent_frame, 0);
        spin_for(1000);
        check("ext present=false not fed",
              read_feed_jsonl(sub_feed).size() == 4);
        check("nonsubscriber still received nothing",
              !QFile::exists(ctrl_feed) || read_feed_jsonl(ctrl_feed).isEmpty());
    }

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
