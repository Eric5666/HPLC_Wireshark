/// @file ext_topo_probe.cpp
/// @brief 字段契约 P2:Ext 解析器 → TOPO 端到端探针
/// @details 机制同 msdu-feed 探针:可执行文件自复制为 bplc-plugin-host,
///          --socket 进入 fake-host 模式,按请求帧首字节 opcode 回不同
///          ParseResult(进程外 socket 路径,真实 PluginManager +
///          PluginParserProxy)。主程序侧把 ParseResult 按
///          prepare_entry 同口径组 PacketEntry,经 make_topo_frame_input
///          喂真实 TopoReplayWorker(同线程直调 submit_frame,快照经
///          live_state_changed 同步捕获),断言 TOPO 状态:
///          - 外置 topo 事件驱动节点入网中/在线/离线,在网数口径
///            (只算 status==Online 的 STA,不含 CCO TEI=1/入网中/离线);
///          - topo_extra_events 同帧多事件;
///          - 不填 topo_event(+simple_head)不产生幻影、不假复活;
///          - 显式 kind=OTHER(裸填/契约填)+simple_head 不假复活;
///          - 真实信道观测(simple_head)正常复活,路径不回归;
///          - 普通数据帧发送方身份复活(B2 口径)、断电离线/上电只记录;
///          - net_id=0 总闸、空 extra 元素无幻影重启事件;
///          - 导出往返变体:raw_wire/payload_for_log 回填与否决定
///            .bin/裸 hex 导出是否跳帧(契约钉死现状)。
///          旧代码(转换层无条件转换)下:不填 topo 的 simple_head 帧
///          产生幻影 DiscoverList 并经信道旁路假复活离线节点,相关
///          断言 FAIL。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
///          必须以 ASan+UBSan 构建运行(build.sh 已加)。

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <cstdio>

#include "bplcframe.h"
#include "playbackwriter.h"
#include "plugin_ipc.h"
#include "../fake_host_proto.h"
#include "plugin_manager.h"
#include "plugin_parser_proxy.h"
#include "topo_input.h"
#include "topo_worker.h"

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

// ---- 场景常量(fake host 与主程序共用) ----
constexpr quint32 kNid = 0x00ABCD;
constexpr quint64 kMacCco = 0x001122334455ULL;
constexpr quint64 kMacA = 0xAABBCCDDEE02ULL;  // TEI 2
constexpr quint64 kMacB = 0xAABBCCDDEE03ULL;  // TEI 3
constexpr quint64 kMacC = 0xAABBCCDDEE04ULL;  // 入网中(TEI 未分配)
constexpr quint64 kMacD = 0xAABBCCDDEE05ULL;  // TEI 5(net_id=0 帧)

enum Op : quint8 {
    OpAssocReqC = 1,
    OpAssocCnfAB = 2,
    OpLeaveA = 3,
    OpNoTopoSimpleHead = 4,
    OpOtherBareSimpleHead = 5,
    OpOtherFilledSimpleHead = 6,
    OpChannelObs = 7,
    OpOrdinaryDataA = 9,
    OpPowerOffB = 10,
    OpPowerOnB = 11,
    OpDiscoverB = 12,
    OpNetId0AssocCnfD = 13,
    OpDiscoverAExtraEmptyLeaveC = 14,
    OpExportBoth = 20,
    OpExportNone = 21,
    OpExportPayloadOnly = 22,
    OpExportRawOnly = 23,
};

namespace pb = fake_host::pb;

// 契约填法:msdu 哨兵显式写(见 plugin_wire.proto MsduInfo 注释)
void fill_msdu_sentinels(pb::MsduInfo* m) {
    m->set_present(true);
    m->set_msdu_src_tei(-1);
    m->set_msdu_dst_tei(-1);
    m->set_msdu_send_type(-1);
    m->set_restart_count(0xFF);
    m->set_broadcast_direction(0xFF);
    m->set_route_hops_left(0xFF);
    m->set_business_id(0xFF);
    m->set_app_packet_type(0xFF);
    m->set_mme_type(0xFFFF);
    m->set_trans_direction_flag(0xFF);
    m->set_total_len(-1);
    m->set_cascade_break_len(-1);
}

// 契约填法:topo_event 哨兵显式写(见 plugin_wire.proto TopoEvent 注释)
void fill_topo_sentinels(pb::TopoEvent* t) {
    t->set_proxy_tei(0xFFFF);
    t->set_proxy_up_rate(-1);
    t->set_proxy_down_rate(-1);
    t->set_min_link_rate(-1);
    t->set_link_type(-1);
    t->set_module_type(0xFF);
    t->set_proxy_comm_rate(-1);
    t->set_proxy_down_comm_rate(-1);
    t->set_min_comm_rate(-1);
    t->set_restart_count(-1);
    t->set_frame_index(-1);
}

void add_node(pb::TopoEvent* t, quint32 tei, quint64 mac) {
    auto* n = t->add_nodes();
    n->set_tei(tei);
    n->set_mac(mac);
}
void add_route(pb::TopoEvent* t, quint32 child, quint32 parent) {
    auto* r = t->add_routes();
    r->set_tei(child);
    r->set_value(int(parent));
}

/// @brief fake-host 模式:按 opcode 回 ParseResult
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
            } else if (mt == plugin_ipc::MsgType::ParseRequest) {
                pb::ParseRequest req;
                quint64 seq = 0;
                quint8 op = 0;
                if (plugin_ipc::parse_message(payload, &req)) {
                    seq = req.seq();
                    if (!req.frame().data().empty())
                        op = quint8(req.frame().data()[0]);
                }
                pb::ParseResponse resp;
                resp.set_seq(seq);
                resp.set_ok(true);
                auto* r = resp.mutable_result();
                r->set_protocol(quint32(ProtocolVariant::NW_2026));
                r->set_accept(true);
                r->mutable_meta()->set_epoch_ms(1780000000000LL);
                r->mutable_mpdu()->set_net_id(kNid);
                r->mutable_mpdu()->set_src_tei(1);
                r->mutable_mpdu()->set_dst_tei(0xFFF);
                auto* msdu = r->mutable_msdu();
                fill_msdu_sentinels(msdu);
                switch (op) {
                case OpAssocReqC: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_ASSOC_REQ);
                    add_node(t, 0, kMacC);
                    t->set_desc("assoc-req-c");
                    break;
                }
                case OpAssocCnfAB: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_ASSOC_CNF);
                    t->set_cco_mac(kMacCco);
                    add_node(t, 2, kMacA);
                    add_route(t, 2, 1);
                    t->set_desc("assoc-cnf-a");
                    auto* x = msdu->add_topo_extra_events();
                    fill_topo_sentinels(x);
                    x->set_kind(pb::TOPO_EVENT_KIND_ASSOC_CNF);
                    add_node(x, 3, kMacB);
                    add_route(x, 3, 1);
                    x->set_desc("assoc-cnf-b-extra");
                    break;
                }
                case OpLeaveA: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_LEAVE_IND);
                    add_node(t, 2, kMacA);
                    t->add_leaves(kMacA);
                    t->set_desc("leave-a");
                    break;
                }
                case OpNoTopoSimpleHead:
                    // 不填 topo_event(插件自然写法)+ simple_head
                    msdu->set_simple_head(true);
                    r->mutable_mpdu()->set_src_tei(2);
                    break;
                case OpOtherBareSimpleHead:
                    // 显式 kind=OTHER,标量全未填(proxy_tei 读作 0)
                    msdu->set_simple_head(true);
                    r->mutable_mpdu()->set_src_tei(2);
                    msdu->mutable_topo_event()->set_kind(pb::TOPO_EVENT_KIND_OTHER);
                    break;
                case OpOtherFilledSimpleHead: {
                    msdu->set_simple_head(true);
                    r->mutable_mpdu()->set_src_tei(2);
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_OTHER);
                    break;
                }
                case OpChannelObs: {
                    // 真实信道观测:站点属性 proxy=1 + 邻居接收率
                    msdu->set_simple_head(true);
                    r->mutable_mpdu()->set_src_tei(2);
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_OTHER);
                    t->set_proxy_tei(1);
                    auto* nr = t->add_neighbor_rates();
                    nr->set_tei(3);
                    nr->set_value(90);
                    break;
                }
                case OpOrdinaryDataA:
                    // 普通数据帧:无 topo 事件,发送方身份吻合离线节点
                    msdu->set_msdu_src_tei(2);
                    msdu->set_msdu_src_mac(kMacA);
                    r->mutable_mpdu()->set_src_tei(2);
                    break;
                case OpPowerOffB: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_POWER_OFF);
                    add_node(t, 3, 0);  // 位图方式:只有 TEI
                    t->set_desc("power-off-b");
                    break;
                }
                case OpPowerOnB: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_POWER_ON);
                    t->add_leaves(kMacB);
                    t->set_desc("power-on-b");
                    break;
                }
                case OpDiscoverB: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_DISCOVER_LIST);
                    t->set_cco_mac(kMacCco);
                    add_node(t, 3, kMacB);
                    add_route(t, 3, 1);
                    t->set_desc("discover-b");
                    break;
                }
                case OpNetId0AssocCnfD: {
                    r->mutable_mpdu()->set_net_id(0);  // TOPO 总闸关
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_ASSOC_CNF);
                    add_node(t, 5, kMacD);
                    add_route(t, 5, 1);
                    break;
                }
                case OpDiscoverAExtraEmptyLeaveC: {
                    auto* t = msdu->mutable_topo_event();
                    fill_topo_sentinels(t);
                    t->set_kind(pb::TOPO_EVENT_KIND_DISCOVER_LIST);
                    t->set_cco_mac(kMacCco);
                    add_node(t, 2, kMacA);
                    add_route(t, 2, 1);
                    msdu->add_topo_extra_events();  // 空元素
                    auto* x = msdu->add_topo_extra_events();
                    fill_topo_sentinels(x);
                    x->set_kind(pb::TOPO_EVENT_KIND_LEAVE_IND);
                    x->add_leaves(kMacC);
                    break;
                }
                case OpExportBoth:
                    r->set_raw_wire(std::string("\x3c\x01\x02\x3e", 4));
                    r->set_payload_for_log("mpdu-payload-both");
                    break;
                case OpExportNone:
                    break;  // raw_wire/payload_for_log 都不回填
                case OpExportPayloadOnly:
                    r->set_payload_for_log("mpdu-payload-only");
                    break;
                case OpExportRawOnly:
                    r->set_raw_wire(std::string("\x3c\x05\x06\x3e", 4));
                    break;
                default:
                    break;
                }
                send(plugin_ipc::MsgType::ParseResponse,
                     plugin_ipc::serialize_message(resp));
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
        }
    });
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    quint32 caps = 0;
    if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
    if (m.value(QStringLiteral("subscribe_msdu_info")).toBool()) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
    if (m.value(QStringLiteral("provides_windows")).toBool()) caps |= plugin_ipc::kCapabilityProvidesWindows;
    send(plugin_ipc::MsgType::Hello,
         fake_host::make_hello(m.value(QStringLiteral("name")).toString(),
                               m.value(QStringLiteral("protocol_id")).toString(), caps));
    return app.exec();
}

bool counts_eq(const TopoState& st, int online, int going, int offline) {
    const TopoOnlineCounts c = st.online_counts();
    return c.online == online && c.online_going == going && c.offline == offline;
}

bool status_is(const TopoState& st, quint16 tei, NodeStatus s) {
    const auto it = st.nodes.constFind(tei);
    return it != st.nodes.constEnd() && it->status == s;
}

int events_of_kind(const TopoState& st, TopoEventKind k) {
    int n = 0;
    for (const TopoEvent& e : st.events)
        if (e.kind == k) ++n;
    return n;
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (qstrcmp(argv[i], "--socket") == 0) return fake_host_main(argc, argv);

    QApplication app(argc, argv);
    const QString host = QCoreApplication::applicationDirPath() + QStringLiteral("/bplc-plugin-host");
    QFile::remove(host);
    check("fake host installed as bplc-plugin-host",
          QFile::copy(QCoreApplication::applicationFilePath(), host));
    QFile(host).setPermissions(QFile(host).permissions() | QFileDevice::ExeOwner);

    QTemporaryDir tmp;
    check("temp dir valid", tmp.isValid());
    const QString plugin_dir = tmp.path() + QStringLiteral("/plugins/ext-topo");
    QDir().mkpath(plugin_dir);
    check("fixture written",
          write_file(plugin_dir + QStringLiteral("/plugin.json"),
                     R"({"api_version":1,"name":"ext-topo","protocol_id":"EXT_TOPO","display_name":"Ext TOPO","display_name_en":"Ext TOPO","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})")
          && write_file(plugin_dir + QStringLiteral("/parser.lua"),
                        QByteArrayLiteral("-- ext-topo probe stub: never executed\n")));

    auto& pm = PluginManager::instance();
    pm.load_all(tmp.path() + QStringLiteral("/plugins"));
    check("ext parser handshook",
          spin_until([&] { return QFile::exists(plugin_dir + QStringLiteral("/helloack.txt")); }, 20000));
    auto parser = make_plugin_parser(QStringLiteral("EXT_TOPO"));
    check("ext parser proxy created", parser != nullptr);
    if (!parser) return 1;

    // 真实 TOPO worker(同线程直调,快照同步捕获)
    TopoReplayWorker worker;
    TopoState snapshot;
    bool have_snapshot = false;
    QObject::connect(&worker, &TopoReplayWorker::live_state_changed, &app,
                     [&](quint32 nid, const TopoState& st) {
                         if (nid == kNid) { snapshot = st; have_snapshot = true; }
                     });
    // 每帧后 publish 全量快照:普通数据帧复活不置 changed(不发
    // live_state_changed),靠 publish 拿到 worker 当前真值再断言。
    QObject::connect(&worker, &TopoReplayWorker::live_states_reset, &app,
                     [&](const TopoStateMap& states) {
                         const auto it = states.constFind(kNid);
                         if (it != states.constEnd()) {
                             snapshot = it.value();
                             have_snapshot = true;
                         }
                     });
    worker.initialize();

    MsduState msdu_state;
    qint64 frame_index = 0;
    // 解析一帧并按 prepare_entry 同口径组条目喂 TOPO;返回 ParseResult
    auto feed = [&](quint8 op) {
        BplcFrame in;
        in.data = QByteArray(1, char(op));
        in.meta.local_rx_ms = 1780000000000LL + frame_index * 1000;
        in.arrival_us = frame_index * 1000000;
        ParseResult r = parser->parse(in, msdu_state, ParseFilter{});
        PacketEntry e;
        e.index = int(++frame_index);
        e.epoch_ms = 1780000000000LL + frame_index * 1000;
        e.accepted = r.accept;
        e.meta = r.meta;
        e.mpdu = r.mpdu;
        e.protocol = entry_protocol_id(r.protocol);
        e.msdu = r.msdu;
        e.beacon = r.beacon;
        e.raw_wire = r.raw_wire;
        e.raw_bytes = r.payload_for_log;
        worker.submit_frame(make_topo_frame_input(e));
        worker.publish_live_snapshot();
        return r;
    };

    // 1) 关联请求(TEI 未分配)→ 入网中(pending),在网数 0
    feed(OpAssocReqC);
    check("assoc-req: pending counts as joining, online=0",
          have_snapshot && snapshot.pending.contains(kMacC)
          && counts_eq(snapshot, 0, 1, 0));
    // 2) 关联确认 A + extra 事件关联确认 B → 在线 2,CCO 不计
    feed(OpAssocCnfAB);
    check("assoc-cnf + extra: A/B online, CCO not counted",
          status_is(snapshot, 2, NodeStatus::Online)
          && status_is(snapshot, 3, NodeStatus::Online)
          && snapshot.nodes.contains(kTeiCco)
          && counts_eq(snapshot, 2, 1, 0));
    // 3) 离网指示 A → 离线 1
    feed(OpLeaveA);
    check("leave-ind: A offline",
          status_is(snapshot, 2, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1));
    const int events_before = snapshot.events.size();
    const int nodes_before = snapshot.nodes.size();
    // 4) 不填 topo_event + simple_head:无幻影、无假复活
    {
        ParseResult r = feed(OpNoTopoSimpleHead);
        check("no topo_event: result kind=Other with sentinels",
              r.msdu.topo_event.kind == TopoEventKind::Other
              && r.msdu.topo_event.proxy_tei == kTeiInvalid
              && r.msdu.topo_event.restart_count == -1);
        check("no topo_event + simple_head: A stays offline, no phantom",
              status_is(snapshot, 2, NodeStatus::Offline)
              && counts_eq(snapshot, 1, 1, 1)
              && snapshot.nodes.size() == nodes_before
              && snapshot.events.size() == events_before);
    }
    // 5) 显式 kind=OTHER 裸填(proxy_tei 读作 0)+ simple_head:不假复活
    feed(OpOtherBareSimpleHead);
    check("bare OTHER + simple_head: A stays offline",
          status_is(snapshot, 2, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1)
          && snapshot.events.size() == events_before);
    // 6) 显式 kind=OTHER 契约填(哨兵齐)+ simple_head:不假复活
    feed(OpOtherFilledSimpleHead);
    check("filled OTHER + simple_head: A stays offline",
          status_is(snapshot, 2, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1)
          && snapshot.events.size() == events_before);
    // 7) 真实信道观测:复活 A,parent 校正为 proxy=1,留复活记录
    feed(OpChannelObs);
    check("channel observation revives A with parent=proxy",
          status_is(snapshot, 2, NodeStatus::Online)
          && snapshot.nodes.value(2).parent_tei == 1
          && counts_eq(snapshot, 2, 1, 0)
          && events_of_kind(snapshot, TopoEventKind::ChannelInfo) == 1);
    // 8) A 再离线
    feed(OpLeaveA);
    check("leave-ind again: A offline",
          status_is(snapshot, 2, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1));
    // 9) 普通数据帧发送方身份吻合 → 复活(B2 口径)
    feed(OpOrdinaryDataA);
    check("ordinary data frame revives sender node",
          status_is(snapshot, 2, NodeStatus::Online)
          && counts_eq(snapshot, 2, 1, 0));
    // 10) 断电事件(位图 TEI)→ B 离线
    feed(OpPowerOffB);
    check("power-off: B offline",
          status_is(snapshot, 3, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1));
    // 11) 上电事件只记录,不复活
    feed(OpPowerOnB);
    check("power-on: recorded only, B stays offline",
          status_is(snapshot, 3, NodeStatus::Offline)
          && counts_eq(snapshot, 1, 1, 1)
          && events_of_kind(snapshot, TopoEventKind::PowerOn) == 1);
    // 12) 发现列表带 B → 在线
    feed(OpDiscoverB);
    check("discover-list: B online again",
          status_is(snapshot, 3, NodeStatus::Online)
          && counts_eq(snapshot, 2, 1, 0));
    // 13) net_id=0 总闸:事件不进 TOPO
    feed(OpNetId0AssocCnfD);
    check("net_id=0: event dropped, no node D",
          !snapshot.nodes.contains(5) && counts_eq(snapshot, 2, 1, 0));
    // 14) 空 extra 元素无幻影;extra 离网清 pending
    feed(OpDiscoverAExtraEmptyLeaveC);
    check("empty extra element: no phantom restart event, pending cleared",
          counts_eq(snapshot, 2, 0, 0)
          && events_of_kind(snapshot, TopoEventKind::CcoRestart) == 0
          && events_of_kind(snapshot, TopoEventKind::StaRestart) == 0);

    // ---- 导出往返变体(钉死 raw_wire/payload_for_log 回填口径) ----
    auto export_entry = [&](quint8 op) {
        BplcFrame in;
        in.data = QByteArray(1, char(op));
        ParseResult r = parser->parse(in, msdu_state, ParseFilter{});
        PacketEntry e;
        e.index = 1;
        e.epoch_ms = 1780000000000LL;
        e.accepted = r.accept;
        e.meta = r.meta;
        e.mpdu = r.mpdu;
        e.protocol = entry_protocol_id(r.protocol);
        e.msdu = r.msdu;
        e.raw_wire = r.raw_wire;
        e.raw_bytes = r.payload_for_log;
        return e;
    };
    {
        const PacketEntry e = export_entry(OpExportBoth);
        check("export both filled: bin carries raw_wire, hex non-empty",
              playback::build_playback_bin({e}).contains(e.raw_wire)
              && !playback::build_raw_hex_text({e}).isEmpty());
    }
    {
        const PacketEntry e = export_entry(OpExportNone);
        check("export neither filled: bin and hex skip the frame",
              playback::build_playback_bin({e}).isEmpty()
              && playback::build_raw_hex_text({e}).isEmpty());
    }
    {
        const PacketEntry e = export_entry(OpExportPayloadOnly);
        check("export payload only: bin rebuilt from payload, hex non-empty",
              playback::build_playback_bin({e}).contains(e.raw_bytes)
              && !playback::build_raw_hex_text({e}).isEmpty());
    }
    {
        const PacketEntry e = export_entry(OpExportRawOnly);
        check("export raw only: bin carries raw_wire, hex skips the frame",
              playback::build_playback_bin({e}).contains(e.raw_wire)
              && playback::build_raw_hex_text({e}).isEmpty());
    }

    worker.shutdown();
    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
