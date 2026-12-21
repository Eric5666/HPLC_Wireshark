/// @file ipc_decode_probe.cpp
/// @brief 插件 IPC 反序列化防护回归探针(proto 口径:字段树预算 + 损坏响应停用)
/// @details 插件宿主进程不可信:它发来的 ParseResponse 在主程序里经
///   protobuf 解析 + plugin_proto_convert 转换。防护面:
///   - 字段树深度 64 / 节点 10000 预算(转换层),超限 ⇒ 损坏响应停用;
///   - 极深嵌套:protobuf 解析器递归上限先行拒绝,不栈溢出;
///   - 长度前缀声明巨额(0xFFFFFFFD)而实际截断:解析失败,不巨额分配;
///   - 截断:切在长度定界字段中间必解析失败;切在字段边界只会得到
///     不完整的部分结果(绝不等于完整结果),不崩溃。
///   ① 单元部分(每例 fork 子进程解码,子进程 RLIMIT_AS=1 GiB;ASan 构建不设上限):
///     完整往返、64/10000 为界、65/10001、极深嵌套、各字段巨额长度、截断。
///   ② 端到端:本程序复制为 bplc-plugin-host 充当恶意宿主(按插件目录里的 response.bin
///     回 ParseResponse),PluginManager 真实收包:合法响应照常;损坏响应 ⇒ parse 失败、
///     插件被停用(状态 protocol-error-disabled)、主程序不崩。
///   预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
#include "ipc/plugin_ipc.h"
#include "ipc/plugin_proto_convert.h"
#include "manager/plugin_manager.h"
#include "../fake_host_proto.h"

#include <QApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <atomic>
#include <cstdio>
#include <functional>
#include <new>
#ifdef Q_OS_UNIX
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__SANITIZE_ADDRESS__)
#define PROBE_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PROBE_ASAN 1
#endif
#endif

namespace pbmsg = ::bplc::plugin::ipc;

static int g_fails = 0;
static void check(const QByteArray& name, bool ok, const QByteArray& detail = QByteArray()) {
    std::printf("%-66s %s%s%s\n", name.constData(), ok ? "PASS" : "FAIL",
                detail.isEmpty() ? "" : "  ", detail.constData());
    std::fflush(stdout);
    if (!ok) ++g_fails;
}

// ---------------------------------------------------------------- 编码工具
static MsduFieldNode node(const QString& n, const QString& v = QString(), int rs = 0, int rl = 0) {
    MsduFieldNode x; x.name = n; x.value = v; x.rel_start = rs; x.rel_len = rl; return x;
}

/// 基准 ParseResult:每个容器放一个独特图样
static ParseResult base_result() {
    ParseResult r;
    r.accept = true;
    r.meta.timestamp = 0x01020304;
    r.mpdu.frame_type = 1;
    r.mpdu.pb_heads = {0xA1, 0xB2, 0xC3, 0xD4, 0xE5};
    r.mpdu.pb_crc_oks = {true, false, false, true, true, true, false, true, false, false, true};
    r.msdu_body = QByteArray("\x11\x22\x33", 3);
    r.msdu.present = true;
    r.msdu.summary = QStringLiteral("probe");
    MsduFieldNode parent = node(QStringLiteral("@@PARENT@@"), QStringLiteral("p"), 1, 2);
    parent.severity = 2;
    MsduFieldNode child = node(QStringLiteral("@@CHILD@@"), QStringLiteral("c"), 3, 4);
    child.severity = 3;
    parent.children << child;
    r.msdu.tree << node(QStringLiteral("@@TREE@@")) << parent;
    r.msdu.tei_mac_pairs = {{0x0ABC, 0x0102030405060708ull}};
    r.msdu.topo_event.nodes = {{0x0DEF, 0x1112131415161718ull}};
    r.msdu.topo_event.routes = {{0x7A01, 0x7A02}, {0x7A03, 0x7A04}};
    r.msdu.topo_event.up_routes = {{0x7B01, 0x7B02}};
    r.msdu.topo_event.neighbor_teis = {0x6C01, 0x6C02, 0x6C03};
    r.msdu.topo_event.leaves = {0x2122232425262728ull};
    CommRateInfo cr; cr.tei = 0x5E01; cr.down = 0x33; cr.up = 0x44;
    r.msdu.topo_event.comm_rates = {cr};
    r.msdu.topo_event.desc = QStringLiteral("d");
    r.beacon.tree << node(QStringLiteral("beacon"), QStringLiteral("b"));
    DissectField dp(QStringLiteral("@@DPAR@@"), QStringLiteral("v"), 0, 1);
    dp.children << DissectField(QStringLiteral("@@DCHILD@@"), QStringLiteral("w"), 1, 1);
    r.dissect_fields << DissectField(QStringLiteral("@@DIS@@"), QString(), 0, 0) << dp;
    r.reject_reason = QStringLiteral("none");
    return r;
}

/// ParseResponse proto 载荷(seq=0 占位,fake host 回包时改真 seq)
static QByteArray payload_of(const ParseResult& r) {
    pbmsg::ParseResponse resp;
    resp.set_ok(true);
    plugin_proto::to_proto(r, resp.mutable_result());
    MsduState m; m.buffer = QByteArray("\x01\x02", 2); m.received_count = 1;
    plugin_proto::to_proto(m, resp.mutable_msdu_state());
    return plugin_ipc::serialize_message(resp);
}

/// varint 编码(手写畸形帧用)
static QByteArray varint(quint64 v) {
    QByteArray b;
    do {
        char c = char(v & 0x7F);
        v >>= 7;
        if (v) c = char(c | 0x80);
        b.append(c);
    } while (v);
    return b;
}
/// 长度定界字段:tag + 长度 + 正文
static QByteArray len_field(int field_no, const QByteArray& body) {
    return varint(quint64(field_no << 3 | 2)) + varint(quint64(body.size())) + body;
}
/// 声明巨额长度但正文截断的字段
static QByteArray huge_len_field(int field_no, quint32 declared) {
    return varint(quint64(field_no << 3 | 2)) + varint(declared) + QByteArray(8, 'x');
}
/// 极深嵌套 FieldNode 链的原始字节(levels 层,每层一个 children=字段4),
/// 包进 ParseResponse.result.msdu.tree;由内向外迭代构造,不递归
static QByteArray deep_chain_payload(int levels) {
    QByteArray cur;   // 最内层空 FieldNode
    for (int i = 1; i < levels; ++i) cur = len_field(4, cur);
    const QByteArray msdu = len_field(23, cur);          // MsduInfo.tree
    const QByteArray result = len_field(5, msdu);        // ParseResult.msdu
    QByteArray resp = varint(2 << 3 | 0) + varint(1);    // ok=true
    resp += len_field(3, result);                        // ParseResponse.result
    return resp;
}

// ---------------------------------------------------------------- 子进程解码
enum : int { kRejected = 10, kAccepted = 11, kBadAlloc = 12, kMismatch = 13 };

static bool same_tree(const QVector<MsduFieldNode>& a, const QVector<MsduFieldNode>& b) {
    if (a.size() != b.size()) return false;
    for (int i = 0; i < a.size(); ++i)
        if (a[i].name != b[i].name || a[i].value != b[i].value || a[i].rel_start != b[i].rel_start ||
            a[i].rel_len != b[i].rel_len || a[i].severity != b[i].severity ||
            !same_tree(a[i].children, b[i].children))
            return false;
    return true;
}
static bool same_dissect(const QVector<DissectField>& a, const QVector<DissectField>& b) {
    if (a.size() != b.size()) return false;
    for (int i = 0; i < a.size(); ++i)
        if (a[i].name != b[i].name || a[i].value != b[i].value || a[i].start != b[i].start ||
            a[i].len != b[i].len || a[i].severity != b[i].severity ||
            !same_dissect(a[i].children, b[i].children))
            return false;
    return true;
}
static bool same_result(const ParseResult& a, const ParseResult& b) {
    const TopoEvent& x = a.msdu.topo_event; const TopoEvent& y = b.msdu.topo_event;
    auto cr_eq = [](const QVector<CommRateInfo>& p, const QVector<CommRateInfo>& q) {
        if (p.size() != q.size()) return false;
        for (int i = 0; i < p.size(); ++i)
            if (p[i].tei != q[i].tei || p[i].down != q[i].down || p[i].up != q[i].up) return false;
        return true;
    };
    auto tm_eq = [](const QVector<TeiMacPair>& p, const QVector<TeiMacPair>& q) {
        if (p.size() != q.size()) return false;
        for (int i = 0; i < p.size(); ++i) if (p[i].tei != q[i].tei || p[i].mac != q[i].mac) return false;
        return true;
    };
    return a.meta.timestamp == b.meta.timestamp && a.mpdu.pb_heads == b.mpdu.pb_heads &&
           a.mpdu.pb_crc_oks == b.mpdu.pb_crc_oks && a.msdu_body == b.msdu_body &&
           a.msdu.summary == b.msdu.summary && same_tree(a.msdu.tree, b.msdu.tree) &&
           same_tree(a.beacon.tree, b.beacon.tree) && tm_eq(a.msdu.tei_mac_pairs, b.msdu.tei_mac_pairs) &&
           tm_eq(x.nodes, y.nodes) && x.routes == y.routes && x.up_routes == y.up_routes &&
           x.neighbor_teis == y.neighbor_teis && x.leaves == y.leaves && cr_eq(x.comm_rates, y.comm_rates) &&
           x.desc == y.desc && a.reject_reason == b.reject_reason && a.accept == b.accept &&
           same_dissect(a.dissect_fields, b.dissect_fields);
}

/// 子进程体:proto 解析 + 转换;expect 非空时还要逐字段相等
static int decode_body(const QByteArray& payload, const ParseResult* expect) {
    try {
        pbmsg::ParseResponse resp;
        if (!plugin_ipc::parse_message(payload, &resp)) return kRejected;
        ParseResult r;
        MsduState m;
        if (!plugin_proto::from_proto(resp.result(), &r)) return kRejected;
        plugin_proto::from_proto(resp.msdu_state(), &m);
        if (expect && !same_result(r, *expect)) return kMismatch;
        return kAccepted;
    } catch (const std::bad_alloc&) {
        return kBadAlloc;
    }
}

/// fork 子进程跑 fn,返回 "rejected"/"accepted"/"bad_alloc"/"crashed: signal N"/...
static QByteArray run_forked(const std::function<int()>& fn) {
#ifdef Q_OS_UNIX
    std::fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
#ifndef PROBE_ASAN
        struct rlimit rl;
        rl.rlim_cur = rl.rlim_max = rlim_t(1) << 30;
        setrlimit(RLIMIT_AS, &rl);
#endif
        _exit(fn());
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (WIFSIGNALED(st)) return "crashed: signal " + QByteArray::number(WTERMSIG(st));
    const int c = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    switch (c) {
    case kRejected: return "rejected";
    case kAccepted: return "accepted";
    case kBadAlloc: return "bad_alloc";
    case kMismatch: return "accepted-but-mismatch";
    default: return "abnormal exit " + QByteArray::number(c);
    }
#else
    const int c = fn();
    return c == kRejected ? "rejected" : c == kAccepted ? "accepted" : c == kBadAlloc ? "bad_alloc" : "mismatch";
#endif
}

static constexpr qint64 kPayloadMax = plugin_ipc::kMaxIpcFrame - 16;

static void expect_rejected(const QByteArray& name, const QByteArray& payload) {
    if (payload.size() > kPayloadMax) { check(name, false, "payload exceeds 1 MiB frame"); return; }
    const QByteArray how = run_forked([&] { return decode_body(payload, nullptr); });
    check(name, how == "rejected", how);
}
static void expect_accepted(const QByteArray& name, const QByteArray& payload, const ParseResult& r) {
    const QByteArray how = run_forked([&] { return decode_body(payload, &r); });
    check(name, how == "accepted", how);
}

static void unit_cases() {
    std::printf("== unit: proto ParseResponse decode (forked children) ==\n");
    const ParseResult base = base_result();
    const QByteArray good = payload_of(base);
    expect_accepted("roundtrip: full ParseResult (all containers) decodes equal", good, base);
    // MsduFieldNode.severity 0-3 四档往返(msdu + beacon 树,含子节点)
    {
        ParseResult r = base;
        for (quint8 sv = 0; sv <= 3; ++sv) {
            MsduFieldNode n = node(QStringLiteral("SEV%1").arg(sv), QStringLiteral("v"), sv, 1);
            n.severity = sv;
            MsduFieldNode k = node(QStringLiteral("SEVK%1").arg(sv), QStringLiteral("k"), sv, 1);
            k.severity = quint8(3 - sv);
            n.children << k;
            r.msdu.tree << n;
            r.beacon.tree << n;
        }
        expect_accepted("roundtrip: MsduFieldNode severity 0-3 (msdu + beacon tree, children) decodes equal",
                        payload_of(r), r);
        check("wire v11 minimum supported",
              plugin_ipc::kWireFormatVersion == 11 && plugin_ipc::kMinSupportedWireVersion == 11,
              "wire=" + QByteArray::number(plugin_ipc::kWireFormatVersion));
    }

    // 64 层为界,65 层拒绝(转换层预算;proto 本身可解析)
    auto chain = [](int levels) {
        MsduFieldNode root = node(QStringLiteral("L0"));
        MsduFieldNode* cur = &root;
        for (int i = 1; i < levels; ++i) { cur->children << node(QStringLiteral("L%1").arg(i)); cur = &cur->children.last(); }
        return root;
    };
    {
        ParseResult r = base; r.msdu.tree = {chain(64)};
        expect_accepted("depth: 64-level MsduFieldNode tree accepted", payload_of(r), r);
        r.msdu.tree = {chain(65)};
        expect_rejected("depth: 65-level MsduFieldNode tree rejected", payload_of(r));
        ParseResult d = base;
        DissectField root(QStringLiteral("D0"), QString());
        DissectField* cur = &root;
        for (int i = 1; i < 65; ++i) { cur->children << DissectField(QStringLiteral("D%1").arg(i), QString()); cur = &cur->children.last(); }
        d.dissect_fields = {root};
        expect_rejected("depth: 65-level DissectField tree rejected", payload_of(d));
    }
    // 节点总数 10000 为界
    {
        ParseResult r = base; r.msdu.tree.clear();
        for (int i = 0; i < 10000; ++i) r.msdu.tree << node(QString(), QString());
        expect_accepted("nodes: 10000 MsduFieldNode accepted", payload_of(r), r);
        r.msdu.tree << node(QString(), QString());
        expect_rejected("nodes: 10001 MsduFieldNode rejected", payload_of(r));
        ParseResult d = base; d.dissect_fields.clear();
        DissectField big(QStringLiteral("root"), QString());
        for (int i = 0; i < 10000; ++i) big.children << DissectField(QString(), QString());
        d.dissect_fields << big;   // 1 + 10000 节点
        expect_rejected("nodes: 10001 DissectField (nested) rejected", payload_of(d));
    }
    // 1 MiB 帧内的极深嵌套:protobuf 递归上限拒绝,不栈溢出
    {
        const int levels = 50000;
        const QByteArray deep = deep_chain_payload(levels);
        check("craft: deep chain fits 1 MiB frame", deep.size() <= kPayloadMax,
              QByteArray::number(deep.size()) + " bytes");
        expect_rejected("deep: " + QByteArray::number(levels) + "-level FieldNode chain rejected", deep);
    }
    // 各字段声明巨额长度(0xFFFFFFFD / 1 MiB)而正文截断:解析失败,不巨额分配
    struct Huge { const char* what; QByteArray payload; };
    auto wrap_result = [](const QByteArray& result_body) {
        QByteArray resp = varint(2 << 3 | 0) + varint(1);
        resp += len_field(3, result_body);
        return resp;
    };
    const Huge huges[] = {
        {"result.msdu.tree length", wrap_result(len_field(5, huge_len_field(23, 0xFFFFFFFDu)))},
        {"result.msdu.summary length", wrap_result(len_field(5, huge_len_field(22, 0xFFFFFFFDu)))},
        {"result.mpdu.pb_heads length", wrap_result(len_field(3, huge_len_field(6, 0xFFFFFFFDu)))},
        {"result.dissect_fields length", wrap_result(huge_len_field(13, 0x00100000u))},
        {"result length", varint(2 << 3 | 0) + varint(1) + huge_len_field(3, 0xFFFFFFFDu)},
        {"msdu_state.buffer length",
         varint(2 << 3 | 0) + varint(1) + len_field(4, huge_len_field(1, 0xFFFFFFFDu))},
    };
    for (const Huge& h : huges)
        expect_rejected(QByteArray("huge length: ") + h.what + " rejected", h.payload);
    // ParseFilter(host 侧解码主程序请求)同样:巨额长度拒绝
    {
        const QByteArray b = huge_len_field(10, 0xFFFFFFFDu);   // nid_list
        const QByteArray how = run_forked([&] {
            try {
                pbmsg::ParseFilter f;
                return plugin_ipc::parse_message(b, &f) ? int(kAccepted) : int(kRejected);
            } catch (const std::bad_alloc&) { return int(kBadAlloc); }
        });
        check("huge length: ParseFilter.nid_list rejected", how == "rejected", how);
    }
    // 截断:切在字段中间必拒绝;切在边界至多部分结果,绝不等于完整结果、不崩溃
    {
        int bad = 0, tried = 0;
        QByteArray how_all;
        for (int cut = 1; cut < good.size(); cut += qMax(1, good.size() / 40)) {
            ++tried;
            const QByteArray how = run_forked([&] { return decode_body(good.left(cut), &base); });
            if (how != "rejected" && how != "accepted-but-mismatch") {
                ++bad;
                how_all += " cut=" + QByteArray::number(cut) + ":" + how;
            }
        }
        check("truncation: " + QByteArray::number(tried) +
                  " truncated payloads rejected or partial, never intact/crash",
              bad == 0, how_all);
        expect_rejected("truncation: last byte cut (inside msdu_state) rejected",
                        good.left(good.size() - 1));
    }
}

// ---------------------------------------------------------------- 恶意宿主
/// 本程序以 bplc-plugin-host 身份运行:握手后对每个 ParseRequest 回 <plugin>/response.bin
/// (可解析的 proto 改真 seq 后发;不可解析的原样发,模拟损坏响应);
/// 插件目录有 raw.bin 时改为原样写出其中的裸字节(L8:坏 Envelope/坏帧长停用原因区分)
static int fake_host_main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QStringList a = QCoreApplication::arguments();
    const int si = a.indexOf(QStringLiteral("--socket")), pi = a.indexOf(QStringLiteral("--plugin"));
    if (si < 0 || pi < 0 || si + 1 >= a.size() || pi + 1 >= a.size()) return 2;
    const QString dir = a.at(pi + 1);
    QFile mf(dir + QStringLiteral("/plugin.json")), rf(dir + QStringLiteral("/response.bin"));
    if (!mf.open(QIODevice::ReadOnly) || !rf.open(QIODevice::ReadOnly)) return 2;
    const QJsonObject m = QJsonDocument::fromJson(mf.readAll()).object();
    const QByteArray response = rf.readAll();
    QFile rawf(dir + QStringLiteral("/raw.bin"));
    const QByteArray raw = rawf.open(QIODevice::ReadOnly) ? rawf.readAll() : QByteArray();
    QLocalSocket s;
    QByteArray rx;
    auto send = [&](plugin_ipc::MsgType t, const QByteArray& p) {
        const QByteArray frame = plugin_ipc::encode_frame(static_cast<quint8>(t), p);
        if (frame.isEmpty()) { app.exit(3); return; }
        s.write(frame);
        s.flush();
    };
    QObject::connect(&s, &QLocalSocket::disconnected, &app, &QCoreApplication::quit);
    QObject::connect(&s, &QLocalSocket::readyRead, [&]() {
        rx.append(s.readAll());
        for (;;) {
            QByteArray fr;
            const auto t = plugin_ipc::try_take_frame(rx, fr);
            if (t != plugin_ipc::FrameTake::Ok) { if (t == plugin_ipc::FrameTake::Bad) app.exit(3); return; }
            quint8 type = 0;
            QByteArray payload;
            if (!plugin_ipc::decode_frame(fr, &type, &payload)) { app.exit(3); return; }
            const auto mt = plugin_ipc::MsgType(type);
            if (mt == plugin_ipc::MsgType::Ping) {
                send(plugin_ipc::MsgType::Pong, fake_host::make_pong(payload));
            } else if (mt == plugin_ipc::MsgType::ParseRequest) {
                if (!raw.isEmpty()) { s.write(raw); s.flush(); continue; }
                pbmsg::ParseRequest req;
                quint64 seq = 0;
                if (plugin_ipc::parse_message(payload, &req)) seq = req.seq();
                pbmsg::ParseResponse resp;
                if (plugin_ipc::parse_message(response, &resp)) {
                    resp.set_seq(seq);
                    send(plugin_ipc::MsgType::ParseResponse,
                         plugin_ipc::serialize_message(resp));
                } else {
                    // 损坏响应原样发出
                    send(plugin_ipc::MsgType::ParseResponse, response);
                }
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
        }
    });
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    send(plugin_ipc::MsgType::Hello,
         fake_host::make_hello(m.value(QStringLiteral("name")).toString(),
                               m.value(QStringLiteral("protocol_id")).toString(),
                               plugin_ipc::kCapabilityHasParser));
    return app.exec();
}

static void spin_until(const std::function<bool()>& cond, int timeout_ms) {
    QElapsedTimer t;
    t.start();
    while (!cond() && t.elapsed() < timeout_ms) {
        QEventLoop loop;
        QTimer::singleShot(20, &loop, &QEventLoop::quit);
        loop.exec();
    }
}

static bool make_plugin(const QString& root, const QString& tag, const QByteArray& response) {
    const QString d = root + QLatin1Char('/') + tag;
    QDir().mkpath(d);
    QJsonObject m;
    m.insert(QStringLiteral("api_version"), 1);
    m.insert(QStringLiteral("name"), QStringLiteral("atk-") + tag);
    m.insert(QStringLiteral("protocol_id"), QStringLiteral("ATK_") + tag.toUpper());
    m.insert(QStringLiteral("display_name"), tag);
    m.insert(QStringLiteral("display_name_en"), tag);
    m.insert(QStringLiteral("entry"), QStringLiteral("parser.lua"));
    m.insert(QStringLiteral("runtime"), QStringLiteral("lua"));
    m.insert(QStringLiteral("version"), QStringLiteral("1.0.0"));
    QFile mf(d + QStringLiteral("/plugin.json")), lf(d + QStringLiteral("/parser.lua")),
        rf(d + QStringLiteral("/response.bin"));
    return mf.open(QIODevice::WriteOnly) && mf.write(QJsonDocument(m).toJson()) > 0 &&
           lf.open(QIODevice::WriteOnly) && lf.write("-- served by ipc_decode_probe fake host\n") > 0 &&
           rf.open(QIODevice::WriteOnly) && rf.write(response) == response.size();
}

/// worker 线程调一次 parse_via_plugin
static bool parse_once(const QString& pid, ParseResult* out, qint64* ms) {
    std::atomic<bool> ok{false};
    QElapsedTimer t;
    t.start();
    QThread* th = QThread::create([&]() {
        BplcFrame f;
        f.data = QByteArray::fromHex("3c000102");
        MsduState msdu;
        ParseFilter filt{};
        ok = PluginManager::instance().parse_via_plugin(pid, f, msdu, filt, out);
    });
    th->start();
    spin_until([&] { return th->isFinished(); }, 15000);
    th->wait();
    delete th;
    *ms = t.elapsed();
    return ok;
}

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (qstrcmp(argv[i], "--socket") == 0) return fake_host_main(argc, argv);

    unit_cases();   // fork 在创建任何线程之前

    QApplication app(argc, argv);
    std::printf("== e2e: PluginManager vs malicious host ==\n");
    const QString host = QCoreApplication::applicationDirPath() + QStringLiteral("/bplc-plugin-host");
    QFile::remove(host);
    check("fake host installed as bplc-plugin-host", QFile::copy(QCoreApplication::applicationFilePath(), host));
    QFile(host).setPermissions(QFile(host).permissions() | QFileDevice::ExeOwner);

    QTemporaryDir tmp;
    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const ParseResult base = base_result();
    const QByteArray good = payload_of(base);
    QByteArray huge = varint(2 << 3 | 0) + varint(1) +
                      len_field(3, len_field(5, huge_len_field(23, 0xFFFFFFFDu)));
    QByteArray deep = deep_chain_payload(50000);
    ParseResult many = base;
    many.msdu.tree.clear();
    for (int i = 0; i < 10001; ++i) many.msdu.tree << node(QString(), QString());
    QByteArray trunc = good.left(good.size() / 2);
    struct Case { const char* tag; QByteArray resp; bool expect_ok; };
    const Case cases[] = {
        {"good", good, true},
        {"hugecount", huge, false},
        {"deep", deep, false},
        {"manynodes", payload_of(many), false},
        {"truncated", trunc, false},
    };
    bool made = true;
    for (const Case& c : cases) made = make_plugin(plugins, QString::fromLatin1(c.tag), c.resp) && made;
    // L8 裸帧两例:坏 Envelope(帧长合法、protobuf 不可解)与坏帧长(声明 0)
    auto make_raw_plugin = [&](const char* tag, const QByteArray& raw) {
        bool ok = make_plugin(plugins, QString::fromLatin1(tag), good);
        QFile rf(plugins + QLatin1Char('/') + QString::fromLatin1(tag)
                 + QStringLiteral("/raw.bin"));
        ok = ok && rf.open(QIODevice::WriteOnly) && rf.write(raw) == raw.size();
        return ok;
    };
    const QByteArray bad_envelope = QByteArray::fromHex("00000004ffffffff");
    const QByteArray bad_length = QByteArray::fromHex("00000000");
    made = make_raw_plugin("badenvelope", bad_envelope) && made;
    made = make_raw_plugin("badlength", bad_length) && made;
    check("plugin dirs written", made);

    QHash<QString, QStringList> status;
    QObject::connect(&PluginManager::instance(), &PluginManager::plugin_status_changed,
                     [&](const QString& id, const QString& st) { status[id] << st; });
    auto& pm = PluginManager::instance();
    pm.load_all(plugins);
    auto pid_of = [](const char* tag) { return QStringLiteral("ATK_") + QString::fromLatin1(tag).toUpper(); };
    spin_until([&] {
        for (const Case& c : cases) if (!pm.is_plugin_protocol(pid_of(c.tag))) return false;
        return pm.is_plugin_protocol(pid_of("badenvelope"))
            && pm.is_plugin_protocol(pid_of("badlength"));
    }, 15000);
    bool all_ready = pm.is_plugin_protocol(pid_of("badenvelope"))
        && pm.is_plugin_protocol(pid_of("badlength"));
    for (const Case& c : cases) all_ready = all_ready && pm.is_plugin_protocol(pid_of(c.tag));
    check("all fake-host plugins handshaked (ready)", all_ready);

    for (const Case& c : cases) {
        const QString pid = pid_of(c.tag);
        ParseResult r;
        qint64 ms_used = 0;
        const bool ok = parse_once(pid, &r, &ms_used);
        spin_until([&] { return c.expect_ok || !status.value(pid).isEmpty(); }, 3000);
        const QByteArray tag(c.tag);
        if (c.expect_ok) {
            check("e2e " + tag + ": parse ok, result intact, plugin still enabled",
                  ok && same_result(r, base) && pm.is_plugin_protocol(pid),
                  "ok=" + QByteArray::number(ok) + " " + QByteArray::number(ms_used) + " ms");
        } else {
            const QString st = status.value(pid).join(QStringLiteral(" | "));
            check("e2e " + tag + ": parse refused, no half tree, plugin disabled (protocol error)",
                  !ok && r.msdu.tree.isEmpty() && r.dissect_fields.isEmpty() && !pm.is_plugin_protocol(pid) &&
                      st.contains(QStringLiteral("protocol-error-disabled")) && ms_used < 3000,
                  QByteArray::number(ms_used) + " ms, status: " + st.toUtf8());
        }
    }
    check("e2e: good plugin unaffected by others' corrupt responses", pm.is_plugin_protocol(pid_of("good")));

    // L8:坏 Envelope 与坏帧长的停用原因文案须可区分
    for (const auto& rc : {std::pair<const char*, const char*>{"badenvelope", "ipc envelope invalid"},
                           {"badlength", "ipc frame length invalid"}}) {
        const QString pid = pid_of(rc.first);
        ParseResult r;
        qint64 ms_used = 0;
        const bool ok = parse_once(pid, &r, &ms_used);
        spin_until([&] { return !status.value(pid).isEmpty(); }, 3000);
        const QString st = status.value(pid).join(QStringLiteral(" | "));
        check(QByteArray("e2e ") + rc.first + ": disabled with reason '" + rc.second + "'",
              !ok && !pm.is_plugin_protocol(pid)
                  && st.contains(QString::fromLatin1(rc.second)),
              QByteArray::number(ms_used) + " ms, status: " + st.toUtf8());
    }

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
