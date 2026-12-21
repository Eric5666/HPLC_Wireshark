/// @file proto_wire_probe.cpp
/// @brief 统一 protobuf 阶段1 回归:wire 11 最小支持 + 未知容忍 + 全链往返
/// @details 消息体全切 proto 后,兼容只设最小支持版本:
///          - wire-old:Hello wire_version=10(< 最小支持 11)⇒ 拒绝,
///            HelloAck ok=false 且 reason 写明双方版本,状态文案同样带
///            双方版本,插件不停留在 ready;
///          - wire-future:Hello wire_version=12、min_host_wire=11,
///            Envelope wire 亦为 12 ⇒ 照常接受(往后自动兼容旧插件
///            的对偶:新插件对旧宿主),解析全链可用;
///          - api-new:Hello api_version 高于宿主 ⇒ 拒绝,文案含双方版本;
///          - min-host-new:min_host_wire 高于宿主 wire ⇒ 拒绝,同上;
///          - wire-good:v11 全链 ParseRequest/Response 逐字段往返
///            (summary/字段树/severity/学习对/topo/msdu_state),
///            Hello 与 ParseResponse 各带一个未知字段(99)照常接受,
///            未知 MsgType(99)忽略计数不停用,伪造 Pong(seq 超前)
///            计数不清未应答起点、插件不被停用;
///          - 信封单元:wire 10 解码拒绝且 error 含双方版本,wire 12
///            解码接受。
///          探针机制:自复制为 bplc-plugin-host,--socket 进入 fake-host
///          模式,按清单 wire_mode 决定 Hello 版本声明。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
///          必须以 ASan+UBSan 构建运行(build.sh 已加)。

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QHash>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <atomic>
#include <functional>
#include <cstdio>

#include "plugin_manager.h"
#include "plugin_ipc.h"
#include "../fake_host_proto.h"
#include "protocolfactory.h"

namespace {

int g_checks = 0;
int g_fails = 0;

void check(const char* name, bool ok) {
    ++g_checks;
    if (!ok) ++g_fails;
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
    std::fflush(stdout);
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

QString read_file(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromUtf8(f.readAll());
}

/// 未知字段 99(varint 42)的原始字节:tag = 99<<3|0 = 792 → 0x98 0x06
QByteArray unknown_field_99() { return QByteArray("\x98\x06\x2a", 3); }

/// 手写指定 wire 版本的 Envelope 帧(encode_frame 恒写当前版本)
QByteArray frame_with_wire(quint32 wire, plugin_ipc::MsgType t,
                           const QByteArray& payload) {
    plugin_ipc::Envelope env;
    env.set_wire_format_version(wire);
    env.set_message_type(static_cast<quint8>(t));
    env.set_payload(payload.constData(), size_t(payload.size()));
    std::string bytes;
    env.SerializeToString(&bytes);
    QByteArray frame;
    const quint32 len = quint32(bytes.size());
    frame.append(char(len >> 24)).append(char(len >> 16))
         .append(char(len >> 8)).append(char(len));
    frame.append(bytes.data(), int(bytes.size()));
    return frame;
}

/// @brief fake-host 模式:按清单 wire_mode 发 Hello;ParseRequest 回固定结果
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
    const QString mode = m.value(QStringLiteral("wire_mode")).toString();

    QLocalSocket s;
    QByteArray rx;
    auto send = [&](plugin_ipc::MsgType t, const QByteArray& p) {
        const QByteArray f = plugin_ipc::encode_frame(static_cast<quint8>(t), p);
        if (f.isEmpty()) { app.exit(3); return; }
        s.write(f);
        s.flush();
    };
    std::function<void()> process_rx;
    QObject::connect(&s, &QLocalSocket::disconnected, [&]() {
        // 拒绝路径 ack 与 Shutdown/断开几乎同时到达:先排空已收字节
        // (ack 落盘)再退出,免得 quit 抢在 readyRead 前丢 ack
        rx.append(s.readAll());
        if (process_rx) process_rx();
        app.quit();
    });
    process_rx = [&]() {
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
                fake_host::pb::HelloAck ack;
                if (plugin_ipc::parse_message(payload, &ack)) {
                    write_file(dir + QStringLiteral("/ack.txt"),
                               QStringLiteral("%1|%2|%3|%4|%5")
                                   .arg(ack.ok() ? 1 : 0)
                                   .arg(QString::fromStdString(ack.reason()))
                                   .arg(QString::fromStdString(ack.registration_id()))
                                   .arg(ack.host_wire_version())
                                   .arg(ack.host_api_version())
                                   .toUtf8());
                }
            } else if (mt == plugin_ipc::MsgType::ParseRequest) {
                fake_host::pb::ParseRequest req;
                quint64 seq = 0;
                if (plugin_ipc::parse_message(payload, &req)) seq = req.seq();
                fake_host::pb::ParseResponse resp;
                resp.set_seq(seq);
                resp.set_ok(true);
                auto* r = resp.mutable_result();
                r->set_accept(true);
                r->set_reject_reason("none");
                r->mutable_mpdu()->set_sof_kind(6);  // NwUlOfdmaDataNeedsTrigger (main 2.4.1)
                auto* msdu = r->mutable_msdu();
                msdu->set_present(true);
                msdu->set_summary("wire-ok");
                auto* root = msdu->add_tree();
                root->set_name("root");
                root->set_value("v");
                root->set_severity(2);
                auto* leaf = root->add_children();
                leaf->set_name("leaf");
                leaf->set_severity(3);
                auto* pair = msdu->add_tei_mac_pairs();
                pair->set_tei(0x0ABC);
                pair->set_mac(0x0102030405060708ull);
                msdu->mutable_topo_event()->set_desc("topo-wire");
                auto* st = resp.mutable_msdu_state();
                st->set_buffer("ab");
                st->set_received_count(7);
                // 未知字段容忍:响应带未来字段 99,宿主照常接受
                send(plugin_ipc::MsgType::ParseResponse,
                     plugin_ipc::serialize_message(resp) + unknown_field_99());
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
        }
    };
    QObject::connect(&s, &QLocalSocket::readyRead, [&]() {
        rx.append(s.readAll());
        process_rx();
    });
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;

    const QString name = m.value(QStringLiteral("name")).toString();
    const QString pid = m.value(QStringLiteral("protocol_id")).toString();
    const quint32 caps = plugin_ipc::kCapabilityHasParser;
    if (mode == QStringLiteral("old")) {
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid, caps, plugin_ipc::kApiVersion,
                                   plugin_ipc::kMinSupportedWireVersion - 1,
                                   plugin_ipc::kMinSupportedWireVersion - 1));
    } else if (mode == QStringLiteral("future")) {
        // Hello 与 Envelope 均为 wire 12:min_host_wire=11 声明可跑在 11 宿主
        const QByteArray hello = fake_host::make_hello(
            name, pid, caps, plugin_ipc::kApiVersion,
            plugin_ipc::kWireFormatVersion + 1, plugin_ipc::kWireFormatVersion);
        s.write(frame_with_wire(plugin_ipc::kWireFormatVersion + 1,
                                plugin_ipc::MsgType::Hello, hello));
        s.flush();
    } else if (mode == QStringLiteral("api_new")) {
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid, caps, plugin_ipc::kApiVersion + 98));
    } else if (mode == QStringLiteral("min_host_new")) {
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid, caps, plugin_ipc::kApiVersion,
                                   plugin_ipc::kWireFormatVersion,
                                   plugin_ipc::kWireFormatVersion + 88));
    } else {   // good
        // Hello 带未知字段 99;随后发未知 MsgType 99 与伪造 Pong
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid, caps) + unknown_field_99());
        send(static_cast<plugin_ipc::MsgType>(99), QByteArrayLiteral("future-msg"));
        fake_host::pb::Pong forged;
        forged.set_seq(999999);
        send(plugin_ipc::MsgType::Pong, plugin_ipc::serialize_message(forged));
    }
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- proto-wire probe stub: never executed\n"));
}

QByteArray manifest(const char* name, const char* pid, const char* mode) {
    return QStringLiteral(
               "{\"api_version\":1,\"name\":\"%1\",\"protocol_id\":\"%2\","
               "\"display_name\":\"%1\",\"display_name_en\":\"%1\","
               "\"entry\":\"parser.lua\",\"runtime\":\"lua\",\"version\":\"1.0.0\","
               "\"has_parser\":true,\"wire_mode\":\"%3\"}")
        .arg(QString::fromLatin1(name), QString::fromLatin1(pid),
             QString::fromLatin1(mode))
        .toUtf8();
}

/// worker 线程调一次 parse_via_plugin
bool parse_once(const QString& pid, ParseResult* out, MsduState* st) {
    std::atomic<bool> ok{false};
    QThread* th = QThread::create([&]() {
        BplcFrame f;
        f.data = QByteArray::fromHex("3c000102");
        MsduState msdu;
        ParseFilter filt{};
        ok = PluginManager::instance().parse_via_plugin(pid, f, msdu, filt, out);
        *st = msdu;
    });
    th->start();
    spin_until([&] { return th->isFinished(); }, 15000);
    th->wait();
    delete th;
    return ok;
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (qstrcmp(argv[i], "--socket") == 0) return fake_host_main(argc, argv);

    // --- 信封单元:最小支持校验 ---
    {
        quint8 type = 0;
        QByteArray payload;
        QString err;
        QByteArray body = frame_with_wire(
            plugin_ipc::kMinSupportedWireVersion - 1, plugin_ipc::MsgType::Ping,
            QByteArrayLiteral("x")).mid(4);
        check("envelope: wire below minimum rejected, error names both versions",
              !plugin_ipc::decode_frame(body, &type, &payload, &err) &&
                  err.contains(QString::number(plugin_ipc::kMinSupportedWireVersion - 1)) &&
                  err.contains(QString::number(plugin_ipc::kWireFormatVersion)));
        body = frame_with_wire(plugin_ipc::kWireFormatVersion + 1,
                               plugin_ipc::MsgType::Ping,
                               QByteArrayLiteral("x")).mid(4);
        check("envelope: newer wire accepted (forward compatible)",
              plugin_ipc::decode_frame(body, &type, &payload, &err) &&
                  type == static_cast<quint8>(plugin_ipc::MsgType::Ping) &&
                  payload == QByteArrayLiteral("x"));
    }

    QApplication app(argc, argv);
    const QString host = QCoreApplication::applicationDirPath() + QStringLiteral("/bplc-plugin-host");
    QFile::remove(host);
    check("fake host installed as bplc-plugin-host",
          QFile::copy(QCoreApplication::applicationFilePath(), host));
    QFile(host).setPermissions(QFile(host).permissions() | QFileDevice::ExeOwner);

    QTemporaryDir tmp;
    check("temp dir valid", tmp.isValid());
    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const QString good_dir = plugins + QStringLiteral("/wire-good");
    const QString future_dir = plugins + QStringLiteral("/wire-future");
    const QString old_dir = plugins + QStringLiteral("/wire-old");
    const QString api_dir = plugins + QStringLiteral("/wire-api-new");
    const QString minh_dir = plugins + QStringLiteral("/wire-min-host-new");
    check("fixtures written",
          make_fixture(good_dir, manifest("wire-good", "WIRE_GOOD", "good")) &&
          make_fixture(future_dir, manifest("wire-future", "WIRE_FUTURE", "future")) &&
          make_fixture(old_dir, manifest("wire-old", "WIRE_OLD", "old")) &&
          make_fixture(api_dir, manifest("wire-api-new", "WIRE_API_NEW", "api_new")) &&
          make_fixture(minh_dir, manifest("wire-min-host-new", "WIRE_MIN_HOST_NEW", "min_host_new")));

    QHash<QString, QStringList> status;
    QObject::connect(&PluginManager::instance(), &PluginManager::plugin_status_changed,
                     [&](const QString& id, const QString& st) { status[id] << st; });
    auto& pm = PluginManager::instance();
    pm.load_all(plugins);

    check("good + future plugins ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("WIRE_GOOD")) &&
                                  pm.is_plugin_protocol(QStringLiteral("WIRE_FUTURE")); },
                     20000));
    check("rejection acks written",
          spin_until([&] { return QFile::exists(old_dir + QStringLiteral("/ack.txt")) &&
                                  QFile::exists(api_dir + QStringLiteral("/ack.txt")) &&
                                  QFile::exists(minh_dir + QStringLiteral("/ack.txt")); },
                     10000));
    spin_for(300);   // 让未知类型/伪造 Pong 处理完

    // --- 拒绝三路:ack ok=0、reason 含双方版本、状态文案含双方版本、不 ready ---
    auto reject_case = [&](const char* label, const QString& dir, const QString& pid,
                           const QString& plugin_ver, const QString& host_ver) {
        const QString ack = read_file(dir + QStringLiteral("/ack.txt"));
        const QString st = status.value(pid).join(QStringLiteral(" | "));
        std::printf("  [diag] %s ack=[%s] status=[%s]\n", label,
                    ack.toUtf8().constData(), st.toUtf8().constData());
        check((QByteArray(label) + ": HelloAck ok=0, reason names both versions").constData(),
              ack.startsWith(QStringLiteral("0|")) && ack.contains(plugin_ver) &&
                  ack.contains(host_ver));
        check((QByteArray(label) + ": status names both versions, not ready").constData(),
              st.contains(QStringLiteral("handshake failed")) && st.contains(plugin_ver) &&
                  st.contains(host_ver) && !pm.is_plugin_protocol(pid));
    };
    reject_case("wire-old (10 < min 11)", old_dir, QStringLiteral("WIRE_OLD"),
                QString::number(plugin_ipc::kMinSupportedWireVersion - 1),
                QStringLiteral("host wire ") + QString::number(plugin_ipc::kWireFormatVersion));
    reject_case("api-new", api_dir, QStringLiteral("WIRE_API_NEW"),
                QString::number(plugin_ipc::kApiVersion + 98),
                QStringLiteral("host api ") + QString::number(plugin_ipc::kApiVersion));
    reject_case("min-host-new", minh_dir, QStringLiteral("WIRE_MIN_HOST_NEW"),
                QString::number(plugin_ipc::kWireFormatVersion + 88),
                QStringLiteral("host wire ") + QString::number(plugin_ipc::kWireFormatVersion));

    // --- 未知 MsgType / 伪造 Pong:计数,不停用 ---
    check("unknown MsgType counted, plugin still ready",
          pm.unknown_message_count() >= 1 &&
              pm.is_plugin_protocol(QStringLiteral("WIRE_GOOD")));
    check("forged Pong counted as mismatch, plugin still ready",
          pm.pong_mismatch_count() >= 1 &&
              pm.is_plugin_protocol(QStringLiteral("WIRE_GOOD")));

    // --- 全链往返:good 与 future 各解析一次,逐字段核对 ---
    for (const QString& pid : {QStringLiteral("WIRE_GOOD"),
                               QStringLiteral("WIRE_FUTURE")}) {
        ParseResult r;
        MsduState st;
        const bool ok = parse_once(pid, &r, &st);
        const bool fields =
            ok && r.accept && r.msdu.present &&
            r.msdu.summary == QStringLiteral("wire-ok") &&
            r.msdu.tree.size() == 1 &&
            r.msdu.tree.at(0).name == QStringLiteral("root") &&
            r.msdu.tree.at(0).severity == 2 &&
            r.msdu.tree.at(0).children.size() == 1 &&
            r.msdu.tree.at(0).children.at(0).name == QStringLiteral("leaf") &&
            r.msdu.tree.at(0).children.at(0).severity == 3 &&
            r.msdu.tei_mac_pairs.size() == 1 &&
            r.msdu.tei_mac_pairs.at(0).tei == 0x0ABC &&
            r.msdu.tei_mac_pairs.at(0).mac == 0x0102030405060708ull &&
            r.msdu.topo_event.desc == QStringLiteral("topo-wire") &&
            r.reject_reason == QStringLiteral("none") &&
            r.mpdu.sof_kind == MpduInfo::SofKind::NwUlOfdmaDataNeedsTrigger &&
            st.received_count == 7 && st.buffer == QByteArrayLiteral("ab") &&
            (quint8(r.protocol) & kProtocolPluginBit) != 0;
        check((pid + QStringLiteral(": proto ParseResponse roundtrip fields intact"))
                  .toUtf8().constData(),
              fields);
        check((pid + QStringLiteral(": still ready after parse")).toUtf8().constData(),
              pm.is_plugin_protocol(pid));
    }

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
