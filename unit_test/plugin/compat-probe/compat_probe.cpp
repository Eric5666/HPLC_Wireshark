/// @file compat_probe.cpp
/// @brief 统一 protobuf 阶段4 回归:兼容口径(最小支持/未知容忍/降级)
///
/// @details 与既有探针去重后补的缺口:
///          - proto-wire 已钉:wire<最小/api 过新/min_host 过新三路拒绝
///            文案、未来 wire 接受、Hello/ParseResponse 未知字段、
///            未知 MsgType 计数不停用、信封最小支持。本探针不重复。
///          - hello-capabilities 已钉:能力位注册/未声明不注册/重复
///            Hello;msdu-feed 已钉:订阅门控与 feed 内容;ext-topo
///            已钉:不填 topo_event 不假复活(端到端);parser-
///            activation 已钉:ParserActivated 发送门控。
///          本探针新增:
///          - 模拟未来宿主(api=2/wire=12,经 plugin_ipc 判定函数注入,
///            不改生产版本号):旧插件(api=1/wire=11/min_host=11)与
///            同代插件(api=2)接受,api=3/min_host=13/wire=10 拒绝且
///            文案含双方版本;信封 wire=11 在模拟宿主接受、10 拒绝;
///          - fake host 端到端:旧插件(wire=11 恰为最小、仅 has_parser)
///            在现宿主 ready+注册+解析可用,无 provides_windows/
///            subscribe 位(降级标注:宿主不隐藏视图、不发 feed);
///          - 未知能力位(bit3/bit31)忽略不拒:已知位照常注册/订阅
///            收 feed/解析;只有未知位的插件 ready 但不注册;
///          - 旧版 Hello(只填 api/name/protocol/wire,capabilities 与
///            min_host_wire 缺席)ready 不注册,HelloAck 带宿主版本;
///          - 其余消息(HelloAck/ParseRequest/MsduInfoFeed/
///            PluginMessage/RenderRequest)未知字段容忍;
///          - ParseResponse 不填 topo_event:结果 kind=Other 不幻影
///            (manager 层;TOPO 端到端见 ext-topo);
///          - 后端降级现状:js 清单 api 过新 initialize 拒绝文案含
///            双方版本;声明 graphics 但无 render 时 initialize
///            明确失败(不静默降级),未声明 graphics 时正常加载且
///            has_graphics=false(stats 面板口径,见 PROTOBUF_IPC.md)。
///          探针机制:自复制为 bplc-plugin-host,--socket 进入
///          fake-host 模式,按清单 compat_mode 决定 Hello 形状。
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
#include <QThread>
#include <QTimer>
#include <atomic>
#include <functional>
#include <cstdio>

#include "js_backend.h"
#include "plugin_ipc.h"
#include "plugin_manager.h"
#include "plugin_manifest.h"
#include "../fake_host_proto.h"
#include "protocolfactory.h"

namespace {

int g_fails = 0;

void check(const char* name, bool ok) {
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
    return f.open(QIODevice::WriteOnly | QIODevice::Truncate) &&
           f.write(data) == data.size();
}

QString read_file(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromUtf8(f.readAll());
}

/// 未知字段 99(varint 42)的原始字节:tag = 99<<3|0 = 792 → 0x98 0x06
QByteArray unknown_field_99() { return QByteArray("\x98\x06\x2a", 3); }

QByteArray frame_with_wire(quint32 wire, plugin_ipc::MsgType t,
                           const QByteArray& payload) {
    plugin_ipc::Envelope env;
    env.set_wire_format_version(wire);
    env.set_message_type(static_cast<quint8>(t));
    env.set_payload(payload.constData(), size_t(payload.size()));
    std::string bytes;
    if (!env.SerializeToString(&bytes)) return {};
    QByteArray frame;
    const quint32 len = quint32(bytes.size());
    frame.append(char(len >> 24)).append(char(len >> 16))
         .append(char(len >> 8)).append(char(len));
    frame.append(bytes.data(), int(bytes.size()));
    return frame;
}

constexpr quint32 kUnknownCapA = 1u << 3;
constexpr quint32 kUnknownCapB = 1u << 31;

/// @brief fake-host 模式:按清单 compat_mode 发 Hello;记录 ack/feed
int fake_host_main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QStringList a = QCoreApplication::arguments();
    const int si = a.indexOf(QStringLiteral("--socket"));
    const int pi = a.indexOf(QStringLiteral("--plugin"));
    if (si < 0 || pi < 0 || si + 1 >= a.size() || pi + 1 >= a.size())
        return 2;
    const QString dir = a.at(pi + 1);
    QFile mf(dir + QStringLiteral("/plugin.json"));
    if (!mf.open(QIODevice::ReadOnly)) return 2;
    const QJsonObject m = QJsonDocument::fromJson(mf.readAll()).object();
    const QString mode = m.value(QStringLiteral("compat_mode")).toString();

    QLocalSocket s;
    QByteArray rx;
    auto send = [&](plugin_ipc::MsgType t, const QByteArray& p) {
        const QByteArray f =
            plugin_ipc::encode_frame(static_cast<quint8>(t), p);
        if (f.isEmpty()) { app.exit(3); return; }
        s.write(f);
        s.flush();
    };
    std::function<void()> process_rx;
    QObject::connect(&s, &QLocalSocket::disconnected, [&]() {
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
            if (!plugin_ipc::decode_frame(fr, &type, &payload, &err)) {
                app.exit(3);
                return;
            }
            const auto mt = static_cast<plugin_ipc::MsgType>(type);
            if (mt == plugin_ipc::MsgType::Ping) {
                send(plugin_ipc::MsgType::Pong,
                     fake_host::make_pong(payload));
            } else if (mt == plugin_ipc::MsgType::HelloAck) {
                fake_host::pb::HelloAck ack;
                if (plugin_ipc::parse_message(payload, &ack)) {
                    write_file(dir + QStringLiteral("/ack.txt"),
                               QStringLiteral("%1|%2|%3|%4|%5")
                                   .arg(ack.ok() ? 1 : 0)
                                   .arg(QString::fromStdString(ack.reason()))
                                   .arg(QString::fromStdString(
                                       ack.registration_id()))
                                   .arg(ack.host_wire_version())
                                   .arg(ack.host_api_version())
                                   .toUtf8());
                }
            } else if (mt == plugin_ipc::MsgType::MsduInfoFeed) {
                QFile f(dir + QStringLiteral("/feed.txt"));
                if (f.open(QIODevice::Append)) f.write("feed\n");
            } else if (mt == plugin_ipc::MsgType::ParseRequest) {
                fake_host::pb::ParseRequest req;
                quint64 seq = 0;
                if (plugin_ipc::parse_message(payload, &req)) seq = req.seq();
                fake_host::pb::ParseResponse resp;
                resp.set_seq(seq);
                resp.set_ok(true);
                auto* r = resp.mutable_result();
                r->set_accept(true);
                auto* msdu = r->mutable_msdu();
                msdu->set_present(true);
                msdu->set_summary("compat-ok");
                // 不填 topo_event:宿主不得产生幻影事件
                send(plugin_ipc::MsgType::ParseResponse,
                     plugin_ipc::serialize_message(resp));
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
    if (mode == QStringLiteral("old")) {
        // 旧插件:api=1/wire=11/min_host=11,仅 has_parser
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid,
                                   plugin_ipc::kCapabilityHasParser, 1, 11,
                                   11));
    } else if (mode == QStringLiteral("unknown_caps")) {
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(
                 name, pid,
                 plugin_ipc::kCapabilityHasParser |
                     plugin_ipc::kCapabilitySubscribeMsduInfo | kUnknownCapA |
                     kUnknownCapB,
                 1, 11, 11));
    } else if (mode == QStringLiteral("unknown_only")) {
        send(plugin_ipc::MsgType::Hello,
             fake_host::make_hello(name, pid, 1u << 5, 1, 11, 11));
    } else {  // legacy:只填 api/name/protocol/wire,余字段缺席
        fake_host::pb::Hello hello;
        hello.set_api_version(1);
        hello.set_name(name.toStdString());
        hello.set_protocol_id(pid.toStdString());
        hello.set_wire_version(11);
        send(plugin_ipc::MsgType::Hello,
             plugin_ipc::serialize_message(hello));
    }
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- compat probe stub\n"));
}

QByteArray manifest(const char* name, const char* pid, const char* mode,
                    bool has_parser, bool subscribe) {
    return QStringLiteral(
               "{\"api_version\":1,\"name\":\"%1\",\"protocol_id\":\"%2\","
               "\"display_name\":\"%1\",\"display_name_en\":\"%1\","
               "\"entry\":\"parser.lua\",\"runtime\":\"lua\","
               "\"version\":\"1.0.0\",\"has_parser\":%3,"
               "\"subscribe_msdu_info\":%4,\"compat_mode\":\"%5\"}")
        .arg(QString::fromLatin1(name), QString::fromLatin1(pid),
             has_parser ? QStringLiteral("true") : QStringLiteral("false"),
             subscribe ? QStringLiteral("true") : QStringLiteral("false"),
             QString::fromLatin1(mode))
        .toUtf8();
}

bool parse_once(const QString& pid, ParseResult* out) {
    std::atomic<bool> ok{false};
    QThread* th = QThread::create([&]() {
        BplcFrame f;
        f.data = QByteArray::fromHex("3c000102");
        MsduState msdu;
        ParseFilter filt{};
        ok = PluginManager::instance().parse_via_plugin(pid, f, msdu, filt,
                                                        out);
    });
    th->start();
    spin_until([&] { return th->isFinished(); }, 15000);
    th->wait();
    delete th;
    return ok;
}

/// @brief 模拟未来宿主(api=2/wire=12/最小支持仍 11)的判定断言
void check_simulated_future_host() {
    using plugin_ipc::hello_version_rejection;
    // 旧插件 api=1/wire=11/min_host=11 在新宿主加载
    check("future host api2/wire12 accepts old plugin api1/wire11",
          hello_version_rejection(1, 11, 11, 2, 12, 11).isEmpty());
    check("future host accepts same-generation api2/min_host12",
          hello_version_rejection(2, 12, 12, 2, 12, 11).isEmpty());
    check("future host accepts wire12 plugin with min_host11",
          hello_version_rejection(1, 12, 11, 2, 12, 11).isEmpty());
    check("future host accepts absent min_host_wire (defaults to wire)",
          hello_version_rejection(1, 11, 0, 2, 12, 11).isEmpty());
    const QString api_new = hello_version_rejection(3, 11, 11, 2, 12, 11);
    check("future host rejects api3, reason names both versions",
          api_new.contains(QStringLiteral("3")) &&
              api_new.contains(QStringLiteral("host api 2")));
    const QString min_new = hello_version_rejection(1, 13, 13, 2, 12, 11);
    check("future host rejects min_host13, reason names both versions",
          min_new.contains(QStringLiteral("13")) &&
              min_new.contains(QStringLiteral("host wire 12")));
    const QString wire_old = hello_version_rejection(1, 10, 10, 2, 12, 11);
    check("future host rejects wire10 below minimum, names both",
          wire_old.contains(QStringLiteral("10")) &&
              wire_old.contains(QStringLiteral("11")) &&
              wire_old.contains(QStringLiteral("host wire 12")));
    // 信封层同口径:wire11 帧在模拟宿主接受,wire10 拒绝
    quint8 type = 0;
    QByteArray payload;
    QString err;
    QByteArray body = frame_with_wire(11, plugin_ipc::MsgType::Ping,
                                      QByteArrayLiteral("x")).mid(4);
    check("future host envelope accepts wire11 frame",
          plugin_ipc::decode_envelope(body, &type, &payload, &err, 11, 12) &&
              payload == QByteArrayLiteral("x"));
    body = frame_with_wire(10, plugin_ipc::MsgType::Ping,
                           QByteArrayLiteral("x")).mid(4);
    check("future host envelope rejects wire10, error names both",
          !plugin_ipc::decode_envelope(body, &type, &payload, &err, 11, 12) &&
              err.contains(QStringLiteral("10")) &&
              err.contains(QStringLiteral("host wire 12")));
}

/// @brief 其余消息的未知字段容忍(proto-wire 已覆盖 Hello/ParseResponse)
void check_unknown_fields() {
    namespace pb = bplc::plugin::ipc;
    {
        pb::HelloAck in;
        in.set_ok(true);
        in.set_registration_id("reg");
        pb::HelloAck out;
        check("unknown field tolerated: HelloAck",
              plugin_ipc::parse_message(
                  plugin_ipc::serialize_message(in) + unknown_field_99(),
                  &out) &&
                  out.ok() && out.registration_id() == "reg");
    }
    {
        pb::ParseRequest in;
        in.set_seq(42);
        pb::ParseRequest out;
        check("unknown field tolerated: ParseRequest",
              plugin_ipc::parse_message(
                  plugin_ipc::serialize_message(in) + unknown_field_99(),
                  &out) &&
                  out.seq() == 42);
    }
    {
        pb::MsduInfoFeed in;
        in.mutable_msdu()->set_present(true);
        in.mutable_msdu()->set_summary("feed");
        pb::MsduInfoFeed out;
        check("unknown field tolerated: MsduInfoFeed",
              plugin_ipc::parse_message(
                  plugin_ipc::serialize_message(in) + unknown_field_99(),
                  &out) &&
                  out.msdu().present() && out.msdu().summary() == "feed");
    }
    {
        pb::PluginMessage in;
        in.set_topic("t");
        pb::PluginMessage out;
        check("unknown field tolerated: PluginMessage",
              plugin_ipc::parse_message(
                  plugin_ipc::serialize_message(in) + unknown_field_99(),
                  &out) &&
                  out.topic() == "t");
    }
    {
        pb::RenderRequest in;
        in.set_seq(7);
        in.set_width(320);
        pb::RenderRequest out;
        check("unknown field tolerated: RenderRequest",
              plugin_ipc::parse_message(
                  plugin_ipc::serialize_message(in) + unknown_field_99(),
                  &out) &&
                  out.seq() == 7 && out.width() == 320);
    }
}

/// @brief 后端降级现状(js):api 过新拒绝;graphics 声明无 render 失败
void check_backend_degradation(const QString& tmp_path) {
    const QString dir = tmp_path + QStringLiteral("/js-plugin");
    QDir().mkpath(dir);
    write_file(dir + QStringLiteral("/plugin.json"),
               QByteArrayLiteral(
                   "{\"name\":\"compat-js\",\"version\":\"1.0.0\","
                   "\"runtime\":\"js\",\"entry\":\"p.js\",\"api_version\":1,"
                   "\"protocol_id\":\"COMPAT_JS\"}"));
    write_file(dir + QStringLiteral("/p.js"),
               QByteArrayLiteral(
                   "function get_info(){return{protocolId:\"COMPAT_JS\","
                   "displayName:\"c\"};}\n"
                   "function parse(f){return{accept:true,summary:\"ok\"};}\n"));
    PluginManifest m = read_plugin_manifest(dir);
    QString err;
    {
        JsBackend b;
        PluginManifest too_new = m;
        too_new.api_version = plugin_ipc::kApiVersion + 98;
        check("backend rejects api_version above host, names both",
              !b.initialize(too_new, &err) &&
                  err.contains(QString::number(plugin_ipc::kApiVersion + 98)) &&
                  err.contains(QStringLiteral("host api ") +
                               QString::number(plugin_ipc::kApiVersion)));
    }
    {
        JsBackend b;
        PluginManifest gfx = m;
        gfx.graphics = true;  // 脚本无 render
        err.clear();
        check("declared graphics without render fails initialize by name",
              !b.initialize(gfx, &err) &&
                  err.contains(QStringLiteral("render")));
    }
    {
        JsBackend b;
        err.clear();
        check("no graphics declared loads, has_graphics=false (stats)",
              b.initialize(m, &err) && !b.has_graphics());
    }
}

}  // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i)
        if (qstrcmp(argv[i], "--socket") == 0)
            return fake_host_main(argc, argv);

    check_simulated_future_host();
    check_unknown_fields();

    QApplication app(argc, argv);
    QTemporaryDir tmp;
    check("temp dir valid", tmp.isValid());
    check_backend_degradation(tmp.path());

    const QString host = QCoreApplication::applicationDirPath() +
                         QStringLiteral("/bplc-plugin-host");
    QFile::remove(host);
    check("fake host installed as bplc-plugin-host",
          QFile::copy(QCoreApplication::applicationFilePath(), host));
    QFile(host).setPermissions(QFile(host).permissions() |
                               QFileDevice::ExeOwner);

    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const QString old_dir = plugins + QStringLiteral("/compat-old");
    const QString unk_dir = plugins + QStringLiteral("/compat-unknown");
    const QString only_dir = plugins + QStringLiteral("/compat-only");
    const QString legacy_dir = plugins + QStringLiteral("/compat-legacy");
    check("fixtures written",
          make_fixture(old_dir, manifest("compat-old", "COMPAT_OLD", "old",
                                         true, false)) &&
              make_fixture(unk_dir, manifest("compat-unknown", "COMPAT_UNK",
                                             "unknown_caps", true, true)) &&
              make_fixture(only_dir, manifest("compat-only", "COMPAT_ONLY",
                                              "unknown_only", false, false)) &&
              make_fixture(legacy_dir,
                           manifest("compat-legacy", "COMPAT_LEGACY",
                                    "legacy", false, false)));

    auto& pm = PluginManager::instance();
    pm.load_all(plugins);

    check("old + unknown-caps plugins registered (ready)",
          spin_until(
              [&] {
                  return pm.is_plugin_protocol(QStringLiteral("COMPAT_OLD")) &&
                         pm.is_plugin_protocol(QStringLiteral("COMPAT_UNK"));
              },
              20000));
    check("all acks written",
          spin_until(
              [&] {
                  return QFile::exists(old_dir + QStringLiteral("/ack.txt")) &&
                         QFile::exists(unk_dir + QStringLiteral("/ack.txt")) &&
                         QFile::exists(only_dir + QStringLiteral("/ack.txt")) &&
                         QFile::exists(legacy_dir +
                                       QStringLiteral("/ack.txt"));
              },
              10000));
    spin_for(300);

    // 旧插件降级标注:仅 has_parser,无 provides_windows/subscribe
    const quint32 old_caps =
        pm.plugin_capabilities(QStringLiteral("COMPAT_OLD"));
    check("old plugin caps = has_parser only (no windows/subscribe)",
          old_caps == plugin_ipc::kCapabilityHasParser);
    const QString old_ack = read_file(old_dir + QStringLiteral("/ack.txt"));
    check("old plugin ack ok + registration id + host versions",
          old_ack.startsWith(QStringLiteral("1||compat-old|")) &&
              old_ack.contains(QStringLiteral("|%1|%2")
                                   .arg(plugin_ipc::kWireFormatVersion)
                                   .arg(plugin_ipc::kApiVersion)));

    // 未知能力位:已知位照常,插件不被拒
    const quint32 unk_caps =
        pm.plugin_capabilities(QStringLiteral("COMPAT_UNK"));
    check("unknown capability bits ignored, known bits kept",
          (unk_caps & plugin_ipc::kCapabilityHasParser) &&
              (unk_caps & plugin_ipc::kCapabilitySubscribeMsduInfo) &&
              pm.is_plugin_protocol(QStringLiteral("COMPAT_UNK")));

    // 只有未知位 / 旧版 Hello:ready 但不注册
    check("unknown-only caps: ready, not registered",
          pm.is_plugin_protocol(QStringLiteral("COMPAT_ONLY")) &&
              protocol_owner_plugin_id(QStringLiteral("COMPAT_ONLY"))
                  .isEmpty() &&
              read_file(only_dir + QStringLiteral("/ack.txt"))
                  .startsWith(QStringLiteral("1||")));
    check("legacy Hello (caps/min_host absent): ready, not registered",
          pm.is_plugin_protocol(QStringLiteral("COMPAT_LEGACY")) &&
              protocol_owner_plugin_id(QStringLiteral("COMPAT_LEGACY"))
                  .isEmpty() &&
              read_file(legacy_dir + QStringLiteral("/ack.txt"))
                  .startsWith(QStringLiteral("1||")));

    // 解析可用 + 不填 topo_event 无幻影
    for (const QString& pid :
         {QStringLiteral("COMPAT_OLD"), QStringLiteral("COMPAT_UNK")}) {
        ParseResult r;
        const bool ok = parse_once(pid, &r);
        check((pid + QStringLiteral(
                         ": parse works, absent topo_event stays Other"))
                  .toUtf8()
                  .constData(),
              ok && r.accept && r.msdu.present &&
                  r.msdu.summary == QStringLiteral("compat-ok") &&
                  r.msdu.topo_event.kind == TopoEventKind::Other);
    }

    // feed 降级:订阅者(含未知位)收到,未订阅旧插件收不到
    {
        ParseResult r;
        r.accept = true;
        r.msdu.present = true;
        r.msdu.summary = QStringLiteral("compat-feed");
        BplcFrame frame;
        pm.broadcast_msdu_feed(r, frame);
    }
    check("subscriber with unknown caps receives feed",
          spin_until(
              [&] {
                  return read_file(unk_dir + QStringLiteral("/feed.txt"))
                      .contains(QStringLiteral("feed"));
              },
              10000));
    spin_for(300);
    check("non-subscriber old plugin receives no feed",
          !QFile::exists(old_dir + QStringLiteral("/feed.txt")));
    check("plugins still ready after feed",
          pm.is_plugin_protocol(QStringLiteral("COMPAT_OLD")) &&
              pm.is_plugin_protocol(QStringLiteral("COMPAT_UNK")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n",
                g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
