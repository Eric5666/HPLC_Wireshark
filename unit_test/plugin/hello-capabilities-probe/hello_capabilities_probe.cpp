/// @file hello_capabilities_probe.cpp
/// @brief A-5 回归:Hello 能力位 + 注册唯一 id + 下拉框标识
///
/// @details 握手第 5 字段为能力位 quint32(has_parser bit0 / subscribe_msdu_info
///          bit1 / provides_windows bit2),HelloAck 第 3 字段回注册唯一 id。
///          manager 只注册声明了 has_parser 的插件,归属 = 注册 id(清单 name),
///          不再是裸 protocol_id;未声明能力的插件仍 ready(面板/二次分析),
///          只是协议不进下拉框。
///          探针机制:可执行文件自复制为 bplc-plugin-host(同 A3 探针的做法),
///          --socket 参数进入 fake-host 模式。fake host 像真实 host 一样按
///          清单声明生成能力位;收到 HelloAck 后把注册 id 写进插件目录的
///          helloack.txt,供主程序侧断言。三个夹具:
///          - a5-parser:声明三位能力 → 注册,归属 = "a5-parser",HelloAck 回 id;
///          - a5-panel:不声明能力(js_topo 情形) → ready 但不注册,HelloAck 回空;
///          - a5-legacy:清单声明 has_parser 但 fake host 只发 4 字段 Hello(旧版
///            host) → 能力位按 0 对待,ready 但不注册,HelloAck 回空;
///          - 重复 Hello(改名 + 能力位清零)被忽略:能力位/归属/
///            HelloAck 注册 id 全部不变,Ext 条目不孤儿。
///          旧代码跑本探针:三者都注册且归属 = protocol_id,面板/旧版断言 FAIL;
///          且 HelloAck 无第 3 字段,helloack.txt 断言 FAIL。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
///          必须以 ASan+UBSan 构建运行(build.sh 已加)。

#include <QApplication>
#include <QCoreApplication>
#include <QDataStream>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <cstdio>

#include "plugin_manager.h"
#include "plugin_ipc.h"
#include "protocolfactory.h"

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

/// @brief fake-host 模式:按清单声明发 Hello(含能力位),HelloAck 的注册 id 落盘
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
            QDataStream ds(payload);
            ds.setVersion(plugin_ipc::kStreamVersion);
            const auto mt = static_cast<plugin_ipc::MsgType>(type);
            if (mt == plugin_ipc::MsgType::Ping) {
                quint64 seq = 0;
                ds >> seq;
                QByteArray p;
                QDataStream o(&p, QIODevice::WriteOnly);
                o.setVersion(plugin_ipc::kStreamVersion);
                o << seq;
                send(plugin_ipc::MsgType::Pong, p);
            } else if (mt == plugin_ipc::MsgType::HelloAck) {
                bool ok = false; QString reason, reg_id;
                ds >> ok >> reason;
                if (!ds.atEnd()) ds >> reg_id;
                // 主程序侧断言用:注册 id 落盘(空 = 未注册)
                write_file(dir + QStringLiteral("/helloack.txt"), reg_id.toUtf8());
                append_file(dir + QStringLiteral("/acks.txt"),
                            QByteArrayLiteral("ack\n"));
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
            // 其余帧直接丢弃
        }
    });
    // rehello.txt 触发第二次 Hello(改名 + 能力位清零):manager 应
    // 忽略,不重写能力位/注册 id(M3)
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [&]() {
        const QString trig = dir + QStringLiteral("/rehello.txt");
        if (!QFile::exists(trig)) return;
        QFile::remove(trig);
        QByteArray hello;
        QDataStream o(&hello, QIODevice::WriteOnly);
        o.setVersion(plugin_ipc::kStreamVersion);
        o << plugin_ipc::kApiVersion << QStringLiteral("renamed")
          << m.value(QStringLiteral("protocol_id")).toString()
          << plugin_ipc::kWireFormatVersion << quint32(0);
        send(plugin_ipc::MsgType::Hello, hello);
    });
    poll.start(50);
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    QByteArray hello;
    QDataStream o(&hello, QIODevice::WriteOnly);
    o.setVersion(plugin_ipc::kStreamVersion);
    o << plugin_ipc::kApiVersion << m.value(QStringLiteral("name")).toString()
      << m.value(QStringLiteral("protocol_id")).toString() << plugin_ipc::kWireFormatVersion;
    if (!m.value(QStringLiteral("legacy_hello")).toBool()) {
        // 像真实 host 一样按清单声明生成能力位
        quint32 caps = 0;
        if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
        if (m.value(QStringLiteral("subscribe_msdu_info")).toBool()) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
        if (m.value(QStringLiteral("provides_windows")).toBool()) caps |= plugin_ipc::kCapabilityProvidesWindows;
        o << caps;
    }
    send(plugin_ipc::MsgType::Hello, hello);
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- A-5 probe stub: never executed\n"));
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
    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const QString parser_dir = plugins + QStringLiteral("/a5-parser");
    const QString panel_dir = plugins + QStringLiteral("/a5-panel");
    const QString legacy_dir = plugins + QStringLiteral("/a5-legacy");
    check("parser fixture written", make_fixture(parser_dir,
          R"({"api_version":1,"name":"a5-parser","protocol_id":"A5_PARSER","display_name":"A5 解析器","display_name_en":"A5 Parser","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"subscribe_msdu_info":true,"provides_windows":true})"));
    check("panel fixture written", make_fixture(panel_dir,
          R"({"api_version":1,"name":"a5-panel","protocol_id":"A5_PANEL","display_name":"A5 面板","display_name_en":"A5 Panel","entry":"parser.lua","runtime":"lua","version":"1.0.0"})"));
    check("legacy fixture written", make_fixture(legacy_dir,
          R"({"api_version":1,"name":"a5-legacy","protocol_id":"A5_LEGACY","display_name":"A5 旧版","display_name_en":"A5 Legacy","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"legacy_hello":true})"));

    auto& pm = PluginManager::instance();
    pm.load_all(plugins);
    // 三者都握手 ready(HelloAck 先到才落盘:等 helloack.txt 出现再断言)
    check("all three plugins ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("A5_PARSER")) &&
                                  pm.is_plugin_protocol(QStringLiteral("A5_PANEL")) &&
                                  pm.is_plugin_protocol(QStringLiteral("A5_LEGACY")); }, 20000));
    check("HelloAck files written",
          spin_until([&] { return QFile::exists(parser_dir + QStringLiteral("/helloack.txt")) &&
                                  QFile::exists(panel_dir + QStringLiteral("/helloack.txt")) &&
                                  QFile::exists(legacy_dir + QStringLiteral("/helloack.txt")); }, 10000));

    // --- a5-parser:声明三位能力 → 注册,归属 = 注册 id ---
    const quint32 kAllCaps = plugin_ipc::kCapabilityHasParser |
                             plugin_ipc::kCapabilitySubscribeMsduInfo |
                             plugin_ipc::kCapabilityProvidesWindows;
    check("parser: capabilities received (all three bits)",
          pm.plugin_capabilities(QStringLiteral("A5_PARSER")) == kAllCaps);
    check("parser: registered, owner = registration id (not protocol id)",
          protocol_owner_plugin_id(QStringLiteral("A5_PARSER")) == QStringLiteral("a5-parser"));
    check("parser: find by (protocol id + registration id)",
          find_protocol_for_owner(QStringLiteral("A5_PARSER"), QStringLiteral("a5-parser")) != nullptr);
    check("parser: find by bare protocol id does NOT return the Ext entry",
          find_protocol_for_owner(QStringLiteral("A5_PARSER"), QStringLiteral("A5_PARSER")) == nullptr);
    {
        QString zh, en;
        for (const ProtocolProviderPtr& p : registered_protocols()) {
            if (p && p->id() == QStringLiteral("A5_PARSER") && !p->owner_plugin_id().isEmpty()) {
                zh = p->display_name_zh(); en = p->display_name_en();
            }
        }
        check("parser: dropdown entry shows plugin's own display name",
              zh == QStringLiteral("A5 解析器") && en == QStringLiteral("A5 Parser"));
    }
    check("parser: HelloAck returned the registration id",
          read_file(parser_dir + QStringLiteral("/helloack.txt")) == QStringLiteral("a5-parser"));
    {
        const QString sel = encode_protocol_selection(QStringLiteral("A5_PARSER"), QStringLiteral("a5-parser"));
        const ProtocolSelection dec = decode_protocol_selection(sel);
        check("parser: dropdown selection data carries (protocol id + registration id)",
              sel == QStringLiteral("a5_parser@a5-parser") &&
              dec.protocol_id == QStringLiteral("A5_PARSER") &&
              dec.owner_plugin_id == QStringLiteral("a5-parser"));
    }

    // --- a5-panel:不声明能力(js_topo 情形) → ready 但不注册 ---
    check("panel: capabilities 0 (nothing declared)",
          pm.plugin_capabilities(QStringLiteral("A5_PANEL")) == 0);
    check("panel: ready but NOT registered as external parser",
          pm.is_plugin_protocol(QStringLiteral("A5_PANEL")) &&
          protocol_owner_plugin_id(QStringLiteral("A5_PANEL")).isEmpty());
    check("panel: find by (protocol id + registration id) returns null",
          find_protocol_for_owner(QStringLiteral("A5_PANEL"), QStringLiteral("a5-panel")) == nullptr);
    check("panel: HelloAck returned empty registration id",
          read_file(panel_dir + QStringLiteral("/helloack.txt")).isEmpty());

    // --- a5-legacy:旧版 4 字段 Hello → 能力位按 0 对待,ready 但不注册 ---
    check("legacy: capabilities 0 (no 5th Hello field)",
          pm.plugin_capabilities(QStringLiteral("A5_LEGACY")) == 0);
    check("legacy: ready but NOT registered as external parser",
          pm.is_plugin_protocol(QStringLiteral("A5_LEGACY")) &&
          protocol_owner_plugin_id(QStringLiteral("A5_LEGACY")).isEmpty());
    check("legacy: HelloAck returned empty registration id",
          read_file(legacy_dir + QStringLiteral("/helloack.txt")).isEmpty());

    // --- 重复 Hello:状态不被重写,Ext 条目完整 ---
    write_file(parser_dir + QStringLiteral("/rehello.txt"),
               QByteArrayLiteral("go"));
    check("duplicate Hello answered with second HelloAck",
          spin_until(
              [&] {
                  return read_file(parser_dir + QStringLiteral("/acks.txt"))
                             .count(QStringLiteral("ack")) >= 2;
              },
              10000));
    check("duplicate Hello: capabilities unchanged (all three bits)",
          pm.plugin_capabilities(QStringLiteral("A5_PARSER")) == kAllCaps);
    check("duplicate Hello: owner unchanged, entry intact",
          protocol_owner_plugin_id(QStringLiteral("A5_PARSER")) ==
                  QStringLiteral("a5-parser") &&
              find_protocol_for_owner(QStringLiteral("A5_PARSER"),
                                      QStringLiteral("a5-parser")) != nullptr);
    check("duplicate Hello: HelloAck still returns registration id",
          read_file(parser_dir + QStringLiteral("/helloack.txt")) ==
              QStringLiteral("a5-parser"));
    check("duplicate Hello: plugin still ready",
          pm.is_plugin_protocol(QStringLiteral("A5_PARSER")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
