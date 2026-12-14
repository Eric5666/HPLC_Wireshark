/// @file parser_activation_probe.cpp
/// @brief A-2 回归:外置解析器激活通知(ParserActivated)
///
/// @details 窗口显示在选择协议并应用时确定,不等首帧(用户 2026-12-14 定,
///          方案 a①):MainWindow 在生效解析器成为声明了 provides_windows
///          的外置代理时隐藏宿主五视图,并经
///          PluginManager::notify_parser_activated 发 ParserActivated(true)
///          让插件开自己的窗口;切回内置/注销时发 false,插件自己关窗。
///          本探针只验 manager 侧的发送门控(MainWindow 的 setVisible 接线
///          小、可读,靠代码复核,不建 MainWindow,同 A-1 探针取舍):
///          - 激活发 true、切回收 false,顺序不乱;
///          - 运行时未 ready(连上但不发 Hello)时不发,返回 false;
///          - registration_id 不匹配时不发,返回 false(同协议 id 被另一
///            插件接管时,旧归属的信号绝不能发到新插件头上);
///          - 无此运行时(内置协议)时不发,返回 false。
///          探针机制:可执行文件自复制为 bplc-plugin-host(同 A-5 探针的
///          做法),--socket 参数进入 fake-host 模式。fake host 像真实
///          host 一样按清单声明生成能力位发 Hello;收到 ParserActivated
///          后把 active 值逐行追加进插件目录的 activation.txt,供主程序
///          侧断言。两个夹具:
///          - a2-parser:声明 has_parser + provides_windows → ready 并
///            注册,注册 id = "a2-parser";
///          - a2-silent:清单带 no_hello:true,fake host 只连接不发 Hello
///            → 运行时存在且 connected,但永不 ready(connected.txt 落盘
///            证明已连上,notify 失败只能归因于未 ready 这一道门)。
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
#include <QTemporaryDir>
#include <QTimer>
#include <cstdio>

#include "plugin_manager.h"
#include "plugin_ipc.h"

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

/// @brief fake-host 模式:按清单声明发 Hello;ParserActivated 的 active 落盘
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
    QObject::connect(&s, &QLocalSocket::connected, [&]() {
        // 主程序侧断言用:已连上(manager 侧 connected 已置位)
        write_file(dir + QStringLiteral("/connected.txt"), QByteArrayLiteral("1"));
    });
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
            } else if (mt == plugin_ipc::MsgType::ParserActivated) {
                bool active = false;
                ds >> active;
                // 主程序侧断言用:激活值逐行追加,顺序即到达顺序
                append_file(dir + QStringLiteral("/activation.txt"),
                            active ? QByteArrayLiteral("true\n")
                                   : QByteArrayLiteral("false\n"));
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
            // 其余帧直接丢弃
        }
    });
    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    if (!m.value(QStringLiteral("no_hello")).toBool()) {
        QByteArray hello;
        QDataStream o(&hello, QIODevice::WriteOnly);
        o.setVersion(plugin_ipc::kStreamVersion);
        o << plugin_ipc::kApiVersion << m.value(QStringLiteral("name")).toString()
          << m.value(QStringLiteral("protocol_id")).toString()
          << plugin_ipc::kWireFormatVersion;
        // 像真实 host 一样按清单声明生成能力位
        quint32 caps = 0;
        if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
        if (m.value(QStringLiteral("subscribe_msdu_info")).toBool()) caps |= plugin_ipc::kCapabilitySubscribeMsduInfo;
        if (m.value(QStringLiteral("provides_windows")).toBool()) caps |= plugin_ipc::kCapabilityProvidesWindows;
        o << caps;
        send(plugin_ipc::MsgType::Hello, hello);
    }
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- A-2 probe stub: never executed\n"));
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
    const QString parser_dir = plugins + QStringLiteral("/a2-parser");
    const QString silent_dir = plugins + QStringLiteral("/a2-silent");
    check("parser fixture written", make_fixture(parser_dir,
          R"({"api_version":1,"name":"a2-parser","protocol_id":"A2_PARSER","display_name":"A2 解析器","display_name_en":"A2 Parser","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"provides_windows":true})"));
    check("silent fixture written", make_fixture(silent_dir,
          R"({"api_version":1,"name":"a2-silent","protocol_id":"A2_SILENT","display_name":"A2 沉默","display_name_en":"A2 Silent","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"provides_windows":true,"no_hello":true})"));

    auto& pm = PluginManager::instance();
    pm.load_all(plugins);
    check("parser plugin ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("A2_PARSER")); }, 20000));
    check("parser HelloAck returned the registration id",
          spin_until([&] {
              return read_file(parser_dir + QStringLiteral("/helloack.txt")) ==
                     QStringLiteral("a2-parser");
          }, 10000));
    check("parser capabilities include provides_windows",
          (pm.plugin_capabilities(QStringLiteral("A2_PARSER")) &
           plugin_ipc::kCapabilityProvidesWindows) != 0);
    // silent 已连上但不发 Hello:运行时存在、connected、永不 ready
    check("silent plugin connected (but never ready)",
          spin_until([&] {
              return QFile::exists(silent_dir + QStringLiteral("/connected.txt"));
          }, 10000));
    check("silent plugin not ready",
          !pm.is_plugin_protocol(QStringLiteral("A2_SILENT")));

    const QString act = parser_dir + QStringLiteral("/activation.txt");

    // --- (1) 激活:true 发出且到达 ---
    check("notify active=true sent",
          pm.notify_parser_activated(QStringLiteral("A2_PARSER"),
                                     QStringLiteral("a2-parser"), true));
    check("fake host received ParserActivated(true)",
          spin_until([&] { return read_file(act) == QStringLiteral("true\n"); }, 10000));

    // --- (2) 切回:false 发出且到达,顺序不乱 ---
    check("notify active=false sent",
          pm.notify_parser_activated(QStringLiteral("A2_PARSER"),
                                     QStringLiteral("a2-parser"), false));
    check("fake host received ParserActivated(false) after true",
          spin_until([&] { return read_file(act) == QStringLiteral("true\nfalse\n"); }, 10000));

    // --- (4) registration_id 不匹配:不发,返回 false ---
    check("notify with wrong registration id refused",
          !pm.notify_parser_activated(QStringLiteral("A2_PARSER"),
                                      QStringLiteral("someone-else"), true));
    spin_for(500);
    check("wrong registration id: nothing received",
          read_file(act) == QStringLiteral("true\nfalse\n"));

    // --- (5) 无此运行时(内置协议):不发,返回 false ---
    check("notify for builtin protocol refused (no runtime)",
          !pm.notify_parser_activated(QStringLiteral("GW_2026"), QString(), true));
    check("notify for unknown protocol refused (no runtime)",
          !pm.notify_parser_activated(QStringLiteral("NO_SUCH"), QStringLiteral("x"), true));

    // --- (3) 运行时未 ready:不发,返回 false ---
    // registration_id 传空与 silent 运行时当前的空注册 id 相符,使失败
    // 只能归因于未 ready 这一道门(已连上,见 connected.txt 断言)。
    check("notify for not-ready runtime refused",
          !pm.notify_parser_activated(QStringLiteral("A2_SILENT"), QString(), true));
    spin_for(500);
    check("not-ready runtime: nothing received",
          !QFile::exists(silent_dir + QStringLiteral("/activation.txt")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
