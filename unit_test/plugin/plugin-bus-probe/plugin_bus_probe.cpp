/// @file plugin_bus_probe.cpp
/// @brief 插件间通讯总线回归(PluginMessage,arch c52ed850 移植)
///
/// @details 插件按名互发消息,主进程中转:manager 收到 host 的
///          PluginMessage 后 route_plugin_message(信号广播 + host→host
///          直投,自寻址不直投);MainWindow 经信号补投进程内引擎实例
///          (本探针不建 MainWindow,同 A-1/A-2 取舍,只验 manager 侧)。
///          from 不信线上自报,manager 按运行时清单名覆写(防冒充)。
///          探针机制:可执行文件自复制为 bplc-plugin-host,--socket
///          进入 fake-host 模式。fake host 收到 PluginMessage 后把
///          "from|topic|payload" 逐行追加进插件目录 bus.txt;插件目录
///          出现 trigger.txt(内容 "to|topic|text|from")时,fake host
///          按内容发一条 PluginMessage 并删触发文件(确定性触发,
///          不靠时序)。两个夹具 bus-a / bus-b 均声明 has_parser。
///          断言:
///          - manager send_plugin_message 投递到 bus-b,内容完整;
///          - send 到未知名字返回 false;
///          - bus-a 发消息给 bus-b 且 from 冒充 evil-name:bus-b 收到
///            的 from 被覆写为 bus-a,信号 from 同为 bus-a;
///          - bus-a 自寻址:信号照常发出,但 host→host 不直投
///            (bus-a 的 bus.txt 无 self 行)。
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

/// @brief fake-host 模式:发 Hello;PluginMessage 落盘;trigger.txt 触发发送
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
            } else if (mt == plugin_ipc::MsgType::PluginMessage) {
                QString from, to, topic; QByteArray mp;
                ds >> from >> to >> topic >> mp;
                append_file(dir + QStringLiteral("/bus.txt"),
                            QStringLiteral("%1|%2|%3\n")
                                .arg(from, topic, QString::fromUtf8(mp))
                                .toUtf8());
            } else if (mt == plugin_ipc::MsgType::Shutdown) {
                app.quit();
            }
            // 其余帧直接丢弃
        }
    });
    // 触发文件轮询:内容 "to|topic|text|from",出现即按内容发一条并删除
    QTimer poll;
    QObject::connect(&poll, &QTimer::timeout, [&]() {
        const QString trig = dir + QStringLiteral("/trigger.txt");
        QFile f(trig);
        if (!f.open(QIODevice::ReadOnly)) return;
        const QStringList parts =
            QString::fromUtf8(f.readAll()).trimmed().split(QLatin1Char('|'));
        f.close();
        QFile::remove(trig);
        if (parts.size() != 4) return;
        QByteArray p;
        QDataStream o(&p, QIODevice::WriteOnly);
        o.setVersion(plugin_ipc::kStreamVersion);
        o << parts.at(3) << parts.at(0) << parts.at(1) << parts.at(2).toUtf8();
        send(plugin_ipc::MsgType::PluginMessage, p);
    });
    poll.start(50);

    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    QByteArray hello;
    QDataStream o(&hello, QIODevice::WriteOnly);
    o.setVersion(plugin_ipc::kStreamVersion);
    o << plugin_ipc::kApiVersion << m.value(QStringLiteral("name")).toString()
      << m.value(QStringLiteral("protocol_id")).toString()
      << plugin_ipc::kWireFormatVersion;
    quint32 caps = 0;
    if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
    o << caps;
    send(plugin_ipc::MsgType::Hello, hello);
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- bus probe stub: never executed\n"));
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
    const QString a_dir = plugins + QStringLiteral("/bus-a");
    const QString b_dir = plugins + QStringLiteral("/bus-b");
    check("bus-a fixture written", make_fixture(a_dir,
          R"({"api_version":1,"name":"bus-a","protocol_id":"BUS_A","display_name":"总线 A","display_name_en":"Bus A","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));
    check("bus-b fixture written", make_fixture(b_dir,
          R"({"api_version":1,"name":"bus-b","protocol_id":"BUS_B","display_name":"总线 B","display_name_en":"Bus B","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));

    auto& pm = PluginManager::instance();
    QStringList signals_seen;
    QObject::connect(&pm, &PluginManager::plugin_message_received,
                     [&](const QString& from, const QString& to,
                         const QString& topic, const QByteArray& payload) {
                         signals_seen << QStringLiteral("%1>%2|%3|%4")
                                             .arg(from, to, topic,
                                                  QString::fromUtf8(payload));
                     });
    pm.load_all(plugins);
    check("bus-a ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_A")); }, 20000));
    check("bus-b ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_B")); }, 20000));

    const QString b_bus = b_dir + QStringLiteral("/bus.txt");
    const QString a_bus = a_dir + QStringLiteral("/bus.txt");

    // --- (1) manager 按名投递到 bus-b,内容完整 ---
    check("send_plugin_message to bus-b queued",
          pm.send_plugin_message(QStringLiteral("bus-b"), QStringLiteral("probe"),
                                 QStringLiteral("greet"),
                                 QByteArrayLiteral("hello-b")));
    check("bus-b received manager message intact",
          spin_until([&] {
              return read_file(b_bus) == QStringLiteral("probe|greet|hello-b\n");
          }, 10000));

    // --- (2) 未知目标:返回 false,静默丢弃 ---
    check("send_plugin_message to unknown name refused",
          !pm.send_plugin_message(QStringLiteral("no-such-plugin"),
                                  QStringLiteral("probe"),
                                  QStringLiteral("greet"),
                                  QByteArrayLiteral("hello")));

    // --- (3) bus-a 发给 bus-b 且 from 冒充:from 被覆写为 bus-a ---
    write_file(a_dir + QStringLiteral("/trigger.txt"),
               QByteArrayLiteral("bus-b|spoof|hi|evil-name"));
    check("bus-b received routed message with from overwritten",
          spin_until([&] {
              return read_file(b_bus) ==
                     QStringLiteral("probe|greet|hello-b\nbus-a|spoof|hi\n");
          }, 10000));
    check("signal from overwritten to bus-a",
          signals_seen.contains(QStringLiteral("bus-a>bus-b|spoof|hi")));

    // --- (4) bus-a 自寻址:信号照常发,host→host 不直投 ---
    write_file(a_dir + QStringLiteral("/trigger.txt"),
               QByteArrayLiteral("bus-a|self|me|bus-a"));
    check("self-addressed signal emitted",
          spin_until([&] {
              return signals_seen.contains(
                  QStringLiteral("bus-a>bus-a|self|me"));
          }, 10000));
    spin_for(500);
    check("self-addressed not host-to-host delivered",
          !read_file(a_bus).contains(QStringLiteral("self")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
