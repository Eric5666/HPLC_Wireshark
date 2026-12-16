/// @file dissect_reset_probe.cpp
/// @brief A-9 回归:解剖重置广播(ResetDissector,arch c52ed850 移植)
///
/// @details 新采集/回放/协议切换/导入重建分发器时,MainWindow 调
///          PluginManager::reset_dissectors() 广播 ResetDissector,
///          插件清跨帧状态(外置解析器重组、feed 订阅者累计等)。
///          本探针只验 manager 侧广播门控(MainWindow 挂点靠代码复核,
///          不建 MainWindow,同 A-1/A-2 探针取舍):
///          - ready 的运行时收到 ResetDissector,重复广播重复到达;
///          - 未 ready(连上但不发 Hello)的运行时什么都收不到。
///          探针机制:可执行文件自复制为 bplc-plugin-host(同 A-2 探针
///          的做法),--socket 参数进入 fake-host 模式。fake host 按
///          清单声明发 Hello;收到 ResetDissector 后往插件目录的
///          reset.txt 追加一行,供主程序侧断言到达与次数。两个夹具:
///          - a9-ready:声明 has_parser → ready 并注册;
///          - a9-silent:清单带 no_hello:true,只连接不发 Hello →
///            运行时存在且 connected,但永不 ready(connected.txt 落盘
///            证明已连上,收不到重置只能归因于未 ready 这一道门)。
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

/// @brief fake-host 模式:按清单声明发 Hello;ResetDissector 落盘计数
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
            } else if (mt == plugin_ipc::MsgType::ResetDissector) {
                // 主程序侧断言用:每收到一次追加一行,行数即广播次数
                append_file(dir + QStringLiteral("/reset.txt"),
                            QByteArrayLiteral("reset\n"));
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
        quint32 caps = 0;
        if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
        o << caps;
        send(plugin_ipc::MsgType::Hello, hello);
    }
    return app.exec();
}

bool make_fixture(const QString& dir, const QByteArray& manifest) {
    QDir().mkpath(dir);
    return write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
           write_file(dir + QStringLiteral("/parser.lua"),
                      QByteArrayLiteral("-- A-9 probe stub: never executed\n"));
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
    const QString ready_dir = plugins + QStringLiteral("/a9-ready");
    const QString silent_dir = plugins + QStringLiteral("/a9-silent");
    check("ready fixture written", make_fixture(ready_dir,
          R"({"api_version":1,"name":"a9-ready","protocol_id":"A9_READY","display_name":"A9 就绪","display_name_en":"A9 Ready","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));
    check("silent fixture written", make_fixture(silent_dir,
          R"({"api_version":1,"name":"a9-silent","protocol_id":"A9_SILENT","display_name":"A9 沉默","display_name_en":"A9 Silent","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"no_hello":true})"));

    auto& pm = PluginManager::instance();
    pm.load_all(plugins);
    check("ready plugin ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("A9_READY")); }, 20000));
    // silent 已连上但不发 Hello:运行时存在、connected、永不 ready
    check("silent plugin connected (but never ready)",
          spin_until([&] {
              return QFile::exists(silent_dir + QStringLiteral("/connected.txt"));
          }, 10000));
    check("silent plugin not ready",
          !pm.is_plugin_protocol(QStringLiteral("A9_SILENT")));

    const QString rst = ready_dir + QStringLiteral("/reset.txt");

    // --- (1) 广播:ready 运行时收到 ---
    pm.reset_dissectors();
    check("ready fake host received ResetDissector",
          spin_until([&] { return read_file(rst) == QStringLiteral("reset\n"); }, 10000));

    // --- (2) 重复广播:重复到达(每次重建都清状态) ---
    pm.reset_dissectors();
    check("second broadcast received too",
          spin_until([&] {
              return read_file(rst) == QStringLiteral("reset\nreset\n");
          }, 10000));

    // --- (3) 未 ready 运行时:什么都收不到 ---
    spin_for(500);
    check("not-ready runtime: nothing received",
          !QFile::exists(silent_dir + QStringLiteral("/reset.txt")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
