/// @file host_error_probe.cpp
/// @brief A-10 回归:host 异常隔离(native 插件 parse() 抛 C++ 异常)
///
/// @details 修复前 PluginHost::handle_parse_request 直接调后端 parse(),
///          native 插件抛异常会穿过 host 事件循环 std::terminate 杀掉
///          host 进程:帧丢失、插件被当崩溃停用。修复后 host 接住异常,
///          以 accept=false + "plugin exception: <what>" 回复,host 存活、
///          后续请求照常应答,manager 侧路径不变。
///          本探针走真实链路(非 fake host):真实 bplc-plugin-host +
///          真实 native 插件 thrower(parse 隔次抛
///          std::runtime_error("boom from thrower")),经
///          PluginManager::parse_via_plugin(worker 线程)断言:
///          - 第一次 parse 有回复(返回 true),accept=false,
///            reject_reason 含异常文本;
///          - 插件仍注册在册(host 没死、没被停用);
///          - 第二次 parse 正常拒帧:reject_reason 精确为固定文本、
///            插件仍注册(M8 旧布局此处乱码并误判协议错误停用);
///          - 第三次 parse 正常 accept=true;
///          - 总线近上限:插件回发恰好 cap(512 KiB)与 cap-4KiB
///            payload 均正常到达(cap 小于帧上限,装帧核算放行),
///            之后 parse 仍应答。
///          build.sh 构建探针 + thrower 动态库 + bplc-plugin-host
///          (PLUGIN_HOST 环境变量已给则复用),并把 host 与动态库拷到
///          探针 exe 旁;探针运行时把动态库拷进临时插件目录作夹具。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
///          必须以 ASan+UBSan 构建运行(build.sh 已加;host 与 thrower
///          为普通构建,插件在 host 进程内加载)。

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QTemporaryDir>
#include <QTimer>
#include <atomic>
#include <cstdio>
#include <thread>

#include "plugin_manager.h"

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

/// @brief worker 线程调一次 parse_via_plugin(GUI 线程泵事件循环等它)
bool parse_once(ParseResult* out) {
    std::atomic<bool> done{false};
    bool ok = false;
    std::thread th([&] {
        BplcFrame frame;
        MsduState msdu;
        ParseFilter filter;
        ok = PluginManager::instance().parse_via_plugin(
            QStringLiteral("THROWER"), frame, msdu, filter, out);
        done = true;
    });
    spin_until([&] { return done.load(); }, 30000);
    th.join();
    return ok;
}

} // namespace

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    const QString exe_dir = QCoreApplication::applicationDirPath();

    // build.sh / probe_suite 把真实 host 与 thrower 动态库放在 exe 旁
    const QString host = exe_dir + QStringLiteral("/bplc-plugin-host");
    check("real bplc-plugin-host beside probe exe", QFile::exists(host));
    QString lib_name;
    for (const char* cand : {"libthrower.so", "thrower.dll", "libthrower.dylib"}) {
        if (QFile::exists(exe_dir + QLatin1Char('/') + QLatin1String(cand))) {
            lib_name = QLatin1String(cand);
            break;
        }
    }
    check("thrower library beside probe exe", !lib_name.isEmpty());
    if (lib_name.isEmpty()) {
        std::printf("\nRESULT: FAILURES (%d failures)\n", g_fails);
        return 1;
    }

    QTemporaryDir tmp;
    check("temp dir valid", tmp.isValid());
    const QString plugins = tmp.path() + QStringLiteral("/plugins");
    const QString dir = plugins + QStringLiteral("/a10-thrower");
    QDir().mkpath(dir);
    const QByteArray manifest =
        QStringLiteral(R"({"api_version":1,"name":"a10-thrower","protocol_id":"THROWER","display_name":"A10 抛异常","display_name_en":"A10 Thrower","entry":"%1","runtime":"native","version":"1.0.0","has_parser":true})")
            .arg(lib_name).toUtf8();
    check("thrower fixture written",
          write_file(dir + QStringLiteral("/plugin.json"), manifest) &&
          QFile::copy(exe_dir + QLatin1Char('/') + lib_name,
                      dir + QLatin1Char('/') + lib_name));

    auto& pm = PluginManager::instance();
    QStringList bus_topics;
    QList<qsizetype> bus_sizes;
    QObject::connect(&pm, &PluginManager::plugin_message_received,
                     [&](const QString& from, const QString& to,
                         const QString& topic, const QByteArray& payload) {
                         Q_UNUSED(from); Q_UNUSED(to);
                         bus_topics << topic;
                         bus_sizes << payload.size();
                     });
    pm.load_all(plugins);
    check("thrower plugin ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("THROWER")); }, 20000));

    // --- (1) 第一次 parse 抛异常:有回复,accept=false,带异常文本 ---
    ParseResult r1;
    const bool ok1 = parse_once(&r1);
    check("first parse answered (host did not die)", ok1);
    check("first parse accept=false", !r1.accept);
    check("reject_reason carries exception text",
          r1.reject_reason.contains(QStringLiteral("plugin exception:")) &&
          r1.reject_reason.contains(QStringLiteral("boom from thrower")));

    // --- (2) host 存活:插件仍注册在册,未被当崩溃停用 ---
    spin_for(500);
    check("plugin still registered after exception",
          pm.is_plugin_protocol(QStringLiteral("THROWER")));

    // --- (3) 第二次 parse:正常拒帧,原因干净,插件不被停用 ---
    ParseResult r2;
    const bool ok2 = parse_once(&r2);
    check("second parse answered", ok2);
    check("second parse accept=false (normal reject)", !r2.accept);
    check("normal reject_reason exact and clean",
          r2.reject_reason == QStringLiteral("thrower normal reject"));
    spin_for(500);
    check("plugin still registered after normal reject",
          pm.is_plugin_protocol(QStringLiteral("THROWER")));

    // --- (3b) 第三次 parse:照常应答并 accept ---
    ParseResult r3;
    const bool ok3 = parse_once(&r3);
    check("third parse answered", ok3);
    check("third parse accept=true", r3.accept);

    // --- (4) 总线恰好上限 cap=512 KiB:正常到达、插件不断开 ---
    check("trigger exact-cap bus send",
          pm.send_plugin_message(QStringLiteral("a10-thrower"),
                                 QStringLiteral("probe"),
                                 QStringLiteral("send-exactcap"),
                                 QByteArrayLiteral("go")));
    check("exact-cap bus message signalled with full payload",
          spin_until(
              [&] {
                  const int i = bus_topics.indexOf(QStringLiteral("exactcap"));
                  return i >= 0 && bus_sizes.at(i) == 512 * 1024;
              },
              10000));
    check("plugin still registered after exact-cap bus send",
          pm.is_plugin_protocol(QStringLiteral("THROWER")));

    // --- (5) 总线近上限 cap-4KiB:正常到达主进程 ---
    check("trigger near-cap bus send",
          pm.send_plugin_message(QStringLiteral("a10-thrower"),
                                 QStringLiteral("probe"),
                                 QStringLiteral("send-nearcap"),
                                 QByteArrayLiteral("go")));
    check("near-cap bus message signalled with full payload",
          spin_until(
              [&] {
                  const int i = bus_topics.indexOf(QStringLiteral("nearcap"));
                  return i >= 0 && bus_sizes.at(i) == 512 * 1024 - 4096;
              },
              10000));
    check("plugin still registered after near-cap bus send",
          pm.is_plugin_protocol(QStringLiteral("THROWER")));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
