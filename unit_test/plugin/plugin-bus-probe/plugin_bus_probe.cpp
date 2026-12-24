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
///            (bus-a 的 bus.txt 无 self 行);
///          - 防灌限额(512 KiB/条、100 条/秒/发送方):超大 payload 经
///            send 入口返回 false 且不投递,经 route 整条丢弃(信号
///            不发、目标收不到);同发送方突发 150 条恰放行 100 条且
///            目标恰收 100 条,另一发送方不受影响;
///          - host 洪泛 150 条:入口限流(IPC 线程入 GUI 队列之前)
///            恰放行 100、入口丢弃计数恰 50;
///          - 近上限/恰好上限 payload(cap=512 KiB)经 send 投递成功
///            (cap 小于帧上限 1 MiB,加头部仍装得进),不断开;
///          - 不读数据的接收方:投递背压丢弃计数 >0,主进程写缓冲
///            不无界上涨,其他目标投递不受影响;
///          - 含 NUL 的 payload 经 route 字节原样到达(bus_raw.bin
///            原始字节核对;Lua 后端 pushlstring 修复靠代码复核)。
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
#include <atomic>
#include <thread>

#include "plugin_manager.h"
#include "plugin_status_action.h"
#include "plugin_ipc.h"
#include "../fake_host_proto.h"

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
    // bus_no_read 夹具:握手后不读 socket,模拟卡死/不消费的接收方,
    // 供投递背压断言(心跳也会无应答,探针须在超时前收尾)。必须限
    // Qt 读缓冲:事件循环仍在跑时不限缓冲会把数据全吸进用户态,
    // 主进程 bytesToWrite 恒 0、背压永不触发(与内核缓冲大小无关)。
    if (m.value(QStringLiteral("bus_no_read")).toBool())
        s.setReadBufferSize(4096);
    if (!m.value(QStringLiteral("bus_no_read")).toBool())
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
            } else if (mt == plugin_ipc::MsgType::PluginMessage) {
                fake_host::pb::PluginMessage bus_msg;
                if (!plugin_ipc::parse_message(payload, &bus_msg)) return;
                const QString from = QString::fromStdString(bus_msg.from());
                const QString topic = QString::fromStdString(bus_msg.topic());
                const QByteArray mp(bus_msg.payload().data(),
                                    int(bus_msg.payload().size()));
                append_file(dir + QStringLiteral("/bus.txt"),
                            QStringLiteral("%1|%2|%3\n")
                                .arg(from, topic, QString::fromUtf8(mp))
                                .toUtf8());
                // 原始字节另落一份,供 NUL payload 字节原样核对
                append_file(dir + QStringLiteral("/bus_raw.bin"),
                            from.toUtf8() + '|' + topic.toUtf8() + '|' + mp +
                                '\n');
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
        if (parts.at(2) == QStringLiteral("@oversize-render") ||
            parts.at(2) == QStringLiteral("@oversize-parse")) {
            // 手写超 1 MiB RenderResponse 原始帧:manager 应流式
            // 丢弃整帧、不断开不禁用,后续帧照常。
            fake_host::pb::RenderResponse rr;
            rr.set_seq(4242);
            rr.set_ok(true);
            rr.set_image_png(std::string(size_t(plugin_ipc::kMaxIpcFrame), 'r'));
            const QByteArray p = plugin_ipc::serialize_message(rr);
            const QByteArray env = plugin_ipc::encode_envelope(
                static_cast<quint8>(parts.at(2) ==
                                            QStringLiteral("@oversize-parse")
                                        ? plugin_ipc::MsgType::ParseResponse
                                        : plugin_ipc::MsgType::RenderResponse),
                p);
            QByteArray frame;
            const quint32 env_len = quint32(env.size());
            frame.append(char(env_len >> 24)).append(char(env_len >> 16))
                 .append(char(env_len >> 8)).append(char(env_len));
            frame.append(env);
            s.write(frame);
            s.flush();
            return;
        }
        if (parts.at(2) == QStringLiteral("@flood150")) {
            // 一次洪泛 150 条:入口限流应恰放行 100、丢弃 50。
            // 150 帧拼成一次 write 发出:逐条 send+flush 在 CI 负载下
            // 可能把到达时刻摊过 1 秒固定窗口边界,第二窗口又放行
            // 余量,恰好 100 的断言假 FAIL(2026-12-21 CI 实测)。
            QByteArray batch;
            for (int i = 0; i < 150; ++i) {
                fake_host::pb::PluginMessage bus_msg;
                bus_msg.set_from(parts.at(3).toStdString());
                bus_msg.set_to(parts.at(0).toStdString());
                bus_msg.set_topic(parts.at(1).toStdString());
                bus_msg.set_payload("f");
                const QByteArray f = plugin_ipc::encode_frame(
                    static_cast<quint8>(plugin_ipc::MsgType::PluginMessage),
                    plugin_ipc::serialize_message(bus_msg));
                if (f.isEmpty()) { app.exit(3); return; }
                batch.append(f);
            }
            s.write(batch);
            s.flush();
            return;
        }
        // text 特殊值:@oversized = 上限+1 字节;@nul = 含 NUL 字节串
        QByteArray body;
        if (parts.at(2) == QStringLiteral("@oversized"))
            body = QByteArray(plugin_ipc::kMaxPluginMessagePayloadBytes + 1,
                              'x');
        else if (parts.at(2) == QStringLiteral("@nul"))
            body = QByteArray("a\0b\0c", 5);
        else
            body = parts.at(2).toUtf8();
        fake_host::pb::PluginMessage bus_msg;
        bus_msg.set_from(parts.at(3).toStdString());
        bus_msg.set_to(parts.at(0).toStdString());
        bus_msg.set_topic(parts.at(1).toStdString());
        bus_msg.set_payload(body.constData(), size_t(body.size()));
        const QByteArray p = plugin_ipc::serialize_message(bus_msg);
        if (parts.at(2) == QStringLiteral("@oversized")) {
            // 总线 payload 上限(512 KiB):超限 payload 经入口核算拒绝,真实
            // host 发不出;恶意 host 手写原始帧则在 manager IPC 线程被
            // 帧长守卫拦下(停用+断开),到不了 route。此处手写原始帧
            // 模拟恶意 host,断言目标收不到、信号不发。route 内的超限
            // 检查是纵深防御(帧上限将来放大时生效),其 limiter 分支
            // 由 send 入口超限断言覆盖。
            const QByteArray env = plugin_ipc::encode_envelope(
                static_cast<quint8>(plugin_ipc::MsgType::PluginMessage), p);
            QByteArray frame;
            const quint32 env_len = quint32(env.size());
            frame.append(char(env_len >> 24)).append(char(env_len >> 16))
                 .append(char(env_len >> 8)).append(char(env_len));
            frame.append(env);
            s.write(frame);
            s.flush();
            return;
        }
        send(plugin_ipc::MsgType::PluginMessage, p);
    });
    poll.start(50);

    s.connectToServer(a.at(si + 1));
    if (!s.waitForConnected(10000)) return 2;
    quint32 caps = 0;
    if (m.value(QStringLiteral("has_parser")).toBool()) caps |= plugin_ipc::kCapabilityHasParser;
    send(plugin_ipc::MsgType::Hello,
         fake_host::make_hello(m.value(QStringLiteral("name")).toString(),
                               m.value(QStringLiteral("protocol_id")).toString(),
                               caps));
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

    // --- (0) L7 滑动窗口:固定窗口边界 2x 突发不得放行 ---
    // t=900 放行 100 条(旧固定窗口 [900,1900));t=1900 旧窗口过期
    // 会再放行 100 条,1 秒区间 [901,1900] 内共 200 条。滑动窗口下
    // t=1900 时 t=900 的 100 条恰满 1 秒淘汰,应放行;改在 t=1899
    // 试探:900 的条目未满 1 秒,第 101 条必须被限流。
    {
        using plugin_ipc::PluginMessageRateLimiter;
        using plugin_ipc::PluginMessageVerdict;
        PluginMessageRateLimiter lim;
        int allowed = 0;
        for (int i = 0; i < 100; ++i)
            if (lim.check_at(QStringLiteral("s"), 1, 900) ==
                PluginMessageVerdict::kAllow)
                ++allowed;
        check("sliding window: 100 admitted at t=900", allowed == 100);
        check("sliding window: 101st at t=1899 rate limited (no 2x burst)",
              lim.check_at(QStringLiteral("s"), 1, 1899) ==
                  PluginMessageVerdict::kRateLimited);
        check("sliding window: admitted again at t=1900 after expiry",
              lim.check_at(QStringLiteral("s"), 1, 1900) ==
                  PluginMessageVerdict::kAllow);
        check("sliding window: other sender unaffected",
              lim.check_at(QStringLiteral("other"), 1, 1899) ==
                  PluginMessageVerdict::kAllow);
        bool warn = false;
        check("sliding window: oversized verdict + warn once",
              lim.check_at(QStringLiteral("s"),
                           plugin_ipc::kMaxPluginMessagePayloadBytes + 1,
                           1900, &warn) == PluginMessageVerdict::kOversized &&
                  warn);
        warn = true;
        lim.check_at(QStringLiteral("s"),
                     plugin_ipc::kMaxPluginMessagePayloadBytes + 1, 1901,
                     &warn);
        check("sliding window: warn throttled within 1s", !warn);
    }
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
    const QString c_dir = plugins + QStringLiteral("/bus-c");
    check("bus-a fixture written", make_fixture(a_dir,
          R"({"api_version":1,"name":"bus-a","protocol_id":"BUS_A","display_name":"总线 A","display_name_en":"Bus A","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));
    check("bus-b fixture written", make_fixture(b_dir,
          R"({"api_version":1,"name":"bus-b","protocol_id":"BUS_B","display_name":"总线 B","display_name_en":"Bus B","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));
    check("bus-c fixture written", make_fixture(c_dir,
          R"({"api_version":1,"name":"bus-c","protocol_id":"BUS_C","display_name":"总线 C","display_name_en":"Bus C","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true})"));

    auto& pm = PluginManager::instance();
    QStringList signals_seen;
    QObject::connect(&pm, &PluginManager::plugin_message_received,
                     [&](const QString& from, const QString& to,
                         const QString& topic, const QByteArray& payload) {
                         signals_seen << QStringLiteral("%1>%2|%3|%4")
                                             .arg(from, to, topic,
                                                  QString::fromUtf8(payload));
                     });
    QStringList statuses_seen;
    QObject::connect(&pm, &PluginManager::plugin_status_changed,
                     [&](const QString& id, const QString& st) {
                         statuses_seen << id + QLatin1Char('|') + st;
                     });
    pm.load_all(plugins);
    check("bus-a ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_A")); }, 20000));
    check("bus-b ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_B")); }, 20000));
    check("bus-c ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_C")); }, 20000));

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

    // --- (5) 超大 payload 经 send 入口:返回 false,目标收不到 ---
    const QByteArray oversized(
        plugin_ipc::kMaxPluginMessagePayloadBytes + 1, 'x');
    check("oversized send_plugin_message refused",
          !pm.send_plugin_message(QStringLiteral("bus-b"),
                                  QStringLiteral("probe"),
                                  QStringLiteral("big"), oversized));
    spin_for(500);
    check("oversized not delivered to bus-b",
          !read_file(b_bus).contains(QStringLiteral("big")));

    // --- (6) 超大 payload 经 route(bus-c 手写原始帧模拟恶意 host):
    //         帧长守卫拦截,目标收不到、信号不发(bus-c 会被停用) ---
    write_file(c_dir + QStringLiteral("/trigger.txt"),
               QByteArrayLiteral("bus-b|bigroute|@oversized|bus-c"));
    spin_for(1000);
    check("oversized routed message not delivered to bus-b",
          !read_file(b_bus).contains(QStringLiteral("bigroute")));
    bool bigroute_signalled = false;
    for (const QString& s : signals_seen)
        if (s.contains(QStringLiteral("bigroute"))) bigroute_signalled = true;
    check("oversized routed message not signalled", !bigroute_signalled);

    // --- (7) 含 NUL 的 payload 经 route 字节原样到达 ---
    write_file(a_dir + QStringLiteral("/trigger.txt"),
               QByteArrayLiteral("bus-b|nul|@nul|bus-a"));
    const QByteArray nul_line =
        QByteArrayLiteral("bus-a|nul|") + QByteArray("a\0b\0c", 5) + '\n';
    check("NUL payload delivered byte-exact via route",
          spin_until(
              [&] {
                  QFile f(b_dir + QStringLiteral("/bus_raw.bin"));
                  return f.open(QIODevice::ReadOnly) &&
                         f.readAll().contains(nul_line);
              },
              10000));

    // --- (8) 限流:同发送方突发 150 条恰放行 100,目标恰收 100;
    //         另一发送方不受影响(每发送方独立窗口) ---
    int admitted = 0;
    for (int i = 0; i < 150; ++i)
        if (pm.send_plugin_message(QStringLiteral("bus-b"),
                                   QStringLiteral("burst-sender"),
                                   QStringLiteral("burst"),
                                   QByteArrayLiteral("m")))
            ++admitted;
    check("burst of 150 admitted exactly 100", admitted == 100);
    check("burst delivered exactly 100 to bus-b",
          spin_until(
              [&] {
                  return read_file(b_bus).count(QStringLiteral("|burst|")) ==
                         100;
              },
              15000));
    spin_for(500);
    check("burst still exactly 100 after drain",
          read_file(b_bus).count(QStringLiteral("|burst|")) == 100);
    check("different sender not rate limited",
          pm.send_plugin_message(QStringLiteral("bus-b"),
                                 QStringLiteral("other-sender"),
                                 QStringLiteral("burst"),
                                 QByteArrayLiteral("m")));
    check("other sender message delivered",
          spin_until(
              [&] {
                  return read_file(b_bus).count(QStringLiteral("|burst|")) ==
                         101;
              },
              10000));

    // --- (9) host 洪泛:入口限流在 IPC 线程入队前恰放行 100 ---
    spin_for(1100);  // 等 bus-a 限流窗口过期,洪泛从新窗口起算
    const quint64 ingress_before = pm.bus_ingress_dropped_count();
    write_file(a_dir + QStringLiteral("/trigger.txt"),
               QByteArrayLiteral("bus-b|flood|@flood150|bus-a"));
    check("flood: exactly 100 signalled",
          spin_until(
              [&] {
                  int n = 0;
                  for (const QString& s : signals_seen)
                      if (s.contains(QStringLiteral("|flood|"))) ++n;
                  return n == 100;
              },
              15000));
    spin_for(500);
    check("flood: ingress dropped exactly 50 before GUI queue",
          pm.bus_ingress_dropped_count() - ingress_before == 50);
    check("flood: bus-b received exactly 100",
          read_file(b_bus).count(QStringLiteral("|flood|")) == 100);

    // --- (10) 近上限装帧核算:cap-4KiB 与恰好 cap 均投递成功 ---
    check("bus payload cap is 512 KiB",
          plugin_ipc::kMaxPluginMessagePayloadBytes == 512 * 1024);
    spin_for(1100);  // probe 发送方窗口过期
    check("near-cap payload (cap-4KiB) send accepted",
          pm.send_plugin_message(
              QStringLiteral("bus-b"), QStringLiteral("probe"),
              QStringLiteral("nearcap"),
              QByteArray(plugin_ipc::kMaxPluginMessagePayloadBytes - 4096,
                         'y')));
    check("near-cap payload delivered to bus-b",
          spin_until(
              [&] {
                  QFile f(b_dir + QStringLiteral("/bus_raw.bin"));
                  return f.open(QIODevice::ReadOnly) &&
                         f.readAll().contains("probe|nearcap|");
              },
              15000));
    check("exact-cap payload accepted (cap < frame limit)",
          pm.send_plugin_message(
              QStringLiteral("bus-b"), QStringLiteral("probe"),
              QStringLiteral("exactcap"),
              QByteArray(plugin_ipc::kMaxPluginMessagePayloadBytes, 'z')));
    spin_for(500);
    check("exact-cap delivered, bus-b still connected",
          spin_until([&] {
              QFile f(b_dir + QStringLiteral("/bus_raw.bin"));
              return f.open(QIODevice::ReadOnly) &&
                     f.readAll().contains("probe|exactcap|");
          }, 15000) &&
              pm.is_plugin_protocol(QStringLiteral("BUS_B")));

    // --- (10b) 超帧 RenderResponse:流式丢弃,连接与后续投递不受影响 ---
    {
        const quint64 over_before = pm.oversize_frame_dropped_count();
        write_file(a_dir + QStringLiteral("/trigger.txt"),
                   QByteArrayLiteral("bus-b|render|@oversize-render|bus-a"));
        check("oversize RenderResponse dropped and counted",
              spin_until([&] {
                  return pm.oversize_frame_dropped_count() ==
                         over_before + 1;
              }, 10000));
        check("oversize RenderResponse: sender stays connected",
              pm.is_plugin_protocol(QStringLiteral("BUS_A")));
        spin_for(1100);  // probe 发送方限流窗口过期
        check("delivery after oversize frame still works",
              pm.send_plugin_message(QStringLiteral("bus-b"),
                                     QStringLiteral("probe"),
                                     QStringLiteral("afterrender"),
                                     QByteArrayLiteral("ok")) &&
                  spin_until(
                      [&] {
                          return read_file(b_bus).contains(
                              QStringLiteral("probe|afterrender|ok"));
                      },
                      10000));
    }

    // --- (10c) 停采集判定:只有生效解析器停采集,选中未生效只提示 ---
    {
        using plugin_status::Action;
        using plugin_status::decide;
        check("active parser dies while running: stop capture",
              decide(QStringLiteral("EXT"), QStringLiteral("EXT"),
                     true, true) == Action::StopCapture);
        check("selected-only plugin dies while builtin runs: notice only",
              decide(QStringLiteral("EXT"), QString(), true, true) ==
                  Action::UnavailableNotice);
        check("selected-only plugin dies while other external runs: notice",
              decide(QStringLiteral("EXT"), QStringLiteral("OTHER"),
                     true, true) == Action::UnavailableNotice);
        check("active parser dies while idle: notice only",
              decide(QStringLiteral("EXT"), QStringLiteral("EXT"),
                     true, false) == Action::UnavailableNotice);
        check("unrelated plugin dies: ignore",
              decide(QStringLiteral("EXT"), QStringLiteral("OTHER"),
                     false, true) == Action::Ignore);
    }

    // --- (10d) 超限 ParseResponse:协议错误停用,不等超时 ---
    {
        // bus-c 作牺牲品:worker 线程发解析请求等响应,触发文件让
        // fake host 回一条超帧上限 ParseResponse。等待方应立即按
        // 协议错误醒来(远小于 5s 超时),状态 protocol-error-disabled。
        std::atomic<bool> parse_done{false};
        std::atomic<bool> parse_ok{true};
        QElapsedTimer parse_tm;
        parse_tm.start();
        std::thread worker([&] {
            BplcFrame f;
            MsduState msdu;
            ParseFilter filt;
            ParseResult out;
            parse_ok.store(pm.parse_via_plugin(
                QStringLiteral("BUS_C"), f, msdu, filt, &out));
            parse_done.store(true);
        });
        spin_for(300);  // 请求已发出、等待中
        write_file(c_dir + QStringLiteral("/trigger.txt"),
                   QByteArrayLiteral("bus-c|parse|@oversize-parse|bus-c"));
        const bool woke = spin_until([&] { return parse_done.load(); }, 4000);
        worker.join();
        check("oversize ParseResponse wakes waiter before timeout",
              woke && parse_tm.elapsed() < 4000);
        check("oversize ParseResponse parse fails", !parse_ok.load());
        check("oversize ParseResponse disables as protocol error",
              spin_until(
                  [&] {
                      return statuses_seen.contains(
                          QStringLiteral("BUS_C|protocol-error-disabled"));
                  },
                  5000));
    }

    // --- (11) 不读数据的接收方:投递背压丢弃,缓冲不无界上涨 ---
    const QString d_dir = plugins + QStringLiteral("/bus-d");
    check("bus-d fixture written", make_fixture(d_dir,
          R"({"api_version":1,"name":"bus-d","protocol_id":"BUS_D","display_name":"总线 D","display_name_en":"Bus D","entry":"parser.lua","runtime":"lua","version":"1.0.0","has_parser":true,"bus_no_read":true})"));
    QStringList statuses_seen_d;
    QObject::connect(&pm, &PluginManager::plugin_status_changed,
                     [&](const QString& id, const QString& st) {
                         statuses_seen_d << id + QLatin1Char('|') + st;
                     });
    pm.load_all(plugins);
    check("bus-d ready",
          spin_until([&] { return pm.is_plugin_protocol(QStringLiteral("BUS_D")); }, 20000));
    const quint64 delivery_before = pm.bus_delivery_dropped_count();
    const QByteArray chunk(64 * 1024, 'q');
    // 接收方读缓冲已限 4 KiB(见 fake host),固定小批量即可填满
    // 256 KiB 待写上限并触发丢弃,不再靠分批灌注碰运气。
    int sent = 0;
    for (int batch = 0; batch < 4 &&
                        pm.bus_delivery_dropped_count() == delivery_before;
         ++batch) {
        for (int i = 0; i < 20; ++i, ++sent)
            pm.send_plugin_message(QStringLiteral("bus-d"),
                                   QStringLiteral("sender-%1").arg(sent),
                                   QStringLiteral("fill"), chunk);
        spin_for(100);
    }
    check("non-reading receiver: delivery backpressure drops",
          pm.bus_delivery_dropped_count() > delivery_before);
    check("other target delivery unaffected by backpressure",
          pm.send_plugin_message(QStringLiteral("bus-b"),
                                 QStringLiteral("probe"),
                                 QStringLiteral("afterfill"),
                                 QByteArrayLiteral("ok")) &&
              spin_until(
                  [&] {
                      return read_file(b_bus).contains(
                          QStringLiteral("probe|afterfill|ok"));
                  },
                  10000));

    pm.stop_all();
    QTimer::singleShot(0, &app, &QCoreApplication::quit);
    app.exec();
    QFile::remove(host);
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
