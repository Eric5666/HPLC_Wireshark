/// @file native_byte_probe.cpp
/// @brief 统一 protobuf 阶段 2:native 字节接口探针
/// @details NativeBackend 直连断言:
///   - 全接口夹具 parse/feed/bus/激活/重置/图形字节往返;
///   - 无 abi 清单可加载;abi 布局指纹不符不再拒绝(展示段);
///   - 旧架构库(无工厂符号)明确拒绝且原因写明;
///   - 示例 echo_parser/cpp_coverage 字节接口可加载可解析/可绘。
///   夹具与示例 .so 由 build.sh 拷到探针 exe 旁。
#include <QGuiApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <cstdio>

#include "native_backend.h"
#include "plugin_ipc.h"
#include "plugin_manifest.h"

static int g_fail = 0;
static void check(const char* name, bool ok) {
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++g_fail;
}

static QString exe_dir() {
    return QGuiApplication::applicationDirPath();
}

// 在临时目录组一个插件目录(清单 + 拷入 .so),返回目录路径
static QString make_plugin(QTemporaryDir& tmp, const QString& name,
                           const QString& lib_file, const QString& abi,
                           bool graphics) {
    const QString dir = tmp.filePath(name);
    QDir().mkpath(dir);
    QFile::copy(QDir(exe_dir()).filePath(lib_file),
                QDir(dir).filePath(lib_file));
    QFile f(QDir(dir).filePath(QStringLiteral("plugin.json")));
    f.open(QIODevice::WriteOnly);
    QString json = QStringLiteral(
        "{\"name\":\"%1\",\"version\":\"1.0.0\",\"runtime\":\"native\","
        "\"entry\":\"%2\",\"api_version\":1,\"protocol_id\":\"FIXTURE_2026\","
        "\"display_name\":\"%1\",\"graphics\":%3,\"has_parser\":true")
        .arg(name, lib_file, graphics ? QStringLiteral("true")
                                      : QStringLiteral("false"));
    if (!abi.isEmpty())
        json += QStringLiteral(",\"abi\":\"%1\"").arg(abi);
    json += QStringLiteral("}");
    f.write(json.toUtf8());
    f.close();
    return dir;
}

static QString read_all(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromUtf8(f.readAll());
}

int main(int argc, char** argv) {
    QGuiApplication app(argc, argv);
    QTemporaryDir tmp;
    const QString out = tmp.filePath(QStringLiteral("fixture.log"));
    qputenv("BPLC_PROBE_OUT", out.toUtf8());

    // ---- 1. 全接口夹具,无 abi 清单 ----
    {
        const QString dir = make_plugin(tmp, QStringLiteral("byte-fixture"),
                                        QStringLiteral("libbyte_fixture.so"),
                                        QString(), true);
        const PluginManifest m = read_plugin_manifest(dir);
        check("fixture manifest valid (no abi)", m.valid);
        NativeBackend b;
        QString err;
        QString bus_to, bus_topic;
        QByteArray bus_payload;
        b.set_bus_send_callback(
            [&](const QString& to, const QString& topic,
                const QByteArray& payload) {
                bus_to = to;
                bus_topic = topic;
                bus_payload = payload;
            });
        check("fixture initialize (no abi loads)", b.initialize(m, &err));
        if (!err.isEmpty()) std::printf("  err: %s\n", qPrintable(err));
        check("fixture protocol_id", b.protocol_id() == "FIXTURE_2026");

        BplcFrame frame;
        frame.data = QByteArrayLiteral("hello-bytes");
        frame.arrival_us = 42;
        MsduState msdu;
        msdu.received_count = 7;
        ParseFilter filter;
        DisplayContext dc;
        dc.row_index = 99;
        b.set_display_context(dc);
        QString perr;
        const ParseResult r = b.parse(frame, msdu, filter, &perr);
        check("parse roundtrip accept", r.accept);
        check("parse roundtrip summary", r.msdu.summary == "FIXTURE");
        check("parse msdu_state roundtrip", msdu.received_count == 8);

        MsduInfo feed_msdu;
        feed_msdu.present = true;
        feed_msdu.summary = QStringLiteral("FEED-SUM");
        MsduFieldNode node;
        node.name = QStringLiteral("should-not-ship");
        feed_msdu.tree.append(node);
        plugin_ipc::MsduFeedMeta meta;
        meta.epoch_ms = 123456;
        b.on_msdu_info(feed_msdu, meta);

        b.on_parser_activated(true);
        b.on_parser_activated(false);
        b.on_dissect_reset();
        b.on_plugin_message(QStringLiteral("sender"),
                            QStringLiteral("topic1"),
                            QByteArray("x\0y", 3));
        check("bus reply to/topic", bus_to == "probe" && bus_topic == "reply");
        check("bus reply payload NUL preserved",
              bus_payload == QByteArray("a\0b", 3));

        check("graphics has", b.has_graphics());
        check("graphics preferred size",
              b.graphics_preferred_size() == QSize(320, 200));
        QString rerr;
        const QImage img = b.render_graphics(64, 48, &rerr);
        check("render PNG bytes decoded", !img.isNull());
        if (!rerr.isEmpty()) std::printf("  render err: %s\n", qPrintable(rerr));
        GraphicsEvent ev;
        ev.type = GraphicsEventType::Wheel;
        ev.x = 10;
        ev.delta_y = 120;
        check("graphics event roundtrip",
              b.handle_graphics_event(ev, &rerr));
        b.shutdown();

        const QString log = read_all(out);
        check("fixture saw parse bytes + display_context",
              log.contains("parse data=hello-bytes dc_row=99"));
        check("fixture saw feed bytes (no tree)",
              log.contains("feed summary=FEED-SUM epoch=123456 tree=0"));
        check("fixture saw activated on/off",
              log.contains("activated 1") && log.contains("activated 0"));
        check("fixture saw reset", log.contains("reset"));
        check("fixture saw bus bytes",
              log.contains("bus from=sender topic=topic1 len=3"));
        check("fixture saw render size", log.contains("render 64x48"));
        check("fixture saw event bytes",
              log.contains("event type=3 x=10 delta=120"));
    }

    // ---- 2. abi 布局指纹不符:不再拒绝 ----
    {
        const QString dir = make_plugin(
            tmp, QStringLiteral("abi-bogus"),
            QStringLiteral("libbyte_fixture.so"),
            QStringLiteral("qt6-gcc-x64-ldeadbeef"), true);
        const PluginManifest m = read_plugin_manifest(dir);
        check("bogus abi manifest valid", m.valid);
        check("abi display segment parsed",
              m.abi == "qt6-gcc-x64-ldeadbeef");
        check("host abi has no layout fingerprint",
              !plugin_host_abi().contains(QStringLiteral("-l")));
        NativeBackend b;
        QString err;
        check("bogus abi still loads", b.initialize(m, &err));
        b.shutdown();
    }

    // ---- 3. 旧架构库:无工厂符号明确拒绝 ----
    {
        const QString dir = make_plugin(tmp, QStringLiteral("legacy"),
                                        QStringLiteral("liblegacy_plugin.so"),
                                        QString(), false);
        const PluginManifest m = read_plugin_manifest(dir);
        NativeBackend b;
        QString err;
        check("legacy lib rejected", !b.initialize(m, &err));
        check("legacy rejection names factory symbol",
              err.contains(QStringLiteral("bplc_create_plugin")));
        std::printf("  legacy err: %s\n", qPrintable(err));
    }

    // ---- 4. 示例 echo_parser(无 abi)字节解析 ----
    {
        const QString dir = make_plugin(tmp, QStringLiteral("echo-parser"),
                                        QStringLiteral("libecho_parser.so"),
                                        QString(), false);
        const PluginManifest m = read_plugin_manifest(dir);
        NativeBackend b;
        QString err;
        check("echo initialize", b.initialize(m, &err));
        check("echo protocol_id", b.protocol_id() == "ECHO_2024");
        BplcFrame frame;
        frame.data = QByteArrayLiteral("\x01\x02\x03");
        MsduState msdu;
        ParseFilter filter;
        QString perr;
        const ParseResult r = b.parse(frame, msdu, filter, &perr);
        check("echo parse accept", r.accept);
        check("echo field tree roundtrip",
              !r.msdu.tree.isEmpty() &&
                  r.msdu.tree.first().name == "ECHO_2024");
        b.shutdown();
    }

    // ---- 5. 示例 cpp_coverage 图形 PNG + 事件 ----
    {
        const QString dir = make_plugin(tmp, QStringLiteral("cpp-coverage"),
                                        QStringLiteral("libcpp_coverage.so"),
                                        QString(), true);
        const PluginManifest m = read_plugin_manifest(dir);
        NativeBackend b;
        QString err;
        check("coverage initialize", b.initialize(m, &err));
        if (!err.isEmpty()) std::printf("  err: %s\n", qPrintable(err));
        check("coverage has graphics", b.has_graphics());
        QString rerr;
        const QImage img = b.render_graphics(320, 200, &rerr);
        check("coverage render PNG decoded",
              !img.isNull() && img.width() == 320 && img.height() == 200);
        GraphicsEvent ev;
        ev.type = GraphicsEventType::Wheel;
        ev.x = 100;
        ev.y = 80;
        ev.delta_y = 120;
        check("coverage event handled", b.handle_graphics_event(ev, &rerr));
        b.shutdown();
    }

    std::printf("RESULT: %s (%d failures)\n",
                g_fail == 0 ? "ALL PASS" : "FAILURES", g_fail);
    return g_fail == 0 ? 0 : 1;
}
