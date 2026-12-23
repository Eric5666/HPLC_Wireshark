/// @file manifest_version_probe.cpp
/// @brief manifest 最小版本声明探针:满足接受/不足拒绝文案含双方版本/
///        旧清单无字段接受/形态非法无效/市场 feed 预检与包内复检拒装
/// @details 宿主版本固定 app=2.4.3、api/wire 取 plugin_versions.h 常量
///          (1/11);zip 用 miniz 现场合成,安装目录为探针目录下 plugins,
///          跑完清理。预期 `RESULT: ALL PASS (0 failures)`,exit 0。
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>
#include <cstdio>
#include <cstring>
#include <utility>
#include <vector>

#include "i18n.h"
#include "miniz.h"
#include "plugin_market.h"
#include "plugin_versions.h"

static int g_fails = 0;
static void check(const char* name, bool ok) {
    std::printf("%-64s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}

static bool write_file(const QString& path, const QByteArray& data) {
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) return false;
    return f.write(data) == data.size();
}

using ZipEntry = std::pair<QByteArray, QByteArray>;
static bool make_zip(const QString& path, const std::vector<ZipEntry>& entries) {
    mz_zip_archive zip;
    memset(&zip, 0, sizeof(zip));
    const QByteArray p = path.toLocal8Bit();
    if (!mz_zip_writer_init_file(&zip, p.constData(), 0)) return false;
    bool ok = true;
    for (const auto& e : entries)
        ok = ok && mz_zip_writer_add_mem(&zip, e.first.constData(),
                                         e.second.constData(),
                                         size_t(e.second.size()),
                                         MZ_DEFAULT_COMPRESSION);
    ok = mz_zip_writer_finalize_archive(&zip) && ok;
    mz_zip_writer_end(&zip);
    return ok;
}

/// 清单 JSON:extra 为追加字段片段(可空),api 可调
static QByteArray manifest_json(const QByteArray& name, int api = 1,
                                const QByteArray& extra = QByteArray()) {
    return QByteArray(R"({"name":")") + name +
           R"(","version":"1.0.0","runtime":"js","entry":"x.js","api_version":)" +
           QByteArray::number(api) + R"(,"protocol_id":"T")" + extra + "}";
}

static PluginManifest read_manifest(const QString& root, const QByteArray& json) {
    const QString d = root + QStringLiteral("/mf");
    QDir().mkpath(d);
    write_file(d + QStringLiteral("/x.js"), "1");
    write_file(d + QStringLiteral("/plugin.json"), json);
    return read_plugin_manifest(d);
}

static const QString kHostApp = QStringLiteral("2.4.3");

static void test_manifest(const QString& root) {
    // 旧清单无新字段:有效、默认 0/空、判定接受
    const PluginManifest old = read_manifest(root, manifest_json("old-pkg"));
    check("old manifest: valid, min defaults 0/empty",
          old.valid && old.min_wire_version == 0 && old.min_app_version.isEmpty());
    check("old manifest: accepted",
          plugin_manifest_min_rejection(old, kHostApp, kPluginHostWireVersion)
              .isEmpty());

    // 满足声明(等于宿主):接受;低于宿主:接受(无上限口径的另一面)
    const PluginManifest eq = read_manifest(
        root, manifest_json("eq-pkg", 1,
                            R"(,"min_wire_version":11,"min_app_version":"2.4.3")"));
    check("declared == host: parsed",
          eq.valid && eq.min_wire_version == 11 &&
              eq.min_app_version == QStringLiteral("2.4.3"));
    check("declared == host: accepted",
          plugin_manifest_min_rejection(eq, kHostApp, kPluginHostWireVersion)
              .isEmpty());
    const PluginManifest low = read_manifest(
        root, manifest_json("low-pkg", 1,
                            R"(,"min_wire_version":11,"min_app_version":"1.0")"));
    check("declared < host app: accepted",
          plugin_manifest_min_rejection(low, kHostApp, kPluginHostWireVersion)
              .isEmpty());
    // 模拟未来宿主加载旧声明:仍接受
    check("future host (app 9.9/wire 99): old declared accepted",
          plugin_manifest_min_rejection(eq, QStringLiteral("9.9"), 99).isEmpty());

    // wire 不足:拒绝文案含双方版本
    const PluginManifest wire = read_manifest(
        root, manifest_json("wire-pkg", 1, R"(,"min_wire_version":12)"));
    const QString wr = plugin_manifest_min_rejection(
        wire, kHostApp, kPluginHostWireVersion);
    check("min_wire 12 > host 11: rejected with both versions",
          wr.contains(QStringLiteral(">= 12")) &&
              wr.contains(QStringLiteral("host wire 11")));

    // app 不足:拒绝文案含双方版本
    const PluginManifest app = read_manifest(
        root, manifest_json("app-pkg", 1, R"(,"min_app_version":"2.5.0")"));
    const QString ar = plugin_manifest_min_rejection(
        app, kHostApp, kPluginHostWireVersion);
    check("min_app 2.5.0 > host 2.4.3: rejected with both versions",
          ar.contains(QStringLiteral(">= 2.5.0")) &&
              ar.contains(QStringLiteral("host app 2.4.3")));

    // host app 未知(host 子进程):跳过 min_app,wire 仍把关
    check("unknown host app: min_app skipped, min_wire still gated",
          plugin_manifest_min_rejection(app, QString(), kPluginHostWireVersion)
                  .isEmpty() &&
              !plugin_manifest_min_rejection(wire, QString(),
                                             kPluginHostWireVersion)
                   .isEmpty());

    // 形态非法:无效清单,不静默当未声明
    for (const QByteArray& bad :
         {QByteArray(R"(,"min_wire_version":-1)"),
          QByteArray(R"(,"min_wire_version":11.5)"),
          QByteArray(R"(,"min_wire_version":"11")"),
          QByteArray(R"(,"min_app_version":"2.x")"),
          QByteArray(R"(,"min_app_version":2.4)"),
          QByteArray(R"(,"min_app_version":"")")}) {
        const PluginManifest m = read_manifest(root, manifest_json("bad-pkg", 1, bad));
        check(qPrintable(QStringLiteral("invalid declaration rejected: %1")
                             .arg(QString::fromLatin1(bad))),
              !m.valid && m.error.contains(QStringLiteral("invalid 'min_")));
    }
}

static QString sha_of(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    return QString::fromLatin1(
        QCryptographicHash::hash(f.readAll(), QCryptographicHash::Sha256).toHex());
}

/// 市场安装一次(file:// 包,不走网络);返回 ok,err 带回文案
static bool market_install(const QString& name, const QString& zip,
                           const MarketVersion& v_in, QString* err) {
    MarketPlugin p;
    p.name = name;
    MarketVersion v = v_in;
    v.version = QStringLiteral("1.0.0");
    v.url = QUrl::fromLocalFile(zip).toString();
    v.sha256 = sha_of(zip);
    p.versions.append(v);
    PluginMarket mk;
    bool done = false, ok = false;
    QEventLoop loop;
    QObject::connect(&mk, &PluginMarket::install_finished,
                     [&](bool r, const QString& e, const QString&) {
                         done = true; ok = r; *err = e; loop.quit();
                     });
    mk.install_market_plugin(p, 0);
    if (!done) {
        QTimer::singleShot(10000, &loop, &QEventLoop::quit);
        loop.exec();
    }
    if (ok) mk.uninstall(name);
    return ok;
}

static bool offline_install(const QString& zip, QString* err, QString* name) {
    PluginMarket mk;
    bool ok = false;
    QObject::connect(&mk, &PluginMarket::install_finished,
                     [&](bool r, const QString& e, const QString& n) {
                         ok = r; *err = e; *name = n;
                     });
    mk.install_from_file(zip);
    if (ok) mk.uninstall(*name);
    return ok;
}

static void test_market(const QString& root) {
    // feed 解析:min_api/min_wire/min_app 三字段读入
    QString perr;
    const QList<MarketPlugin> feed = PluginMarket::parse_feed(
        R"({"plugins":[{"name":"feed-pkg","versions":[{"version":"1.0.0",)"
        R"("url":"https://example.invalid/x.zip","min_app_version":"2.4.3",)"
        R"("min_api_version":1,"min_wire_version":11}]}]})",
        &perr);
    check("feed: min_* parsed",
          feed.size() == 1 && feed[0].versions.size() == 1 &&
              feed[0].versions[0].min_app_version == QStringLiteral("2.4.3") &&
              feed[0].versions[0].min_api_version == 1 &&
              feed[0].versions[0].min_wire_version == 11);

    const QString good_zip = root + QStringLiteral("/good.zip");
    make_zip(good_zip, {{"plugin.json", manifest_json("feed-pkg")}, {"x.js", "1"}});
    QString err;

    // feed 预检:api/wire/app 任一不足,下载前拒装,文案含双方版本
    MarketVersion v;
    v.min_api_version = kPluginHostApiVersion + 1;
    check("feed min_api too new: refused with both versions",
          !market_install(QStringLiteral("feed-pkg"), good_zip, v, &err) &&
              err.contains(QStringLiteral("host api >= 2")) &&
              err.contains(QStringLiteral("host api 1")));
    v = MarketVersion();
    v.min_wire_version = kPluginHostWireVersion + 1;
    check("feed min_wire too new: refused with both versions",
          !market_install(QStringLiteral("feed-pkg"), good_zip, v, &err) &&
              err.contains(QStringLiteral("host wire >= 12")) &&
              err.contains(QStringLiteral("host wire 11")));
    v = MarketVersion();
    v.min_app_version = QStringLiteral("9.9.9");
    check("feed min_app too new: refused with both versions",
          !market_install(QStringLiteral("feed-pkg"), good_zip, v, &err) &&
              err.contains(QStringLiteral("9.9.9")) &&
              err.contains(QStringLiteral("2.4.3")));
    // feed 声明满足:正常安装
    v = MarketVersion();
    v.min_app_version = kHostApp;
    v.min_api_version = kPluginHostApiVersion;
    v.min_wire_version = kPluginHostWireVersion;
    const bool feed_ok = market_install(QStringLiteral("feed-pkg"), good_zip, v, &err);
    if (!feed_ok) std::printf("  err: %s\n", qPrintable(err));
    check("feed declared == host: installs", feed_ok);

    // 包内清单复检:feed 未声明、包内声明过新 -> 拒装且不部署
    const QString wire_zip = root + QStringLiteral("/wire.zip");
    make_zip(wire_zip,
             {{"plugin.json",
               manifest_json("wire-pkg", 1, R"(,"min_wire_version":12)")},
              {"x.js", "1"}});
    check("package min_wire too new: market install refused",
          !market_install(QStringLiteral("wire-pkg"), wire_zip, MarketVersion(),
                          &err) &&
              err.contains(QStringLiteral("host wire >= 12")) &&
              !QDir(PluginMarket::default_install_dir() +
                    QStringLiteral("/wire-pkg"))
                   .exists());

    // 离线安装同复检:api/app/wire 过新各拒一次,满足/旧清单可装
    QString name;
    const QString api_zip = root + QStringLiteral("/api.zip");
    make_zip(api_zip, {{"plugin.json", manifest_json("api-pkg", 2)}, {"x.js", "1"}});
    check("offline api_version too new: refused with both versions",
          !offline_install(api_zip, &err, &name) &&
              err.contains(QStringLiteral("requires >= 2")) &&
              err.contains(QStringLiteral("host api 1")));
    const QString app_zip = root + QStringLiteral("/app.zip");
    make_zip(app_zip,
             {{"plugin.json",
               manifest_json("app-pkg", 1, R"(,"min_app_version":"9.9.9")")},
              {"x.js", "1"}});
    check("offline min_app too new: refused with both versions",
          !offline_install(app_zip, &err, &name) &&
              err.contains(QStringLiteral(">= 9.9.9")) &&
              err.contains(QStringLiteral("host app 2.4.3")));
    check("offline min_wire too new: refused",
          !offline_install(wire_zip, &err, &name) &&
              err.contains(QStringLiteral("host wire >= 12")));
    const QString eq_zip = root + QStringLiteral("/eq.zip");
    make_zip(eq_zip,
             {{"plugin.json",
               manifest_json("eq-pkg", 1,
                             R"(,"min_wire_version":11,"min_app_version":"2.4.3")")},
              {"x.js", "1"}});
    const bool eq_ok = offline_install(eq_zip, &err, &name);
    if (!eq_ok) std::printf("  err: %s\n", qPrintable(err));
    check("offline declared == host: installs", eq_ok);
    const bool old_ok = offline_install(good_zip, &err, &name);
    if (!old_ok) std::printf("  err: %s\n", qPrintable(err));
    check("offline old manifest (no min_*): installs", old_ok);
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    trl::set_enabled(true);
    QCoreApplication::setApplicationName(QStringLiteral("BPLC_ManifestVersionProbe"));
    QCoreApplication::setApplicationVersion(kHostApp);
    QTemporaryDir tmp;
    if (!tmp.isValid()) {
        std::printf("no temp dir\n");
        return 2;
    }
    test_manifest(tmp.path());
    test_market(tmp.path());
    QDir(PluginMarket::default_install_dir()).removeRecursively();
    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS",
                g_fails);
    return g_fails ? 1 : 0;
}
