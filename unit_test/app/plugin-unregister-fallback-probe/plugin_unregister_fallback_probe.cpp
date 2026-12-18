/// @file plugin_unregister_fallback_probe.cpp
/// @brief 外置解析器注销后不顶替:分发器标记 unavailable、不解析;
///        注册到达采集中不切换、空闲时切换,重新注册后恢复。
/// @details 用户 2026-12-19 定:生效外置解析器崩溃/超时 → 停止采集、
/// 状态栏亮异常、用户重新选择,不自动回退内置。本探针在
/// FrameDispatcher 层验证构建期语义(MainWindow 停采集接线为代码审查
/// 覆盖,槽逻辑见 on_plugin_status_changed):
///  - 注册到达 + 采集中 → 不重建,运行中的分发器继续用内置;
///  - 注册到达 + 空闲 → 重建,新分发器按 (协议 id + 归属) 取外置;
///  - 注销后重建 → external_unavailable 标记所选协议,不回退同 id
///    内置、更不落 GW_2026,喂帧不解析(total 不涨);
///  - 重新注册后重建 → unavailable 清除,插件恢复解析。
/// 对照信号:内置 GW_2022 拒收坏 FCH CRC 帧(计 dropped),替身插件
/// 解析器恒接受并计数。prepare_entry 用探针内桩,与
/// frame-dispatcher-lifetime-probe 的桩策略一致。
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QThread>
#include <atomic>
#include <cstdio>

#include "appconfig.h"
#include "entrybuilder.h"
#include "framedispatcher.h"
#include "iprotocolparser.h"
#include "protocolfactory.h"
#include "crc.h"

static int g_fails = 0;
static void check(const char* name, bool ok) {
    std::printf("%-60s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}

// 本探针不喂帧给真实 EntryBuilder:桩只搬 on_parsed 统计所需的字段
PreparedEntryPtr prepare_entry(ParseResult&& r) {
    auto p = QSharedPointer<PreparedEntry>::create();
    p->entry.accepted = r.accept;
    p->entry.mpdu = r.mpdu;
    p->entry.meta = r.meta;
    p->entry.raw_wire = r.raw_wire;
    return p;
}

/// @brief 喂帧信号源(connect_source 要求信号 frame_ready(BplcFrame, quint64))
class FrameSource : public QObject {
    Q_OBJECT
public:
    using QObject::QObject;
signals:
    void frame_ready(BplcFrame, quint64);
    void finished();
};

/// @brief 替身插件解析器:恒接受并计数调用(与内置拒收坏帧形成对照)
class FakePluginParser : public IProtocolParser {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::GW_2022; }
    ParseResult parse(const BplcFrame&, MsduState&, const ParseFilter&) override {
        s_calls.fetch_add(1);
        ParseResult r;
        r.protocol = ProtocolVariant::GW_2022;
        r.accept = true;
        return r;
    }
    static std::atomic<int> s_calls;
};
std::atomic<int> FakePluginParser::s_calls{0};

/// @brief 合成一帧 BEACON:16B FCH(CRC24 好/坏由 good_crc 定)+ 32B 零载荷,
///        data = [dlen 2B][NTB 4B][媒介头 4B][MPDU](不经 reader,直接喂分发器)
static BplcFrame build_frame(bool good_crc) {
    QByteArray fch(16, char(0));
    fch[1] = char(0x56);   // net_id 0x123456 LE
    fch[2] = char(0x34);
    fch[3] = char(0x12);
    fch[8] = char(0x01);   // src_tei = 1(CCO)
    quint32 crc = crc24_lsb(reinterpret_cast<const quint8*>(fch.constData()), 16);
    if (!good_crc) crc ^= 0xFFFFFFu;   // 坏 CRC:恒与算值不同
    fch[13] = char(crc & 0xFF);
    fch[14] = char((crc >> 8) & 0xFF);
    fch[15] = char((crc >> 16) & 0xFF);
    const QByteArray mpdu = fch + QByteArray(32, char(0));

    QByteArray data;
    const quint16 dlen = quint16(mpdu.size() + 4);
    data.append(char(dlen & 0xFF)).append(char(dlen >> 8));
    const quint32 ntb = 100000;
    data.append(char(ntb & 0xFF)).append(char((ntb >> 8) & 0xFF))
        .append(char((ntb >> 16) & 0xFF)).append(char((ntb >> 24) & 0xFF));
    data.append(char(0x11)).append(char(0x22)).append(char(2)).append(char(0));
    data.append(mpdu);

    BplcFrame f;
    f.data = data;
    f.accepted = true;
    return f;
}

/// @brief 等当前分发器统计总数达到 want(解析线程排队投递,需泵事件循环)
static bool wait_total(FrameDispatcher* d, qint64 want, int timeout_ms = 5000) {
    QElapsedTimer t;
    t.start();
    while (d->statistics()->total() < want && t.elapsed() < timeout_ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
        QThread::msleep(10);
    }
    return d->statistics()->total() >= want;
}

static qint64 dropped_of(FrameDispatcher* d) {
    return d->statistics()->snapshot().value(int(FrameStatistics::KEY_DROPPED), -1);
}

/// @brief 重建分发器(与 CaptureController::reset_dispatcher 的分发器部分同义:
///        shutdown + 删旧 + 按当前注册表新建并接回帧源)
static FrameDispatcher* rebuild(FrameDispatcher* d, FrameSource& src) {
    if (d) {
        d->shutdown();
        for (int k = 0; k < 5; ++k) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
            QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
            QThread::msleep(1);
        }
        delete d;
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    }
    auto* nd = new FrameDispatcher();
    nd->connect_source(&src);
    return nd;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QString old_protocol = appcfg::protocol();
    appcfg::set_protocol(QStringLiteral("gw_2022"));

    qRegisterMetaType<BplcFrame>("BplcFrame");
    FrameSource src;
    const BplcFrame bad = build_frame(false);    // 内置拒收、插件恒接受
    const BplcFrame good = build_frame(true);    // 内置接受

    // ---- 1. 基线:无覆盖层,分发器用内置 GW_2022 ----
    FrameDispatcher* d = new FrameDispatcher();
    check("baseline: dispatcher has statistics", d->statistics() != nullptr);
    d->connect_source(&src);
    emit src.frame_ready(bad, 0);
    check("baseline: bad frame parsed", wait_total(d, 1));
    check("baseline: builtin handled it (plugin calls 0)",
          FakePluginParser::s_calls.load() == 0);
    check("baseline: builtin rejected bad CRC (dropped 1)", dropped_of(d) == 1);

    // ---- 2. 注册到达 + 采集中:不重建,运行中的分发器继续用内置 ----
    // 外置注册:与内置 GW_2022 同名共存为 Ext 条目,永不影子内置
    check("register: external GW_2022 by probe-plugin",
          register_external_parser_provider(QStringLiteral("GW_2022"),
                                            QStringLiteral("探针插件"),
                                            QStringLiteral("Probe Plugin"),
                                            []() { return std::make_unique<FakePluginParser>(); },
                                            200, QStringLiteral("probe-plugin")));
    emit src.frame_ready(bad, 0);
    check("capturing: second bad frame parsed", wait_total(d, 2));
    check("capturing: no switch mid-capture (plugin calls still 0)",
          FakePluginParser::s_calls.load() == 0);
    check("capturing: still builtin (dropped 2)", dropped_of(d) == 2);

    // ---- 3. 注册到达 + 空闲:重建,新分发器按 (协议 id + 归属) 取到外置解析器 ----
    // 下拉框选择外置条目 "gw_2022@probe-plugin",重建后分发器取插件解析器
    appcfg::set_protocol(QStringLiteral("gw_2022@probe-plugin"));
    d = rebuild(d, src);
    check("idle-switch: dispatcher rebuilt", d->statistics() != nullptr);
    emit src.frame_ready(bad, 0);
    check("idle-switch: bad frame parsed by new dispatcher", wait_total(d, 1));
    check("idle-switch: plugin took over (plugin calls 1)",
          FakePluginParser::s_calls.load() == 1);
    check("idle-switch: plugin accepted (dropped 0)", dropped_of(d) == 0);

    // ---- 4. 注销:重建后不顶替,标记 unavailable 且不解析 ----
    // 选择仍是 "gw_2022@probe-plugin",归属条目已注销:旧行为回退同 id
    // 内置继续解析,新行为标记 unavailable、喂帧不进解析。
    check("unregister: override removed by owner",
          unregister_parser_for_owner(QStringLiteral("GW_2022"),
                                      QStringLiteral("probe-plugin")));
    d = rebuild(d, src);
    check("unavailable: dispatcher rebuilt", d->statistics() != nullptr);
    check("unavailable: selected external protocol marked",
          d->external_unavailable_protocol_id() ==
              QStringLiteral("GW_2022"));
    check("unavailable: no effective external parser",
          d->external_protocol_id().isEmpty());
    emit src.frame_ready(bad, 0);
    emit src.frame_ready(good, 0);
    QThread::msleep(200);
    QCoreApplication::processEvents(QEventLoop::AllEvents, 50);
    check("unavailable: frames not parsed (no builtin substitute)",
          d->statistics()->total() == 0);
    check("unavailable: plugin not called (calls still 1)",
          FakePluginParser::s_calls.load() == 1);

    // ---- 5. 重新注册 + 空闲重建:unavailable 清除,插件恢复 ----
    check("re-register: external GW_2022 by probe-plugin",
          register_external_parser_provider(QStringLiteral("GW_2022"),
                                            QStringLiteral("探针插件"),
                                            QStringLiteral("Probe Plugin"),
                                            []() { return std::make_unique<FakePluginParser>(); },
                                            200, QStringLiteral("probe-plugin")));
    d = rebuild(d, src);
    check("recovered: unavailable cleared",
          d->external_unavailable_protocol_id().isEmpty());
    emit src.frame_ready(bad, 0);
    check("recovered: bad frame parsed by plugin dispatcher",
          wait_total(d, 1));
    check("recovered: plugin called again (calls 2)",
          FakePluginParser::s_calls.load() == 2);
    check("recovered: plugin accepted (dropped 0)", dropped_of(d) == 0);
    check("recovered: cleanup unregister",
          unregister_parser_for_owner(QStringLiteral("GW_2022"),
                                      QStringLiteral("probe-plugin")));

    delete d;
    appcfg::set_protocol(old_protocol);
    if (g_fails) {
        std::printf("plugin_unregister_fallback_probe: FAILURES (%d failures)\n", g_fails);
        return 1;
    }
    std::printf("RESULT: ALL PASS (0 failures)\n");
    return 0;
}

#include "plugin_unregister_fallback_probe.moc"
