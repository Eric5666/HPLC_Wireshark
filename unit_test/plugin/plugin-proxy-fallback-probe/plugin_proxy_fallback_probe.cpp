/// @file plugin_proxy_fallback_probe.cpp
/// @brief 生效外置解析器失效不回退:代理拒收,不拿内置顶替
/// @details 用户 2026-12-19 定:外置解析器崩溃/超时 → 停止采集、状态栏
/// 亮异常、用户重新选择,不自动回退内置续跑。本探针在代理层断言:
///  - 无运行时(插件不可用)时,好帧坏帧一律拒收 "plugin unavailable",
///    不经同 id 内置解析(旧逐帧懒回退行为已移除);
///  - Ext 条目在场也不改变:替身解析器 0 次调用,仍拒收;
///  - 无内置的新 id 同样拒收。
/// 直接构造代理(无运行时、无 host 进程),帧构造抄
/// plugin-unregister-fallback-probe 的 build_frame。
/// 预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。旧代码跑本探针:
/// 好帧被内置回退接受,断言 FAIL。
/// 必须以 ASan+UBSan 构建运行(build.sh 已加)。
#include <QCoreApplication>
#include <atomic>
#include <cstdio>
#include <memory>

#include "crc.h"
#include "plugin_manager.h"
#include "plugin_parser_proxy.h"
#include "protocolfactory.h"

namespace {

int g_checks = 0;
int g_fails = 0;

void check(const char* name, bool ok) {
    ++g_checks;
    if (!ok) ++g_fails;
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", name);
}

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
///        data = [dlen 2B][NTB 4B][媒介头 4B][MPDU](抄
///        plugin-unregister-fallback-probe 的 build_frame)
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

ParseResult parse_once(PluginParserProxy& proxy, const BplcFrame& frame) {
    MsduState msdu;
    ParseFilter filter;
    return proxy.parse(frame, msdu, filter);
}

} // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);

    // 内置层直取助手本身:有内置则取到,无内置则空(与 Ext 条目无关)。
    check("builtin helper returns GW_2022 parser",
          make_builtin_parser_by_id(QStringLiteral("GW_2022")) != nullptr);
    check("builtin helper returns null for unknown id",
          make_builtin_parser_by_id(QStringLiteral("PROBE_PURE_NEW")) == nullptr);

    // 无运行时:代理不回退内置,好帧坏帧一律拒收点明原因。
    PluginParserProxy proxy(QStringLiteral("GW_2022"));
    const ParseResult bad = parse_once(proxy, build_frame(false));
    check("no fallback: bad frame rejected as plugin unavailable",
          !bad.accept &&
          bad.reject_reason == QStringLiteral("plugin unavailable"));
    const ParseResult good = parse_once(proxy, build_frame(true));
    check("no fallback: good frame not accepted via builtin", !good.accept);
    check("no fallback: good frame reason is plugin unavailable",
          good.reject_reason == QStringLiteral("plugin unavailable"));

    // Ext 条目在场也不顶替:替身一次也不被调,仍拒收。
    FakePluginParser::s_calls.store(0);
    check("Ext GW_2022 registered by probe-plugin",
          register_external_parser_provider(
              QStringLiteral("GW_2022"), QStringLiteral("探针插件"),
              QStringLiteral("Probe Plugin"),
              []() { return std::make_unique<FakePluginParser>(); }, 200,
              QStringLiteral("probe-plugin")));
    const ParseResult good3 = parse_once(proxy, build_frame(true));
    check("no fallback: still rejected with Ext present", !good3.accept);
    check("no fallback: Ext parser never called as substitute",
          FakePluginParser::s_calls.load() == 0);
    check("Ext entry cleaned up",
          unregister_parser_for_owner(QStringLiteral("GW_2022"),
                                      QStringLiteral("probe-plugin")));

    // 无内置的新 id:同样拒收。
    PluginParserProxy proxy2(QStringLiteral("PROBE_PURE_NEW"));
    const ParseResult r2 = parse_once(proxy2, build_frame(true));
    check("pure-new id rejected", !r2.accept);
    check("pure-new reject reason is plugin unavailable",
          r2.reject_reason == QStringLiteral("plugin unavailable"));

    std::printf("\nRESULT: %s (%d failures)\n", g_fails ? "FAILURES" : "ALL PASS", g_fails);
    return g_fails ? 1 : 0;
}
