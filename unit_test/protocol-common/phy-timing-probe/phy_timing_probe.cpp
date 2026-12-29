/// phy-timing-probe —— 载波物理层帧时序(src/common/phy_timing.h)回归
/// 1) 常数与查表:符号步长、FC 符号数表、HDC1.0/BPLC TMI 公式(南网实网 TMI 3/4/9/10 频段0 值)
/// 2) 合成帧:各标准族的 exact/basis/尾段/自检口径(HDC2.0、SPLC 不定长前导 ⇒ exact=false;
///    SPLC/HDC2.0 SOF 无符号数字段 ⇒ 帧长估算;Bitloading 训练帧单播不预留 SACK;无线不计算)
/// 3) 实网抓包(入库 unit_test/ci/roundtrip/roundtrip_test.bin,国网 HDC1.0 频段2):
///    SOF/信标符号数字段与 TMI 公式全吻合;SOF 帧长尾段自检全 Ok;
///    SOF→SACK 间隔扣 FC+载荷+SACK 前导后的 RIFS 中位数落在 400–420 µs(锚点=FC 起点)
/// 可选:./phy_timing_probe <repo-root> [南网 .bin] —— 额外跑一份南网实网抓包
///    (符号数字段与公式吻合、BPLC SOF 帧长自检全 Ok;不入库,本地核对用)
/// exit 0 = 全部断言通过
#include <QCoreApplication>
#include <QFile>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <memory>
#include <vector>
#include "bplcframe.h"
#include "phy_timing.h"
#include "nw_2026_parser.h"
#include "gw_2022_parser.h"
#include "playbackwriter.h"

static int g_fail = 0;
static int g_ok = 0;
#define CHECK(c, ...) do { if (!(c)) { ++g_fail; std::printf("FAIL: "); std::printf(__VA_ARGS__); std::printf("\n"); } else ++g_ok; } while (0)

static bool near(double a, double b, double tol = 0.005) { return std::fabs(a - b) <= tol; }

using namespace phy_timing;

/// 3C..3E 转义帧流 → 反转义后的帧内数据
static std::vector<QByteArray> load_wire(const QString& path) {
    std::vector<QByteArray> out;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) { std::printf("FAIL: cannot open %s\n", qPrintable(path)); ++g_fail; return out; }
    const QByteArray b = f.readAll();
    int pos = 0;
    while (true) {
        const int s = b.indexOf(char(0x3C), pos); if (s < 0) break;
        const int e = b.indexOf(char(0x3E), s + 1); if (e < 0) break;
        QByteArray inner; int fixes = 0;
        playback::unescape_frame_data(b.mid(s + 1, e - s - 1), inner, &fixes);
        out.push_back(inner);
        pos = e + 1;
    }
    return out;
}

struct Row { PacketEntry e; Timing t; };

static std::vector<Row> parse_all(IProtocolParser& p, const std::vector<QByteArray>& frames) {
    std::vector<Row> rows;
    MsduState st; ParseFilter flt;
    for (const QByteArray& d : frames) {
        BplcFrame in; in.data = d;
        const ParseResult r = p.parse(in, st, flt);
        if (!r.accept) continue;
        Row row;
        row.e.meta = r.meta; row.e.mpdu = r.mpdu; row.e.protocol = entry_protocol_id(r.protocol);
        row.t = compute(row.e.protocol, row.e.mpdu, row.e.meta);
        rows.push_back(row);
    }
    return rows;
}

/// 抓包级口径;rifs_lo/hi < 0 时不检查 RIFS
static void check_capture(const char* tag, const std::vector<Row>& rows, double rifs_lo, double rifs_hi) {
    int sym_rows = 0, sym_mis = 0, fl_rows = 0, fl_bad = 0, rf_valid = 0;
    std::vector<double> rifs;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const Row& r = rows[i];
        if (r.e.meta.is_rf) { if (r.t.valid) ++rf_valid; continue; }
        const auto type = static_cast<MpduFrameType>(r.e.mpdu.frame_type);
        if (type == MpduFrameType::Sof && r.t.basis == Basis::SymbolField && r.t.formula_symbols >= 0) {
            ++sym_rows;
            if (r.t.formula_symbols != r.t.payload_symbols) ++sym_mis;
        }
        if (r.t.fl_check != FlCheck::NotApplicable) {
            ++fl_rows;
            if (r.t.fl_check != FlCheck::Ok) {
                if (fl_bad < 5)
                    std::printf("  [%s] FL mismatch: dst=%u FL=%u payload=%.2f tail=%.2f expected=%.2f\n", tag,
                                r.e.mpdu.dst_tei, r.e.mpdu.frame_len, r.t.payload_us, r.t.tail_us, r.t.expected_tail_us);
                ++fl_bad;
            }
        }
        // SOF→紧随 SACK(目的=SOF 源):RIFS = Δ − (FC+载荷) − SACK 前导
        if (type == MpduFrameType::Sof && r.t.basis == Basis::SymbolField && i + 1 < rows.size()) {
            const Row& a = rows[i + 1];
            if (!a.e.meta.is_rf && static_cast<MpduFrameType>(a.e.mpdu.frame_type) == MpduFrameType::Ack
                && a.e.mpdu.dst_tei == r.e.mpdu.src_tei && r.e.mpdu.dst_tei != kBroadcastTei && a.t.valid) {
                const double d = double(quint32(a.e.meta.timestamp - r.e.meta.timestamp)) * 0.04;
                rifs.push_back(d - r.t.fc_us - r.t.payload_us - a.t.pre_us);
            }
        }
    }
    std::printf("[%s] rows=%zu sym_checked=%d sym_mismatch=%d fl_checked=%d fl_bad=%d sof_sack_pairs=%zu\n",
                tag, rows.size(), sym_rows, sym_mis, fl_rows, fl_bad, rifs.size());
    CHECK(sym_rows > 0 && sym_mis == 0, "[%s] SOF symbol field == TMI formula (%d/%d mismatch)", tag, sym_mis, sym_rows);
    CHECK(fl_rows > 0 && fl_bad == 0, "[%s] SOF FL tail self-check all Ok (%d bad of %d)", tag, fl_bad, fl_rows);
    CHECK(rf_valid == 0, "[%s] RF frames not computed (%d valid)", tag, rf_valid);
    if (rifs_lo >= 0 && !rifs.empty()) {
        std::sort(rifs.begin(), rifs.end());
        const double med = rifs[rifs.size() / 2];
        std::printf("[%s] RIFS min=%.2f median=%.2f\n", tag, rifs.front(), med);
        CHECK(med >= rifs_lo && med <= rifs_hi, "[%s] RIFS median %.2f in [%.0f,%.0f]", tag, med, rifs_lo, rifs_hi);
    } else if (rifs_lo >= 0) {
        CHECK(false, "[%s] no SOF->SACK pairs", tag);
    }
}

static MpduInfo mk(MpduFrameType type) {
    MpduInfo m{};
    m.frame_type = quint8(type);
    m.dst_tei = 2; m.src_tei = 1;
    return m;
}
static PhysicalMeta plc(int band) { PhysicalMeta p; p.is_rf = false; p.channel = quint16(band); return p; }

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const QString R = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral(REPO_ROOT);

    // ---- 1) 常数与查表 ----
    CHECK(near(post_symbols_us(0), 0.0), "post 0");
    CHECK(near(post_symbols_us(2), 118.56), "post 2 = 2x59.28");
    CHECK(near(post_symbols_us(3), 170.08), "post 3 = 118.56+51.52");
    CHECK(near(post_symbols_us(38), 1973.28), "post 38");
    CHECK(near(kPreSymsFixed * kSyncSymUs, 532.48), "preamble 13x40.96");
    CHECK(fc_symbols_hdc1(0) == 4 && fc_symbols_hdc1(1) == 12 && fc_symbols_hdc1(2) == 12 && fc_symbols_hdc1(3) == 12, "HDC1.0 FC table");
    CHECK(fc_symbols_nw(0) == 2 && fc_symbols_nw(1) == 8 && fc_symbols_nw(2) == 12 && fc_symbols_nw(3) == 4 && fc_symbols_nw(4) == 8 && fc_symbols_nw(5) == -1, "NW FC table");
    CHECK(fc_symbols_hdc2(1, 0) == 12 && fc_symbols_hdc2(1, 1) == 16 && fc_symbols_hdc2(1, 2) == 8 && fc_symbols_hdc2(0, 0) == 4 && fc_symbols_hdc2(5, 2) == 2 && fc_symbols_hdc2(3, 0) == -1, "HDC2.0 FC table");
    // 南网实网 BPLC 频段0:TMI4=38 TMI3=59 TMI9=72 TMI10=41/块
    CHECK(hdc1_symbols_per_pb(0, 4, 0) == 38, "band0 TMI4 = 38 (got %d)", hdc1_symbols_per_pb(0, 4, 0));
    CHECK(hdc1_symbols_per_pb(0, 3, 0) == 59, "band0 TMI3 = 59 (got %d)", hdc1_symbols_per_pb(0, 3, 0));
    CHECK(hdc1_symbols_per_pb(0, 9, 0) == 72, "band0 TMI9 = 72 (got %d)", hdc1_symbols_per_pb(0, 9, 0));
    CHECK(hdc1_symbols_per_pb(0, 10, 0) == 41, "band0 TMI10 = 41 (got %d)", hdc1_symbols_per_pb(0, 10, 0));
    CHECK(hdc1_symbols_per_pb(0, 15, 7) == -1 && hdc1_symbols_per_pb(5, 4, 0) == -1, "unknown TMI/band => -1");
    CHECK(near(sack_air_us(Family::GwHdc1, 1), 1243.84), "GW HDC1.0 band1 SACK air 1243.84");
    CHECK(near(sack_air_us(Family::NwBplc, 0), 651.04), "NW band0 SACK air 651.04");

    // ---- 2) 合成帧 ----
    {   // 南网 BPLC 单播 SOF:TMI4 1 块 38 符号,FL=532 → 尾段 3346.72 ≈ 2300+651.04+400
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 1; m.tmi = 4; m.pb_num = 1; m.symbol_num = 38; m.frame_len = 532;
        const Timing t = compute(kProtocolNw2026, m, plc(0));
        CHECK(t.valid && t.exact && t.family == Family::NwBplc && t.basis == Basis::SymbolField, "NW BPLC SOF exact/symbol field");
        CHECK(t.fc_symbols == 2 && near(t.fc_us, 118.56) && near(t.payload_us, 1973.28), "NW BPLC SOF fc/payload");
        CHECK(t.formula_symbols == 38 && t.fl_check == FlCheck::Ok && near(t.expected_tail_us, 3351.04), "NW BPLC SOF formula + FL Ok");
        CHECK(near(t.air_us(), 532.48 + 118.56 + 1973.28), "NW BPLC SOF air");
        m.dst_tei = kBroadcastTei; m.frame_len = 237;   // 广播:尾段 396.72 ≈ CIFS 400
        CHECK(compute(kProtocolNw2021, m, plc(0)).fl_check == FlCheck::Ok, "NW broadcast SOF tail = CIFS");
        m.frame_len = 300;
        CHECK(compute(kProtocolNw2021, m, plc(0)).fl_check == FlCheck::Mismatch, "NW broadcast SOF wrong FL => Mismatch");
        m.frame_len = 100;   // 载荷比帧长长
        const Timing neg = compute(kProtocolNw2021, m, plc(0));
        CHECK(neg.fl_check == FlCheck::Mismatch && neg.tail_us == 0.0, "negative tail => Mismatch, clamped 0");
    }
    {   // 南网 SPLC Bitloading 训练帧(单播,FL=226):不预留 SACK,载荷按 FL−400 估算
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 2; m.frame_len = 226;
        m.sof_kind = MpduInfo::SofKind::TrainingBitloading;
        const Timing t = compute(kProtocolNw2026, m, plc(0));
        CHECK(t.valid && !t.exact && t.family == Family::NwSplc && t.basis == Basis::Estimated, "SPLC training estimated, not exact");
        CHECK(near(t.expected_tail_us, 400.0) && near(t.payload_us, 1860.0) && t.fl_check == FlCheck::NotApplicable, "SPLC BL training: no SACK reservation");
        m.sof_kind = MpduInfo::SofKind::None; m.frame_len = 532;   // SPLC 单播数据帧:FL − (2300+651.04+400)
        const Timing d = compute(kProtocolNw2026, m, plc(0));
        CHECK(d.basis == Basis::Estimated && near(d.payload_us, 5320.0 - 3351.04), "SPLC data SOF estimated with SACK reservation");
    }
    {   // 南网 SPLC 信标:有符号数字段,但前导可 7.5 ⇒ exact=false
        MpduInfo m = mk(MpduFrameType::Beacon); m.version = 2; m.symbol_num = 72;
        const Timing t = compute(kProtocolNw2026, m, plc(0));
        CHECK(t.valid && !t.exact && t.basis == Basis::SymbolField && near(t.payload_us, post_symbols_us(72)), "SPLC beacon symbol field, not exact");
    }
    {   // 国网 HDC1.0 SACK(频段1):前导+12 符号 FC,无载荷
        const MpduInfo m = mk(MpduFrameType::Ack);
        const Timing t = compute(kProtocolGw2022, m, plc(1));
        CHECK(t.valid && t.exact && t.basis == Basis::None && near(t.air_us(), 1243.84), "GW HDC1.0 SACK air");
        const Timing c = compute(kProtocolGw2026, mk(MpduFrameType::Coord), plc(1));   // GW_2026 解析器的版本 0 帧
        CHECK(c.family == Family::GwHdc1 && c.exact, "GW_2026 version 0 => HDC1.0");
    }
    {   // 国网 HDC2.0:SOF 长 FC、帧长估算;ACK 固定标准 FC;信标长 FC + 符号数
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 1; m.sof_fch_sym_num = 1; m.frame_len = 300;
        const Timing t = compute(kProtocolGw2026, m, plc(1));
        CHECK(t.valid && !t.exact && t.family == Family::GwHdc2 && t.fc_symbols == 16 && t.basis == Basis::Estimated, "HDC2.0 SOF long FC, estimated");
        CHECK(near(t.expected_tail_us, 300.0 + 800.0 + 532.48 + 12 * 59.28), "HDC2.0 unicast tail = CIFS300+RIFS800+SACK(std FC)");
        MpduInfo a = mk(MpduFrameType::Ack); a.version = 1;
        CHECK(compute(kProtocolGw2026, a, plc(0)).fc_symbols == 4, "HDC2.0 band0 SACK std FC = 4");
        MpduInfo b = mk(MpduFrameType::Beacon); b.version = 1; b.beacon_fch_sym = 1; b.symbol_num = 40;
        const Timing tb = compute(kProtocolGw2026, b, plc(2));
        CHECK(tb.fc_symbols == 16 && tb.basis == Basis::SymbolField && !tb.exact, "HDC2.0 beacon long FC + symbol field");
    }
    {   // 无线、未知频段、插件位
        PhysicalMeta rf; rf.is_rf = true; rf.channel = 44;
        CHECK(!compute(kProtocolNw2021, mk(MpduFrameType::Sof), rf).valid, "RF not computed");
        CHECK(!compute(kProtocolNw2021, mk(MpduFrameType::Ack), plc(7)).valid, "NW unknown band not computed");
        CHECK(compute(quint8(kProtocolGw2022 | kProtocolPluginBit), mk(MpduFrameType::Ack), plc(2)).valid, "plugin bit masked");
    }

    // ---- 3) 实网抓包 ----
    {
        GW_2022_Parser gw;
        const auto rows = parse_all(gw, load_wire(R + "/unit_test/ci/roundtrip/roundtrip_test.bin"));
        check_capture("GW HDC1.0 roundtrip", rows, 400.0, 420.0);
    }
    if (argc > 2) {
        NW_2026_Parser nw;
        const auto rows = parse_all(nw, load_wire(QString::fromLocal8Bit(argv[2])));
        check_capture("NW extra", rows, -1, -1);
    }

    std::printf("RESULT: %s (%d pass, %d fail)\n", g_fail ? "FAIL" : "ALL PASS", g_ok, g_fail);
    return g_fail ? 1 : 0;
}
