/// phy-timing-probe —— 载波物理层帧时序(src/common/phy_timing.h)回归
/// 1) 常数与查表:符号步长、FC 符号数表、HDC1.0/BPLC TMI 公式(南网实网 TMI 3/4/9/10 频段0 值)
/// 2) 合成帧:各标准族的 exact/basis/尾段/自检口径(HDC2.0、SPLC 不定长前导 ⇒ exact=false;
///    SPLC/HDC2.0 SOF 无符号数字段 ⇒ 帧长估算;Bitloading 训练帧单播不预留 SACK;无线不计算)
/// 3) 实网抓包(入库 unit_test/ci/roundtrip/roundtrip_test.bin,国网 HDC1.0 频段2):
///    该抓包内 SOF/信标符号数字段与 TMI 公式全吻合(仅有符号数字段的帧);SOF 帧长尾段自检
///    全 Ok(仅 HDC1.0/BPLC 可算尾段的 SOF);同一对 SOF→SACK 间隔扣 FC+载荷+SACK 前导后的
///    RIFS 中位数落在 400–420 µs(锚点=FC 起点;仅该抓包实测,非规范值)
/// 4) 解析器取位:合成 SPLC 训练帧 FC(表24/25),核 symbol_num = TF + PL(MIMO 不计 PL)
/// 可选:./phy_timing_probe <repo-root> [南网 .bin] —— 额外跑一份南网实网抓包
///    (符号数字段与公式吻合、BPLC SOF 帧长自检全 Ok;SPLC 训练帧帧长含约 265 µs 固定段、
///    预期报不符,单列计数不计入断言;不入库,本地核对用)
/// exit 0 = 全部断言通过
#include <QCoreApplication>
#include <QFile>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <memory>
#include <vector>
#include "bplcframe.h"
#include "phy_timing.h"
#include "beacon_slot_plan.h"
#include "nw_2026_parser.h"
#include "gw_2022_parser.h"
#include "gw_2026_parser.h"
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
        row.e.beacon = r.beacon;
        row.t = compute(row.e.protocol, row.e.mpdu, row.e.meta);
        rows.push_back(row);
    }
    return rows;
}

/// 抓包级口径;rifs_lo/hi < 0 时不检查 RIFS
static void check_capture(const char* tag, const std::vector<Row>& rows, double rifs_lo, double rifs_hi) {
    int sym_rows = 0, sym_mis = 0, fl_rows = 0, fl_bad = 0, rf_valid = 0, train_fl_rows = 0, train_fl_bad = 0;
    std::vector<double> rifs;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const Row& r = rows[i];
        if (r.e.meta.is_rf) { if (r.t.valid) ++rf_valid; continue; }
        const auto type = static_cast<MpduFrameType>(r.e.mpdu.frame_type);
        if (type == MpduFrameType::Sof && r.t.basis == Basis::SymbolField && r.t.formula_symbols >= 0) {
            ++sym_rows;
            if (r.t.formula_symbols != r.t.payload_symbols) ++sym_mis;
        }
        const auto kind = r.e.mpdu.sof_kind;
        const bool training = kind == MpduInfo::SofKind::TrainingMimo || kind == MpduInfo::SofKind::TrainingBitloading;
        if (training && r.t.fl_check != FlCheck::NotApplicable) {
            // SPLC 训练帧:实网帧长多出约 265 µs 固定段(无规约出处,docs/PHY_TIMING_MEASUREMENTS.md),
            // 预期报不符;单列计数,不计入全 Ok 断言
            ++train_fl_rows;
            if (r.t.fl_check != FlCheck::Ok) ++train_fl_bad;
        } else if (r.t.fl_check != FlCheck::NotApplicable) {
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
    std::printf("[%s] rows=%zu sym_checked=%d sym_mismatch=%d fl_checked=%d fl_bad=%d sof_sack_pairs=%zu"
                " splc_training_fl=%d (mismatch %d, expected)\n",
                tag, rows.size(), sym_rows, sym_mis, fl_rows, fl_bad, rifs.size(), train_fl_rows, train_fl_bad);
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


/// 时隙分配条目:信标携带的规划存在;完整且装得下的条目各类区段总长(信标/TDMA/CSMA/绑定)
/// 与由条目字段独立算出的期望值相等,且区段自 0 起首尾相接止于周期长度;同网络首个相邻
/// 周期起点间隔在周期长度的 [−2 µs, +0.1%+2 µs] 内(漏收周期时只核不短于周期)
static void check_slot_plans(const char* tag, const std::vector<Row>& rows, int min_plans) {
    int plans = 0, seg_bad = 0, gap_ok = 0, gap_bad = 0, pco_bad = 0, mac_rows = 0, complete = 0, omitted_n = 0;
    struct Prev { quint32 start = 0, len = 0; };
    std::map<quint32, Prev> prev;   // 按网络标识分开(抓包可含多个网络)
    for (const Row& r : rows) {
        const BeaconSlotPlan& p = r.e.beacon.slot_plan;
        if (static_cast<MpduFrameType>(r.e.mpdu.frame_type) != MpduFrameType::Beacon || !p.present) continue;
        ++plans;
        const auto segs = slot_plan::slot_segments(p);
        // 独立核对(不依赖区段函数自身的平铺):各类区段总长 = 由条目字段直接算出的期望值
        // (信标 = (中央+非中央)×信标时隙;TDMA = (中央+代理)×TDMA 时隙;CSMA/绑定 = 各相线
        // 总长之和;只核完整且装得下的条目),另核区段自 0 起首尾相接、止于周期长度
        quint64 beacon = 0, tdma = 0, csma = 0, bind = 0;
        quint32 cursor = 0;
        bool tiled = true;
        for (const auto& g : segs) {
            const quint64 len = g.end_us - g.begin_us;
            if (g.begin_us != cursor || g.end_us <= g.begin_us) tiled = false;
            cursor = g.end_us;
            if (g.kind == slot_plan::SlotKind::Csma) csma += len;
            else if (g.kind == slot_plan::SlotKind::BindCsma) bind += len;
            else if (g.kind == slot_plan::SlotKind::Tdma) tdma += len;
            else if (g.kind != slot_plan::SlotKind::Idle) beacon += len;
        }
        if (cursor != p.period_us) tiled = false;
        quint64 exp_csma = 0, exp_bind = 0;
        for (const auto& l : p.csma) exp_csma += l.len_us;
        for (const auto& l : p.bind) exp_bind += l.len_us;
        const quint64 exp_beacon = quint64(p.cco_slots + p.noncco_slots) * p.beacon_slot_us;
        const quint64 tdma_total = p.tdma_slot_us ? quint64(p.cco_slots + p.pco_slots) * p.tdma_slot_us : 0;
        const bool fits = exp_beacon + tdma_total + exp_csma + exp_bind <= p.period_us;
        const bool ok = tiled && (!p.complete || !fits ||
                        (beacon == exp_beacon && tdma == tdma_total &&
                         csma == exp_csma && bind == exp_bind));
        if (!ok) ++seg_bad;
        // 逐个非中央信标类型:代理个数 = 代理信标时隙总数,类型数 = 非中央时隙数
        int pco = 0;
        for (quint8 t : p.noncco_types) pco += t ? 1 : 0;
        if (p.complete) ++complete;
        // 南网发现信标省略非中央信标信息(BPLC 第2部分 表146 注):类型为空、只核长度
        const bool omitted = p.complete && p.noncco_slots > 0 && p.noncco_types.isEmpty();
        if (omitted) ++omitted_n;
        if (p.complete && !omitted && (p.noncco_types.size() != p.noncco_slots || pco != p.pco_slots)) {
            if (pco_bad < 4) std::printf("  [%s] noncco=%u types=%d pco_slots=%u pco_types=%d\n", tag, p.noncco_slots, int(p.noncco_types.size()), p.pco_slots, pco);
            ++pco_bad;
        }
        if (p.cco_mac != 0 || r.e.mpdu.beacon_cco_mac != 0) ++mac_rows;
        const auto it = prev.find(r.e.mpdu.net_id);
        if (it != prev.end() && p.period_start_ntb != it->second.start) {
            const double d_us = double(quint32(p.period_start_ntb - it->second.start)) * 0.04;
            // 相邻周期:起点间隔 = 上一周期长度(漏收若干周期时为长度之和,只检查首个相邻)
            // 南网实网相邻周期间有约 6 ms 余隙(15 s 周期),容差取周期长度的 0.1%
            if (d_us >= it->second.len - 2.0 && d_us <= it->second.len * 1.001 + 2.0) ++gap_ok;
            else if (d_us < it->second.len) { ++gap_bad; if (gap_bad <= 3) std::printf("  [%s] nid=%u gap %.1f us < period %u\n", tag, r.e.mpdu.net_id, d_us, it->second.len); }
        }
        if (it == prev.end() || p.period_start_ntb != it->second.start) prev[r.e.mpdu.net_id] = {p.period_start_ntb, p.period_us};
        if (plans == 1) {
            std::printf("[%s] first plan: period=%u us cco=%u noncco=%u pco=%u bslot=%u tdma=%u split=%u csma=%d bind=%d segs=%zu\n",
                        tag, p.period_us, p.cco_slots, p.noncco_slots, p.pco_slots, p.beacon_slot_us, p.tdma_slot_us,
                        p.csma_split_us, int(p.csma.size()), int(p.bind.size()), segs.size());
        }
    }
    std::printf("[%s] slot plans=%d seg_bad=%d period_gap_ok=%d bad=%d\n", tag, plans, seg_bad, gap_ok, gap_bad);
    CHECK(plans >= min_plans, "[%s] beacons carry slot plan (%d)", tag, plans);
    CHECK(seg_bad == 0, "[%s] segment lengths match entry fields (%d bad)", tag, seg_bad);
    std::printf("[%s] complete=%d noncco_info_omitted=%d pco_type_mismatch=%d with_cco_mac=%d\n", tag, complete, omitted_n, pco_bad, mac_rows);
    CHECK(complete > 0 && pco_bad == 0, "[%s] complete plans: per-slot beacon types match PCO slot count (%d bad of %d)", tag, pco_bad, complete);
    CHECK(mac_rows * 2 >= plans, "[%s] CCO MAC known for most slot plans (%d of %d)", tag, mac_rows, plans);
    CHECK(gap_ok > 0 && gap_bad == 0, "[%s] consecutive period starts spaced by period length (%d ok, %d bad)", tag, gap_ok, gap_bad);
}

static MpduInfo mk(MpduFrameType type) {
    MpduInfo m{};
    m.frame_type = quint8(type);
    m.dst_tei = 2; m.src_tei = 1;
    return m;
}
static PhysicalMeta plc(int band) { PhysicalMeta p; p.is_rf = false; p.channel = quint16(band); return p; }

/// 按 LSB 序写位段(与 build_nw2026_ul_ofdma.py set_bits 一致)
static void set_bits(QByteArray& b, int byte, int bit, int len, quint32 v) {
    for (int i = 0; i < len; ++i) {
        const int pos = byte * 8 + bit + i;
        char& c = b[pos / 8];
        if ((v >> i) & 1u) c = char(quint8(c) | (1u << (pos % 8)));
        else               c = char(quint8(c) & ~(1u << (pos % 8)));
    }
}
/// crc24 LSB(poly 0xC60001, init 0),覆盖前 len−3 字节,小端存末 3 字节
static void store_crc24(QByteArray& b, int len) {
    quint32 crc = 0;
    for (int i = 0; i < len - 3; ++i)
        for (int j = 0; j < 8; ++j) {
            const quint32 in = (quint8(b[i]) >> j) & 1u;
            const quint32 lsb = crc & 1u;
            crc >>= 1;
            if (in ^ lsb) crc ^= 0xC60001u;
        }
    b[len - 3] = char(crc & 0xFF); b[len - 2] = char((crc >> 8) & 0xFF); b[len - 1] = char((crc >> 16) & 0xFF);
}
/// SPLC 单站点训练帧 FC(《SPLC 规约 第4部分》表24/25),频段0,版本 2
static BplcFrame splc_training_fc(bool bitloading, int pl_cfg, int tf_cfg) {
    QByteArray f(16, '\0');
    set_bits(f, 0, 0, 3, 1);          // 定界符 1 = SOF
    set_bits(f, 1, 0, 8, 1);          // 源 TEI 1
    set_bits(f, 2, 4, 4, 2);          // 目的 TEI 2
    set_bits(f, 4, 0, 1, 0);          // 单站点帧
    set_bits(f, 4, 1, 1, 1);          // 训练帧
    set_bits(f, 4, 2, 6, quint32(pl_cfg));
    set_bits(f, 5, 0, 1, bitloading ? 1 : 0);
    set_bits(f, 5, 1, 3, quint32(tf_cfg));
    set_bits(f, 8, 0, 12, 100);
    set_bits(f, 12, 4, 4, 2);         // 标准版本 2 = SPLC
    store_crc24(f, 16);
    BplcFrame fr;
    fr.data = QByteArray(1, '\0') + f;   // isRF=0 前缀 + MPDU
    fr.meta.from_raw = true;
    fr.meta.has_time_tag = false;
    return fr;
}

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
    // 南网 BPLC 扩展触发值 13(国网 15);南网无 13/14 基本档
    CHECK(hdc1_symbols_per_pb(0, 13, 4, true) == hdc1_symbols_per_pb(0, 15, 4) &&
              hdc1_symbols_per_pb(0, 13, 4, true) > 0,
          "NW TMI 13 triggers extension like GW 15");
    CHECK(hdc1_symbols_per_pb(0, 15, 4, true) == -1 && hdc1_symbols_per_pb(0, 14, 0, true) == -1,
          "NW TMI 14/15 undefined");
    CHECK(near(sack_air_us(Family::GwHdc1, 1), 1243.84), "GW HDC1.0 band1 SACK air 1243.84");
    CHECK(near(sack_air_us(Family::NwBplc, 0), 651.04), "NW band0 SACK air 651.04");

    // ---- 解析器取位:SPLC 训练帧 symbol_num = TF + PL ----
    {
        struct Case { bool bl; int pl_cfg; int tf_cfg; int want; const char* what; };
        const Case cases[] = {
            {true, 15, 1, 4 + 31, "SPLC BL training: TF (1+1)*2 + PL 2*15+1 = 35"},
            {true, 0, 0, 2 + 1, "SPLC BL training: cfg 0 => TF 2 + PL 1"},
            {false, 0, 2, 6, "SPLC MIMO training: TF (2+1)*2, PL 0"},
            {false, 5, 2, 6, "SPLC MIMO training: nonzero PL field ignored (fixed 0)"},
        };
        for (const Case& c : cases) {
            NW_2026_Parser p; MsduState st; NW_2026_Parser::Filter flt;
            const auto r = p.parse(splc_training_fc(c.bl, c.pl_cfg, c.tf_cfg), st, flt);
            const auto want_kind = c.bl ? MpduInfo::SofKind::TrainingBitloading : MpduInfo::SofKind::TrainingMimo;
            CHECK(r.accept && r.mpdu.sof_kind == want_kind && r.mpdu.symbol_num == c.want,
                  "%s (got %u)", c.what, unsigned(r.mpdu.symbol_num));
        }
    }

    // ---- 2) 合成帧 ----
    {   // 多站点帧:只计前导 + FC,帧长整段为预留;国网信道评估帧不预留 SACK
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 1; m.frame_len = 800;
        m.sof_kind = MpduInfo::SofKind::GwOfdmaDownlink;
        const Timing t = compute(kProtocolGw2026, m, plc(1));
        CHECK(t.valid && t.basis == Basis::FcOnly && near(t.payload_us, 0.0) && near(t.tail_us, 8000.0) &&
                  !t.exact,
              "GW OFDMA downlink: FC-only, whole FL reserved");
        m.sof_kind = MpduInfo::SofKind::NwUlOfdmaTrigger;
        const Timing n = compute(kProtocolNw2026, m, plc(0));
        CHECK(n.valid && n.basis == Basis::FcOnly && near(n.air_us(), n.pre_us + n.fc_us),
              "NW UL trigger: uplink data not counted as solid");
        MpduInfo snd = mk(MpduFrameType::Sof); snd.version = 1; snd.frame_len = 100;
        snd.sof_data_type = 1;   // 信道评估帧
        const Timing st = compute(kProtocolGw2026, snd, plc(1));
        CHECK(st.valid && near(st.expected_tail_us, cifs_us(Family::GwHdc2)),
              "GW sounding SOF: tail = CIFS, no SACK reservation");
    }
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
        {   // 目的 TEI 0 非有效站点:不预留 SACK,尾段 = CIFS
            MpduInfo z = m; z.dst_tei = 0; z.frame_len = 237;
            CHECK(compute(kProtocolNw2021, z, plc(0)).fl_check == FlCheck::Ok, "NW dst TEI 0: no SACK, tail = CIFS");
        }
        m.frame_len = 100;   // 载荷比帧长长
        const Timing neg = compute(kProtocolNw2021, m, plc(0));
        CHECK(neg.fl_check == FlCheck::Mismatch && neg.tail_us == 0.0, "negative tail => Mismatch, clamped 0");
    }
    {   // 南网 SPLC Bitloading 训练帧(单播):不预留 SACK;按 TF+PL 符号数精确算(表24/25)
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 2; m.frame_len = 226;
        m.sof_kind = MpduInfo::SofKind::TrainingBitloading;
        const Timing t0 = compute(kProtocolNw2026, m, plc(0));   // 未带符号数:退回估算
        CHECK(t0.valid && !t0.exact && t0.family == Family::NwSplc && t0.basis == Basis::Estimated, "SPLC training w/o symbols estimated");
        CHECK(near(t0.expected_tail_us, 400.0) && near(t0.payload_us, 1860.0) && t0.fl_check == FlCheck::NotApplicable, "SPLC BL training: no SACK reservation");
        m.symbol_num = 4 + 31;   // TF 4 + PL 31:59.28×2 + 51.52×33 = 1818.72,FL=222 → 尾段 401.28
        m.frame_len = 222;
        const Timing t = compute(kProtocolNw2026, m, plc(0));
        CHECK(t.basis == Basis::SymbolField && near(t.payload_us, 1818.72) && t.fl_check == FlCheck::Ok && !t.exact,
              "SPLC BL training: TF+PL symbols exact payload, FL Ok, preamble still assumed");
        m.sof_kind = MpduInfo::SofKind::TrainingMimo; m.symbol_num = 4; m.frame_len = 52;   // MIMO:PL=0,TF 4 → 221.6,FL=52 尾段 298.4
        CHECK(compute(kProtocolNw2026, m, plc(0)).fl_check == FlCheck::Mismatch, "SPLC MIMO training: FL off => Mismatch");
        m.frame_len = 62;
        CHECK(compute(kProtocolNw2026, m, plc(0)).fl_check == FlCheck::Ok, "SPLC MIMO training: TF-only payload, tail = CIFS");
        m.symbol_num = 0;
        m.sof_kind = MpduInfo::SofKind::None; m.frame_len = 532;   // SPLC 单播数据帧:FL − (2300+651.04+400)
        const Timing d = compute(kProtocolNw2026, m, plc(0));
        CHECK(d.basis == Basis::Estimated && near(d.payload_us, 5320.0 - 3351.04), "SPLC data SOF estimated with SACK reservation");
    }
    {   // 国网 HDC2.0 数据帧 TF 在载荷后:不等 SACK 尾段 = T-CIFS 200;等 SACK 回应按 T-RIFS 上限
        MpduInfo m = mk(MpduFrameType::Sof); m.version = 1; m.frame_len = 300;
        m.sof_data_type = 0; m.sof_tf_symbol_pos = 2; m.dst_tei = kBroadcastTei;
        const Timing t = compute(kProtocolGw2026, m, plc(1));
        CHECK(near(t.expected_tail_us, 200.0) && near(t.payload_us, 2800.0),
              "GW HDC2.0 TF-after no-SACK: tail = T-CIFS 200");
        m.sof_tf_symbol_pos = 1;   // TF 在载荷前:仍为 CIFS
        CHECK(near(compute(kProtocolGw2026, m, plc(1)).expected_tail_us, 300.0),
              "GW HDC2.0 TF-before no-SACK: tail = CIFS 300");
        m.sof_tf_symbol_pos = 2; m.dst_tei = 2;   // 等 SACK:T-RIFS 上限 800 + SACK + CIFS
        CHECK(near(compute(kProtocolGw2026, m, plc(1)).expected_tail_us,
                   800.0 + sack_air_us(Family::GwHdc2, 1) + 300.0),
              "GW HDC2.0 TF-after with SACK: T-RIFS + SACK + CIFS");
    }
    {   // 南网 DL/UL-OFDMA 的 SACK 帧本身是确认:单目的也不预留 SACK,尾段 = CIFS
        for (const auto k : {MpduInfo::SofKind::NwDlOfdmaSack, MpduInfo::SofKind::NwUlOfdmaSack}) {
            MpduInfo m = mk(MpduFrameType::Sof); m.version = 2; m.frame_len = 100; m.sof_kind = k;
            const Timing t = compute(kProtocolNw2026, m, plc(0));
            CHECK(near(t.expected_tail_us, 400.0) && near(t.payload_us, 600.0),
                  "NW OFDMA SACK: no SACK reservation, tail = CIFS");
        }
    }
    {   // 南网 SPLC 信标:有符号数字段,但前导可 7.5 ⇒ exact=false
        MpduInfo m = mk(MpduFrameType::Beacon); m.version = 2; m.symbol_num = 72;
        const Timing t = compute(kProtocolNw2026, m, plc(0));
        CHECK(t.valid && !t.exact && t.basis == Basis::SymbolField && near(t.payload_us, post_symbols_us(72)), "SPLC beacon symbol field, not exact");
    }
    {   // 国网广播标志位=1 且目的 TEI 为具体站点(指定站点回 SACK,第4-2部分 §5.2.8):预留 SACK
        // HDC1.0 频段1 TMI4 1 块 38 符号:载荷 1973.28;尾段 = 2300 + SACK(532.48+12×59.28) + CIFS 400
        MpduInfo m = mk(MpduFrameType::Sof); m.tmi = 4; m.pb_num = 1; m.symbol_num = 38;
        m.bc_flag = true; m.dst_tei = 5;
        const double want = 2300.0 + 532.48 + 12 * 59.28 + 400.0;
        const Timing t = compute(kProtocolGw2022, m, plc(1));
        m.frame_len = quint16(std::lround((t.payload_us + want) / 10.0));
        const Timing t2 = compute(kProtocolGw2022, m, plc(1));
        CHECK(near(t2.expected_tail_us, want) && t2.fl_check == FlCheck::Ok,
              "GW HDC1.0 bc=1 + designated dst TEI: SACK reserved, FL Ok");
        CHECK(compute(kProtocolGw2026, m, plc(1)).fl_check == FlCheck::Ok,
              "GW_2026 HDC1.0 bc=1 + designated dst TEI: SACK reserved");
        m.dst_tei = kBroadcastTei;   // 真广播(目的 0xFFF):不等 SACK,同一帧长报不符
        CHECK(compute(kProtocolGw2022, m, plc(1)).fl_check == FlCheck::Mismatch,
              "GW HDC1.0 bc=1 + dst 0xFFF: no SACK");
        MpduInfo h = mk(MpduFrameType::Sof); h.version = 1; h.frame_len = 400; h.bc_flag = true; h.dst_tei = 5;
        CHECK(near(compute(kProtocolGw2026, h, plc(1)).expected_tail_us, 300.0 + 800.0 + 532.48 + 12 * 59.28),
              "GW HDC2.0 bc=1 + designated dst TEI: SACK reserved");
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
        // HDC1.0 只定义频段 0-3:频段 4 起不算时序
        CHECK(!compute(kProtocolGw2022, mk(MpduFrameType::Ack), plc(4)).valid &&
                  compute(kProtocolGw2022, mk(MpduFrameType::Ack), plc(3)).valid,
              "HDC1.0 band >= 4 invalid, band 3 valid");
    }
    {   // 保留版本号:仍按族绘制,但不算精确(南网 2021 定义 1、南网 2026 定义 1/2)
        MpduInfo m = mk(MpduFrameType::Sof); m.tmi = 4; m.pb_num = 1; m.symbol_num = 38; m.frame_len = 532;
        m.version = 0;
        const Timing r21 = compute(kProtocolNw2021, m, plc(0));
        m.version = 3;
        const Timing r26 = compute(kProtocolNw2026, m, plc(0));
        m.version = 1;
        const Timing ok = compute(kProtocolNw2021, m, plc(0));
        CHECK(r21.valid && !r21.exact && r26.valid && !r26.exact && r26.family == Family::NwBplc && ok.exact,
              "reserved version: drawn but not exact");
        CHECK(note_of(r21, kProtocolNw2021, 0) == Note::ReservedVersion && note_of(ok, kProtocolNw2021, 1) == Note::None,
              "note: reserved version attributed to version, exact none");
        MpduInfo sb = mk(MpduFrameType::Beacon); sb.version = 2; sb.symbol_num = 72;   // SPLC 信标:非精确来自前导
        CHECK(note_of(compute(kProtocolNw2026, sb, plc(0)), kProtocolNw2026, 2) == Note::PreambleAssumed,
              "note: SPLC inexact attributed to preamble, not version");
        MpduInfo e = mk(MpduFrameType::Sof); e.version = 2; e.frame_len = 532;
        MpduInfo f = mk(MpduFrameType::Sof); f.version = 2; f.frame_len = 300;
        f.sof_kind = MpduInfo::SofKind::NwDlOfdma;
        m.frame_len = 300; m.dst_tei = kBroadcastTei;
        CHECK(note_of(compute(kProtocolNw2026, e, plc(0)), kProtocolNw2026, 2) == Note::Estimated &&
                  note_of(compute(kProtocolNw2026, f, plc(0)), kProtocolNw2026, 2) == Note::FcOnly &&
                  note_of(compute(kProtocolNw2021, m, plc(0)), kProtocolNw2021, 1) == Note::FlMismatch,
              "note: estimated / multi-station / FL mismatch");
        CHECK(note_text(Note::None) == nullptr && note_text(Note::Estimated) != nullptr, "note text");
    }
    {   // 南网 CSMA 声明超出封顶 8:不往下读绑定(偏移会错位),complete=false
        QByteArray it(24 + 9 * 4 + 4, char(0));
        it[2] = char(9);            // CSMA 9 条
        it[7] = char(1);            // 绑定 1 条
        it[16] = char(0x10); it[17] = char(0x27);   // 周期 10000 × 100 µs
        for (int i = 0; i < 9; ++i) { it[24 + 4 * i] = char(100); it[24 + 4 * i + 3] = char(1 + i % 3); }
        it[24 + 36] = char(0x55);   // 真正的绑定条目
        const BeaconSlotPlan p = slot_plan::parse_tsa_nw(it);
        CHECK(p.present && p.csma.size() == 8 && p.bind.isEmpty() && !p.complete,
              "NW CSMA count > 8: no bind misread, incomplete");
        QByteArray it2(24 + 4 + 4, char(0));
        it2[2] = char(1); it2[7] = char(1);
        it2[16] = char(0x10); it2[17] = char(0x27);
        const BeaconSlotPlan q = slot_plan::parse_tsa_nw(it2);
        CHECK(q.csma.size() == 1 && q.bind.size() == 1 && q.complete, "NW CSMA/bind within cap complete");
        it2[7] = char(9);
        CHECK(!slot_plan::parse_tsa_nw(it2).complete, "NW bind count > 8 incomplete");
        // 发现信标省略形态 + CSMA 声明 9 条:长度 = 头 + 9×4,省略判定按声明条数,CSMA 紧接固定头
        QByteArray od(24 + 9 * 4, char(0));
        od[0] = char(3);            // 非中央 3 个(省略)
        od[2] = char(9);
        od[16] = char(0x10); od[17] = char(0x27);
        for (int i = 0; i < 9; ++i) { od[24 + 4 * i] = char(100); od[24 + 4 * i + 3] = char(1 + i % 3); }
        const BeaconSlotPlan pd = slot_plan::parse_tsa_nw(od, true);
        CHECK(pd.noncco_types.isEmpty() && pd.csma.size() == 8 && pd.csma[0].len_us == 10000 &&
                  pd.csma[0].line == 1 && !pd.complete,
              "NW discovery omitted with CSMA > 8: omission judged on declared count");
    }

    {   // CSMA 均衡分片(4-2 §5.2.3.4 示例:分片 10,三相 0/8/12 → 0/1/1 片)
        QVector<SlotLine> l = {{1, 0}, {2, 8000}, {3, 12000}};
        auto v = slot_plan::balance_csma(l, 10000);
        CHECK(v.size() == 2 && v[0].line == 2 && v[0].len_us == 8000 && v[1].line == 3 && v[1].len_us == 12000,
              "CSMA split example 0/8/12 -> B8 C12");
        // A30 B10 C20 分片 10 → 片数 3/1/2,M=6:B@0,C@1,4,A 填 2,3,5 → B C A A C A → 合并 B10 C10 A20 C10 A10
        l = {{1, 30000}, {2, 10000}, {3, 20000}};
        v = slot_plan::balance_csma(l, 10000);
        CHECK(v.size() == 5 && v[0].line == 2 && v[1].line == 3 && v[2].line == 1 && v[2].len_us == 20000
                  && v[3].line == 3 && v[4].line == 1, "CSMA balanced interleave + merge");
        BeaconSlotPlan p; p.present = true; p.period_us = 100000; p.cco_slots = 3; p.beacon_slot_us = 10000;
        p.pco_slots = 1; p.noncco_slots = 2; p.tdma_slot_us = 5000; p.csma = {{1, 20000}};
        const auto segs = slot_plan::slot_segments(p);
        // 3 CCO + 2 非中央 + 4 TDMA + 1 CSMA + 剩余 10 ms
        CHECK(segs.size() == 11 && segs[5].kind == slot_plan::SlotKind::Tdma && segs[5].begin_us == 50000
                  && segs[9].kind == slot_plan::SlotKind::Csma && segs[9].end_us == 90000
                  && segs[10].kind == slot_plan::SlotKind::Idle && segs[10].end_us == 100000,
              "slot segments order beacon->TDMA->CSMA->idle");
    }

    // ---- 3) 实网抓包 ----
    {
        GW_2022_Parser gw;
        const auto rows = parse_all(gw, load_wire(R + "/unit_test/ci/roundtrip/roundtrip_test.bin"));
        check_capture("GW HDC1.0 roundtrip", rows, 400.0, 420.0);
        check_slot_plans("GW HDC1.0 roundtrip", rows, 100);
        // GW_2026 会话解析同一批 HDC1.0 帧(委托 GW_2022 + 版本回退):回退只替换 2.0 独有条目分组,
        // slot_plan 原样保留,规划数与 GW_2022 一致
        GW_2026_Parser gw26;
        const auto rows26 = parse_all(gw26, load_wire(R + "/unit_test/ci/roundtrip/roundtrip_test.bin"));
        const auto plans = [](const std::vector<Row>& v) {
            return std::count_if(v.begin(), v.end(), [](const Row& r) { return r.e.beacon.slot_plan.present; });
        };
        std::printf("[GW_2026 HDC1.0 delegate] plans=%ld (GW_2022 %ld)\n", long(plans(rows26)), long(plans(rows)));
        CHECK(plans(rows) > 0 && plans(rows26) == plans(rows), "GW_2026 HDC1.0 delegate/fallback keeps slot_plan");
    }
    if (argc > 2) {
        NW_2026_Parser nw;
        const auto rows = parse_all(nw, load_wire(QString::fromLocal8Bit(argv[2])));
        check_capture("NW extra", rows, -1, -1);
        check_slot_plans("NW extra", rows, 10);
    }

    std::printf("RESULT: %s (%d pass, %d fail)\n", g_fail ? "FAIL" : "ALL PASS", g_ok, g_fail);
    return g_fail ? 1 : 0;
}
