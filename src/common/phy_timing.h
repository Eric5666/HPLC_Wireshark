/// @file phy_timing.h
/// @brief 载波(PLC)物理层帧时序:前导/帧控制/载荷各段时长、SOF 帧长尾段与自检
/// @details 纯函数、只读已解析字段(MpduInfo + PhysicalMeta),不依赖 GUI。
///          只覆盖实网抓包已核实的口径(国网 HDC1.0 roundtrip_test.bin、南网 BPLC/SPLC
///          实网抓包):
///          - 前导:HDC1.0 / BPLC 固定 10.5 SYNCP + 2.5 SYNCM = 13 × 40.96 = 532.48 µs;
///            HDC2.0(SYNCP 5.5–10.5)与 SPLC(10.5 或 7.5)帧内不携带 SYNCP 个数,
///            按 13 个符号计并标 exact=false。
///          - 符号步长:FC 59.28 µs(1024+GI 458);FC 之后的符号序列(含 eFC、TF、载荷,
///            《双模通信互联互通技术规范 第4-1部分:物理层通信协议》HDC2.0 表14)第 1–2 个
///            59.28 µs,第 3 个起 51.52 µs(GI 264),RI 与相邻符号重叠不另计。
///            国网 HDC2.0 SOF 无载荷符号数字段、按帧长估算,eFC/TF 已含在估算段内;
///            用符号数字段的帧型(HDC1.0/BPLC、信标、SPLC 训练帧)FC 后无 eFC。
///            南网沿用同一步长组:仓内无南网载波物理层 GI 表(BPLC 载波物理层规约不在仓内,
///            SPLC 第3部分未列 GI),系推定;前 2 个长 GI 符号与全短 GI 只差 15.52 µs,
///            小于帧长自检容差,实网分不出(实测 SPLC 训练帧 TF 更接近全短 GI,见
///            docs/PHY_TIMING_MEASUREMENTS.md)。
///          - FC 符号数:HDC1.0 频段0=4、1-3=12(其余频段无效,valid=false);南网频段0=2/1=8/2=12/3=4/4=8
///            (《通感一体化低压电力线宽带载波通信(SPLC)规约 第3部分 物理层通信协议》
///            §5.4.3 帧控制分集拷贝,实网 ACK→ACK 最短 699.5 µs 佐证频段0=2);
///            HDC2.0 频段1/2/4/6 短/标准/长=8/12/16、频段0/5=2/4/8,ACK/协调固定标准 FC。
///          - 时间戳锚点:采集 ts 按 FC 起点(BTT 口径)处理,矩形起点 = ts − pre_us。
///          - 载荷符号数:HDC1.0 / BPLC 信标与 SOF 取 9 位符号数字段;HDC1.0 / BPLC TMI
///            公式只作自检(两份抓包 SOF 全吻合)。HDC2.0 SOF 与 SPLC 数据帧无载荷符号数
///            字段,按帧长减预期尾段估算(basis=Estimated)。SPLC 训练帧例外:按 FC 的 TF 符号数
///            ((配置值+1)×2)与 PL 符号数(Bitloading 2×配置值+1,MIMO 为 0)精确计算
///            (《通感一体化低压电力线宽带载波通信(SPLC)规约 第4部分 数据链路层通信协议》
///            表24/表25,解析器写入 symbol_num = TF + PL)。实网训练帧帧长多出约 265 µs 的
///            固定段(无规约出处,见 docs/PHY_TIMING_MEASUREMENTS.md),帧长自检会报不符。
///          - SOF 帧长 FL 起点为 FC 结束:不等 SACK 时尾段 = CIFS;等 SACK 时尾段 =
///            RIFS 上限 + SACK(前导+标准 FC)+ CIFS(实网 RIFS 按上限 2300 预留,类 NAV)。
///            国网 HDC2.0 数据帧 TF 在载荷后:不等 SACK 时尾段 = T-CIFS 200 µs,等 SACK 时
///            回应间隔按 T-RIFS 上限 800 µs(与 RIFS 上限同值)(《双模通信互联互通技术规范
///            第4-2部分:数据链路层通信协议》HDC2.0 图7/图10、表109)。
///            是否等 SACK 只看目的 TEI(0 与 0xFFF 不等):广播报文也可指定一个站点回选择确认(目的 TEI 填该
///            站点;HDC1.0/HDC2.0 第4-2部分 §5.2.8、SPLC 第4部分 §5.2.17),故广播标志位不作判据。
///            南网 Bitloading 训练帧单播也不预留 SACK;国网信道评估帧不预留 SACK;南网
///            DL/UL-OFDMA 的 SACK 帧本身是确认,不预留 SACK(尾段 = CIFS)。
///          - 多站点帧(国网 OFDMA/TDA 下行、南网 DL/UL-OFDMA 与触发):尾段含多站应答或
///            上行数据,单站公式不适用,只画前导 + FC(basis=FcOnly),帧长剩余整段为预留。
///          - 标准版本号为保留值(version_defined 为假)时仍按 family_of 归族绘制,但 exact=false。
///          无线(HRF)暂不计算(valid=false),由调用方沿用帧长口径。
#ifndef BPLC_PHY_TIMING_H
#define BPLC_PHY_TIMING_H

#include <QtGlobal>
#include <cmath>
#include "bplcframe.h"

namespace phy_timing {

inline constexpr double kSyncSymUs = 40.96;   ///< 前导 SYNCP/SYNCM 符号(1024 点 @25 MHz)
inline constexpr double kFcSymUs   = 59.28;   ///< FC 符号步长(1024 + GI 458)
inline constexpr double kPlSymUs   = 51.52;   ///< 载荷第 3 个起符号步长(1024 + GI 264)
inline constexpr double kRiUs      = 4.96;    ///< 滚降间隔 RI(124 点,与相邻符号重叠)
// RI 每处 4.96 µs:符号之间的 RI 与相邻符号重叠、不占时长;只有前导之前与最后一个符号之后
// 各余一个 RI(合计 9.92 µs)未计入,属已知偏差(实网帧长自检容差 kFlTolUs 已覆盖)
inline constexpr int    kPreSymsFixed = 13;   ///< 固定前导符号数(10.5 SYNCP + 2.5 SYNCM)
inline constexpr double kFlUnitUs  = 10.0;    ///< 载波帧长单位
inline constexpr double kFlTolUs   = 40.0;    ///< 帧长自检容差(FL 10 µs 取整 + 实网 RIFS 预留偏差)
inline constexpr quint16 kBroadcastTei = 0xFFF;

/// @brief 载波标准族(决定前导、FC 表、帧间隔与载荷符号数来源)
enum class Family : quint8 {
    Unknown,
    GwHdc1,   ///< 国网 HDC1.0(GW_2022,或 GW_2026 解析的版本 0 帧)
    GwHdc2,   ///< 国网 HDC2.0
    NwBplc,   ///< 南网 BPLC(版本 1)
    NwSplc,   ///< 南网 SPLC(版本 2)
};

/// @brief 载荷时长依据
enum class Basis : quint8 {
    None,         ///< 无载荷(ACK/协调)或未计算
    SymbolField,  ///< 帧内符号数字段
    Estimated,    ///< 帧长减预期尾段估算
    FcOnly,       ///< 多站点帧:载荷与尾段无法按单站拆分,只计前导 + FC
};

/// @brief SOF 帧长自检
enum class FlCheck : quint8 {
    NotApplicable,  ///< 非 SOF / 估算帧 / 无帧长
    Ok,             ///< 尾段与预期相符(±kFlTolUs)
    Mismatch,       ///< 尾段偏离预期(或为负:载荷比帧长还长)
};

/// @brief 一帧的载波物理层时序(单位 µs;以 FC 起点为 0 点:前导在其前)
struct Timing {
    bool    valid = false;       ///< 已计算(载波且标准族已知)
    bool    exact = false;       ///< 前导与载荷符号数都确定(HDC1.0/BPLC 用字段时)
    Family  family = Family::Unknown;
    Basis   basis = Basis::None;
    FlCheck fl_check = FlCheck::NotApplicable;
    int     pre_symbols = 0;     ///< 前导符号数(不确定时按 13)
    int     fc_symbols = 0;      ///< FC 符号数
    int     payload_symbols = 0; ///< FC 后符号数(含 eFC/TF/载荷);估算时为 0
    int     formula_symbols = -1;///< TMI 公式算出的载荷符号数(-1=不适用/查不到)
    double  pre_us = 0.0;        ///< 前导时长
    double  fc_us = 0.0;         ///< 帧控制时长
    double  payload_us = 0.0;    ///< 载荷(含 TF)时长
    double  tail_us = 0.0;       ///< SOF 帧长剩余段(FL×10 − 载荷;非 SOF 为 0;负值钳 0)
    double  expected_tail_us = 0.0;  ///< 按帧间隔规则预期的尾段(SOF)

    double air_us() const { return pre_us + fc_us + payload_us; }   ///< 实际占空
    double reserve_end_us() const { return fc_us + payload_us + tail_us; } ///< FC 起点到预留结束
};

/// @brief FC 之后 n 个符号(TF+载荷)的时长:前 2 个 59.28,第 3 个起 51.52
inline double post_symbols_us(int n) {
    if (n <= 0) return 0.0;
    if (n <= 2) return kFcSymUs * n;
    return kPlSymUs * n + 2.0 * (kFcSymUs - kPlSymUs);
}

/// @brief 国网 HDC1.0 FC 符号数(《双模通信互联互通技术规范 第4-1部分:物理层通信协议》
///        HDC1.0 帧控制分集拷贝):频段0=4,1-3=12;HDC1.0 只定义频段 0-3,其余 -1(无效)
inline int fc_symbols_hdc1(int band) {
    if (band < 0 || band > 3) return -1;
    return band == 0 ? 4 : 12;
}

/// @brief 南网 FC 符号数(《通感一体化低压电力线宽带载波通信(SPLC)规约 第3部分 物理层
///        通信协议》§5.4.3,BPLC 同):0=2 1=8 2=12 3=4 4=8;未知 -1
inline int fc_symbols_nw(int band) {
    switch (band) {
        case 0: return 2;
        case 1: return 8;
        case 2: return 12;
        case 3: return 4;
        case 4: return 8;
        default: return -1;
    }
}

/// @brief 国网 HDC2.0 FC 符号数(《双模通信互联互通技术规范 第4-1部分:物理层通信协议》
///        HDC2.0 §5.6.4 帧控制分集拷贝):fc_code 0=标准 1=长 2=短;未知 -1
inline int fc_symbols_hdc2(int band, int fc_code) {
    int s = 0, n = 0, l = 0;
    switch (band) {
        case 1: case 2: case 4: case 6: s = 8; n = 12; l = 16; break;
        case 0: case 5:                 s = 2; n = 4;  l = 8;  break;
        default: return -1;
    }
    switch (fc_code) {
        case 0: return n;
        case 1: return l;
        case 2: return s;
        default: return -1;
    }
}

/// @brief HDC1.0 / BPLC 有效载波数(频段0–3:411/131/89/49);未知 -1
inline int valid_carriers_hdc1(int band) {
    switch (band) {
        case 0: return 411;
        case 1: return 131;
        case 2: return 89;
        case 3: return 49;
        default: return -1;
    }
}

/// @brief HDC1.0 TMI 参数(《双模通信互联互通技术规范 第4-1部分:物理层通信协议》HDC1.0
///        表22 分集拷贝基本模式 / 表23 分集拷贝扩展模式,摘录见 docs/protocol_doc/
///        nw_gw_band_tmi_info):PB 字节、拷贝次数、每载波比特、码率是否 16/18。
///        南网 BPLC(《低压电力线宽带载波通信规约 第4部分:物理层通信协议》表11 ROBO 基本
///        模式 / 表12 ROBO 扩展模式)0–12 档与扩展档取值相同,但扩展触发值为 13、无 13/14 基本档
struct TmiParam { int pb; int copies; int bpc; bool rate_16_18; };

/// @brief 查 TMI:国网 HDC1.0 基本 0–14、15 触发扩展;南网 BPLC(nw=true)基本 0–12、
///        13 触发扩展、14 无定义;查不到返回 false
inline bool hdc1_tmi(int tmi, int tmi_ext, TmiParam& out, bool nw = false) {
    static const TmiParam kBase[15] = {
        {520, 4, 2, false}, {520, 2, 2, false}, {136, 5, 2, false}, {136, 11, 1, false},
        {136, 7, 1, false}, {136, 11, 2, false}, {136, 7, 2, false}, {520, 7, 1, false},
        {520, 4, 1, false}, {520, 7, 2, false}, {520, 2, 1, false}, {264, 7, 2, false},
        {264, 7, 1, false}, {72, 7, 2, false},  {72, 7, 1, false}};
    const int trigger = nw ? 13 : 15;
    if (tmi >= 0 && tmi < trigger) { out = kBase[tmi]; return true; }
    if (tmi != trigger) return false;
    switch (tmi_ext) {
        case 1:  out = {520, 1, 4, true};  return true;
        case 2:  out = {520, 2, 4, true};  return true;
        case 3:  out = {520, 1, 4, false}; return true;
        case 4:  out = {520, 2, 4, false}; return true;
        case 5:  out = {520, 4, 4, false}; return true;
        case 6:  out = {520, 1, 2, false}; return true;
        case 10: out = {136, 5, 4, false}; return true;
        case 11: out = {136, 2, 2, false}; return true;
        case 12: out = {136, 2, 4, false}; return true;
        case 13: out = {136, 1, 2, false}; return true;
        case 14: out = {136, 1, 4, false}; return true;
        default: return false;
    }
}

/// @brief 交织单元数(按拷贝次数;1 次不取整返回 1)
inline int inter_num_for_copies(int copies) {
    switch (copies) {
        case 1: return 1;
        case 2: case 4: return 8;
        case 5: return 10;
        case 7: return 14;
        case 11: return 11;
        case 13: return 13;
        default: return -1;
    }
}

/// @brief HDC1.0 / BPLC 每 PB 符号数:⌈(PB×8÷码率) ÷ (BPC × ⌊Used÷Copy⌋)⌉,
///        Used = InterNum × ⌊Valid ÷ InterNum⌋;查不到返回 -1
inline int hdc1_symbols_per_pb(int band, int tmi, int tmi_ext, bool nw = false) {
    TmiParam t{};
    if (!hdc1_tmi(tmi, tmi_ext, t, nw)) return -1;
    const int valid = valid_carriers_hdc1(band);
    const int inter = inter_num_for_copies(t.copies);
    if (valid <= 0 || inter <= 0) return -1;
    const int coded_bits = t.rate_16_18 ? t.pb * 8 * 18 / 16 : t.pb * 8 * 2;
    const int used = inter * (valid / inter);
    const int bits_per_sym = t.bpc * (used / t.copies);
    if (bits_per_sym <= 0) return -1;
    return (coded_bits + bits_per_sym - 1) / bits_per_sym;
}

/// @brief 标准版本号是否为规范定义值(国网 2022:0;国网 2026:0=HDC1.0、1=HDC2.0;
///        南网 2021:1=BPLC;南网 2026:1=BPLC、2=SPLC)。保留值仍按 family_of 归族绘制,
///        但时序不算精确(exact=false)
inline bool version_defined(quint8 protocol, quint8 version) {
    switch (protocol & ~kProtocolPluginBit) {
        case kProtocolGw2022: return version == 0;
        case kProtocolGw2026: return version <= 1;
        case kProtocolNw2021: return version == 1;
        case kProtocolNw2026: return version == 1 || version == 2;
        default: return false;
    }
}

/// @brief 协议标识 + 标准版本号 → 载波标准族
inline Family family_of(quint8 protocol, quint8 version) {
    switch (protocol & ~kProtocolPluginBit) {
        case kProtocolGw2022: return Family::GwHdc1;
        case kProtocolGw2026: return version == 0 ? Family::GwHdc1 : Family::GwHdc2;
        case kProtocolNw2021: return Family::NwBplc;
        case kProtocolNw2026: return version == 2 ? Family::NwSplc : Family::NwBplc;
        default: return Family::Unknown;
    }
}

/// @brief 帧间隔(载波):HDC2.0 CIFS 300 / RIFS 上限 800;其余 CIFS 400 / RIFS 上限 2300
inline double cifs_us(Family f) { return f == Family::GwHdc2 ? 300.0 : 400.0; }
/// @brief 国网 HDC2.0 携带训练域(TF 在载荷后)数据帧的竞争帧间隔 T-CIFS(《双模通信互联
///        互通技术规范 第4-2部分:数据链路层通信协议》HDC2.0 表109)
inline constexpr double kGwHdc2TCifsUs = 200.0;
inline double rifs_max_us(Family f) { return f == Family::GwHdc2 ? 800.0 : 2300.0; }

/// @brief SACK 占空(前导 + 标准 FC):SOF 预留尾段用
inline double sack_air_us(Family f, int band) {
    int fc = -1;
    switch (f) {
        case Family::GwHdc1: fc = fc_symbols_hdc1(band); break;
        case Family::GwHdc2: fc = fc_symbols_hdc2(band, 0); break;
        case Family::NwBplc: case Family::NwSplc: fc = fc_symbols_nw(band); break;
        default: break;
    }
    if (fc < 0) return 0.0;
    return kPreSymsFixed * kSyncSymUs + fc * kFcSymUs;
}

/// @brief 计算一帧的载波物理层时序;无线或未知标准族返回 valid=false
inline Timing compute(quint8 protocol, const MpduInfo& m, const PhysicalMeta& meta) {
    Timing t;
    if (meta.is_rf) return t;
    const Family fam = family_of(protocol, m.version);
    if (fam == Family::Unknown) return t;
    const int band = int(meta.channel);
    const auto type = static_cast<MpduFrameType>(m.frame_type);

    // FC 符号数
    int fc = -1;
    switch (fam) {
        case Family::GwHdc1: fc = fc_symbols_hdc1(band); break;
        case Family::NwBplc: case Family::NwSplc: fc = fc_symbols_nw(band); break;
        case Family::GwHdc2: {
            int code = 0;   // ACK/协调固定标准 FC
            if (type == MpduFrameType::Sof) code = m.sof_fch_sym_num;
            else if (type == MpduFrameType::Beacon) code = m.beacon_fch_sym ? 1 : 0;
            fc = fc_symbols_hdc2(band, code);
            break;
        }
        default: break;
    }
    if (fc < 0) return t;

    t.valid = true;
    t.family = fam;
    t.pre_symbols = kPreSymsFixed;
    t.pre_us = kPreSymsFixed * kSyncSymUs;
    t.fc_symbols = fc;
    t.fc_us = fc * kFcSymUs;
    const bool fixed_pre = (fam == Family::GwHdc1 || fam == Family::NwBplc);
    const bool has_sym_field = fixed_pre || (type == MpduFrameType::Beacon
                                             && (fam == Family::GwHdc2 || fam == Family::NwSplc));
    // SPLC 训练帧:解析器按表24/25 写入 symbol_num = TF + PL 符号数
    const bool splc_training = fam == Family::NwSplc && type == MpduFrameType::Sof &&
        (m.sof_kind == MpduInfo::SofKind::TrainingMimo ||
         m.sof_kind == MpduInfo::SofKind::TrainingBitloading) && m.symbol_num > 0;

    using SK = MpduInfo::SofKind;
    const bool multi_station = type == MpduFrameType::Sof &&
        (m.sof_kind == SK::GwOfdmaDownlink || m.sof_kind == SK::GwTdaDownlink ||
         m.sof_kind == SK::NwDlOfdma || m.sof_kind == SK::NwUlOfdmaTrigger ||
         m.sof_kind == SK::NwUlOfdmaData || m.sof_kind == SK::NwUlOfdmaDataNeedsTrigger);
    if (multi_station) {
        // 多站点:FL 覆盖各站应答或上行数据,单站尾段公式会把它们算进实心
        t.basis = Basis::FcOnly;
        if (m.frame_len > 0) t.tail_us = m.frame_len * kFlUnitUs;
        t.exact = false;
        return t;
    }
    if (type == MpduFrameType::Beacon || type == MpduFrameType::Sof) {
        if (type == MpduFrameType::Beacon && has_sym_field) {
            t.payload_symbols = m.symbol_num;
            t.payload_us = post_symbols_us(m.symbol_num);
            t.basis = Basis::SymbolField;
        } else if (splc_training) {
            t.payload_symbols = m.symbol_num;
            t.payload_us = post_symbols_us(m.symbol_num);
            t.basis = Basis::SymbolField;
        } else if (type == MpduFrameType::Sof && fixed_pre) {
            t.payload_symbols = m.symbol_num;
            t.payload_us = post_symbols_us(m.symbol_num);
            t.basis = Basis::SymbolField;
            const int per_pb = hdc1_symbols_per_pb(band, m.tmi, m.tmi_ext,
                                                   fam == Family::NwBplc);
            if (per_pb > 0 && m.pb_num > 0) t.formula_symbols = per_pb * m.pb_num;
        }
        if (type == MpduFrameType::Sof && m.frame_len > 0) {
            const bool training = m.sof_kind == MpduInfo::SofKind::TrainingMimo
                               || m.sof_kind == MpduInfo::SofKind::TrainingBitloading;
            // 国网信道评估帧(HDC2.0 帧子类型 1)只承载训练序列,不等 SACK
            const bool sounding = fam == Family::GwHdc2 && m.sof_data_type == 1;
            // 南网 OFDMA 的 SACK 帧(DL-OFDMA SACK / UL-OFDMA SACK)本身是确认,不再等 SACK
            const bool ofdma_sack = m.sof_kind == SK::NwDlOfdmaSack ||
                                    m.sof_kind == SK::NwUlOfdmaSack;
            // 只看目的 TEI:广播可指定站点回 SACK(国网第4-2部分 §5.2.8、南网 SPLC 第4部分
            // §5.2.17);目的 TEI 0 非有效站点,不预留
            const bool want_sack = !training && !sounding && !ofdma_sack &&
                                   m.dst_tei != kBroadcastTei && m.dst_tei != 0;
            // 国网 HDC2.0 数据帧 TF 在载荷后(表7 TF 符号位置=2)且不等 SACK:间隔为 T-CIFS
            const bool tf_after = fam == Family::GwHdc2 && m.sof_data_type == 0 &&
                                  m.sof_tf_symbol_pos == 2;
            const double gap = (tf_after && !want_sack) ? kGwHdc2TCifsUs : cifs_us(fam);
            t.expected_tail_us = gap
                + (want_sack ? rifs_max_us(fam) + sack_air_us(fam, band) : 0.0);
            const double fl_us = m.frame_len * kFlUnitUs;
            if (t.basis == Basis::SymbolField) {
                const double tail = fl_us - t.payload_us;
                t.tail_us = tail > 0.0 ? tail : 0.0;
                t.fl_check = (tail >= 0.0 && std::fabs(tail - t.expected_tail_us) <= kFlTolUs)
                                 ? FlCheck::Ok : FlCheck::Mismatch;
            } else {
                // 无符号数字段:载荷 ≈ 帧长 − 预期尾段(估算;含 TF 与未写明的固定段)
                const double est = fl_us - t.expected_tail_us;
                t.payload_us = est > 0.0 ? est : 0.0;
                t.tail_us = fl_us - t.payload_us;
                t.basis = Basis::Estimated;
            }
        }
    }
    t.exact = fixed_pre && version_defined(protocol, m.version)
              && (t.basis == Basis::SymbolField || type == MpduFrameType::Ack
                  || type == MpduFrameType::Coord);
    return t;
}

/// @brief 时序可信度标注(示波器悬停浮窗用;绘制与占用率不区分,帧在物理上同样占信道)
enum class Note : quint8 {
    None,             ///< 精确(或无时序)
    Estimated,        ///< 载荷按帧长减预期尾段估算(无符号数字段)
    FcOnly,           ///< 多站点帧:只画前导 + FC,帧长剩余为预留
    FlMismatch,       ///< 帧长与预期尾段不符
    ReservedVersion,  ///< 标准版本号为保留值(按 family_of 归族绘制)
    PreambleAssumed,  ///< 前导 SYNCP 个数帧内不携带(HDC2.0/SPLC),按 13 个符号计
};

/// @brief 取一帧时序的标注:多站点 > 估算 > 帧长不符 > 保留版本 > 前导按 13 计。
///        非精确原因按实际成因归属:HDC1.0/BPLC 的非精确只可能来自保留版本号
///        (前导固定),HDC2.0/SPLC 的非精确来自前导(保留版本号另报)
inline Note note_of(const Timing& t, quint8 protocol, quint8 version) {
    if (!t.valid) return Note::None;
    if (t.basis == Basis::FcOnly) return Note::FcOnly;
    if (t.basis == Basis::Estimated) return Note::Estimated;
    if (t.fl_check == FlCheck::Mismatch) return Note::FlMismatch;
    if (!version_defined(protocol, version)) return Note::ReservedVersion;
    if (!t.exact) {
        const bool fixed_pre = t.family == Family::GwHdc1 || t.family == Family::NwBplc;
        return fixed_pre ? Note::None : Note::PreambleAssumed;
    }
    return Note::None;
}

/// @brief 标注文案(中文键,调用方经 trl::L 翻译;None 返回 nullptr)
inline const char* note_text(Note n) {
    switch (n) {
        case Note::Estimated:       return "时序:载荷按帧长估算(无符号数字段)";
        case Note::FcOnly:          return "时序:多站点帧,只画前导+帧控制,其余为预留";
        case Note::FlMismatch:      return "时序:帧长与预期尾段不符";
        case Note::ReservedVersion: return "时序:标准版本号为保留值,按协议族估画";
        case Note::PreambleAssumed: return "时序:前导符号数帧内未携带,按 13 个计";
        default:                    return nullptr;
    }
}

}  // namespace phy_timing

#endif  // BPLC_PHY_TIMING_H
