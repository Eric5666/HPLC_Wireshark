/// @file gw_2026_pb_table.h
/// @brief 国网 GW_2026 协议参数:TMI → PB 块大小查表
/// @details 国网 HPLC TMI(分级拷贝基本模式)决定物理块大小,取值 0-14:
///   TMI 0-1 → 520;2-6 → 136;7-10 → 520;11-12 → 264;13-14 → 72。
///   信标/单块帧同样按 FC TMI 查表;-1 = TMI 无效。
/// @note 南网 NW_2021 的 PB 大小定义不同(见 nw_protocol/nw_2021/nw_2021_pb_table.h),
///       故本表按协议+版本独立,不与其他协议共享。
#ifndef BPLC_GW_2026_PB_TABLE_H
#define BPLC_GW_2026_PB_TABLE_H

#include <QtGlobal>

/// 国网无线载荷 PB 大小码(HDC2.0 4-2 表17/表18:0-5 = 16/40/72/136/264/520 字节)
enum class GW_2026_RfPbSizeCode : quint8 {
    Pb16  = 0,  ///< 16 字节
    Pb40  = 1,  ///< 40 字节
    Pb72  = 2,  ///< 72 字节
    Pb136 = 3,  ///< 136 字节
    Pb264 = 4,  ///< 264 字节
    Pb520 = 5,  ///< 520 字节
};

/// 国网载波分集拷贝模式(HDC2.0 4-1 物理层表13 传输模式指示 TMI 表,有效 0-28)
enum class GW_2026_DiversityMode : quint8 {
    Mode0 = 0, Mode1 = 1, Mode2 = 2, Mode3 = 3, Mode4 = 4, Mode5 = 5,
    Mode6 = 6, Mode7 = 7, Mode8 = 8, Mode9 = 9, Mode10 = 10, Mode11 = 11,
    Mode12 = 12, Mode13 = 13, Mode14 = 14, Mode15 = 15, Mode16 = 16,
    Mode17 = 17, Mode18 = 18, Mode19 = 19, Mode20 = 20, Mode21 = 21,
    Mode22 = 22, Mode23 = 23, Mode24 = 24, Mode25 = 25, Mode26 = 26,
    Mode27 = 27, Mode28 = 28,
};

/// 国网无线载荷 PB 大小码 → PB 块大小(字节)(HDC2.0 4-2 表17/表18:0-5 = 16/40/72/136/264/520)。-1 = 保留值
/// 无线 SOF 支持多 PB 块(1-4 块,表18 (10,0,2))。
/// 要点(据协议整理,非逐字引文):「无线支持多PB块，应支持1至4个PB块。PB16、PB40、PB72和PB136规格下
///   宜采用1个PB块，PB264和PB520规格下宜采用1至4个PB块。PSDU应支持多数据块，数据块个数
///   应不超过4，PSDU总符号数应不超过2047。」——「宜」为建议非强制,监控器不强制校验,仅留存原文。
inline int gw_2026_rf_pb_size(quint8 code) {
    static const quint16 table[] = {16, 40, 72, 136, 264, 520};
    return (code <= static_cast<int>(GW_2026_RfPbSizeCode::Pb520)) ? int(table[code]) : -1;
}

/// 国网 TMI → PB 块大小(字节)。-1 = TMI 无效
/// @deprecated V6 表5/表7 的「载荷传输模式」实为分集拷贝模式(表13),应改用
///   gw_2026_diversity_pb_size();本函数已废弃,勿在新解析路径调用。
inline int gw_2026_pb_size(quint8 tmi) {
    if (tmi == static_cast<int>(GW_2026_DiversityMode::Mode0) || tmi == static_cast<int>(GW_2026_DiversityMode::Mode1))       return 520;
    if (tmi >= static_cast<int>(GW_2026_DiversityMode::Mode2) && tmi <= static_cast<int>(GW_2026_DiversityMode::Mode6))       return 136;
    if (tmi >= static_cast<int>(GW_2026_DiversityMode::Mode7) && tmi <= static_cast<int>(GW_2026_DiversityMode::Mode10))      return 520;
    if (tmi == static_cast<int>(GW_2026_DiversityMode::Mode11) || tmi == static_cast<int>(GW_2026_DiversityMode::Mode12))     return 264;
    if (tmi == static_cast<int>(GW_2026_DiversityMode::Mode13) || tmi == static_cast<int>(GW_2026_DiversityMode::Mode14))     return 72;
    return -1;
}

/// 国网载波分集拷贝模式 → PB 块大小(字节)。模式 0-28 有效,其余 -1。
/// 权威出处:HDC 2.0 第4-1部分 物理层 5.9 表13「传输模式指示（TMI）表」
/// (docs/protocol_doc/gw/HDC2.0/双模通信互联互通技术规范 第4-1部分：物理层通信协议2_20261130_152723_PDF复核修订_20261201.md),
/// 逐模式比对与本表完全一致(2026-10-30 复核);此前为用户提供值,现以表13 为准:
///   模式: 0   1   2   3   4   5   6   7   8   9   10  11  12  13  14
///   大小: 520 264 136 72  520 264 136 72  520 264 136 72  520 264 136
///   模式: 15  16  17  18  19  20  21  22  23  24  25  26  27  28
///   大小: 72  520 264 136 72  520 264 136 72  520 264 136 72  520
/// 表13 附注:子频段物理块数应不大于 4,且同时保证载荷符号数不超过 511。
/// HDC 2.0 无 TMI_EXT:分集拷贝模式为单字段(表7 byte10 bit2-6,5 bit),
/// 无"基本模式 15 → 扩展模式"机制,故本函数不取 tmi_ext。
inline int gw_2026_diversity_pb_size(quint8 mode) {
    static const quint16 table[] = {
        520, 264, 136, 72,  520, 264, 136, 72,  520, 264, 136, 72,  520, 264, 136,
        72,  520, 264, 136, 72,  520, 264, 136, 72,  520, 264, 136, 72,  520
    };
    return (mode <= static_cast<int>(GW_2026_DiversityMode::Mode28)) ? int(table[mode]) : -1;
}

/// 国网各频段(PL band 0-6)× 分集拷贝模式(0-28)支持的最大 PB 块数量。
///   - 频段 0-6;band3 全 0(该频段不支持分集拷贝载荷);
///   - 模式 0-14(如 band0 mode0=1、band1 mode3=4、band2 mode7=4),
///     band3 行作废;mode 15-28 各频段(除 band3)均为 4,与表13 附注
///     "子频段物理块数应不大于 4"吻合;
///   - 0 = 该组合非法(拒收)。
inline constexpr quint8 gw_2026_pb_num_table[7][29] = {
    // mode:0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28
    { 1, 3, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band0
    { 0, 1, 2, 4, 1, 2, 4, 4, 2, 4, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band1
    { 0, 0, 1, 2, 0, 1, 2, 4, 1, 2, 4, 4, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band2
    { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // PL band3
    { 0, 1, 3, 4, 1, 3, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band4
    { 2, 4, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band5
    { 1, 2, 4, 4, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4}, // PL band6
};

/// 查国网某频段 + 分集拷贝模式支持的最大 PB 块数量。返回 -1 = 配置无效。
/// HDC 2.0 无 TMI_EXT,故本函数不取 tmi_ext。
/// 返回 0 = 该频段+模式组合不支持分集拷贝载荷(调用方按非法拒收)。
inline int gw_2026_max_pb_num(quint8 band, quint8 mode) {
    constexpr int kRows = sizeof(gw_2026_pb_num_table) / sizeof(gw_2026_pb_num_table[0]);
    if (band >= kRows) return -1;                   // 频段越界(表行数即有效频段数)
    if (mode > static_cast<int>(GW_2026_DiversityMode::Mode28)) return -1;                      // 模式 29-31 保留
    return gw_2026_pb_num_table[band][mode];
}

#endif  // BPLC_GW_2026_PB_TABLE_H
