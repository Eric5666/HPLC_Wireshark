/// @file gw_2022_pb_table.h
/// @brief 国网 GW_2022 协议参数:TMI → PB 块大小查表
/// @details 国网 HPLC TMI(分级拷贝基本模式)决定物理块大小,取值 0-14:
///   TMI 0-1 → 520;2-6 → 136;7-10 → 520;11-12 → 264;13-14 → 72。
///   信标/单块帧同样按 FCH TMI 查表;-1 = TMI 无效。
/// @note 南网 NW_2021 的 PB 大小定义不同(见 nw_protocol/nw_2021/nw_2021_pb_table.h),
///       故本表按协议+版本独立,不与其他协议共享。
#ifndef BPLC_GW_2022_PB_TABLE_H
#define BPLC_GW_2022_PB_TABLE_H

#include <QtGlobal>

/// 国网无线载荷 PB 大小码(HDC1.0 4-2 表29:0-5 = 16/40/72/136/264/520 字节)
enum class GW_2022_RfPbSizeCode : quint8 {
    Pb16  = 0,  ///< 16 字节
    Pb40  = 1,  ///< 40 字节
    Pb72  = 2,  ///< 72 字节
    Pb136 = 3,  ///< 136 字节
    Pb264 = 4,  ///< 264 字节
    Pb520 = 5,  ///< 520 字节
};

/// 分集拷贝基本模式 TMI 的扩展模式标记(HDC1.0 第4-1部分物理层 TMI 表:
/// TMI=15 表示改用 TMI_EXT 扩展模式,实际模式见 TMI_EXT,有效 1-14)
inline constexpr quint8 kGw2022TmiExtMarker = 15;
inline constexpr quint8 kGw2022TmiExtFirst  = 1;
inline constexpr quint8 kGw2022TmiExtLast   = 14;

/// TMI → PB 块大小(字节),下标即 TMI(0-14 主表;15 为扩展标记不在表内)
inline constexpr quint16 kGw2022PbSizeByTmi[] = {
    520, 520, 136, 136, 136, 136, 136, 520, 520, 520, 520, 264, 264, 72, 72,
};
/// TMI_EXT → PB 块大小(字节),下标即 TMI_EXT(0 与 7-9 无定义为 -1)
inline constexpr qint16 kGw2022PbSizeByTmiExt[] = {
    -1, 520, 520, 520, 520, 520, 520, -1, -1, -1, 136, 136, 136, 136, 136,
};

/// 国网无线载荷 PB 大小码 → PB 块大小(字节)(表29:0-5 = 16/40/72/136/264/520)。-1 = 保留值
inline int gw_2022_rf_pb_size(quint8 code) {
    static const quint16 table[] = {16, 40, 72, 136, 264, 520};
    return (code <= static_cast<int>(GW_2022_RfPbSizeCode::Pb520)) ? int(table[code]) : -1;
}

/// 国网 TMI → PB 块大小(字节)。-1 = TMI 无效
inline int gw_2022_pb_size(quint8 tmi) {
    return (tmi < kGw2022TmiExtMarker) ? kGw2022PbSizeByTmi[tmi] : -1;
}

/// 国网 TMI_EXT 扩展模式 → PB 块大小(字节)。-1 = TMI_EXT 无效
inline int gw_2022_tmi_ext_pb_size(quint8 tmi_ext) {
    return (tmi_ext < sizeof(kGw2022PbSizeByTmiExt) / sizeof(kGw2022PbSizeByTmiExt[0]))
               ? kGw2022PbSizeByTmiExt[tmi_ext] : -1;
}

/// 国网各频段(PL band 0-3)× TMI/TMI_EXT 支持的最大 PB 块数量。
/// 列索引 0-15 = TMI 0x0-0xF;列 16-29 = TMI_EXT 1-14(TMI=0xF 时用扩展)。
inline constexpr quint8 gw_2022_pb_num_table[4][30] = {
    //  tmi: 0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f | 1  2  3  4  5  6  7  8  9  a  b  c  d  e
    { 4, 4, 4, 4, 4, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 0,   4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band0
    { 3, 4, 4, 2, 4, 4, 4, 1, 1, 2, 3, 4, 2, 4, 4, 0,   4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band1
    { 2, 4, 4, 1, 2, 3, 4, 0, 1, 1, 2, 2, 1, 4, 4, 0,   4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band2
    { 1, 2, 3, 0, 1, 1, 2, 0, 0, 0, 1, 1, 0, 4, 2, 0,   4, 4, 4, 4, 2, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band3
};

/// 查国网某频段 + TMI/TMI_EXT 支持的最大 PB 块数量。返回 -1 = 配置无效。
inline int gw_2022_max_pb_num(quint8 band, quint8 tmi, quint8 tmi_ext) {
    constexpr int kRows = sizeof(gw_2022_pb_num_table) / sizeof(gw_2022_pb_num_table[0]);
    if (band >= kRows) return -1;                   // 频段越界(表行数即有效频段数)
    int col;
    if (tmi < kGw2022TmiExtMarker) {
        col = tmi;                                  // TMI 主表(0x0-0xE)
    } else if (tmi_ext >= kGw2022TmiExtFirst && tmi_ext <= kGw2022TmiExtLast) {
        col = 16 + (tmi_ext - 1);                   // TMI=0xF → TMI_EXT 扩展(1-14)
    } else {
        return -1;                                  // TMI=0xF 且无有效 TMI_EXT
    }
    return gw_2022_pb_num_table[band][col];
}

#endif  // BPLC_GW_2022_PB_TABLE_H
