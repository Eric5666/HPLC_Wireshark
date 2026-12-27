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

/// 国网分集拷贝基本模式 TMI(HDC1.0 4-1 物理层 TMI 表;15 表示改用 TMI_EXT 扩展模式)
enum class GW_2022_Tmi : quint8 {
    Tmi0 = 0, Tmi1 = 1, Tmi2 = 2, Tmi3 = 3, Tmi4 = 4, Tmi5 = 5, Tmi6 = 6,
    Tmi7 = 7, Tmi8 = 8, Tmi9 = 9, Tmi10 = 10, Tmi11 = 11, Tmi12 = 12,
    Tmi13 = 13, Tmi14 = 14,
    ExtMarker = 15,  ///< 扩展模式标记(实际模式见 TMI_EXT)
};

/// 国网分集拷贝扩展模式 TMI_EXT(HDC1.0 4-1 物理层 TMI 表扩展模式,有效 1-14)
enum class GW_2022_TmiExt : quint8 {
    Ext1 = 1, Ext2 = 2, Ext3 = 3, Ext4 = 4, Ext5 = 5, Ext6 = 6,
    Ext7 = 7, Ext8 = 8, Ext9 = 9, Ext10 = 10, Ext11 = 11, Ext12 = 12,
    Ext13 = 13, Ext14 = 14,
};

/// 国网无线载荷 PB 大小码 → PB 块大小(字节)(表29:0-5 = 16/40/72/136/264/520)。-1 = 保留值
inline int gw_2022_rf_pb_size(quint8 code) {
    static const quint16 table[] = {16, 40, 72, 136, 264, 520};
    return (code <= static_cast<int>(GW_2022_RfPbSizeCode::Pb520)) ? int(table[code]) : -1;
}

/// 国网 TMI → PB 块大小(字节)。-1 = TMI 无效
inline int gw_2022_pb_size(quint8 tmi) {
    if (tmi == static_cast<int>(GW_2022_Tmi::Tmi0) || tmi == static_cast<int>(GW_2022_Tmi::Tmi1))       return 520;
    if (tmi >= static_cast<int>(GW_2022_Tmi::Tmi2) && tmi <= static_cast<int>(GW_2022_Tmi::Tmi6))       return 136;
    if (tmi >= static_cast<int>(GW_2022_Tmi::Tmi7) && tmi <= static_cast<int>(GW_2022_Tmi::Tmi10))      return 520;
    if (tmi == static_cast<int>(GW_2022_Tmi::Tmi11) || tmi == static_cast<int>(GW_2022_Tmi::Tmi12))     return 264;
    if (tmi == static_cast<int>(GW_2022_Tmi::Tmi13) || tmi == static_cast<int>(GW_2022_Tmi::Tmi14))     return 72;
    return -1;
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
    if (tmi <= static_cast<int>(GW_2022_Tmi::Tmi14)) {
        col = tmi;                                  // TMI 主表(0x0-0xE)
    } else if (tmi_ext >= static_cast<int>(GW_2022_TmiExt::Ext1) && tmi_ext <= static_cast<int>(GW_2022_TmiExt::Ext14)) {
        col = 16 + (tmi_ext - 1);                   // TMI=0xF → TMI_EXT 扩展(1-14)
    } else {
        return -1;                                  // TMI=0xF 且无有效 TMI_EXT
    }
    return gw_2022_pb_num_table[band][col];
}

#endif  // BPLC_GW_2022_PB_TABLE_H
