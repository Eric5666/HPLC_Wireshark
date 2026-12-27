/// @file nw_2026_pb_table.h
/// @brief 南网 NW_2026 协议参数:PB 块大小查表(载波 TMI / SPLC TMI编号 / 无线载荷 PB 大小)
/// @details SPLC 第3部分(物理层,试行)表13「SPLC 载荷数据的 ROBO 模式」+ 第4部分(数据链路层)表23:
///   (表13 于 2026-10-30 以 docs/protocol_doc/nw/SPLC/ 第3部分物理层文档逐项复核,28 项 TMI→PB 全一致)
///   - BPLC 版本(标准版本号=1)载波路径:TMI(载波映射表索引)→ PB size,取值 0-14;
///     TMI 13-14 转查 TMI_EXT
///   - SPLC 版本(标准版本号=2)载波路径:TMI编号(表23 byte6 bit1-5)→ PB size,
///     Bitloading标识=0 用 nw_2026_splc_pb_size,=1 用 nw_2026_splc_bitload_pb_size
///   - 无线路径:载荷 PB 大小(PBLen,表130)→ PB size,0-5 → 16/40/72/136/264/520
/// @note PB 大小映射见协议表(SPLC 第3部分物理层表13 / 第4部分数据链路层表23 / 无线表130)。与国网独立,勿共享。
#ifndef BPLC_NW_2026_PB_TABLE_H
#define BPLC_NW_2026_PB_TABLE_H

#include <QtGlobal>

/// 南网 NW_2026 BPLC 版载波映射表索引 TMI(计量自动化系统双模通信技术规范第2部分 表121)
enum class NW_2026_TmiCode : quint8 {
    TMI_0 = 0, TMI_1 = 1, TMI_2 = 2, TMI_3 = 3, TMI_4 = 4, TMI_5 = 5, TMI_6 = 6,
    TMI_7 = 7, TMI_8 = 8, TMI_9 = 9, TMI_10 = 10, TMI_11 = 11, TMI_12 = 12, TMI_13 = 13,
};

/// 南网 NW_2026 BPLC 版扩展载波映射表索引 TMI_EXT(计量自动化系统双模通信技术规范第2部分 表121 j 节)
enum class NW_2026_TmiExtCode : quint8 {
    EXT_1 = 1, EXT_6 = 6, EXT_10 = 10, EXT_14 = 14,
};

/// 南网 NW_2026 无线载荷 PB 大小码 PBLen(SPLC 第4部分 表44)
enum class NW_2026_PbLenCode : quint8 {
    PB_16 = 0, PB_40 = 1, PB_72 = 2, PB_136 = 3, PB_264 = 4, PB_520 = 5,
};

/// 南网 NW_2026 SPLC 版 TMI 编号(SPLC 第3部分 表13:0-27,分组界 8/15/20/25/27)
enum class NW_2026_SplcTmiCode : quint8 {
    TMI_8 = 8, TMI_15 = 15, TMI_20 = 20, TMI_25 = 25, TMI_27 = 27,
};

/// 南网 NW_2026 SPLC 版 Bitloading 物理块大小码(SPLC 第4部分 表23 TMI编号字段)
enum class NW_2026_BitloadPbSizeCode : quint8 {
    PB_136 = 0, PB_520 = 1, PB_72 = 2, PB_264 = 3,
};

/// 南网 BPLC 版载波路径 TMI → PB 块大小(字节)。-1 = TMI/TMI_EXT 无效
inline int nw_2026_pb_size(quint8 tmi, quint8 tmi_ext) {
    if (tmi == static_cast<quint8>(NW_2026_TmiCode::TMI_0)
        || tmi == static_cast<quint8>(NW_2026_TmiCode::TMI_1)) return 520;
    if (tmi >= static_cast<quint8>(NW_2026_TmiCode::TMI_2)
        && tmi <= static_cast<quint8>(NW_2026_TmiCode::TMI_6)) return 136;
    if (tmi >= static_cast<quint8>(NW_2026_TmiCode::TMI_7)
        && tmi <= static_cast<quint8>(NW_2026_TmiCode::TMI_10)) return 520;
    if (tmi == static_cast<quint8>(NW_2026_TmiCode::TMI_11)
        || tmi == static_cast<quint8>(NW_2026_TmiCode::TMI_12)) return 264;
    // TMI=0xD(13):转查扩展 TMI_EXT(BPLC-2 表121 j)节;14 无扩展定义 → -1
    if (tmi == static_cast<quint8>(NW_2026_TmiCode::TMI_13)) {
        if (tmi_ext >= static_cast<quint8>(NW_2026_TmiExtCode::EXT_1)
            && tmi_ext <= static_cast<quint8>(NW_2026_TmiExtCode::EXT_6)) return 520;
        if (tmi_ext >= static_cast<quint8>(NW_2026_TmiExtCode::EXT_10)
            && tmi_ext <= static_cast<quint8>(NW_2026_TmiExtCode::EXT_14)) return 136;
        return -1;
    }
    return -1;
}

/// 南网无线路径「载荷 PB 大小」(SPLC 第4部分 表44)→ PB 块大小(字节)。-1 = 无效
inline int nw_2026_rf_pb_size(quint8 pblen) {
    switch (static_cast<NW_2026_PbLenCode>(pblen)) {
        case NW_2026_PbLenCode::PB_16: return 16;
        case NW_2026_PbLenCode::PB_40: return 40;
        case NW_2026_PbLenCode::PB_72: return 72;
        case NW_2026_PbLenCode::PB_136: return 136;
        case NW_2026_PbLenCode::PB_264: return 264;
        case NW_2026_PbLenCode::PB_520: return 520;
        default: return -1;
    }
}

/// 南网 SPLC 版(标准版本号=2)载波 TMI编号 → PB 块大小(字节,第4部分表23/第3部分物理层表13):
/// 0-8→520 / 9-15→264 / 16-20→136 / 21-25→72 / 26-27→16。Bitloading标识=0 时使用。
inline int nw_2026_splc_pb_size(quint8 tmi_idx) {
    if (tmi_idx <= static_cast<quint8>(NW_2026_SplcTmiCode::TMI_8))  return 520;
    if (tmi_idx <= static_cast<quint8>(NW_2026_SplcTmiCode::TMI_15)) return 264;
    if (tmi_idx <= static_cast<quint8>(NW_2026_SplcTmiCode::TMI_20)) return 136;
    if (tmi_idx <= static_cast<quint8>(NW_2026_SplcTmiCode::TMI_25)) return 72;
    if (tmi_idx <= static_cast<quint8>(NW_2026_SplcTmiCode::TMI_27)) return 16;
    return -1;
}

/// 南网 SPLC 版 Bitloading标识=1 时 TMI编号 → 物理块大小(表23:0→136/1→520/2→72/3→264)。
inline int nw_2026_splc_bitload_pb_size(quint8 idx) {
    switch (static_cast<NW_2026_BitloadPbSizeCode>(idx)) {
        case NW_2026_BitloadPbSizeCode::PB_136: return 136;
        case NW_2026_BitloadPbSizeCode::PB_520: return 520;
        case NW_2026_BitloadPbSizeCode::PB_72: return 72;
        case NW_2026_BitloadPbSizeCode::PB_264: return 264;
        default: return -1;
    }
}

/// 南网 SPLC 各频段(PL band 0-4,物理层表17 通信频段;5/6 保留)×
/// SPLC TMI 编号(0-27,物理层表13)支持的最大 PB 块数量。
/// 0 = 该组合不支持(拒收)。频段索引取 SPLC 单站点帧(SPLC-4 表23)
/// 「PL频段标识」(5,3,3)。
inline constexpr quint8 nw_2026_pb_num_table[5][28] = {
    // TMI:0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27
    { 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },  // PL band0
    { 1, 1, 3, 4, 4, 4, 4, 4, 4, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },  // PL band1
    { 0, 1, 2, 4, 4, 4, 4, 4, 4, 1, 2, 4, 4, 4, 4, 4, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },  // PL band2
    { 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },  // PL band3
    { 1, 3, 4, 4, 4, 4, 4, 4, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4 },  // PL band4
};

/// 查南网 SPLC 某频段 + TMI 编号支持的最大 PB 块数量。返回 -1 = 配置无效。
/// 0 = 该频段+TMI 组合不支持(调用方按非法拒收)。
inline int nw_2026_max_pb_num(quint8 band, quint8 tmi_idx) {
    constexpr int kRows = sizeof(nw_2026_pb_num_table) / sizeof(nw_2026_pb_num_table[0]);
    if (band >= kRows) return -1;                    // 频段越界(表行数即有效频段数)
    if (tmi_idx > static_cast<quint8>(NW_2026_SplcTmiCode::TMI_27)) return -1;                    // TMI 编号越界(表13 28 项)
    return nw_2026_pb_num_table[band][tmi_idx];
}

#endif  // BPLC_NW_2026_PB_TABLE_H
