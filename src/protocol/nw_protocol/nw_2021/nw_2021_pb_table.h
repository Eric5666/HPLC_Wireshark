/// @file nw_2021_pb_table.h
/// @brief 南网 NW_2021 协议参数:PB 块大小查表(载波 TMI / 无线载荷 PB 大小) + PBNum 上限表
/// @details 南网双模 2021 报批版,与国网 GW_2022 的 PB 定义不同:
///   - 载波路径:TMI(载波映射表索引)→ PB size,取值 0-14;TMI=0xD(13) 转查
///     TMI_EXT(BPLC-2 表121 j)节:仅 13 触发扩展,14 无扩展定义)
///   - 无线路径:载荷 PB 大小(PBLen,表130)→ PB size,0-5 → 16/40/72/136/264/520
/// @note PB 大小映射见协议表(载波 TMI 映射表 / 无线 PBLen 表130)。与国网独立,勿共享。
#ifndef BPLC_NW_2021_PB_TABLE_H
#define BPLC_NW_2021_PB_TABLE_H

#include <QtGlobal>

/// 南网 NW_2021 载波映射表索引 TMI(计量自动化系统双模通信技术规范第2部分 表121)
enum class NW_2021_TmiCode : quint8 {
    TMI_0 = 0, TMI_1 = 1, TMI_2 = 2, TMI_3 = 3, TMI_4 = 4, TMI_5 = 5, TMI_6 = 6,
    TMI_7 = 7, TMI_8 = 8, TMI_9 = 9, TMI_10 = 10, TMI_11 = 11, TMI_12 = 12, TMI_13 = 13,
};

/// 南网 NW_2021 扩展载波映射表索引 TMI_EXT(计量自动化系统双模通信技术规范第2部分 表121 j 节)
enum class NW_2021_TmiExtCode : quint8 {
    EXT_1 = 1, EXT_6 = 6, EXT_10 = 10, EXT_14 = 14,
};

/// 南网 NW_2021 无线载荷 PB 大小码 PBLen(计量自动化系统双模通信技术规范第2部分 表130)
enum class NW_2021_PbLenCode : quint8 {
    PB_16 = 0, PB_40 = 1, PB_72 = 2, PB_136 = 3, PB_264 = 4, PB_520 = 5,
};

/// 南网载波路径 TMI → PB 块大小(字节)。-1 = TMI/TMI_EXT 无效
inline int nw_2021_pb_size(quint8 tmi, quint8 tmi_ext) {
    if (tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_0)
        || tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_1)) return 520;
    if (tmi >= static_cast<quint8>(NW_2021_TmiCode::TMI_2)
        && tmi <= static_cast<quint8>(NW_2021_TmiCode::TMI_6)) return 136;
    if (tmi >= static_cast<quint8>(NW_2021_TmiCode::TMI_7)
        && tmi <= static_cast<quint8>(NW_2021_TmiCode::TMI_10)) return 520;
    if (tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_11)
        || tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_12)) return 264;
    // TMI=0xD(13):转查扩展 TMI_EXT(表121 j)节;14 无扩展定义 → -1
    if (tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_13)) {
        if (tmi_ext >= static_cast<quint8>(NW_2021_TmiExtCode::EXT_1)
            && tmi_ext <= static_cast<quint8>(NW_2021_TmiExtCode::EXT_6)) return 520;
        if (tmi_ext >= static_cast<quint8>(NW_2021_TmiExtCode::EXT_10)
            && tmi_ext <= static_cast<quint8>(NW_2021_TmiExtCode::EXT_14)) return 136;
        return -1;
    }
    return -1;
}

/// 南网无线路径「载荷 PB 大小」(表130)→ PB 块大小(字节)。-1 = 无效
inline int nw_2021_rf_pb_size(quint8 pblen) {
    switch (static_cast<NW_2021_PbLenCode>(pblen)) {
        case NW_2021_PbLenCode::PB_16: return 16;
        case NW_2021_PbLenCode::PB_40: return 40;
        case NW_2021_PbLenCode::PB_72: return 72;
        case NW_2021_PbLenCode::PB_136: return 136;
        case NW_2021_PbLenCode::PB_264: return 264;
        case NW_2021_PbLenCode::PB_520: return 520;
        default: return -1;
    }
}

/// 南网 BPLC 各频段(PL band 0-2)× 载波 TMI/TMI_EXT 支持的最大 PB 块数量。
/// 列索引 0-12 = TMI 0-12(主列);列 13 = TMI 13 直用(全 0=非法);列 14-27 =
/// TMI_EXT 1-14(TMI=0xD/13 触发扩展,表121 j)节:载荷用扩展载波映射表索引译码)。
/// 0 = 该组合不支持(拒收)。
/// @note BPLC 版载波 SOF(表121)帧内无频段字段,band 为网络级配置,
///       帧级校验无法取得 → 本表暂仅作参考记录,未接入解析门限。
inline constexpr quint8 nw_2021_pb_num_table[3][28] = {
    //      0  1  2  3  4  5  6  7  8  9 10 11 12 13 | 1  2  3  4  5  6  7  8  9 10 11 12 13 14 (TMI_EXT)
    { 1, 4, 0, 4, 4, 4, 4, 1, 1, 1, 4, 4, 4, 0, 4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band0
    { 1, 4, 0, 2, 4, 4, 4, 1, 1, 1, 3, 4, 2, 0, 4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band1
    { 2, 4, 4, 1, 2, 3, 4, 0, 1, 1, 2, 2, 1, 0, 4, 4, 4, 4, 4, 4, 0, 0, 0, 4, 4, 4, 4, 4 },  // PL band2
};

/// 查南网 BPLC 某频段 + TMI/TMI_EXT 支持的最大 PB 块数量。返回 -1 = 配置无效。
/// 扩展触发口径与 nw_2021_pb_size 一致对齐协议(表121 j)节):TMI=0xD/13 时
/// 载荷按 TMI_EXT 译码;TMI>=14 主表无定义,直接无效。
inline int nw_2021_max_pb_num(quint8 band, quint8 tmi, quint8 tmi_ext) {
    constexpr int kRows = sizeof(nw_2021_pb_num_table) / sizeof(nw_2021_pb_num_table[0]);
    if (band >= kRows) return -1;                    // 频段越界(表行数即有效频段数)
    int col;
    if (tmi <= static_cast<quint8>(NW_2021_TmiCode::TMI_12)) {
        col = tmi;                                   // TMI 主列(0-12)
    } else if (tmi == static_cast<quint8>(NW_2021_TmiCode::TMI_13)
               && tmi_ext >= static_cast<quint8>(NW_2021_TmiExtCode::EXT_1)
               && tmi_ext <= static_cast<quint8>(NW_2021_TmiExtCode::EXT_14)) {
        col = 14 + (tmi_ext - 1);                    // TMI=13 触发扩展 → TMI_EXT 列
    } else {
        return -1;                                   // TMI 14+(无主列/未定义扩展)或 TMI=13 无有效 TMI_EXT
    }
    return nw_2021_pb_num_table[band][col];
}

#endif  // BPLC_NW_2021_PB_TABLE_H
