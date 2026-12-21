/// @file nw_2026_beacon_parser.h
/// @brief 南网 NW_2026 信标帧载荷区解析器
/// @details 输入整帧 MPDU(自 FrameType 起含 16B FCH),输出信标帧载荷区字段树:
///          固定头(信标类型/标志位/组网序列号/短网络标识) + 信标管理信息 +
///          帧载荷校验序列(BPCS,32-bit CRC32) + 保留字节 + 物理块检查序列(24-bit)。
///          字段坐标对照数据链路层报批稿表24/表29 及 Python 参考 MPDU_BEACON_LOAD。
#ifndef BPLC_NW_2026_BEACON_PARSER_H
#define BPLC_NW_2026_BEACON_PARSER_H

#include "bplcframe.h"

/// 南网 NW_2026 信标类型(表25:0 发现/1 代理/2 中央)
enum class NW_2026_BeaconType : quint8 {
    DISCOVERY = 0,  ///< 发现信标
    PROXY     = 1,  ///< 代理信标
    CENTRAL   = 2,  ///< 中央信标
};

/// 南网 NW_2026 相线(表33站点相线:0 全相线/1 A/2 B/3 C;表15信标相线中 0=未知)
enum class NW_2026_PhaseLine : quint8 {
    ALL_LINES = 0,  ///< 全相线
    LINE_A    = 1,  ///< A 相线
    LINE_B    = 2,  ///< B 相线
    LINE_C    = 3,  ///< C 相线
};

/// 南网 NW_2026 站点角色(表33:0 未知/1 STA/2 PCO/4 CCO)
enum class NW_2026_StationType : quint8 {
    UNKNOWN = 0,  ///< 未知
    STA     = 1,  ///< STA 站点
    PCO     = 2,  ///< PCO 站点
    CCO     = 4,  ///< CCO 站点
};

/// 南网 NW_2026 信标条目类型(表31)
enum class NW_2026_BeaconItemType : quint8 {
    STA_CAPABILITY = 0x01,  ///< 站点能力条目
    TIME_SLOT_ALLOC = 0x02, ///< 时隙分配条目
    ROUTE_PARAM     = 0x06, ///< 路由参数条目
    BAND_CHANGE     = 0x07, ///< 频段变更条目
    BAND_PROBE      = 0x0A, ///< 频段探测条目
    CALENDAR_SYNC   = 0x0B, ///< 万年历同步条目
    ROUTE_PARAM_RF  = 0x0C, ///< 无线路由参数条目
    RF_CHANNEL_CHANGE = 0x0D, ///< 无线信道变更条目
    SIMPLE_STA_SLOT = 0x0E, ///< 精简信标站点信息及时隙条目
    BEACON_MECH_SWITCH = 0x0F, ///< 信标机制切换条目
    PROXY_ROLE      = 0x10, ///< 代理角色条目
};

namespace NW_2026_BeaconParser {

/// @brief 解析南网信标帧载荷区
/// @param payload 整帧 MPDU(payload_for_log,自 FrameType 起含 16B FCH)
/// @param pbsize  信标物理块大小(由 FCH TMI 决定,如 136/520)
/// @param is_rf   无线介质时固定头按第2部分表134(含精简信标标志/本网络无线
///                option/信道编号),载波按数据链路层表24
/// @return MsduInfo.tree 为字段树(相对载荷区起点,即 payload 偏移 16);
///         present=false 表示载荷不可解析
/// @param std_version FCH 标准版本号(byte12 bit4-7):1=BPLC 时,BPLC 保留、SPLC 定义的条目
///                    (is_splc_only_item)仍按 SPLC 解析,并标警告色(severity 2)与说明;-1=未知(不标)
MsduInfo parse_beacon(const QByteArray& payload, int pbsize, bool is_rf, int std_version = -1);

/// @brief 条目头是否「BPLC 保留、SPLC 定义」(0x0F 信标机制切换 / 0x10 代理角色;
///        BPLC 第2部分 表142 vs SPLC 第4部分 表59)
bool is_splc_only_item(quint8 head);

}  // namespace NW_2026_BeaconParser

#endif  // BPLC_NW_2026_BEACON_PARSER_H
