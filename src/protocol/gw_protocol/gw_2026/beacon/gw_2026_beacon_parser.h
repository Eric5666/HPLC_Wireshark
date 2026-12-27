/// @file beaconparser.h
/// @brief BEACON 帧载荷区解析器(移植自 BPLCMonitor/MPDU_Class.py)
/// @details 输入 MPDU(payload_for_log,自 FrameType 起),输出载荷区字段树:
///          载荷固定头(BeaconType/标志位/NetSN/CCO MAC/周期计数/RF 参数)
///          + BeaconMgrInfo 管理条目(STA Cap / Route Param / TSA 等)。
///          字段树复用 MsduFieldNode/MsduInfo(定义在 bplcframe.h)。
#ifndef BPLC_GW_2026_BEACON_PARSER_H
#define BPLC_GW_2026_BEACON_PARSER_H

#include "bplcframe.h"

// ================= 语义枚举(HDC 2.0 4-2 信标字段) =================

/// @brief 信标类型(表21)
enum class GW_2026_BeaconType : quint8 {
    DISCOVERY = 0,  ///< 发现信标
    PROXY     = 1,  ///< 代理信标
    CENTRAL   = 2,  ///< 中央信标
};

/// @brief 相线(表24/表29/表30)
enum class GW_2026_PhaseLine : quint8 {
    ALL_LINES = 0,  ///< 全相线
    LINE_A    = 1,  ///< A 相线
    LINE_B    = 2,  ///< B 相线
    LINE_C    = 3,  ///< C 相线
};

/// @brief 信标管理条目类型(V6 表23)
enum class GW_2026_BeaconItemType : quint8 {
    STA_CAPABILITY       = 0x00,  ///< 站点能力条目
    ROUTE_PARAMETER      = 0x01,  ///< 路由参数条目
    BAND_CHANGE          = 0x02,  ///< 频段变更条目
    // 0x03 保留(V6 表23;无线路由参数条目已删除)
    RF_CHANNEL_CHANGE    = 0x04,  ///< 无线信道变更条目
    LITE_STA_INFO_SLOT   = 0x05,  ///< 精简信标站点信息及时隙条目
    PERPETUAL_CALENDAR   = 0x06,  ///< 万年历条目
    BEACON_SWITCH        = 0x07,  ///< 信标机制切换条目
    MULTI_NETWORK        = 0x08,  ///< 台区多网络参数告知条目(表36)
    // 0x09-0xBF 保留
    TIME_SLOT_ALLOCATION = 0xC0,  ///< 时隙分配条目(TSA)
    PROXY_ROLE           = 0xC1,  ///< 代理角色条目
    DISCOVER_LIST        = 0xC2,  ///< 发现列表条目
};

/// @brief 无线信标发送模式(表28):载波信标与无线信标的发送组合方式
enum class GW_2026_BeaconSendMode : quint8 {
    CARRIER_ONLY             = 0,  ///< 仅发送高速载波信标
    RF_STANDARD_ONLY         = 1,  ///< 仅发送无线标准信标
    CARRIER_THEN_RF_STANDARD = 2,  ///< 载波信标后发无线标准信标
    CARRIER_THEN_RF_LITE     = 3,  ///< 载波信标后发无线精简信标
    CARRIER_CSMA_RF_LITE     = 4,  ///< 载波信标+CSMA时隙发无线精简信标
    CARRIER_SAME_SLOT_RF_STANDARD = 5,  ///< 发送高速载波信标,并在该时隙发送无线标准信标
    CARRIER_SAME_SLOT_RF_LITE     = 6,  ///< 发送高速载波信标,并在该时隙发送无线精简信标
    // 0x07 保留
};

/// @brief 站点角色(HDC2.0 4-2 表24 站点能力条目 / 表38 精简信标站点信息条目)
enum class GW_2026_StaRole : quint8 {
    Unknown = 0,  ///< 未知
    Sta     = 1,  ///< STA
    Pco     = 2,  ///< PCO
    Cco     = 4,  ///< CCO
};

/// @brief 频段通知目标频段(HDC2.0 4-2 表26;0/1 以外保留)
enum class GW_2026_TargetBand : quint8 {
    Band0 = 0,  ///< 频段 0
    Band1 = 1,  ///< 频段 1
};

/// @brief 信标机制(HDC2.0 4-2 表33 信标机制切换条目目标机制字段)
enum class GW_2026_BeaconMechanism : quint8 {
    Fixed       = 0,  ///< 固定信标机制
    Contention  = 1,  ///< 竞争信标机制
};

/// @brief BEACON 载荷解析器(纯静态,无状态)
class GW_2026_BeaconParser {
public:
    /// @brief 解析 BEACON 帧载荷区
    /// @param payload_for_log 整帧 MPDU(payload_for_log,自 FrameType 起含 16B FC)
    /// @param is_rf true=无线信标(载荷 PB 大小码在 FC (10,0,4),查表17),
    ///        false=载波信标(TMI 在 FC (9,4,4),查载波表);载荷区格式本身与介质无关
    /// @return MsduInfo.tree 为字段树;present=false 表示载荷不可解析
    static MsduInfo parse_beacon(const QByteArray& payload_for_log, bool is_rf);

    /// @brief 条目头是否「HDC 1.0 保留、HDC 2.0 定义」(0x06/0x07/0x08/0xC1/0xC2;
    ///        HDC1.0-4.2 表46 0x06-0xBF/0xC1-0xFF 保留 vs HDC2.0-4.2 表23)
    static bool is_hdc2_only_item(quint8 head);

    /// @brief 版本回退:对 GW_2022 解析器产出的 HDC 1.0 信标字段树,把 1.0 保留、2.0 定义的条目
    ///        按 HDC 2.0 重新解析替换,并标警告色(severity 2)与说明。仅 GW_2026 会话的版本=0 委托帧调用。
    ///        信标载荷 CRC32(BPCS)FAIL 时不回退(载荷不可信,保持 1.0 原样)。
    /// @param beacon  GW_2022_BeaconParser::parse_beacon 的结果(原地修改)
    /// @param payload_for_log 整帧 MPDU(自 FrameType 起含 16B FC)
    static void apply_hdc1_fallback(MsduInfo& beacon, const QByteArray& payload_for_log);
};

#endif  // BPLC_GW_2026_BEACON_PARSER_H
