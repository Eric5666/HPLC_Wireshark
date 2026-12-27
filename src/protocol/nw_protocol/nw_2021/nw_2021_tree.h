/// @file nw_2021_tree.h
/// @brief 南网 NW_2021 协议字段树构建器(IProtocolTreeBuilder 实现)
/// @details 南网双模 2021 报批版的 MPDU Base + 各帧型 FCH 字段树。
///          字段坐标/语义与 NW_2021_Parser 解析结果(MpduInfo)严格一致。
#ifndef BPLC_NW_2021_TREE_H
#define BPLC_NW_2021_TREE_H

#include "protocol_tree_builder.h"

/// 南网 NW_2021 定界符类型(FCH byte0 bit0-2,表11)
enum class NW_2021_FrameType : quint8 {
    BEACON = 0,  ///< 信标帧
    SOF    = 1,  ///< SOF 帧
    ACK    = 2,  ///< 选择确认帧
    COORD  = 3,  ///< 网间协调帧
};

/// 南网 NW_2021 ACK 扩展帧类型(FCH byte12 bit0-3,表21)
/// @note 表21 仅定义 0/1/2,其余为保留;南网无国网 GW_2022 的"无线切频"扩展类型。
enum class NW_2021_AckExtType : quint8 {
    Normal        = 0,  ///< 选择确认帧
    Search        = 1,  ///< 网络搜索帧(抄控器)
    Sync          = 2,  ///< 同步帧(抄控器)
};

/// 南网 NW_2021 标准版本号(计量自动化系统双模通信技术规范第2部分 表118)
enum class NW_2021_StdVersion : quint8 {
    RESERVED = 0,  ///< 保留
    BPLC     = 1,  ///< 本标准版本号
};

/// 南网 NW_2021 接入指示(计量自动化系统双模通信技术规范第2部分 表117)
enum class NW_2021_ConInd : quint8 {
    RESERVED       = 0,  ///< 保留
    CARRIER_ACCESS = 1,  ///< MPDU 在宽带载波通信接入网络中传输
};

/// 南网 NW_2021 网间协调带宽结束标志(计量自动化系统双模通信技术规范第2部分 表127)
enum class NW_2021_BandSlotEndFlag : quint8 {
    NOT_ENDED = 0,  ///< 上个带宽时隙未结束
    ENDED     = 1,  ///< 上个带宽时隙已经结束
};

/// 南网 NW_2021 无线 MCS(计量自动化系统双模通信技术规范第2部分 表129:0-6,7 以上保留)
enum class NW_2021_Mcs : quint8 {
    MCS_0 = 0, MCS_1 = 1, MCS_2 = 2, MCS_3 = 3, MCS_4 = 4, MCS_5 = 5, MCS_6 = 6,
};

/// 南网双模 2021 报批版字段树构建器
class NW_2021_TreeBuilder : public IProtocolTreeBuilder {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::NW_2021; }
    void build(QTreeWidgetItem* root, const PacketEntry& e) override;
};

#endif  // BPLC_NW_2021_TREE_H
