/// @file nw_2026_tree.h
/// @brief 南网 NW_2026 协议字段树构建器(IProtocolTreeBuilder 实现)
/// @details 南网双模 2021 报批版的 MPDU Base + 各帧型 FCH 字段树。
///          字段坐标/语义与 NW_2026_Parser 解析结果(MpduInfo)严格一致。
#ifndef BPLC_NW_2026_TREE_H
#define BPLC_NW_2026_TREE_H

#include "protocol_tree_builder.h"

/// 南网 NW_2026 定界符类型(FCH byte0 bit0-2,表11)
enum class NW_2026_FrameType : quint8 {
    BEACON = 0,  ///< 信标帧
    SOF    = 1,  ///< SOF 帧
    ACK    = 2,  ///< 选择确认帧
    COORD  = 3,  ///< 网间协调帧
};

/// 南网 NW_2026 OFDMA 多站点帧类型(SPLC 第4部分 表26,byte4 bit1-2)
/// @note 类型判断一律用本枚举,禁止裸数字
enum class NW_2026_OfdmaType : quint8 {
    DlOfdma       = 0,  ///< DL-OFDMA
    DlSackOrUlData = 1, ///< DL-OFDMA 的 SACK / UL-OFDMA 数据(双义,判别见 parser)
    UlTrigger     = 2,  ///< UL-OFDMA trigger
    UlSack        = 3,  ///< UL-OFDMA SACK
};

/// 南网 NW_2026 训练帧类型(SPLC 第4部分 表24/表25,(5,0,1))
enum class NW_2026_TrainType : quint8 {
    Mimo       = 0,  ///< MIMO 训练帧
    Bitloading = 1,  ///< Bitloading 训练帧
};

/// 南网 NW_2026 ACK 扩展帧类型(FCH byte12 bit0-3,表21)
/// @note 表21 仅定义 0/1/2,其余为保留;南网无国网 GW_2022 的"无线切频"扩展类型。
enum class NW_2026_AckExtType : quint8 {
    Normal        = 0,  ///< 选择确认帧
    Search        = 1,  ///< 网络搜索帧(抄控器)
    Sync          = 2,  ///< 同步帧(抄控器)
    Bitloading    = 3,  ///< Bitloading 扩展帧(表33/表34)
};

/// 南网 NW_2026 标准版本号(SPLC 第4部分 表14/表17:0 保留/1 BPLC/2 SPLC,其他保留)
/// @note 短网络标识高位仅 SPLC 版本2 合并,版本不等于 2 不得当作 BPLC
enum class NW_2026_StdVersion : quint8 {
    RESERVED = 0,  ///< 保留
    BPLC     = 1,  ///< BPLC 版本
    SPLC     = 2,  ///< SPLC 版本
};

/// 南网 NW_2026 接入指示(SPLC 第4部分 表16)
enum class NW_2026_ConInd : quint8 {
    RESERVED       = 0,  ///< 保留
    CARRIER_ACCESS = 1,  ///< MPDU 在宽带载波通信接入网络中传输
};

/// 南网 NW_2026 网间协调带宽结束标志(SPLC 第4部分 表41)
enum class NW_2026_BandSlotEndFlag : quint8 {
    NOT_ENDED = 0,  ///< 上个带宽时隙未结束
    ENDED     = 1,  ///< 上个带宽时隙已经结束
};

/// 南网 NW_2026 无线 MCS(SPLC 第4部分 表43:0-6,7 以上保留)
enum class NW_2026_Mcs : quint8 {
    MCS_0 = 0, MCS_1 = 1, MCS_2 = 2, MCS_3 = 3, MCS_4 = 4, MCS_5 = 5, MCS_6 = 6,
};

/// 南网 NW_2026 DL-OFDMA SACK 报文 ID(SPLC 第4部分 表49:0 为 DL-OFDMA 数据帧的 SACK 帧,其他保留)
enum class NW_2026_PbMsgId : quint8 {
    DL_OFDMA_SACK = 0,  ///< DL-OFDMA 数据帧的 SACK 帧
};

/// 南网 NW_2026 Bitloading 扩展帧类型(SPLC 第4部分 表34)
enum class NW_2026_BitloadingFrameType : quint8 {
    TRAIN_INDICATION        = 0,  ///< 训练指示
    TRAIN_INDICATION_REJECT = 1,  ///< 训练指示拒绝
    TRAIN_REQUEST           = 2,  ///< 训练请求
    TRAIN_REQUEST_REJECT    = 3,  ///< 训练请求拒绝
    TRAIN_CANCEL_REQUEST    = 4,  ///< 训练取消请求
    TRAIN_CANCEL_CONFIRM    = 5,  ///< 训练取消确认
};

/// 南网 NW_2026 训练指示拒绝原因(SPLC 第4部分 表36)
enum class NW_2026_TrainIndicationRejectReason : quint8 {
    TRAINING_IN_PROGRESS = 1,  ///< 站点正在训练
    TRAINING_FULL        = 2,  ///< 训练站点已满
};

/// 南网 NW_2026 训练请求拒绝原因(SPLC 第4部分 表38)
enum class NW_2026_TrainRequestRejectReason : quint8 {
    TRAINING_IN_PROGRESS = 0,  ///< 站点正在训练
    TRAINING_FULL        = 1,  ///< 训练站点已满
};

/// 南网 NW_2026 选择确认 SNR 类型(SPLC 第4部分 表32)
enum class NW_2026_SnrType : quint8 {
    NONE          = 0,  ///< 不携带 SNR 信息
    CURRENT_FRAME = 1,  ///< 接收当前帧 SNR 信息
    TF_RU         = 2,  ///< 反馈 TF 评估基础 RU 信息
    RESERVED      = 3,  ///< 保留
};

/// 南网双模 2021 报批版字段树构建器
class NW_2026_TreeBuilder : public IProtocolTreeBuilder {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::NW_2026; }
    void build(QTreeWidgetItem* root, const PacketEntry& e) override;
};

#endif  // BPLC_NW_2026_TREE_H
