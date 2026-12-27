/// @file gw_2022_tree.h
/// @brief 国网 GW_2022 协议字段树构建器(IProtocolTreeBuilder 实现)
/// @details 国网双模标准 2022(202203)的 MPDU Base + 各帧型 FCH 字段树。
///          字段坐标/语义与 GW_2022_Parser 解析结果(MpduInfo)严格一致。
#ifndef BPLC_GW_2022_TREE_H
#define BPLC_GW_2022_TREE_H

#include "protocol_tree_builder.h"

/// 国网 GW_2022 定界符类型(FCH byte0 bit0-2)
enum class GW_2022_FrameType : quint8 {
    BEACON = 0,  ///< 信标帧
    SOF    = 1,  ///< SOF 帧
    ACK    = 2,  ///< 选择确认帧
    COORD  = 3,  ///< 网间协调帧
};

/// 国网 GW_2022 ACK 扩展帧类型(FCH byte12 bit0-3,表25/表36)
/// @note 表25(载波)/表36(无线)均仅定义 0=选择确认帧,其余为保留;
///       国网无南网 NW_2021 的"网络搜索/同步"扩展类型。
enum class GW_2022_AckExtType : quint8 {
    Normal = 0,  ///< 选择确认帧
};

/// 国网 GW_2022 标准版本号(FCH byte12 bit4-7,表16)
enum class GW_2022_Version : quint8 {
    THIS_STANDARD = 0,  ///< 本标准(表16);其他=待演进
};

/// 国网 GW_2022 ACK 常规收包结果(RxRes,FCH byte4 bit0-3)
enum class GW_2022_AckRxRes : quint8 {
    RECEIPT_OK   = 0,  ///< 接收成功(所有 PB CRC 通过)
    RECEIPT_FAIL = 1,  ///< 接收失败(≥1 块 CRC 未过)
};

/// 国网 GW_2022 网络类型(FCH byte0 bit3-7,HDC1.0 4-2 表15;0 以外保留)
enum class GW_2022_NetType : quint8 {
    MeteringInfoCollection = 0,  ///< 用电信息采集系统传输
};

/// 国网 GW_2022 信标帧相线(FCH byte11 bit1-2,HDC1.0 4-2 表18;与条目内相线 0=全相线不同义)
enum class GW_2022_BeaconLine : quint8 {
    Unknown = 0,  ///< 未知相线
    LineA   = 1,  ///< A 相线
    LineB   = 2,  ///< B 相线
    LineC   = 3,  ///< C 相线
};

/// 国网 GW_2022 SOF 链路标识符取值段(HDC1.0 4-2 SOF 帧链路标识符字段)
enum class GW_2022_LinkId : quint8 {
    PriorityMax    = 3,    ///< 报文优先级段最大值(0-3)
    BusinessLidMax = 254,  ///< 业务分类 LID 段最大值(4-254,255 无效)
};

/// 国网双模标准 2022 字段树构建器
class GW_2022_TreeBuilder : public IProtocolTreeBuilder {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::GW_2022; }
    void build(QTreeWidgetItem* root, const PacketEntry& e) override;
};

#endif  // BPLC_GW_2022_TREE_H
