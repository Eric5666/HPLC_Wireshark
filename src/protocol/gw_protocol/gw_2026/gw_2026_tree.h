/// @file gw_2026_tree.h
/// @brief 国网 GW_2026 协议字段树构建器(IProtocolTreeBuilder 实现)
/// @details 国网双模标准 2022(202203)的 MPDU Base + 各帧型 FC 字段树。
///          字段坐标/语义与 GW_2026_Parser 解析结果(MpduInfo)严格一致。
#ifndef BPLC_GW_2026_TREE_H
#define BPLC_GW_2026_TREE_H

#include "protocol_tree_builder.h"

/// 国网 GW_2026 定界符类型(FC byte0 bit0-2)
enum class GW_2026_FrameType : quint8 {
    BEACON = 0,  ///< 信标帧
    SOF    = 1,  ///< SOF 帧
    ACK    = 2,  ///< 选择确认帧
    COORD  = 3,  ///< 网间协调帧
};

/// 国网 GW_2026 SOF 帧子类型(载波表7 (7,0,3);无线 HDC2.0 4-2 表18 无此字段=数据帧)
enum class GW_2026_SofDataType : quint8 {
    DATA   = 0,  ///< 数据帧
    SOUND  = 1,  ///< 信道评估帧(表9)
    OFDMA  = 2,  ///< OFDMA 下行帧(表10/表11)
    TDA    = 3,  ///< TDA 下行帧(表12/表13)
};

/// 国网 GW_2026 TF 符号位置(载波表7 (7,3,2))
enum class GW_2026_TfSymbolPos : quint8 {
    NONE  = 0,  ///< 不携带 TF
    FRONT = 1,  ///< 数据载荷之前
    BACK  = 2,  ///< 数据载荷之后
};

/// 国网 GW_2026 FC 符号数(载波表7/9/10/12 (9,4,2) / 信标表5 (11,3,1))
enum class GW_2026_FchSymNum : quint8 {
    STANDARD= 0,  ///< 标准 FC(V6 表5/7/9/12:0=标准)
    LONG    = 1,  ///< 长 FC(1=长)
    SHORT   = 2,  ///< 短 FC(2=短)
};

/// 国网 GW_2026 载荷子载波加载模式标识(载波表7 (10,0-1),2bit)
enum class GW_2026_ModMode : quint8 {
    STATIC_LOAD   = 0,  ///< 静态加载模式(调制参数=TMI)
    DYNAMIC_POWER = 1,  ///< 动态功率加载模式(调制参数=TMI)
    DYNAMIC_BIT   = 2,  ///< 动态比特加载模式(调制参数=物理块规格编号,表8)
};

/// 国网 GW_2026 TF 与数据载荷频段标识(载波表7 (11,4,3),取值见 4-1 表19 通信频段)
enum class GW_2026_CarrierBand : quint8 {
    BAND_0 = 0,  ///< 1.953~11.963 MHz
    BAND_1 = 1,  ///< 2.441~5.615 MHz
    BAND_2 = 2,  ///< 0.781~2.930 MHz
    BAND_3 = 3,  ///< 保留(1.758-2.930 已收回;混网互操作注意)
    BAND_4 = 4,  ///< 0.781~5.615 MHz
    BAND_5 = 5,  ///< 0.781~11.963 MHz
    BAND_6 = 6,  ///< 6.103~11.963 MHz
};

/// 国网 GW_2026 ACK 扩展帧类型(FC byte12 bit0-3,表14/15 载波、表19 无线 选择确认可变区域)
/// @note 仅 表14 定义 0=选择确认帧;表15 该单元格空白、表19 为横线(均未定义扩展帧类型)。
///       国网无南网 NW_2021 的"网络搜索/同步"扩展类型。
enum class GW_2026_AckExtType : quint8 {
    Normal = 0,  ///< 选择确认帧
};

/// 国网 GW_2026 标准版本号(FC byte12 bit4-7,表4)
enum class GW_2026_Version : quint8 {
    HDC_1_0 = 0,  ///< 版本 0(字节序兼容帧可解析)
    HDC_2_0 = 1,  ///< HDC 2.0(本标准)
};

/// 国网 GW_2026 ACK 常规收包结果(RxRes;HDC 2.0 表14 该 4bit 拆为
/// BRU SNR/SAT ID/接收PB个数,无独立 RxRes 字段;枚举保留供序列化兼容)
enum class GW_2026_AckRxRes : quint8 {
    RECEIPT_OK   = 0,  ///< 接收成功(所有 PB CRC 通过)
    RECEIPT_FAIL = 1,  ///< 接收失败(≥1 块 CRC 未过)
};

/// 国网 GW_2026 网络类型(FC byte0 bit3-7,HDC2.0 4-2 表4;0 以外保留)
enum class GW_2026_NetType : quint8 {
    MeteringInfoCollection = 0,  ///< 用电信息采集系统传输
};

/// 国网 GW_2026 信标帧相线(FC byte11 bit1-2,HDC2.0 4-2 表5;与条目内相线 0=全相线不同义)
enum class GW_2026_BeaconLine : quint8 {
    Unknown = 0,  ///< 未知相线
    LineA   = 1,  ///< A 相线
    LineB   = 2,  ///< B 相线
    LineC   = 3,  ///< C 相线
};

/// 国网 GW_2026 TF 符号数代码(HDC2.0 4-2 表7/表9/表10/表12:1-5 = 4/6/8/10/12 符号)
enum class GW_2026_TfSymbolCountCode : quint8 {
    Sym4  = 1,  ///< 4 符号
    Sym6  = 2,  ///< 6 符号
    Sym8  = 3,  ///< 8 符号
    Sym10 = 4,  ///< 10 符号
    Sym12 = 5,  ///< 12 符号
};

/// 国网 GW_2026 OFDMA/TDA 站点数代码(HDC2.0 4-2 表10/表12 (7,3,2):0 保留)
enum class GW_2026_StationCountCode : quint8 {
    TwoStations   = 1,  ///< 2 站
    ThreeStations = 2,  ///< 3 站
    FourStations  = 3,  ///< 4 站
};

/// 国网 GW_2026 扩展帧控制符号数代码(HDC2.0 4-2 表10/表12 (11,0,3):0-4 = 2/4/8/12/16 符号)
enum class GW_2026_EfcSymbolCountCode : quint8 {
    Sym2  = 0,  ///< 2 符号
    Sym4  = 1,  ///< 4 符号
    Sym8  = 2,  ///< 8 符号
    Sym12 = 3,  ///< 12 符号
    Sym16 = 4,  ///< 16 符号
};

/// 国网 GW_2026 站点0 TF 标识(HDC2.0 4-2 表12 (12,3,1))
enum class GW_2026_TfFlag : quint8 {
    Carried    = 0,  ///< 携带 TF
    NotCarried = 1,  ///< 不携带 TF
};

/// 国网 GW_2026 动态加载物理块类型编号(HDC2.0 4-2 表8:0-3 = PB72/136/264/520)
enum class GW_2026_DynamicPbType : quint8 {
    Pb72  = 0,  ///< 72 字节
    Pb136 = 1,  ///< 136 字节
    Pb264 = 2,  ///< 264 字节
    Pb520 = 3,  ///< 520 字节
};

/// 国网双模标准 2022 字段树构建器
class GW_2026_TreeBuilder : public IProtocolTreeBuilder {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::GW_2026; }
    void build(QTreeWidgetItem* root, const PacketEntry& e) override;
};

#endif  // BPLC_GW_2026_TREE_H
