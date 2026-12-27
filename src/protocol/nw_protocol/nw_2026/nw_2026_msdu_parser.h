/// @file nw_2026_msdu_parser.h
/// @brief 南网 NW_2026 MSDU/MAC 层解析器(头解析,管理消息后续补)
/// @details 输入 SOF 重组出的 MAC 帧(MAC 帧头 + MSDU + CRC32),解析:
///          - MAC 帧头(MSDU_BASE 32B 长/12B 短):TEI/SNID/重启次数/广播方向/目的 MAC
///          - MSDU 帧头(MSDU_LONGHEAD 18B / SHORTHEAD 2B):MAC 48b + VLAN + MSDU 类型
///          字段坐标移植自 MSDU_Class.py(MSDU_BASE/MSDU_LONGHEAD/MSDU_SHORTHEAD)。
#ifndef BPLC_NW_2026_MSDU_PARSER_H
#define BPLC_NW_2026_MSDU_PARSER_H

#include "bplcframe.h"

/// @brief 南网 NW_2026 应用层帧类型域(业务报文头控制域 bit0-3,表4)
enum class NW_2026_PacketType : quint8 {
    AckNack       = 0x0,  ///< 确认/否认
    DataForward   = 0x1,  ///< 数据转发帧
    Command       = 0x2,  ///< 命令帧
    EventReport   = 0x3,  ///< 主动上报帧
    ReaderFrame   = 0x4,  ///< 抄控器相关协议
    BroadcastCmd  = 0x5,  ///< 广播命令帧
    DataSubscribe = 0x6,  ///< 数据订阅路由帧
    Test          = 0xE,  ///< 厂家调试帧
    FactoryFrame  = 0xF,  ///< 厂测帧
};

/// @brief 确认/否认帧业务标识(表9,报文端口 0x11)
enum class NW_2026_AckNackBid : quint8 {
    Confirm = 0x00,  ///< 确认
    Deny    = 0x01,  ///< 否认
};

/// @brief 数据转发帧业务标识(表9,必须按 (报文端口号, 业务标识) 联合判定)
/// @note  释义统一由 src/protocol/common/nw_app_bid.cpp 提供(2021/2026 共用):
///        应用层 6.3.2 表9(2021/2026 共用;2026 为超集)。
enum class NW_2026_DataForwardBid : quint8 {
    ToDevice               = 0x00,  ///< 数据透传至设备(端口 0x11,表9)
    ToModule               = 0x01,  ///< 数据透传至模块(端口 0x13,表9)
    ConcurrentMeterReading = 0x02,  ///< 并发抄读端设备(端口 0x11,表9)
    InterStationComm       = 0x03,  ///< 站点间通信(端口 0x13,表9)
};

/// @brief 命令帧业务标识(表9)
enum class NW_2026_CommandBid : quint8 {
    QuerySearchResult    = 0x00,  ///< 查询终端搜索结果(0x11)
    IssueSearchList      = 0x01,  ///< 下发搜索终端列表(0x11)
    FileTransfer         = 0x02,  ///< 文件传输(0x11)
    EnableDisableNodeEv  = 0x03,  ///< 允许/禁止从节点事件(0x11)
    NodeRestart          = 0x04,  ///< 从节点重启(0x11)
    NodeInfoQuery        = 0x05,  ///< 从节点信息查询(0x11)
    IssueCommAddrMap     = 0x06,  ///< 下发通信地址映射表列表(0x11)
    QueryNodeRunStatus   = 0x07,  ///< 查询从节点运行状态信息(0x13)
    QueryNodeChannelInfo = 0x08,  ///< 查询从节点信道信息(0x13)
    QueryModuleRunParam  = 0x09,  ///< 查询模块运行参数(0x13)
    PhaseIdent           = 0x10,  ///< 台区户变关系/相位识别(0x11)
    TestFrame            = 0xF0,  ///< 测试帧(0x11)
};

/// @brief 主动上报帧业务标识(表9)
enum class NW_2026_EventReportBid : quint8 {
    MeterEvent  = 0x00,  ///< 电表事件主动上报(0x11)
    PowerOnOff  = 0x01,  ///< 停上电事件上报(0x13)
    DeviceEvent = 0x02,  ///< 设备事件主动上报(0x11)/通信模块事件上报(0x13)
};

/// @brief 抄控器协议帧业务标识(表9,报文端口 0x11)
enum class NW_2026_ReaderFrameBid : quint8 {
    CcoProtocol   = 0x00,  ///< 抄控器-CCO 协议
    SerialForward = 0x01,  ///< 数据透传串口转发
};

/// @brief 广播命令帧业务标识(表9)
enum class NW_2026_BroadcastCmdBid : quint8 {
    NodeRestart          = 0x04,  ///< 从节点重启(0x11)
    NodeInfoQuery        = 0x05,  ///< 从节点信息查询(0x11)
    QueryNodeRunStatus   = 0x07,  ///< 查询从节点运行状态信息(0x13)
    QueryNodeChannelInfo = 0x08,  ///< 查询从节点信道信息(0x13)
};

/// @brief 南网 MMe 管理消息类型(MMType 16-bit,MMe_BASE 字节1-2)
enum class NW_2026_MMeType : quint16 {
    MME_ASSOCREQ            = 0x0030,
    MME_ASSOCCNF            = 0x0031,
    MME_CHANGEPROXYREQ      = 0x0032,
    MME_ASSOCIND            = 0x0034,
    MME_CHANGEPROXYCNF      = 0x0037,
    MME_ASSOCGATHERIND      = 0x003A,
    MME_CHANGEPROXYBITMAPCNF = 0x003B,
    MME_LEAVEIND            = 0x0049,
    MME_HEARTBEATCHECK      = 0x0051,
    MME_DISCOVERNODELIST    = 0x0055,
    MME_DELAYLEAVEIND       = 0x005D,
    MME_SUCCESSRATEREPORT   = 0x005E,
    MME_NETWORKCONFLICTREPORT = 0x005F,  ///< 网络冲突上报(第2部分无线表158)
    MME_ZEROCROSSNTBCOLLECTIND = 0x0062,
    MME_ZEROCROSSNTBREPORT  = 0x0063,
    MME_NETDIAGNOSE         = 0x0064,
    MME_RFCHANNELCONFLICTREPORT = 0x0070,  ///< 无线信道冲突上报(第2部分无线表158)
    // ---- SPLC 新增管理消息(SPLC 数据链路层 §5.1.4.19-5.1.4.24,表153-164) ----
    MME_BITLOAD_UPDATE_REQ   = 0x0080,  ///< Bitloading训练结果更新请求
    MME_BITLOAD_UPDATE_CNF   = 0x0081,  ///< Bitloading训练结果更新确认
    MME_RUSNR_INFO_IND       = 0x0082,  ///< RU_SNR信息告知
    MME_TEI_LIST_REQ         = 0x0083,  ///< 站点TEI列表请求
    MME_TEI_LIST_CNF         = 0x0084,  ///< 站点TEI列表回复
    MME_EXT_NETWORK_CONFLICT_RPT = 0x0085,  ///< 扩展网络冲突上报报文
    // ---- SPLC 物联终端接入系列(SPLC 数据链路层 §6.2.3.2,表243-247) ----
    MME_IOT_ASSOC_REQ   = 0x00A0,  ///< 物联终端接入请求(表243)
    MME_IOT_ASSOC_IND   = 0x00A1,  ///< 物联终端接入确认(表244)
    MME_IOT_LEAVE_IND   = 0x00A2,  ///< 物联终端离线指示(表246)
};

/// @brief 报文端口号(6.1:0x11 业务报文 0x13 管理报文)
enum class NW_2026_PortNum : quint8 {
    BUSINESS_PORT = 0x11,  ///< 业务报文
    MGMT_PORT     = 0x13,  ///< 管理报文
};

/// @brief 报文标识符(6.2:应用层报文固定 0x0101)
enum class NW_2026_PacketId : quint16 {
    APP_PACKET = 0x0101,  ///< CCO-STA 应用层报文
};

/// @brief MSDU 类型(表1:0x88E1 管理消息报文 0x01 应用层报文)
enum class NW_2026_MsduType : quint16 {
    MANAGEMENT_MESSAGE = 0x88E1,  ///< 管理消息报文
    APPLICATION_PACKET = 0x0001,  ///< 应用层报文
};

/// @brief VLAN 标签(0x8100 = 长帧头管理消息)
enum class NW_2026_VlanTag : quint32 {
    MANAGEMENT = 0x8100,  ///< 管理消息 VLAN 标签
};

/// @brief MAC 帧版本(SPLC 第4部分 表12 单跳 MAC 帧头:版本 1 标准帧协议/2 单跳帧协议)
enum class NW_2026_MacVersion : quint8 {
    STANDARD   = 0x1,  ///< 标准帧协议(MSDU_BASE)
    SINGLE_HOP = 0x2,  ///< 单跳帧协议(帧头类型无意义)
};

/// @brief 管理消息版本(SPLC 第4部分 5.1.4.1.15:本版本固定为 1)
enum class NW_2026_MMeVersion : quint8 {
    SUPPORTED = 1,  ///< 本版本管理消息版本号
};

/// @brief 应用报文链路标识 LID 优先级(SPLC 第4部分 5.3.1 报文分类:VLAN 标签 0-3 对应 LID 0-3)
enum class NW_2026_AppLid : quint8 {
    PRIORITY_0 = 0,  ///< 应用报文优先级0
    PRIORITY_1 = 1,  ///< 应用报文优先级1
    PRIORITY_2 = 2,  ///< 应用报文优先级2
    PRIORITY_3 = 3,  ///< 应用报文优先级3(应用报文优先级上限)
};

/// @brief 停上电事件类型(应用层停电事件上报格式,同 BPLC 版取值;SPLC 第4部分无此表)
enum class NW_2026_PowerEventType : quint8 {
    BITMAP_OUTAGE   = 1,  ///< 停电事件(位图方式)
    ADDRESS_OUTAGE  = 3,  ///< 停电事件(地址方式)
    ADDRESS_RESTORE = 4,  ///< 上电事件(地址方式)
};

/// @brief 带电状态(应用层停电事件上报格式,同 BPLC 版取值;SPLC 第4部分无此表)
enum class NW_2026_PowerState : quint8 {
    OUTAGE  = 0,  ///< 停电
    POWERED = 1,  ///< 未停电
};

/// @brief 单跳 MSDU 类型(SPLC 第4部分 表13)
enum class NW_2026_SingleHopMsduType : quint8 {
    RESERVED         = 0,   ///< 保留
    APPLICATION      = 1,   ///< 应用层报文
    DISCOVER_LIST    = 2,   ///< 无线发现列表消息
    MGMT_EXT_FIRST   = 3,   ///< 保留(管理消息扩展)范围首
    MGMT_EXT_LAST    = 127, ///< 保留(管理消息扩展)范围末
    IPV4             = 128, ///< IP 报文
};

/// @brief 无线发现列表信息单元类型(SPLC 第4部分 表140)
enum class NW_2026_DiscoverIeType : quint8 {
    STA_ATTR        = 0,  ///< 站点属性信息
    STA_ROUTE       = 1,  ///< 站点路由信息
    CHANNEL_NON_BITMAP = 2,  ///< 邻居节点信道信息非位图版
    CHANNEL_BITMAP  = 3,  ///< 邻居节点信道信息位图版
};

/// @brief 邻居信道信息组合类型非位图版(SPLC 第4部分 表145:0-3)
enum class NW_2026_ChannelComboNonBitmap : quint8 {
    COMBO_0 = 0, COMBO_1 = 1, COMBO_2 = 2, COMBO_3 = 3,
};

/// @brief 邻居信道信息组合类型位图版(SPLC 第4部分 表152:0-5)
enum class NW_2026_ChannelComboBitmap : quint8 {
    COMBO_0 = 0, COMBO_1 = 1, COMBO_2 = 2, COMBO_3 = 3, COMBO_4 = 4, COMBO_5 = 5,
};

/// @brief 路由类型(SPLC 第4部分 上行路由条目路由类型字段:3 为代理主路径)
enum class NW_2026_RouteType : quint8 {
    INVALID        = 0,  ///< 错误的路由类型
    PEER_BACKUP    = 1,  ///< 同级备份路由类型
    UPPER_BACKUP   = 2,  ///< 上级备份路由类型
    PROXY_MAIN     = 3,  ///< 代理主路径路由类型
    UPPER_UPPER    = 4,  ///< 上上级路由类型
};

/// @brief 关联结果(SPLC 第4部分 关联确认结果:仅列参与判断的成功类取值)
enum class NW_2026_AssocResult : quint8 {
    SUCCESS         = 0x00,  ///< 关联请求成功
    REASSOC_SUCCESS = 0x0A,  ///< 站点再次关联请求入网成功
};

/// @brief 代理变更结果(仅列参与判断的成功取值)
enum class NW_2026_ProxyChangeResult : quint32 {
    SUCCESS = 0,  ///< 变更成功
};

/// @brief 关联汇总结果(仅列参与判断的允许加入取值)
enum class NW_2026_AssocGatherResult : quint8 {
    ALLOW_JOIN = 0,  ///< 允许加入网络
};

/// @brief 系统启动原因(同 BPLC 版取值:0 正常重启,其他保留;SPLC 第4部分无此表)
enum class NW_2026_BootReason : quint8 {
    NORMAL_RESTART = 0,  ///< 正常重启
};

/// @brief 比特承载信息(SPLC 第4部分 表156)
enum class NW_2026_BitloadValue : quint8 {
    NONE  = 0,  ///< 不承载数据
    BPSK  = 1,  ///< BPSK(1比特)
    QPSK  = 2,  ///< QPSK(2比特)
    QAM16 = 4,  ///< 16QAM(4比特)
    QAM64 = 6,  ///< 64QAM(6比特)
};

/// @brief RU 分组 ID(SPLC 第4部分 表158:0 已定义,其他保留)
enum class NW_2026_RuGroupId : quint8 {
    GROUP_0 = 0,  ///< RU 分组 ID 0 信息(表159)
};

/// @brief MAC 帧头标志(0 长帧头 32B,1 短帧头 12B)
enum class NW_2026_MacHeadFlag : quint8 {
    LONG_HEAD  = 0x0,  ///< 长帧头(32B)
    SHORT_HEAD = 0x1,  ///< 短帧头(12B)
};

/// @brief 南网 MSDU 解析器(纯静态,无状态)
class NW_2026_MsduParser {
public:
    /// @brief 解析完整 MAC 帧(MAC 帧头起,含尾 CRC32)
    /// @param body  重组后的完整 MAC 帧(MSDU_BASE 起)
    /// 一参数重载保留原有函数指针/API 类型,标准版本未知时沿用兼容布局。
    static MsduInfo parse(const QByteArray& body);
    /// @param std_version 帧控制(FCH byte12 bit4-7)标准版本号:2=SPLC / 1=BPLC / -1=未知;
    ///        决定应用层控制域 D11~D8 按 SPLC 表3 任务优先级还是 BPLC 表274 保留解(见 nw_app_sdu.h)
    static MsduInfo parse(const QByteArray& body, int std_version);

    /// @brief MMe 类型是否「BPLC 保留、SPLC 定义」(0x0080-0x0085;BPLC-2 表158 vs SPLC-4 表77)
    ///        用于 BPLC 版本帧的本地分派(SPLC 向下兼容,按 SPLC 解析,不标警告)
    static bool is_splc_only_mme(quint16 mm_type);
};

#endif  // BPLC_NW_2026_MSDU_PARSER_H
