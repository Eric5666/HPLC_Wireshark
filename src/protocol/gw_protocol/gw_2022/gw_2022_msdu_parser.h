/// @file msduparser.h
/// @brief MSDU/MAC 层完整字段解析器(移植自 BPLCMonitor/MSDU_Class.py)
/// @details 输入 SOF 重组出的完整 MSDU 载荷(含 MSDU_BASE 头 + 体 + CRC32),
///          输出结构化的 MsduInfo 字段树(节点定义在 bplcframe.h)。
///          覆盖回放数据实际出现的类型:
///            MSDUType 0(网管):AssocReq/AssocCnf/ChangeProxyReq/
///                              ChangeProxyBitMapCnf/HeartBeatCheck/
///                              DiscoverNodeList/SuccessRateReport
///            MSDUType 48(应用):APP_BASE + PacketID 0x0008 EventPacket
#ifndef BPLC_GW_2022_MSDU_PARSER_H
#define BPLC_GW_2022_MSDU_PARSER_H

#include "bplcframe.h"

/// @brief 网络管理消息类型(MMe_BASE.MMType,表59,8bit)
enum class GW_2022_MMeType : quint8 {
    MME_ASSOC_REQ                   = 0x00,
    MME_ASSOC_CNF                   = 0x01,
    MME_ASSOC_GATHER_IND            = 0x02,
    MME_CHANGE_PROXY_REQ            = 0x03,
    MME_CHANGE_PROXY_CNF            = 0x04,
    MME_CHANGE_PROXY_BITMAP_CNF     = 0x05,
    MME_LEAVE_IND                   = 0x06,
    MME_HEARTBEAT_CHECK             = 0x07,
    MME_DISCOVER_NODE_LIST          = 0x08,
    MME_SUCCESS_RATE_REPORT         = 0x09,
    MME_NETWORK_CONFLICT_REPORT     = 0x0A,
    MME_ZERO_CROSS_NTB_COLLECT_IND  = 0x0B,
    MME_ZERO_CROSS_NTB_REPORT       = 0x0C,
    MME_DIAGNOSE                    = 0x4F,
    MME_ROUTE_REQUEST               = 0x50,
    MME_ROUTE_REPLY                 = 0x51,
    MME_ROUTE_ERROR                 = 0x52,
    MME_ROUTE_ACK                   = 0x53,
    MME_LINK_CONFIRM_REQUEST        = 0x54,
    MME_LINK_CONFIRM_RESPONSE       = 0x55,
    MME_RF_CHANNEL_CONFLICT_REPORT  = 0x80,
};

/// @brief 应用层业务标识(APP_BASE.PacketID,表2 报文ID,16bit)
enum class GW_2022_AppBid : quint16 {
    TERMINAL_METER_READING               = 0x0001,  // 终端主动抄表
    ROUTER_METER_READING                 = 0x0002,  // 路由主动抄表
    TERMINAL_CONCURRENT_METER_READING    = 0x0003,  // 终端主动并发抄表
    TIME_SYNC                            = 0x0004,  // 校时
    COMM_TEST                            = 0x0006,  // 通信测试
    EVENT_REPORT                         = 0x0008,  // 事件上报
    QUERY_SLAVE_REGISTRATION             = 0x0011,  // 查询从节点主动注册
    START_SLAVE_REGISTRATION             = 0x0012,  // 启动从节点主动注册
    STOP_SLAVE_REGISTRATION              = 0x0013,  // 停止从节点主动注册
    CONFIRM_DENY                         = 0x0020,  // 确认/否认
    START_UPGRADE                        = 0x0030,  // 开始升级
    STOP_UPGRADE                         = 0x0031,  // 停止升级
    TRANSFER_FILE_DATA                   = 0x0032,  // 传输文件数据
    TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST = 0x0033,  // 传输文件数据(单播转本地广播)
    QUERY_NODE_UPGRADE_STATUS            = 0x0034,  // 查询站点升级状态
    EXECUTE_UPGRADE                      = 0x0035,  // 执行升级
    QUERY_NODE_INFO                      = 0x0036,  // 查询站点信息
    METER_CONTROLLER_CCO                 = 0x0040,  // 抄控器 CCO
    METER_CONTROLLER_SERIAL_FORWARDING   = 0x0041,  // 抄控器数据透传串口转发
    AUTH_SECURITY                        = 0x00A0,  // 鉴权安全
    TRANSFORMER_AREA_RELATION            = 0x00A1,  // 台区户变关系识别
    QUERY_ID_INFO                        = 0x00A2,  // 查询ID信息
    PRECISE_TIME_SYNC                    = 0x00A3,  // 精准校时
    DISTRIBUTION_INFO_REPORT             = 0x00A4,  // 配电信息上报(HDC1.0-4.3 表2；HDC2.0-4.3 表2无此 ID)
    STORAGE_COLLECT_EXT_CONFIG           = 0x00B0,  // 存储采集扩展配置（非标）
    STORAGE_DATA_BROADCAST_SCHEDULE      = 0x00B1,  // 存储数据广播时规（非标）
    STORAGE_DATA_SYNC_CONFIG             = 0x00B2,  // 存储数据同步配置（非标）
    TERMINAL_CONCURRENT_METER_READING_EXT = 0x00B3,  // 终端主动并发抄表(扩展)（非标）
    AUTHENTICATION                       = 0x00C1,  // 认证（非标）
    STORE_HRF_RELAY_HEARTBEAT            = 0x00CC,  // 存储 HRF 中继心跳（非标）
    // 以下 ID 不在 HDC1.0-4.3 表2,仅 HDC2.0-4.3 表2 有:按 HDC2.0 解析并在报文 ID 字段标记 2.0
    UNIDIRECTIONAL_SERVICE               = 0x0005,  // 单向业务报文(HDC2.0-4.3 表57,上行表16)
    MINUTE_COLLECT_TASK_CONFIG           = 0x00E2,  // 分钟采集任务配置(HDC2.0-4.3 表41-43)
    MINUTE_COLLECT_TASK_READ             = 0x00E3,  // 分钟采集任务数据读取(HDC2.0-4.3 表44/45)
    MULTI_USER_AGGREGATE_FRAME           = 0x00E5,  // 多用户应用聚合帧(HDC2.0-4.3 表58/59)
    TEMP_ALARM_THRESHOLD_CONFIG          = 0x00E6,  // 告警温度门限配置(HDC2.0-4.3 表60,上行表16)
    COLLECT_TASK_AGGREGATE_RW            = 0x00E7,  // 采集任务数据汇聚读取/设置(HDC2.0-4.3 表46-52)
    DATA_ITEM_AGGREGATE_READ             = 0x00E8,  // 数据项抄读汇聚(HDC2.0-4.3 表53-56)
};

/// @brief 应用层报文端口号(APP_BASE.PortNum,表2 报文端口号,8bit)
enum class GW_2022_PortNum : quint8 {
    MANAGEMENT_METER_READING = 0x11,  // 管理/抄表端口
    UPGRADE                   = 0x12,  // 升级端口
    SECURITY                  = 0x1A,  // 安全端口
};

/// @brief 标准头 MSDUType 取值(MSDU_BASE.MSDUType,8bit)
enum class GW_2022_MsduType : quint8 {
    NET_MANAGEMENT = 0x00,  // 网络管理消息
    APPLICATION    = 0x30,  // 应用层消息 (48)
    IP             = 0x31,  // IP 消息 (49)
};

/// @brief 简头 MSDUType 取值(MSDU_BASE_S.MSDUType,8bit)
enum class GW_2022_MsduSType : quint8 {
    DISCOVERY_LIST = 0x00,  // 发现列表消息(表12)
    APPLICATION = 0x80,  // 应用层消息 (128)
    IPV4        = 0x81,  // IPv4 消息 (129)
};

/// @brief 安全机制(APP_BASE.PacketID 高 4bit,HDC1.0-4.3 表2;HDC2.0-4.3 表2 同义)
enum class GW_2022_SecurityMode : quint8 {
    Plain           = 0,  ///< 明文传输
    Confidentiality = 1,  ///< 数据机密性保护
    Integrity       = 2,  ///< 数据完整性保护
    FullProtection  = 3,  ///< 数据全面保护
};

/// @brief MSDU 头版本(MSDU 字节0 低 4bit,HDC1.0 4-2 表2)
enum class GW_2022_MsduHeadVersion : quint8 {
    Standard  = 0,  ///< 标准帧协议
    SingleHop = 1,  ///< 单跳帧协议
};

/// @brief 应用层协议版本号(应用层报文头 byte0 bit0-5,HDC1.0-4.3 应用层报文头;应为 1)
enum class GW_2022_AppProtocolVersion : quint8 {
    Current = 1,  ///< 当前协议版本号
};

/// @brief 应用层报文头解析状态(本机内部状态,非协议取值)
enum class GW_2022_AppHeadState : int {
    Fallback        = -1,  ///< 实际长度不足报文头,整体回退
    HeadLenMismatch = 0,   ///< 报文头长度与表不符
    Ok              = 1,   ///< 正常
};

/// @brief 应用层传输方向(方向位,HDC1.0-4.3 各报文表方向位定义)
enum class GW_2022_AppDirection : quint8 {
    Downlink = 0,  ///< 下行
    Uplink   = 1,  ///< 上行
};

/// @brief 转发数据规约类型(HDC1.0-4.3 规约类型字段)
enum class GW_2022_AppMeterProtocol : quint8 {
    Transparent  = 0,  ///< 透明传输
    Dlt645_1997  = 1,  ///< DL/T 645-1997
    Dlt645_2007  = 2,  ///< DL/T 645-2007
    Dlt698_45    = 3,  ///< DL/T 698.45
};

/// @brief 按 HDC2.0 解析报文的转发数据规约类型(HDC2.0-4.3 表57;1 为保留)
enum class GW_2022_Hdc20MeterProtocol : quint8 {
    Transparent = 0,  ///< 透明传输
    Dlt645_2007 = 2,  ///< DL/T 645-2007
    Dlt698_45   = 3,  ///< DL/T 698.45
};

/// @brief 事件功能码-下行(HDC1.0-4.3 表29)
enum class GW_2022_EventFuncDownlink : quint8 {
    AckConfirm        = 1,  ///< CCO 应答确认给 STA
    AllowReport       = 2,  ///< CCO 下发允许事件主动上报给 STA
    ForbidReport      = 3,  ///< CCO 下发禁止事件主动上报给 STA
    CacheFullAck      = 4,  ///< CCO 应答事件缓存区满给 STA
};

/// @brief 事件功能码-上行(HDC1.0-4.3 表29)
enum class GW_2022_EventFuncUplink : quint8 {
    MeterTriggered     = 1,  ///< STA 主动上报事件给 CCO(电表触发)
    ModuleTriggered    = 2,  ///< STA 主动上报事件给 CCO(模块触发)
    CollectorTriggered = 3,  ///< STA 主动上报事件给 CCO(采集器触发)
};

/// @brief STA 上报事件类型(HDC1.0-4.3 表30/表31;5 仅 HDC2.0-4.3 表14 有)
enum class GW_2022_StaEventType : quint8 {
    PowerOffBitmap  = 1,  ///< 停电事件(位图)
    PowerOnBitmap   = 2,  ///< 上电事件(位图)
    PowerOffAddress = 3,  ///< 停电事件(地址)
    PowerOnAddress  = 4,  ///< 上电事件(地址)
    TempOverLimit   = 5,  ///< 温度越限事件
};

/// @brief 升级开始处理结果码(HDC1.0-4.3 开始升级应答结果字段)
enum class GW_2022_UpgradeStartResult : quint8 {
    Success = 0,  ///< 处理成功
};

/// @brief 连续查询块数特殊值(HDC1.0-4.3 查询站点升级状态报文)
enum class GW_2022_QueryBlockCount : quint16 {
    AllBlocks = 0xFFFF,  ///< 查询所有块状态
};

/// @brief 站点信息元素 ID(HDC1.0-4.3 查询站点信息报文信息元素标识)
enum class GW_2022_NodeInfoElementId : quint8 {
    VendorId    = 0x00,  ///< 厂商编号
    VersionInfo = 0x01,  ///< 版本信息
    Bootloader  = 0x02,  ///< Bootloader
    Crc32       = 0x03,  ///< CRC-32
    FileLength  = 0x04,  ///< 文件长度
    ProductType = 0x05,  ///< 产品类型
};

/// @brief 台区特征类型(HDC1.0-4.3 台区户变关系识别报文特征类型字段)
enum class GW_2022_AreaFeatureType : quint8 {
    Voltage   = 1,  ///< 工频电压
    Frequency = 2,  ///< 工频频率
    Period    = 3,  ///< 工频周期
};

/// @brief 台区采集类型(HDC1.0-4.3 台区户变关系识别报文采集类型字段)
enum class GW_2022_AreaCollectType : quint8 {
    Start           = 1,  ///< 启动
    InfoCollect     = 2,  ///< 信息收集
    InfoNotify      = 3,  ///< 信息告知
    ResultQuery     = 4,  ///< 判别结果查询
    ResultInfo      = 5,  ///< 判别结果信息
};

/// @brief 台区采集方式(HDC1.0-4.3 台区户变关系识别报文采集方式字段)
enum class GW_2022_AreaCollectMode : quint8 {
    FallingEdge = 1,  ///< 下降沿
    RisingEdge  = 2,  ///< 上升沿
    BothEdges   = 3,  ///< 双沿
};

/// @brief 台区采集相位(HDC1.0-4.3 台区户变关系识别报文采集相位字段)
enum class GW_2022_AreaCollectPhase : quint8 {
    Default = 0,  ///< 默认(三出线有效)
};

/// @brief 查询 ID 类型(HDC1.0-4.3 表65)
enum class GW_2022_QueryIdType : quint8 {
    ModuleIdCompat = 0,  ///< 模块 ID(兼容)
    ChipId         = 1,  ///< 芯片 ID
    ModuleId       = 2,  ///< 模块 ID
};

/// @brief 分钟采集协议类型(HDC2.0-4.3 表41-45 协议类型字段)
enum class GW_2022_Hdc20MinuteProtocol : quint8 {
    Dlt645_2007 = 2,  ///< DL/T 645-2007
    Dlt698_45   = 3,  ///< DL/T 698.45
};

/// @brief 聚合类协议类型(HDC2.0-4.3 表46-56 协议类型字段)
enum class GW_2022_Hdc20AggregateProtocol : quint8 {
    Dlt645_2007 = 0,  ///< DL/T 645-2007
    Dlt698_45   = 1,  ///< DL/T 698.45
};

/// @brief 分钟采集表类型(HDC2.0-4.3 表41-45 表类型字段)
enum class GW_2022_Hdc20MeterType : quint8 {
    SinglePhase = 0,  ///< 单相表
    ThreePhase  = 1,  ///< 三相表
    Other       = 2,  ///< 其他表计
};

/// @brief 聚合设备类型(HDC2.0-4.3 表46-56 设备类型字段)
enum class GW_2022_Hdc20DeviceType : quint8 {
    Meter  = 0,  ///< 电表
    Module = 1,  ///< 模块
};

/// @brief 采集任务号(HDC2.0-4.3 表41-56 任务号字段)
enum class GW_2022_Hdc20TaskId : quint8 {
    MaxValid = 15,    ///< 最大有效任务号
    All      = 0xFF,  ///< 全部任务
};

/// @brief 采集响应结果(HDC2.0-4.3 表44/45 及表51/52 响应结果字段)
enum class GW_2022_Hdc20CollectResult : quint8 {
    Success       = 0,  ///< 响应成功
    TaskNotFound  = 1,  ///< 任务不存在
    NoFrozenData  = 2,  ///< 无冻结数据
    OtherReason   = 3,  ///< 其他原因
};

/// @brief 数据压缩模式(HDC2.0-4.3 表51/52 数据压缩标志字段)
enum class GW_2022_Hdc20CompressMode : quint8 {
    Disabled = 0,  ///< 不启用
    Lz4      = 1,  ///< LZ4 算法
    Lzma     = 2,  ///< LZMA
};

/// @brief 无线发现列表信息单元类型(HDC1.0 4-2 表124)
enum class GW_2022_RfdlIeType : quint8 {
    StationAttribute       = 0,  ///< 站点属性信息
    StationRoute           = 1,  ///< 站点路由信息
    NeighborChannel        = 2,  ///< 邻居信道信息(非位图)
    NeighborChannelBitmap  = 3,  ///< 邻居信道信息(位图)
};

/// @brief 路由类型(HDC1.0 4-2 表98;无线发现列表站点路由信息同义)
enum class GW_2022_RouteType : quint8 {
    Error          = 0,  ///< 错误路由类型
    Peer           = 1,  ///< 同级路由类型
    Parent         = 2,  ///< 上级路由类型
    ProxyMainPath  = 3,  ///< 代理主路径路由类型
    Grandparent    = 4,  ///< 上上级路由类型
};

/// @brief 邻居信道组合类型上限(HDC1.0 4-2 表129 非位图 / 表137 位图)
enum class GW_2022_RfdlComboType : quint8 {
    MaxNonBitmap = 9,   ///< 非位图组合类型最大值(表129)
    MaxBitmap    = 10,  ///< 位图组合类型最大值(表137)
};

/// @brief 系统启动原因(站点版本信息字 byte0;HDC2.0 4-2 表45/表66)
enum class GW_2022_BootReason : quint8 {
    Normal        = 0,  ///< 正常启动
    PowerLoss     = 1,  ///< 断电重启
    Watchdog      = 2,  ///< 看门狗复位
    ProgramFault  = 3,  ///< 程序指针异常
};

/// @brief 路由负载数据类型(HDC1.0 4-2 表112)
enum class GW_2022_RouteLoadDataType : quint8 {
    None                = 0,  ///< 未携带负载数据
    PropagationPathList = 1,  ///< 传播路径列表
};

/// @brief 关联确认结果(HDC1.0 4-2 关联确认报文结果字段)
enum class GW_2022_AssocResult : quint8 {
    Success             = 0x00,  ///< 请求成功
    NotInWhitelist      = 0x01,  ///< 站点不在白名单
    InBlacklist         = 0x02,  ///< 站点在黑名单
    StaLimitExceeded    = 0x03,  ///< 站点数超限
    WhitelistNotSet     = 0x04,  ///< 白名单未配置
    PcoLimitExceeded    = 0x05,  ///< PCO 数超限
    ChildLimitExceeded  = 0x06,  ///< 子站点数超限
    DuplicateMac        = 0x08,  ///< MAC 重复
    TopologyExceeded    = 0x09,  ///< 拓扑层级超限
    ReAssocSuccess      = 0x0A,  ///< 再次关联成功
    UseSubordinateProxy = 0x0B,  ///< 使用下级站点作代理
    TopologyLoop        = 0x0C,  ///< 拓扑成环
    UnknownCcoError     = 0x0D,  ///< 未知 CCO 错误
    RfPcoLimitExceeded  = 0x0E,  ///< 无线 PCO 数超限
};

/// @brief 代理类型(HDC1.0 4-2 关联/代理变更报文代理类型字段;0 以外保留)
enum class GW_2022_ProxyType : quint8 {
    StaDynamic = 0,  ///< 站点动态选择的代理
};

/// @brief 关联汇总结果(HDC1.0 4-2 关联汇总指示报文结果字段)
enum class GW_2022_AssocGatherResult : quint8 {
    Allowed = 0,  ///< 允许加入网络
};

/// @brief 代理变更结果(HDC1.0 4-2 代理变更确认报文结果字段)
enum class GW_2022_ChangeProxyResult : quint8 {
    Success = 0,  ///< 变更成功
};

/// @brief 路由优先级标志(HDC1.0 4-2 链路确认回应报文路由优先级标志字段)
enum class GW_2022_RoutePriorityFlag : quint8 {
    Normal = 0,  ///< 普通优先级
    High   = 1,  ///< 高优先级
};

/// @brief 芯片厂商 ID(HDC1.0 4-2 表110,0x00-0x14)
enum class GW_2022_ChipVendorId : quint16 {
    MaxDefined = 0x14,  ///< 最大已定义厂商 ID
};

/// @brief 过零 NTB 采集模式(HDC1.0 4-2 表77)
enum class GW_2022_ZeroCrossCollectMode : quint8 {
    SingleSta = 0,  ///< 指定单站点
    AllSta    = 1,  ///< 指定全网站点
};

/// @brief 过零 NTB 采集周期(HDC1.0 4-2 表78)
enum class GW_2022_ZeroCrossCollectPeriod : quint8 {
    HalfCycle = 0,  ///< 二分之一电力线周期
    OneCycle  = 1,  ///< 一个电力线周期
};

/// @brief 字段节点严重度(本机内部等级,非协议取值;与 MsduFieldNode::severity 同语义)
enum class GW_2022_FieldSeverity : quint8 {
    Warning = 2,  ///< 告警(橙色)
    Error   = 3,  ///< 错误(标红)
};

/// @brief MSDU 解析器(纯静态,无状态)
class GW_2022_MsduParser {
public:
    /// @brief 解析完整 MSDU
    /// @param body  重组后的完整 MSDU(MSDU_BASE 起,含尾 CRC32)
    static MsduInfo parse(const QByteArray& body);
};

#endif  // BPLC_GW_2022_MSDU_PARSER_H
