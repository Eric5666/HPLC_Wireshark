/// @file msduparser.h
/// @brief MSDU/MAC 层完整字段解析器(移植自 BPLCMonitor/MSDU_Class.py)
/// @details 输入 SOF 重组出的完整 MSDU 载荷(含 MSDU_BASE 头 + 体 + CRC32),
///          输出结构化的 MsduInfo 字段树(节点定义在 bplcframe.h)。
///          覆盖回放数据实际出现的类型:
///            MSDUType 0(网管):AssocReq/AssocCnf/ChangeProxyReq/
///                              ChangeProxyBitMapCnf/HeartBeatCheck/
///                              DiscoverNodeList/SuccessRateReport
///            MSDUType 48(应用):APP_BASE + PacketID 0x0008 EventPacket
#ifndef BPLC_GW_2026_MSDU_PARSER_H
#define BPLC_GW_2026_MSDU_PARSER_H

#include "bplcframe.h"

/// @brief 网络管理消息类型(MMe_BASE.MMType,HDC 2.0 表40,16bit)
/// @note HDC 2.0 变更:0x0008 发现列表改保留(发现列表改经信标条目 0xC2/单跳帧
///       无线发现列表承载);0x0050-0x007F 整段保留(旧路由修复族 0x50-0x55 废弃);
///       新增 0x0011/0x0012 信道评估请求/拒绝、0x0013/0x0014 分组请求/确认、
///       0x0015 信道评估参数更新。高字节非 0 即未定义(不深解析)。
enum class GW_2026_MMeType : quint16 {
    MME_ASSOC_REQ                   = 0x00,
    MME_ASSOC_CNF                   = 0x01,
    MME_ASSOC_GATHER_IND            = 0x02,
    MME_CHANGE_PROXY_REQ            = 0x03,
    MME_CHANGE_PROXY_CNF            = 0x04,
    MME_CHANGE_PROXY_BITMAP_CNF     = 0x05,
    MME_LEAVE_IND                   = 0x06,
    MME_HEARTBEAT_CHECK             = 0x07,
    MME_RESERVED_08                 = 0x08,  ///< 保留(表40)
    MME_SUCCESS_RATE_REPORT         = 0x09,
    MME_NETWORK_CONFLICT_REPORT     = 0x0A,
    MME_ZERO_CROSS_NTB_COLLECT_IND  = 0x0B,
    MME_ZERO_CROSS_NTB_REPORT       = 0x0C,
    MME_CHANNEL_ASSESS_REQ          = 0x11,  ///< 信道评估请求(表98)
    MME_CHANNEL_ASSESS_REJECT       = 0x12,  ///< 信道评估拒绝(表99)
    MME_GROUP_REQ                   = 0x13,  ///< 分组请求报文(表103/104)
    MME_GROUP_CNF                   = 0x14,  ///< 分组确认报文(表105/106)
    MME_CHANNEL_ASSESS_PARAM_UPDATE = 0x15,  ///< 信道评估参数更新(表100)
    MME_DIAGNOSE                    = 0x4F,
    MME_RF_CHANNEL_CONFLICT_REPORT  = 0x80,
};

/// @brief 应用层业务标识(APP_BASE.PacketID,表2 报文ID,16bit)
enum class GW_2026_AppBid : quint16 {
    TERMINAL_METER_READING               = 0x0001,  // 终端主动抄表
    ROUTER_METER_READING                 = 0x0002,  // 路由主动抄表
    TERMINAL_CONCURRENT_METER_READING    = 0x0003,  // 终端主动并发抄表
    TIME_SYNC                            = 0x0004,  // 校时
    UNIDIRECTIONAL_SERVICE               = 0x0005,  // 单向业务报文(HDC2.0-4.3 表57)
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
    MINUTE_COLLECT_TASK_CONFIG           = 0x00E2,  // 分钟采集任务配置(HDC2.0-4.3 表41-43)
    MINUTE_COLLECT_TASK_READ             = 0x00E3,  // 分钟采集任务数据读取(HDC2.0-4.3 表44/45)
    MULTI_USER_AGGREGATE_FRAME           = 0x00E5,  // 多用户应用聚合帧(HDC2.0-4.3 表58/59)
    TEMP_ALARM_THRESHOLD_CONFIG          = 0x00E6,  // 告警温度门限配置(HDC2.0-4.3 表60)
    COLLECT_TASK_AGGREGATE_RW            = 0x00E7,  // 采集任务数据汇聚读取/设置(HDC2.0-4.3 表46-52)
    DATA_ITEM_AGGREGATE_READ             = 0x00E8,  // 数据项抄读汇聚(HDC2.0-4.3 表53-56)
};

/// @brief 应用层报文端口号(APP_BASE.PortNum,表2 报文端口号,8bit)
enum class GW_2026_PortNum : quint8 {
    MANAGEMENT_METER_READING = 0x11,  // 管理/抄表端口
    UPGRADE                   = 0x12,  // 升级端口
    SECURITY                  = 0x1A,  // 安全端口
};

/// @brief 标准头 MSDUType 取值(MSDU_BASE.MSDUType,8bit)
enum class GW_2026_MsduType : quint8 {
    NET_MANAGEMENT = 0x00,  // 网络管理消息
    APPLICATION    = 0x30,  // 应用层消息 (48)
    IP             = 0x31,  // IP 消息 (49)
};

/// @brief 简头消息类型取值(MSDU_BASE_S.消息类型,8bit,表2/5.1.3)
enum class GW_2026_MsduSType : quint8 {
    DISCOVERY_LIST    = 0x00,  // 无线发现列表消息(表2;载荷=表85)
    CARRIER_DISCOVERY = 0x01,  // 载波发现列表消息(表2;载荷=表57,组合表63/71)
    APPLICATION       = 0x80,  // 应用层消息 (128)
    IPV4              = 0x81,  // IPv4 消息 (129)
};

/// @brief 安全机制(APP_BASE.PacketID 高 4bit,HDC2.0-4.3 表2)
enum class GW_2026_SecurityMode : quint8 {
    Plain           = 0,  ///< 明文传输
    Confidentiality = 1,  ///< 数据机密性保护
    Integrity       = 2,  ///< 数据完整性保护
    FullProtection  = 3,  ///< 数据全面保护
};

/// @brief MSDU 头版本(MSDU 字节0 低 4bit,HDC2.0 4-2 表2)
enum class GW_2026_MsduHeadVersion : quint8 {
    Standard  = 0,  ///< 标准帧协议
    SingleHop = 1,  ///< 单跳帧协议
};

/// @brief 应用层协议版本号(应用层报文头 byte0 bit0-5,HDC2.0-4.3 应用层报文头;应为 1)
enum class GW_2026_AppProtocolVersion : quint8 {
    Current = 1,  ///< 当前协议版本号
};

/// @brief 应用层报文头解析状态(本机内部状态,非协议取值)
enum class GW_2026_AppHeadState : int {
    Fallback        = -1,  ///< 实际长度不足报文头,整体回退
    HeadLenMismatch = 0,   ///< 报文头长度与表不符
    Ok              = 1,   ///< 正常
};

/// @brief 应用层传输方向(方向位,HDC2.0-4.3 各报文表方向位定义)
enum class GW_2026_AppDirection : quint8 {
    Downlink = 0,  ///< 下行
    Uplink   = 1,  ///< 上行
};

/// @brief 转发数据规约类型(HDC2.0-4.3 规约类型字段;1 为保留)
enum class GW_2026_AppMeterProtocol : quint8 {
    Transparent = 0,  ///< 透明传输
    Dlt645_2007 = 2,  ///< DL/T 645-2007
    Dlt698_45   = 3,  ///< DL/T 698.45
};

/// @brief 事件功能码-下行(HDC2.0-4.3 事件报文功能码字段)
enum class GW_2026_EventFuncDownlink : quint8 {
    AckConfirm        = 1,  ///< CCO 应答确认给 STA
    AllowReport       = 2,  ///< CCO 下发允许事件主动上报给 STA
    ForbidReport      = 3,  ///< CCO 下发禁止事件主动上报给 STA
    CacheFullAck      = 4,  ///< CCO 应答事件缓存区满给 STA
};

/// @brief 事件功能码-上行(HDC2.0-4.3 事件报文功能码字段)
enum class GW_2026_EventFuncUplink : quint8 {
    MeterTriggered     = 1,  ///< STA 主动上报事件给 CCO(电表触发)
    ModuleTriggered    = 2,  ///< STA 主动上报事件给 CCO(模块触发)
    CollectorTriggered = 3,  ///< STA 主动上报事件给 CCO(采集器触发)
};

/// @brief STA 上报事件类型(HDC2.0-4.3 表12/表13;5 仅 HDC2.0-4.3 表14 有)
enum class GW_2026_StaEventType : quint8 {
    PowerOffBitmap  = 1,  ///< 停电事件(位图)
    PowerOnBitmap   = 2,  ///< 上电事件(位图)
    PowerOffAddress = 3,  ///< 停电事件(地址)
    PowerOnAddress  = 4,  ///< 上电事件(地址)
    TempOverLimit   = 5,  ///< 温度越限事件
};

/// @brief 升级开始处理结果码(HDC2.0-4.3 开始升级应答结果字段)
enum class GW_2026_UpgradeStartResult : quint8 {
    Success = 0,  ///< 处理成功
};

/// @brief 连续查询块数特殊值(HDC2.0-4.3 查询站点升级状态报文)
enum class GW_2026_QueryBlockCount : quint16 {
    AllBlocks = 0xFFFF,  ///< 查询所有块状态
};

/// @brief 站点信息元素 ID(HDC2.0-4.3 查询站点信息报文信息元素标识)
enum class GW_2026_NodeInfoElementId : quint8 {
    VendorId    = 0x00,  ///< 厂商编号
    VersionInfo = 0x01,  ///< 版本信息
    Bootloader  = 0x02,  ///< Bootloader
    Crc32       = 0x03,  ///< CRC-32
    FileLength  = 0x04,  ///< 文件长度
    ProductType = 0x05,  ///< 产品类型
};

/// @brief 台区特征类型(HDC2.0-4.3 台区户变关系识别报文特征类型字段)
enum class GW_2026_AreaFeatureType : quint8 {
    Voltage   = 1,  ///< 工频电压
    Frequency = 2,  ///< 工频频率
    Period    = 3,  ///< 工频周期
};

/// @brief 台区采集类型(HDC2.0-4.3 台区户变关系识别报文采集类型字段)
enum class GW_2026_AreaCollectType : quint8 {
    Start           = 1,  ///< 启动
    InfoCollect     = 2,  ///< 信息收集
    InfoNotify      = 3,  ///< 信息告知
    ResultQuery     = 4,  ///< 判别结果查询
    ResultInfo      = 5,  ///< 判别结果信息
};

/// @brief 台区采集方式(HDC2.0-4.3 台区户变关系识别报文采集方式字段)
enum class GW_2026_AreaCollectMode : quint8 {
    FallingEdge = 1,  ///< 下降沿
    RisingEdge  = 2,  ///< 上升沿
    BothEdges   = 3,  ///< 双沿
};

/// @brief 台区采集相位(HDC2.0-4.3 台区户变关系识别报文采集相位字段)
enum class GW_2026_AreaCollectPhase : quint8 {
    Default = 0,  ///< 默认(三出线有效)
};

/// @brief 查询 ID 类型(HDC2.0-4.3 表65)
enum class GW_2026_QueryIdType : quint8 {
    ModuleIdCompat = 0,  ///< 模块 ID(兼容)
    ChipId         = 1,  ///< 芯片 ID
    ModuleId       = 2,  ///< 模块 ID
};

/// @brief 分钟采集协议类型(HDC2.0-4.3 表41-45 协议类型字段)
enum class GW_2026_MinuteProtocol : quint8 {
    Dlt645_2007 = 2,  ///< DL/T 645-2007
    Dlt698_45   = 3,  ///< DL/T 698.45
};

/// @brief 聚合类协议类型(HDC2.0-4.3 表46-56 协议类型字段)
enum class GW_2026_AggregateProtocol : quint8 {
    Dlt645_2007 = 0,  ///< DL/T 645-2007
    Dlt698_45   = 1,  ///< DL/T 698.45
};

/// @brief 分钟采集表类型(HDC2.0-4.3 表41-45 表类型字段)
enum class GW_2026_MeterType : quint8 {
    SinglePhase = 0,  ///< 单相表
    ThreePhase  = 1,  ///< 三相表
    Other       = 2,  ///< 其他表计
};

/// @brief 聚合设备类型(HDC2.0-4.3 表46-56 设备类型字段)
enum class GW_2026_DeviceType : quint8 {
    Meter  = 0,  ///< 电表
    Module = 1,  ///< 模块
};

/// @brief 采集任务号(HDC2.0-4.3 表41-56 任务号字段)
enum class GW_2026_TaskId : quint8 {
    MaxValid = 15,    ///< 最大有效任务号
    All      = 0xFF,  ///< 全部任务
};

/// @brief 采集响应结果(HDC2.0-4.3 表44/45 及表51/52 响应结果字段)
enum class GW_2026_CollectResult : quint8 {
    Success       = 0,  ///< 响应成功
    TaskNotFound  = 1,  ///< 任务不存在
    NoFrozenData  = 2,  ///< 无冻结数据
    OtherReason   = 3,  ///< 其他原因
};

/// @brief 数据压缩模式(HDC2.0-4.3 表51/52 数据压缩标志字段)
enum class GW_2026_CompressMode : quint8 {
    Disabled = 0,  ///< 不启用
    Lz4      = 1,  ///< LZ4 算法
    Lzma     = 2,  ///< LZMA
};

/// @brief 无线发现列表信息单元类型(HDC2.0 4-2 表85/表57)
enum class GW_2026_RfdlIeType : quint8 {
    StationAttribute       = 0,  ///< 站点属性信息
    StationRoute           = 1,  ///< 站点路由信息
    NeighborChannel        = 2,  ///< 邻居信道信息(非位图)
    NeighborChannelBitmap  = 3,  ///< 邻居信道信息(位图)
};

/// @brief 路由类型(HDC2.0 4-2 无线发现列表站点路由信息路由类型字段)
enum class GW_2026_RouteType : quint8 {
    Error          = 0,  ///< 错误路由类型
    Peer           = 1,  ///< 同级路由类型
    Parent         = 2,  ///< 上级路由类型
    ProxyMainPath  = 3,  ///< 代理主路径路由类型
    Grandparent    = 4,  ///< 上上级路由类型
};

/// @brief 系统启动原因(站点版本信息字 byte0;HDC2.0 4-2 表42)
enum class GW_2026_BootReason : quint8 {
    Normal        = 0,  ///< 正常启动
    PowerLoss     = 1,  ///< 断电重启
    Watchdog      = 2,  ///< 看门狗复位
    ProgramFault  = 3,  ///< 程序指针异常
};

/// @brief 关联确认结果(HDC2.0 4-2 关联确认报文结果字段)
enum class GW_2026_AssocResult : quint8 {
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

/// @brief 代理类型(HDC2.0 4-2 关联/代理变更报文代理类型字段;0 以外保留)
enum class GW_2026_ProxyType : quint8 {
    StaDynamic = 0,  ///< 站点动态选择的代理
};

/// @brief 关联汇总结果(HDC2.0 4-2 关联汇总指示报文结果字段)
enum class GW_2026_AssocGatherResult : quint8 {
    Allowed = 0,  ///< 允许加入网络
};

/// @brief 代理变更结果(HDC2.0 4-2 代理变更确认报文结果字段)
enum class GW_2026_ChangeProxyResult : quint8 {
    Success = 0,  ///< 变更成功
};

/// @brief 芯片厂商 ID(HDC2.0 4-2 表82,0x00-0x14)
enum class GW_2026_ChipVendorId : quint16 {
    MaxDefined = 0x14,  ///< 最大已定义厂商 ID
};

/// @brief 过零 NTB 采集模式(HDC2.0 4-2 表77)
enum class GW_2026_ZeroCrossCollectMode : quint8 {
    SingleSta = 0,  ///< 指定单站点
    AllSta    = 1,  ///< 指定全网站点
};

/// @brief 过零 NTB 采集周期(HDC2.0 4-2 表78)
enum class GW_2026_ZeroCrossCollectPeriod : quint8 {
    HalfCycle = 0,  ///< 二分之一电力线周期
    OneCycle  = 1,  ///< 一个电力线周期
};

/// @brief 字段节点严重度(本机内部等级,非协议取值;与 MsduFieldNode::severity 同语义)
enum class GW_2026_FieldSeverity : quint8 {
    Warning = 2,  ///< 告警(橙色)
    Error   = 3,  ///< 错误(标红)
};

/// @brief 离线原因(HDC2.0 4-2 表54 离线指示报文原因字段)
enum class GW_2026_LeaveReason : quint8 {
    CcoDecision    = 0,  ///< CCO 决定站点离线
    LayersExceeded = 1,  ///< 网络层级超上限
    NotInWhitelist = 2,  ///< 站点不在白名单
};

/// @brief SAT 模式(HDC2.0 4-2 表100 SAT 配置模式字段)
enum class GW_2026_SatMode : quint8 {
    SubcarrierSelect = 0,  ///< 子载波选择表(表101)
    BitLoading       = 1,  ///< 比特加载表(表102)
};

/// @brief 单子载波组大小代码(HDC2.0 4-2 表98/表100:0-3 = 4/6/8/12 个子载波一组)
enum class GW_2026_SubcarrierGroupSize : quint8 {
    Group4  = 0,  ///< 4 个子载波一组
    Group6  = 1,  ///< 6 个子载波一组
    Group8  = 2,  ///< 8 个子载波一组
    Group12 = 3,  ///< 12 个子载波一组
};

/// @brief 信道评估拒绝原因(HDC2.0 4-2 表99)
enum class GW_2026_ChannelAssessRejectReason : quint8 {
    Undefined       = 0,  ///< 未定义
    NodeAssessing   = 1,  ///< 节点正在评估
    AssessNodesFull = 2,  ///< 评估节点已满
};

/// @brief 分组邻居类型(HDC2.0 4-2 表104)
enum class GW_2026_GroupNeighbourType : quint8 {
    GroupMember          = 0,  ///< 组成员
    CandidateGroupProxy  = 1,  ///< 候选组代理
};

/// @brief BRU SNR 档位代码(HDC2.0 4-2 表59;0 为无效值,其余为 SNR 区间档位)
enum class GW_2026_BruSnrCode : quint8 {
    Invalid = 0,  ///< 无效值
};

/// @brief MSDU 解析器(纯静态,无状态)
class GW_2026_MsduParser {
public:
    /// @brief 解析完整 MSDU
    /// @param body  重组后的完整 MSDU(MSDU_BASE 起,含尾 CRC32)
    static MsduInfo parse(const QByteArray& body);

    /// @brief MMe 类型是否「HDC 1.0 保留、HDC 2.0 定义」(0x0011-0x0015;HDC1.0-4.2 表59 vs HDC2.0-4.2 表40)
    static bool is_hdc2_only_mme(quint16 mm_type);

    /// @brief 版本回退:GW_2022 解析器产出的 HDC 1.0 MSDU 若为 1.0 保留、2.0 定义的 MMe,
    ///        按 HDC 2.0 重新解析 MMe 子树替换并标警告色(severity 2)与说明;MSDU 头保持 1.0 口径。
    ///        仅 GW_2026 会话的版本=0 委托帧调用。
    /// @param legacy GW_2022_MsduParser::parse 的结果(原地修改)
    /// @param body   同一份 MSDU 体流(r.msdu_body)
    static void apply_hdc1_fallback(MsduInfo& legacy, const QByteArray& body);
};

#endif  // BPLC_GW_2026_MSDU_PARSER_H
