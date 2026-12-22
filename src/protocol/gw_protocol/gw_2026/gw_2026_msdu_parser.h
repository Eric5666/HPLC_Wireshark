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
