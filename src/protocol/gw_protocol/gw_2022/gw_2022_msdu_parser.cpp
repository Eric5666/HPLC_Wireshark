/// @file msduparser.cpp
/// @brief MSDU 解析器实现
/// @details 字段位域坐标与 Python MSDU_Class.py 的 BitDefine 定义一一对应。
///          解析 = 公共头(MSDU_BASE/MSDU_BASE_S) + 类型分支(MMe / APP)。
#include "gw_2022_msdu_parser.h"
#include "common/fieldspec.h"
#include "common/app_field_size.h"
#include "crc.h"
#include "bcd.h"
#include "i18n.h"
#include "parse_anomaly.h"
#include "common/msdu_crc_state.h"
#include "common/meter_frame_tree.h"
#include <QtEndian>
#include <cstdint>
#include <initializer_list>
#include <utility>

// ---------- 工具:取位域(与 bplcparser 同算法,本地独立实现) ----------
// ================= 公共头字段表(Python MSDU_BASE) =================
static const FieldSpec kMsduBaseSpec[] = {
    {"Version",             0, 0, 4,  Fmt::DEC},
    {"SourceTEI",           0, 4, 12, Fmt::DEC},
    {"DestinationTEI",      2, 0, 12, Fmt::DEC},
    {"SendType",            3, 4, 4,  Fmt::DEC},
    {"MaxSendCountLimit",   4, 0, 5,  Fmt::DEC},
    {"RSV0",                4, 5, 3,  Fmt::DEC},
    {"MSDU Seq",            5, 0, 16, Fmt::DEC},
    {"MSDUType",            7, 0, 8,  Fmt::DEC},
    {"MSDULen",             8, 0, 11, Fmt::DEC},
    {"RestartCount",        9, 3, 4,  Fmt::DEC},
    {"MainProxyFlag",       9, 7, 1,  Fmt::DEC},
    {"RouteHopsTotalNum",  10, 0, 4,  Fmt::DEC},
    {"RouteHopsLeftNum",   10, 4, 4,  Fmt::DEC},
    {"BroadcastDirection", 11, 0, 2,  Fmt::DEC},
    {"PathRepairFlag",     11, 2, 1,  Fmt::DEC},
    {"MACAddrFlag",        11, 3, 1,  Fmt::DEC},
    {"RSV1",               11, 4, 12, Fmt::DEC},
    {"NetSN",              13, 0, 8,  Fmt::DEC},
    {"RSV2",               14, 0, 8,  Fmt::DEC},
    {"RSV3",               15, 0, 8,  Fmt::DEC},
};
static const int kMsduBaseSpecN = int(sizeof(kMsduBaseSpec) / sizeof(kMsduBaseSpec[0]));

// 扩展 MAC 地址字段(仅在 MACAddrFlag=1 时追加)
static const FieldSpec kMsduMacSpec[] = {
    {"SourceMACAddr",      16, 0, 48, Fmt::MAC},
    {"DestinationMACAddr", 22, 0, 48, Fmt::MAC},
};

// ================= MMe 公共头(MMe_BASE):MMType(0,0,8) RSV(2,0,8) =================
static QString mme_type_name(quint8 t, bool en = false) {  // en:字段树分组名恒英文;缺省摘要/值双语
    const auto pick = [en](const char* zh) { return en ? trl::L_en(zh) : trl::L(zh); };
    switch (static_cast<GW_2022_MMeType>(t)) {
        case GW_2022_MMeType::MME_ASSOC_REQ: return pick("关联请求");
        case GW_2022_MMeType::MME_ASSOC_CNF: return pick("关联确认");
        case GW_2022_MMeType::MME_ASSOC_GATHER_IND: return pick("关联汇总指示");
        case GW_2022_MMeType::MME_CHANGE_PROXY_REQ: return pick("代理变更请求");
        case GW_2022_MMeType::MME_CHANGE_PROXY_CNF: return pick("代理变更确认");
        case GW_2022_MMeType::MME_CHANGE_PROXY_BITMAP_CNF: return pick("代理变更确认位图版");
        case GW_2022_MMeType::MME_LEAVE_IND: return pick("离线指示");
        case GW_2022_MMeType::MME_HEARTBEAT_CHECK: return pick("心跳检测");
        case GW_2022_MMeType::MME_DISCOVER_NODE_LIST: return pick("发现列表");
        case GW_2022_MMeType::MME_SUCCESS_RATE_REPORT: return pick("通信成功率上报");
        case GW_2022_MMeType::MME_NETWORK_CONFLICT_REPORT: return pick("网络冲突上报");
        case GW_2022_MMeType::MME_ZERO_CROSS_NTB_COLLECT_IND: return pick("过零NTB采集指示");
        case GW_2022_MMeType::MME_ZERO_CROSS_NTB_REPORT: return pick("过零NTB上报");
        case GW_2022_MMeType::MME_DIAGNOSE: return pick("网络诊断");
        case GW_2022_MMeType::MME_ROUTE_REQUEST: return pick("路由请求");
        case GW_2022_MMeType::MME_ROUTE_REPLY: return pick("路由应答");
        case GW_2022_MMeType::MME_ROUTE_ERROR: return pick("路由错误");
        case GW_2022_MMeType::MME_ROUTE_ACK: return pick("路由确认");
        case GW_2022_MMeType::MME_LINK_CONFIRM_REQUEST: return pick("链路确认请求");
        case GW_2022_MMeType::MME_LINK_CONFIRM_RESPONSE: return pick("链路确认响应");
        case GW_2022_MMeType::MME_RF_CHANNEL_CONFLICT_REPORT: return pick("无线信道冲突上报");
        default:   return QStringLiteral("Unknown(0x%1)").arg(t, 2, 16, QChar('0'));
    }
}

static QString assoc_result_str(quint8 v) {
    static const char* names[] = {
        "Request Succeeded", "STA not in Whitelist", "STA in blacklist",
        "STA number exceeded limit", "Whitelist not configured",
        "PCO number exceeded limit", "Child STA number exceeded limit",
        "Reserved", "Duplicate MAC", "Topology levels exceeded",
        "Re-Association Succeeded", "Use subordinate as proxy",
        "Loops in topology", "Unknown CCO error", "RF PCO exceeded limit"};
    if (v <= static_cast<int>(GW_2022_AssocResult::RfPcoLimitExceeded)) return QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(names[v]));
    return QString::number(v);
}

/// 枚举字典翻译:name 命中则替换 value 为 "值 - 含义"
static void translate_enum(QVector<MsduFieldNode>& nodes, const char* field,
                           const char* const* dict, int dict_size) {
    for (auto& n : nodes) {
        if (n.name.startsWith(QLatin1String(field))) {
            bool ok = false;
            int v = n.value.toInt(&ok);
            if (ok && v >= 0 && v < dict_size && dict[v])
                n.value = QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(dict[v]));
        }
    }
}

/// 稀疏数值字典翻译(值→含义):value 改为 "值 - 含义"
static void translate_enum_sparse(QVector<MsduFieldNode>& nodes, const char* field,
                                  const QVector<QPair<int, QString>>& dict) {
    for (auto& n : nodes) {
        if (!n.name.startsWith(QLatin1String(field))) continue;
        bool ok = false;
        int v = n.value.toInt(&ok);
        if (!ok) continue;
        for (const auto& kv : dict) {
            if (kv.first == v) {
                n.value = QStringLiteral("%1 - %2").arg(v).arg(kv.second);
                break;
            }
        }
    }
}

/// APP PacketID → 报文类型注释
/// 依据协议"表 2 报文 ID"(含义/报文端口号),与 Python MPDU_Process 分发补充。
static QString packet_id_name(quint16 id) {
    switch (static_cast<GW_2022_AppBid>(id)) {
        case GW_2022_AppBid::TERMINAL_METER_READING: return trl::L("终端主动抄表");
        case GW_2022_AppBid::ROUTER_METER_READING: return trl::L("路由主动抄表");
        case GW_2022_AppBid::TERMINAL_CONCURRENT_METER_READING: return trl::L("终端主动并发抄表");
        case GW_2022_AppBid::TERMINAL_CONCURRENT_METER_READING_EXT: return trl::L("终端主动并发抄表（非标）");
        case GW_2022_AppBid::TIME_SYNC: return trl::L("校时");
        case GW_2022_AppBid::COMM_TEST: return trl::L("通信测试");
        case GW_2022_AppBid::EVENT_REPORT: return trl::L("事件上报");
        case GW_2022_AppBid::QUERY_SLAVE_REGISTRATION: return trl::L("查询从节点主动注册");
        case GW_2022_AppBid::START_SLAVE_REGISTRATION: return trl::L("启动从节点主动注册");
        case GW_2022_AppBid::STOP_SLAVE_REGISTRATION: return trl::L("停止从节点主动注册");
        case GW_2022_AppBid::CONFIRM_DENY: return trl::L("确认/否认");
        case GW_2022_AppBid::START_UPGRADE: return trl::L("开始升级");
        case GW_2022_AppBid::STOP_UPGRADE: return trl::L("停止升级");
        case GW_2022_AppBid::TRANSFER_FILE_DATA: return trl::L("传输文件数据");
        case GW_2022_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: return trl::L("传输文件数据(单播转本地广播)");
        case GW_2022_AppBid::QUERY_NODE_UPGRADE_STATUS: return trl::L("查询站点升级状态");
        case GW_2022_AppBid::EXECUTE_UPGRADE: return trl::L("执行升级");
        case GW_2022_AppBid::QUERY_NODE_INFO: return trl::L("查询站点信息");
        case GW_2022_AppBid::METER_CONTROLLER_CCO: return trl::L("抄控器 CCO");
        case GW_2022_AppBid::METER_CONTROLLER_SERIAL_FORWARDING: return trl::L("抄控器数据透传串口转发");
        case GW_2022_AppBid::AUTH_SECURITY: return trl::L("鉴权安全");
        case GW_2022_AppBid::TRANSFORMER_AREA_RELATION: return trl::L("台区户变关系识别");
        case GW_2022_AppBid::QUERY_ID_INFO: return trl::L("查询ID信息");
        case GW_2022_AppBid::PRECISE_TIME_SYNC: return trl::L("精准校时");
        case GW_2022_AppBid::DISTRIBUTION_INFO_REPORT: return trl::L("配电信息上报");
        // 以下为 Python 已实现但"表 2"未单列的应用报文(扩展补充)，其中六个 ID 为非标 ID
        // （不在 HDC2.0 与 HDC1.0 中，用户 2026-12-05 06:57 确认），显示名加注"（非标）"
        case GW_2022_AppBid::STORAGE_COLLECT_EXT_CONFIG: return trl::L("存储采集扩展配置（非标）");
        case GW_2022_AppBid::STORAGE_DATA_BROADCAST_SCHEDULE: return trl::L("存储数据广播时规（非标）");
        case GW_2022_AppBid::STORAGE_DATA_SYNC_CONFIG: return trl::L("存储数据同步配置（非标）");
        case GW_2022_AppBid::AUTHENTICATION: return trl::L("认证（非标）");
        case GW_2022_AppBid::STORE_HRF_RELAY_HEARTBEAT: return trl::L("存储 HRF 中继心跳（非标）");
        // 以下为 HDC1.0-4.3 表2 无、仅 HDC2.0-4.3 表2 有的 ID,名称按 HDC2.0-4.3 表2
        // (报文 ID 字段另加「(HDC2.0 定义)」标记,见 gw2022_app_hdc20_only)
        case GW_2022_AppBid::UNIDIRECTIONAL_SERVICE: return trl::L("单向业务报文");
        case GW_2022_AppBid::MINUTE_COLLECT_TASK_CONFIG: return trl::L("分钟采集任务配置");
        case GW_2022_AppBid::MINUTE_COLLECT_TASK_READ: return trl::L("分钟采集任务数据读取");
        case GW_2022_AppBid::MULTI_USER_AGGREGATE_FRAME: return trl::L("多用户应用聚合帧");
        case GW_2022_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: return trl::L("告警温度门限配置");
        case GW_2022_AppBid::COLLECT_TASK_AGGREGATE_RW: return trl::L("采集任务数据汇聚读取/设置");
        case GW_2022_AppBid::DATA_ITEM_AGGREGATE_READ: return trl::L("数据项抄读汇聚");
        default:     return trl::L("(未实现)");
    }
}

/// APP PortNum → 端口注释(表 2 报文端口号列)
static QString app_port_name(quint8 port) {
    switch (static_cast<GW_2022_PortNum>(port)) {
        case GW_2022_PortNum::MANAGEMENT_METER_READING: return trl::L("管理/抄表端口");
        case GW_2022_PortNum::UPGRADE: return trl::L("升级端口");
        case GW_2022_PortNum::SECURITY: return trl::L("安全端口");
        default:   return QString();
    }
}

/// 2 值标志字段:value 改为 "0 (0: 含义A, 1: 含义B)"
static void annotate_flag(QVector<MsduFieldNode>& nodes, const char* field,
                          const char* desc0, const char* desc1) {
    for (auto& n : nodes) {
        if (n.name.startsWith(QLatin1String(field))) {
            bool ok = false;
            int v = n.value.toInt(&ok);
            if (ok)
                n.value = QStringLiteral("%1 (0: %2, 1: %3)")
                              .arg(v).arg(QLatin1String(desc0))
                                     .arg(QLatin1String(desc1));
        }
    }
}

/// MSDU_BASE 顶层字段解释(与 Python MSDU_BASE display 一致)
static void annotate_msdu_base(QVector<MsduFieldNode>& nodes) {
    // 稀疏字典避免大数组错位:0=网管 48=应用 49=IP
    translate_enum_sparse(nodes, "SendType", {
        {0, QStringLiteral("Unicast")},
        {1, QStringLiteral("Global Broadcast")},
        {2, QStringLiteral("Local Broadcast")},
        {3, QStringLiteral("Proxy Broadcast")},
    });
    translate_enum_sparse(nodes, "MSDUType", {
        {0, QStringLiteral("Net Management Message")},
        {48, QStringLiteral("Application Level Message")},
        {49, QStringLiteral("IP Message")},
    });
    translate_enum_sparse(nodes, "BroadcastDirection", {
        {0, QStringLiteral("Bi-direction Broadcast")},
        {1, QStringLiteral("Downstream Broadcast")},
        {2, QStringLiteral("Upstream Broadcast")},
        {3, QStringLiteral("UNKNOWN")},
    });
    annotate_flag(nodes, "MainProxyFlag",
                  "Disable Main Proxy Path Mode", "Enable Proxy Main Path Mode");
    annotate_flag(nodes, "PathRepairFlag",
                  "Not Repaired Path", "Repaired Path");
    annotate_flag(nodes, "MACAddrFlag", "No MAC Addr", "Have MAC Addr");
}

static const char* kDeviceType[] = {
    nullptr, "Central Controller", "Concentrator Comm Module",
    "Meter Comm Module", "Repeater", "TypeII Data Collector",
    "TypeI Data Collector", "3 Phase Meter Comm Module"};
static const char* kMacAddrType[] = {
    "Use Meter MAC Address", "Use Comm Module MAC Address"};
static const char* kModuleType[] = {
    "HPLC Module", "HPLC+HRF Module", "HRF Module"};
static const char* kLinePhase[] = {
    "Unknown", "LineA", "LineB", "LineC"};
static const char* kLinkType[] = {
    "HPLC Link", "HRF Link"};
static const char* kBootReason[] = {
    "Normal Boot", "PowerOff Boot", "WatchDog Boot", "PC exception Boot"};
static const char* kReason[] = {
    "Unknown", "Periodically Proxy Change"};
static const char* kRole[] = {
    nullptr, "STA", "PCO", nullptr, "CCO"};
static const char* kCarrierFreq[] = {
    "1.953-11.96MHz", "2.441-5.615MHz", "0.781-2.930MHz", "1.758-2.930MHz"};

/// 把组内翻译应用到一组已 add_fields 的兄弟字段
static void apply_dicts(QVector<MsduFieldNode>& nodes) {
    translate_enum(nodes, "DeviceType", kDeviceType, 8);
    translate_enum(nodes, "MACAddrType", kMacAddrType, 2);
    translate_enum(nodes, "ModuleType", kModuleType, 3);
    translate_enum(nodes, "CandidateLinePhase0", kLinePhase, 4);
    translate_enum(nodes, "CandidateLinePhase1", kLinePhase, 4);
    translate_enum(nodes, "CandidateLinePhase2", kLinePhase, 4);
    translate_enum(nodes, "LinkType", kLinkType, 2);
    translate_enum(nodes, "BootReason", kBootReason, 4);
    translate_enum(nodes, "Reason", kReason, 2);
    translate_enum(nodes, "Role", kRole, 5);
    translate_enum(nodes, "CarrierFreq", kCarrierFreq, 4);
    // LinkType0..4(AssocReq/ChangeProxyReq)
    for (int i = 0; i <= 4; ++i) {
        QString fn = QStringLiteral("LinkType%1").arg(i);
        translate_enum(nodes, qPrintable(fn), kLinkType, 2);
    }
}

// ================= MMe 子类型字段表(偏移均为 MMeHeadSize=4 + 相对偏移) =================
// ---- MMeAssocReq (0x00) ----
// 固定头 b[0..24):STAMACAddr(0,0,48) 5×(TEI(2B)+LinkType(1b)+RSV(3b)) LinePhase
static const FieldSpec kAssocReqSpec[] = {
    {"STAMACAddr",       0, 0, 48, Fmt::MAC},
    {"CandidateTEI0",    6, 0, 12, Fmt::DEC},
    {"LinkType0",        7, 4, 1,  Fmt::DEC},
    {"RSV0",             7, 5, 3,  Fmt::DEC},
    {"CandidateTEI1",    8, 0, 12, Fmt::DEC},
    {"LinkType1",        9, 4, 1,  Fmt::DEC},
    {"RSV1",             9, 5, 3,  Fmt::DEC},
    {"CandidateTEI2",   10, 0, 12, Fmt::DEC},
    {"LinkType2",       11, 4, 1,  Fmt::DEC},
    {"RSV2",            11, 5, 3,  Fmt::DEC},
    {"CandidateTEI3",   12, 0, 12, Fmt::DEC},
    {"LinkType3",       13, 4, 1,  Fmt::DEC},
    {"RSV3",            13, 5, 3,  Fmt::DEC},
    {"CandidateTEI4",   14, 0, 12, Fmt::DEC},
    {"LinkType4",       15, 4, 1,  Fmt::DEC},
    {"RSV4",            15, 5, 3,  Fmt::DEC},
    {"CandidateLinePhase0",      16, 0, 2,  Fmt::DEC},
    {"CandidateLinePhase1", 16, 2, 2, Fmt::DEC},
    {"CandidateLinePhase2", 16, 4, 2,  Fmt::DEC},
    {"RSV5",            16, 6, 2,  Fmt::DEC},
    {"DeviceType",      17, 0, 8,  Fmt::DEC},
    {"MACAddrType",     18, 0, 8,  Fmt::DEC},
    {"ModuleType",      19, 0, 2,  Fmt::DEC},
    {"RSV6",            19, 2, 6,  Fmt::DEC},
    {"STAAssocRandomData", 20, 0, 32, Fmt::HEX8},
};
static const int kAssocReqSpecN = int(sizeof(kAssocReqSpec) / sizeof(kAssocReqSpec[0]));

// 站点版本信息(513211 表66,相对 42:10B):
// 系统启动原因/BOOT版本号/软件版本号(BCD)/版本时间(年7+月4+日5)/
// 厂商代码(ASCII)/芯片代码
static const FieldSpec kStaVerSpec[] = {
    {"BootReason",        0, 0, 8,  Fmt::DEC},
    {"BootVersion",       1, 0, 8,  Fmt::DEC},
    {"SoftwareVersion",   2, 0, 16, Fmt::HEX4},
    {"VersionDataYear",   4, 0, 7,  Fmt::DEC},
    {"VersionDataMonth",  4, 7, 4,  Fmt::DEC},
    {"VersionDataDay",    5, 3, 5,  Fmt::DEC},
    {"ManufacturerID",    6, 0, 16, Fmt::HEX4},
    {"ChipID",            8, 0, 16, Fmt::HEX4},
};
static const int kStaVerSpecN = int(sizeof(kStaVerSpec) / sizeof(kStaVerSpec[0]));

// AssocReq 版本信息之后(52..60):硬/软复位累积次数、代理类型、保留、端到端序号
static const FieldSpec kAssocReqTailSpec[] = {
    {"HardRstCount",      52, 0, 16, Fmt::DEC},
    {"SoftRstCount",      54, 0, 16, Fmt::DEC},
    {"ProxyType",         56, 0, 8,  Fmt::DEC},
    {"RSV7",              57, 0, 24, Fmt::DEC},
    {"EndSequence",       60, 0, 32, Fmt::HEX8},
};
static const int kAssocReqTailSpecN =
    int(sizeof(kAssocReqTailSpec) / sizeof(kAssocReqTailSpec[0]));

// 变长尾随字节区(AssocReq 24..42 ManufacturerInfo 18B;64..88 ManagementID 24B)
static QString bytes_hex(const QByteArray& d, int from, int len) {
    // 越界保护:数据不足时返回空,避免 mid 越界断言
    if (from < 0) { len += from; from = 0; }
    if (from >= d.size() || len <= 0) return QString();
    if (from + len > d.size()) len = d.size() - from;
    QByteArray s = d.mid(from, len).toHex(' ');
    return QString::fromLatin1(s).toUpper();
}

// ---- MMeAssocCnf (0x01) ----
static const FieldSpec kAssocCnfSpec[] = {
    {"STAMACAddr",       0, 0, 48, Fmt::MAC},
    {"CCOMACAddr",       6, 0, 48, Fmt::MAC},
    {"AssocResult",     12, 0, 8,  Fmt::DEC},
    {"STALevel",        13, 0, 8,  Fmt::DEC},
    {"STATEI",          14, 0, 12, Fmt::DEC},
    {"LinkType",        15, 4, 1,  Fmt::DEC},
    {"CarrierFreq",     15, 5, 2,  Fmt::DEC},
    {"RSV0",            15, 7, 1,  Fmt::DEC},
    {"ProxyTEI",        16, 0, 12, Fmt::DEC},
    {"RSV1",            17, 4, 4,  Fmt::DEC},
    {"TotalPacketNum",  18, 0, 8,  Fmt::DEC},
    {"PacketIndex",     19, 0, 8,  Fmt::DEC},
    {"STAAssocRandomData", 20, 0, 32, Fmt::HEX8},
    {"STAReAssocTime",  24, 0, 32, Fmt::DEC},
    {"EndSequence",     28, 0, 32, Fmt::HEX8},
    {"PathSequence",    32, 0, 32, Fmt::HEX8},
    {"RSV2",            36, 0, 32, Fmt::DEC},
};
static const int kAssocCnfSpecN = int(sizeof(kAssocCnfSpec) / sizeof(kAssocCnfSpec[0]));
static const FieldSpec kAssocGatherIndSpec[] = {
    // 关联汇总指示(5134 表76,相对 b=MMeHeadSize 起)
    {"AssocResult",      0, 0, 8,  Fmt::DEC},
    {"STALevel",         1, 0, 8,  Fmt::DEC},
    {"CCOMACAddr",       2, 0, 48, Fmt::MAC},
    {"ProxyTEI",         8, 0, 12, Fmt::DEC},
    {"CarrierFreq",      9, 4, 2,  Fmt::DEC},
    {"RSV0",             9, 6, 2,  Fmt::DEC},
    {"RSV1",            10, 0, 8,  Fmt::DEC},
    {"NewSTANumber",    11, 0, 8,  Fmt::DEC},
    {"RSV2",            12, 0, 32, Fmt::DEC},
};
static const int kAssocGatherIndSpecN = int(sizeof(kAssocGatherIndSpec) / sizeof(kAssocGatherIndSpec[0]));

// ---- MMeChangeProxyReq (0x03) ----
static const FieldSpec kChangeProxyReqSpec[] = {
    {"STATEI",         0, 0, 12, Fmt::DEC},
    {"RSV0",           1, 4, 4,  Fmt::DEC},
    {"NewProxyTEI0",   2, 0, 12, Fmt::DEC},
    {"LinkType0",      3, 4, 1,  Fmt::DEC},
    {"RSV1",           3, 5, 3,  Fmt::DEC},
    {"NewProxyTEI1",   4, 0, 12, Fmt::DEC},
    {"LinkType1",      5, 4, 1,  Fmt::DEC},
    {"RSV2",           5, 5, 3,  Fmt::DEC},
    {"NewProxyTEI2",   6, 0, 12, Fmt::DEC},
    {"LinkType2",      7, 4, 1,  Fmt::DEC},
    {"RSV3",           7, 5, 3,  Fmt::DEC},
    {"NewProxyTEI3",   8, 0, 12, Fmt::DEC},
    {"LinkType3",      9, 4, 1,  Fmt::DEC},
    {"RSV4",           9, 5, 3,  Fmt::DEC},
    {"NewProxyTEI4",  10, 0, 12, Fmt::DEC},
    {"LinkType4",     11, 4, 1,  Fmt::DEC},
    {"RSV5",          11, 5, 3,  Fmt::DEC},
    {"OldProxyTEI",   12, 0, 12, Fmt::DEC},
    {"RSV6",          13, 4, 4,  Fmt::DEC},
    {"ProxyType",     14, 0, 8,  Fmt::DEC},
    {"Reason",        15, 0, 8,  Fmt::DEC},
    {"EndSequence",   16, 0, 32, Fmt::HEX8},
    {"CandidateLinePhase0",    20, 0, 2,  Fmt::DEC},
    {"CandidateLinePhase1", 20, 2, 2, Fmt::DEC},
    {"CandidateLinePhase2", 20, 4, 2, Fmt::DEC},
    {"RSV7",          20, 6, 2,  Fmt::DEC},
    {"Reserved",      21, 0, 24, Fmt::DEC},
};
static const int kChangeProxyReqSpecN = int(sizeof(kChangeProxyReqSpec) / sizeof(kChangeProxyReqSpec[0]));

// ---- MMeChangeProxyBitMapCnf (0x05) ----
static const FieldSpec kChangeProxyBitMapCnfSpec[] = {
    {"Result",        0, 0, 8,  Fmt::DEC},
    {"RSV0",          1, 0, 8,  Fmt::DEC},
    {"BitMapSize",    2, 0, 16, Fmt::DEC},
    {"STATEI",        4, 0, 12, Fmt::DEC},
    {"LinkType",      5, 4, 1,  Fmt::DEC},
    {"RSV1",          5, 5, 3,  Fmt::DEC},
    {"ProxyTEI",      6, 0, 12, Fmt::DEC},
    {"RSV2",          7, 4, 4,  Fmt::DEC},
    {"EndSequence",   8, 0, 32, Fmt::HEX8},
    {"PathSequence", 12, 0, 32, Fmt::HEX8},
    {"RSV3",         16, 0, 32, Fmt::DEC},
};
static const int kChangeProxyBitMapCnfSpecN = int(sizeof(kChangeProxyBitMapCnfSpec) / sizeof(kChangeProxyBitMapCnfSpec[0]));

// ---- MMeHeartBeatCheck (0x07) ----
static const FieldSpec kHeartBeatSpec[] = {
    {"OriginalSourceTEI", 0, 0, 12, Fmt::DEC},
    {"RSV0",              1, 4, 4,  Fmt::DEC},
    {"DiscoverCountTEI",  2, 0, 12, Fmt::DEC},
    {"RSV1",              3, 4, 4,  Fmt::DEC},
    {"DiscoverCount",     4, 0, 16, Fmt::DEC},
    {"BitMapSize",        6, 0, 16, Fmt::DEC},
};
static const int kHeartBeatSpecN = int(sizeof(kHeartBeatSpec) / sizeof(kHeartBeatSpec[0]));

// ---- MMeDiscoverNodeList (0x08) ----
static const FieldSpec kDiscoverNodeListSpec[] = {
    {"STATEI",             0, 0, 12, Fmt::DEC},
    {"ProxyTEI",           1, 4, 12, Fmt::DEC},
    {"Role",               3, 0, 4,  Fmt::DEC},
    {"Level",              3, 4, 4,  Fmt::DEC},
    {"MACAddr",            4, 0, 48, Fmt::MAC},
    {"CCOMACAddr",        10, 0, 48, Fmt::MAC},
    {"CandidateLinePhase0",        16, 0, 2,  Fmt::DEC},
    {"CandidateLinePhase1", 16, 2, 2, Fmt::DEC},
    {"CandidateLinePhase2", 16, 4, 2, Fmt::DEC},
    {"RSV0",              16, 6, 2,  Fmt::DEC},
    {"ProxyChannelQuality", 17, 0, 8, Fmt::DEC},
    {"ProxyCommRate",     18, 0, 8,  Fmt::DEC},
    {"ProxyDownCommRate", 19, 0, 8,  Fmt::DEC},
    {"DiscoverNodeNum",   20, 0, 16, Fmt::DEC},
    {"SendDiscoveryPacketCount", 22, 0, 8, Fmt::DEC},
    {"UpRouteEntryNum",   23, 0, 8,  Fmt::DEC},
    {"EvaluateBeginTimeout", 24, 0, 16, Fmt::DEC},
    {"DiscoverySTABitMapSize", 26, 0, 16, Fmt::DEC},
    {"MinCommRate",       28, 0, 8,  Fmt::DEC},
    {"RSV1",              29, 0, 24, Fmt::DEC},
};
static const int kDiscoverNodeListSpecN = int(sizeof(kDiscoverNodeListSpec) / sizeof(kDiscoverNodeListSpec[0]));

// ---- MMeChangeProxyCnf (0x04):固定 20B + 子站点 2B×N ----
static const FieldSpec kChangeProxyCnfSpec[] = {
    {"Result",            0, 0, 8,  Fmt::DEC},
    {"TotalPacketNum",    1, 0, 8,  Fmt::DEC},
    {"PacketIndex",       2, 0, 8,  Fmt::DEC},
    {"RSV0",              3, 0, 8,  Fmt::DEC},
    {"STATEI",            4, 0, 12, Fmt::DEC},
    {"LinkType",          5, 4, 1,  Fmt::DEC},
    {"RSV1",              5, 5, 3,  Fmt::DEC},
    {"ProxyTEI",          6, 0, 12, Fmt::DEC},
    {"RSV2",              7, 4, 4,  Fmt::DEC},
    {"EndSequence",       8, 0, 32, Fmt::HEX8},
    {"PathSequence",     12, 0, 32, Fmt::HEX8},
    {"ChildSum",         16, 0, 16, Fmt::DEC},
    {"RSV3",             18, 0, 16, Fmt::DEC},
};
static const int kChangeProxyCnfSpecN = int(sizeof(kChangeProxyCnfSpec) / sizeof(kChangeProxyCnfSpec[0]));

// ---- MMeLeaveInd (0x06):固定 16B + 离线站点 MAC 6B×N ----
static const FieldSpec kLeaveIndSpec[] = {
    {"Reason",            0, 0, 16, Fmt::DEC},
    {"LeaveSTANum",       2, 0, 16, Fmt::DEC},
    {"LeaveDelayTime",    4, 0, 16, Fmt::DEC},
    {"RSV0",              6, 0, 80, Fmt::DEC},
};
static const int kLeaveIndSpecN = int(sizeof(kLeaveIndSpec) / sizeof(kLeaveIndSpec[0]));

// ---- MMeNetworkConflictReport (0x0A):固定 8B + NIDSize×N 邻居网络号 ----
static const FieldSpec kNetworkConflictSpec[] = {
    {"CCOMACAddr",        0, 0, 48, Fmt::MAC},
    {"NeighbourNetWorkCount", 6, 0, 8, Fmt::DEC},
    {"NIDSize",           7, 0, 8,  Fmt::DEC},
};
static const int kNetworkConflictSpecN = int(sizeof(kNetworkConflictSpec) / sizeof(kNetworkConflictSpec[0]));

// ---- MMeRFChannelConflictReport (0x80):固定 7B + channel/option 各 Count 字节 ----
static const FieldSpec kRFChannelConflictSpec[] = {
    {"CCOMACAddr",        0, 0, 48, Fmt::MAC},
    {"NeighbourNetWorkCount", 6, 0, 8, Fmt::DEC},
};
static const int kRFChannelConflictSpecN = int(sizeof(kRFChannelConflictSpec) / sizeof(kRFChannelConflictSpec[0]));

// ---- 路由/链路类(0x50-0x55,公共头版本 0x00) ----
static const FieldSpec kRouteReqReplyHeadSpec[] = {   // RouteRequest/RouteReply 前 7B
    {"RouteVersion",      0, 0, 8,  Fmt::DEC},
    {"RouterReqSN",       1, 0, 32, Fmt::HEX8},
};
static const int kRouteReqReplyHeadSpecN = int(sizeof(kRouteReqReplyHeadSpec) / sizeof(kRouteReqReplyHeadSpec[0]));
static const FieldSpec kRouteRequestTailSpec[] = {    // 字节5-6(RouteRequest)
    {"RSV0",              5, 0, 3,  Fmt::DEC},
    {"RoutePriorFlag",    5, 3, 1,  Fmt::DEC},
    {"LoadDataType",      5, 4, 4,  Fmt::DEC},
    {"LoadDataLength",    6, 0, 8,  Fmt::DEC},
};
static const int kRouteRequestTailSpecN = int(sizeof(kRouteRequestTailSpec) / sizeof(kRouteRequestTailSpec[0]));
static const FieldSpec kRouteReplyTailSpec[] = {       // 字节5-6(RouteReply)
    {"RSV0",              5, 0, 4,  Fmt::DEC},
    {"LoadDataType",      5, 4, 4,  Fmt::DEC},
    {"LoadDataLength",    6, 0, 8,  Fmt::DEC},
};
static const int kRouteReplyTailSpecN = int(sizeof(kRouteReplyTailSpec) / sizeof(kRouteReplyTailSpec[0]));
static const FieldSpec kRouteAckSpec[] = {            // RouteAck 8B
    {"RouteVersion",      0, 0, 8,  Fmt::DEC},
    {"RSV0",              1, 0, 24, Fmt::DEC},
    {"RouterReqSN",       4, 0, 32, Fmt::HEX8},
};
static const int kRouteAckSpecN = int(sizeof(kRouteAckSpec) / sizeof(kRouteAckSpec[0]));
static const FieldSpec kRouteErrorSpec[] = {          // RouteError 前 7B
    {"Version",           0, 0, 8,  Fmt::DEC},
    {"RouterReqSN",       1, 0, 32, Fmt::HEX8},
    {"RSV0",              5, 0, 8,  Fmt::DEC},
    {"UnReachableSTANum", 6, 0, 8,  Fmt::DEC},
};
static const int kRouteErrorSpecN = int(sizeof(kRouteErrorSpec) / sizeof(kRouteErrorSpec[0]));
static const FieldSpec kLinkConfirmRequestSpec[] = {  // 链路确认请求前 7B
    {"Version",           0, 0, 8,  Fmt::DEC},
    {"RouterReqSN",       1, 0, 32, Fmt::HEX8},
    {"RSV0",              5, 0, 8,  Fmt::DEC},
    {"AckStaNum",         6, 0, 8,  Fmt::DEC},
};
static const int kLinkConfirmRequestSpecN = int(sizeof(kLinkConfirmRequestSpec) / sizeof(kLinkConfirmRequestSpec[0]));
static const FieldSpec kLinkConfirmResponseSpec[] = { // 链路确认回应 8B
    {"Version",           0, 0, 8,  Fmt::DEC},
    {"Level",             1, 0, 8,  Fmt::DEC},
    {"ChannelQuality",    2, 0, 8,  Fmt::DEC},
    {"RoutePriorityFlag", 3, 0, 1,  Fmt::DEC},
    {"RSV0",              3, 1, 7,  Fmt::DEC},
    {"RouterReqSN",       4, 0, 32, Fmt::HEX8},
};
static const int kLinkConfirmResponseSpecN = int(sizeof(kLinkConfirmResponseSpec) / sizeof(kLinkConfirmResponseSpec[0]));

// ---- MMeDiagnose (0x4F):芯片厂商 ID ----
static const FieldSpec kDiagnoseSpec[] = {
    {"ChipManufacID",     0, 0, 16, Fmt::DEC},
};
static const int kDiagnoseSpecN = int(sizeof(kDiagnoseSpec) / sizeof(kDiagnoseSpec[0]));

// ---- MMeZeroCrossNTBCollectInd (0x0B):固定 8B ----
// 协议 L1533 表104: TEI=12bit(字节0 bit0-7 + 字节1 bit0-3), RSV=4bit(字节1 bit4-7)
static const FieldSpec kZeroCrossCollectSpec[] = {
    {"STATEI",            0, 0, 12, Fmt::DEC},
    {"RSV0",              1, 4, 4,  Fmt::DEC},
    {"NTBCollectionMode", 2, 0, 8,  Fmt::DEC},
    {"NTBCollectionPeriod", 3, 0, 8, Fmt::DEC},
    {"NTBCollectionQuantity", 4, 0, 8, Fmt::DEC},
    {"RSV1",              5, 0, 24, Fmt::DEC},
};
static const int kZeroCrossCollectSpecN = int(sizeof(kZeroCrossCollectSpec) / sizeof(kZeroCrossCollectSpec[0]));

// ---- MMeZeroCrossNTBReport (0x0C):固定 10B + 12bit 差分 NTB 打包流 ----
static const FieldSpec kZeroCrossReportSpec[] = {
    {"STATEI",            0, 0, 12, Fmt::DEC},
    {"RSV0",              1, 4, 4,  Fmt::DEC},
    {"TotalCount",        2, 0, 8,  Fmt::DEC},
    {"LineATotalCount",   3, 0, 8,  Fmt::DEC},
    {"LineBTotalCount",   4, 0, 8,  Fmt::DEC},
    {"LineCTotalCount",   5, 0, 8,  Fmt::DEC},
    {"NTBBase",           6, 0, 32, Fmt::DEC},
};
static const int kZeroCrossReportSpecN = int(sizeof(kZeroCrossReportSpec) / sizeof(kZeroCrossReportSpec[0]));

/// @brief 渲染 RouteRequest/RouteReply 的 LoadData 段(MMe_RoutePathList,4B×N):
///        每 4B = TEI(12b)+RSV0(4b)+CommSuccRate(1B,%)+ChannelQuality(1B,dB)
static void annotate_route_loaddata(QVector<MsduFieldNode>& nodes,
                                    const QByteArray& b, int rel_base) {
    for (auto& n : nodes) {
        if (!n.name.startsWith(QStringLiteral("LoadDataType"))) continue;
        const int v = n.value.toInt();
        // 负载数据类型(表112):0=未携带负载数据 1=传播路径列表 其他=保留 / 0=none,1=propagation path list,else reserved
        n.value = QStringLiteral("%1 - %2").arg(v).arg(
            v == static_cast<int>(GW_2022_RouteLoadDataType::None) ? QStringLiteral("No load data")
          : v == static_cast<int>(GW_2022_RouteLoadDataType::PropagationPathList) ? QStringLiteral("Propagation path list")
                   : QStringLiteral("Reserved"));
    }
    if (b.size() < 8) { pa::warn("gw_2022:content_short", QStringLiteral("block %1B<8B").arg(b.size())); return; }
    const int len = (int)get_bits(b, 6, 0, 8);   // LoadDataLength
    const int cnt = len / 4;
    if (cnt <= 0) return;
    auto& pg = group(nodes, QStringLiteral("RoutePathList [%1]").arg(cnt), QString(), "RoutePathList");
    for (int i = 0; i < cnt && 7 + 4 * i + 4 <= b.size(); ++i) {
        const int off = 7 + 4 * i;
        const int rel0 = rel_base + off;
        auto& rp = group(pg.children, QStringLiteral("RoutePath[%1]").arg(i), QString(), "RoutePath");
        MsduFieldNode t;
        t.name  = QStringLiteral("TEI [12b]");
        t.value = QString::number((quint16)get_bits(b, off, 0, 12));
        t.rel_start = rel0; t.rel_len = 2;
        rp.children.append(t);
        MsduFieldNode rv;
        rv.name  = QStringLiteral("RSV0 [4b]");
        rv.value = QString::number((quint8)get_bits(b, off + 1, 4, 4));
        rv.rel_start = rel0 + 1; rv.rel_len = 1;
        rp.children.append(rv);
        MsduFieldNode cr;
        cr.name  = QStringLiteral("CommSuccRate");
        cr.value = QStringLiteral("%1%").arg((quint8)b[off + 2]);
        cr.rel_start = rel0 + 2; cr.rel_len = 1;
        rp.children.append(cr);
        MsduFieldNode cq;
        cq.name  = QStringLiteral("ChannelQuality");
        cq.value = QStringLiteral("%1 dB").arg((quint8)b[off + 3]);
        cq.rel_start = rel0 + 3; cq.rel_len = 1;
        rp.children.append(cq);
    }
}

// ---- MMeSuccessRateReport (0x09) ----
static const FieldSpec kSuccessRateSpec[] = {
    {"ProxySTATEI", 0, 0, 12, Fmt::DEC},
    {"RSV0",        1, 4, 4,  Fmt::DEC},
    {"STANumber",   2, 0, 16, Fmt::DEC},
};
static const int kSuccessRateSpecN = int(sizeof(kSuccessRateSpec) / sizeof(kSuccessRateSpec[0]));

// ================= APP 公共头(APP_BASE) =================
static const FieldSpec kAppBaseSpec[] = {
    {"Port Number",      0, 0, 8,  Fmt::HEX4},
    {"Packet ID",     1, 0, 16, Fmt::HEX4},
    {"PacketCtrWord", 3, 0, 8, Fmt::HEX4},
};
static const int kAppBaseSpecN = int(sizeof(kAppBaseSpec) / sizeof(kAppBaseSpec[0]));

// ================= MSDU_BASE_S 简头 =================
static const FieldSpec kMsduBaseSSpec[] = {
    {"Version",   0, 0, 4,  Fmt::DEC},
    {"RSV0",      0, 4, 4,  Fmt::DEC},
    {"MSDUType",  1, 0, 8,  Fmt::DEC},
    {"MSDULen",   2, 0, 11, Fmt::DEC},
    {"RSV1",      3, 3, 5,  Fmt::DEC},
};
static const int kMsduBaseSSpecN = int(sizeof(kMsduBaseSSpec) / sizeof(kMsduBaseSSpec[0]));

// ================= 无线发现列表(RFDL, HDC1.0 4-2 表123-137) =================
// 单跳帧(MSDU_BASE_S)消息类型0 = 无线发现列表(HDC1.0 4-2 表123),TLV 结构。
// 参考:§5.1.1.4 单跳MAC帧头(HDC1.0 4-2 表11) / §5.1.3.23 无线发现列表报文(HDC1.0 4-2 表123-137)。

/// 邻居节点信道信息组合类型字段位宽(HDC1.0 4-2 表129 非位图版 / HDC1.0 4-2 表137 位图版)
struct Gw2022RfdlChCombo {
    quint8 rcv;   ///< 接收率位宽(0/6/8)
    quint8 snr;   ///< 平均信噪比位宽(0/4/6)
    quint8 rssi;  ///< 信号强度位宽(0/4/6/8)
};

// HDC1.0 4-2 表129:非位图版(每条固定含 TEI 12b)
static const Gw2022RfdlChCombo kRfdlNonBitmap[] = {
    {8,0,0}, {0,4,0}, {0,0,8}, {0,0,4}, {8,4,0},
    {6,0,6}, {0,6,6}, {8,6,6}, {0,4,4}, {8,0,4},
};
// HDC1.0 4-2 表137:位图版(无 TEI,由位图索引定位)
static const Gw2022RfdlChCombo kRfdlBitmap[] = {
    {8,0,0}, {0,4,0}, {0,0,8}, {0,0,4}, {8,4,0},
    {8,0,8}, {0,6,6}, {8,6,6}, {8,4,4}, {0,4,4}, {8,0,4},
};

/// 信息单元类型名(表124)
static QString rfdl_ie_name(quint8 t) {
    switch (static_cast<GW_2022_RfdlIeType>(t)) {
    case GW_2022_RfdlIeType::StationAttribute: return QStringLiteral("Station Attribute");
    case GW_2022_RfdlIeType::StationRoute: return QStringLiteral("Station Route");
    case GW_2022_RfdlIeType::NeighborChannel: return QStringLiteral("Neighbor Ch Info (non-bitmap)");
    case GW_2022_RfdlIeType::NeighborChannelBitmap: return QStringLiteral("Neighbor Ch Info (bitmap)");
    default: return QStringLiteral("Reserved");
    }
}

/// 路由类型(表98):0 错误 1 同级 2 上级 3 代理主路径 4 上上级
/// 经 trl::L 走 i18n(中/英),避免 QLatin1String 对 UTF-8 中文的误解码。
static const char* kRfdlRouteType[] = {
    "错误路由类型", "同级路由类型", "上级路由类型",
    "代理主路径路由类型", "上上级路由类型"};

// 站点属性信息(表126):14B 定长,字节对齐
static const FieldSpec kRfdlAttrSpec[] = {
    {"CCOMACAddr",       0, 0, 48, Fmt::MAC},
    {"ProxyTEI",         6, 0, 12, Fmt::DEC},
    {"Role",             7, 4, 4,  Fmt::DEC},
    {"Level",            8, 0, 4,  Fmt::DEC},
    {"RFHop",            8, 4, 4,  Fmt::DEC},
    {"ProxyUpRcvRate",   9, 0, 8,  Fmt::DEC},
    {"ProxyDownRcvRate", 10, 0, 8, Fmt::DEC},
    {"MinRcvRate",       11, 0, 8, Fmt::DEC},
    {"RFDLPeriod",       12, 0, 8, Fmt::DEC},
    {"RcvAgingCycles",   13, 0, 8, Fmt::DEC},
};
static const int kRfdlAttrSpecN = int(sizeof(kRfdlAttrSpec)/sizeof(kRfdlAttrSpec[0]));

/// 追加一个位域节点(c 内 bitpos 起的 bits 位;cbase_abs=c[0] 在 body 的绝对偏移)
static void rfdl_bit_field(MsduFieldNode& parent, const char* name,
                           const QByteArray& c, int bitpos, int bits,
                           int cbase_abs, const QString& val) {
    Q_UNUSED(c)   // 位置取值用 cbase_abs(调用方已换算),c 仅为签名对称保留
    MsduFieldNode n;
    n.name = QStringLiteral("%1 [%2b]").arg(QLatin1String(name)).arg(bits);
    n.value = val;
    n.rel_start = cbase_abs + bitpos / 8;
    n.rel_len   = (bitpos % 8 + bits + 7) / 8;
    parent.children.append(n);
}

/// 渲染一条邻居信道信息(位流内,自 bitpos 起),返回下一条起始位
static int rfdl_neighbour_bits(MsduFieldNode& parent, const QByteArray& c,
                               int bitpos, const Gw2022RfdlChCombo& cb,
                               int cbase_abs, bool has_tei,
                               quint16 tei = 0,
                               QVector<QPair<quint16, int>>* rssi_out = nullptr,
                               QVector<QPair<quint16, quint8>>* rates_out = nullptr,
                               QVector<QPair<quint16, qint16>>* snrs_out = nullptr) {
    int bp = bitpos;
    if (has_tei) {
        tei = (quint16)get_bits(c, bp / 8, bp % 8, 12);   // 非位图:TEI 在条目内,覆盖调用方传入值
        rfdl_bit_field(parent, "TEI", c, bp, 12, cbase_abs, QString::number(tei));
        bp += 12;
    }
    if (cb.rcv) {
        const quint64 v = get_bits(c, bp / 8, bp % 8, cb.rcv);
        // 表130:6b=实际/2, 8b=实际(单位 %)
        const quint64 pct = (cb.rcv == 6) ? v * 2 : v;
        rfdl_bit_field(parent, "RcvRate", c, bp, cb.rcv, cbase_abs,
                       QStringLiteral("%1 (%2%)").arg(v).arg(pct));
        // 拓扑采集:该邻居上行成功率%(方向=邻居→我;6b=量化/2,8b=实际);>100 为非法值,跳过追加
        if (rates_out && tei && pct <= 100)
            rates_out->append({tei, (quint8)pct});
        bp += cb.rcv;
    }
    if (cb.snr) {
        // 表131(6bit): 量化值=SNR+6 → SNR=v-6(v=0 表示 ≤-6dB);表132(4bit): 非均匀 -6 起
        // 2dB/3dB 步进至 >25(与 2.0 表98 逐行一致;1.0 原文负号被 MinerU 吞掉,如"SNR≤6"实为"SNR≤-6")
        const quint64 v = get_bits(c, bp / 8, bp % 8, cb.snr);
        QString sv;
        if (v == 0) {
            sv = QStringLiteral("%1 (SNR≤-6dB)").arg(v);
        } else if (cb.snr == 6) {
            sv = QStringLiteral("%1 (SNR=%2dB)").arg(v).arg(int(v) - 6);
        } else {
            static const int hi[14] = { -4, -2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 19, 22, 25 };
            const int lo = (v == 1) ? -6 : hi[v - 2];
            sv = (v == 15) ? QStringLiteral("%1 (SNR>25dB)").arg(v)
                           : QStringLiteral("%1 (SNR %2~%3dB)").arg(v).arg(lo).arg(hi[v - 1]);
        }
        rfdl_bit_field(parent, "SNR", c, bp, cb.snr, cbase_abs, sv);
        // 拓扑采集:该邻居 SNR(dB,区间下限;1.0 无线单簇映射与文案一致)
        if (snrs_out && tei) {
            int snr_db = 0;
            if (cb.snr == 6) {
                snr_db = (v == 0) ? -6 : int(v) - 6;
            } else {
                static const int hi[14] = { -4, -2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 19, 22, 25 };
                snr_db = (v == 0) ? -6 : (v >= 15 ? 25 : ((v == 1) ? -6 : hi[v - 2]));
            }
            snrs_out->append({tei, (qint16)snr_db});
        }
        bp += cb.snr;
    }
    if (cb.rssi) {
        // 表133:8bit 量化值=RSSI+110(dBm) → RSSI=v-110(v=0 表示 ≤-110dBm);
        // 表135:6bit 2dB 步进,量化值 v → RSSI∈[2v-110, 2v-108](与 2.0 表101 同);
        // 表134(1.0,无线,与 2.0 表100 逐档一致):4bit 非均匀区间硬编码
        const quint64 v = get_bits(c, bp / 8, bp % 8, cb.rssi);
        QString rv;
        if (cb.rssi == 8) {
            rv = QStringLiteral("%1 (RSSI=%2dBm)").arg(v).arg(int(v) - 110);
        } else if (cb.rssi == 6) {
            rv = (v == 0) ? QStringLiteral("%1 (RSSI≤-110dBm)").arg(v)
                          : QStringLiteral("%1 (RSSI %2~%3dBm)").arg(v).arg(int(v) * 2 - 110).arg(int(v) * 2 - 108);
        } else {
            // 表134 4bit:0=RSSI≤-105;1:-105~-95;2:-95~-86;3:-86~-80;4:-80~-74;5:-74~-68;
            //   6:-68~-62;7:-62~-56;8:-56~-48;9:-48~-42;10:-42~-36;11:-36~-30;12:-30~-20;
            //   13:-20~-10;14:-10~0;15=RSSI>0 (dBm)
            static const int kLo[14] = {-105, -95, -86, -80, -74, -68, -62,
                                        -56, -48, -42, -36, -30, -20, -10};
            static const int kHi[14] = {-95, -86, -80, -74, -68, -62, -56,
                                        -48, -42, -36, -30, -20, -10, 0};
            if (v == 0)       rv = QStringLiteral("%1 (RSSI≤-105dBm)").arg(v);
            else if (v == 15) rv = QStringLiteral("%1 (RSSI>0dBm)").arg(v);
            else              rv = QStringLiteral("%1 (RSSI=%2~%3dBm)").arg(v).arg(kLo[v - 1]).arg(kHi[v - 1]);
        }
        // 拓扑采集:该邻居信号强度 dBm(档位下限;gw_2022 单簇映射与文案一致)
        if (rssi_out && tei) {
            int dbm = 0;
            if (cb.rssi == 8)      dbm = int(v) - 110;
            else if (cb.rssi == 6) dbm = (v == 0) ? -110 : int(v) * 2 - 110;
            else {                 // 表134(4bit)档位下限
                static const int kLo[14] = {-105, -95, -86, -80, -74, -68, -62,
                                            -56, -48, -42, -36, -30, -20, -10};
                dbm = (v == 0) ? -105 : (v >= 15 ? 0 : kLo[v - 1]);
            }
            rssi_out->append({tei, dbm});
        }
        rfdl_bit_field(parent, "RSSI", c, bp, cb.rssi, cbase_abs, rv);
        bp += cb.rssi;
    }
    return bp;
}

/// 解析无线发现列表(RFDL)载荷,挂到 out.tree;rfdl=载荷本身,rel_base=其在 body 中的偏移
static void parse_rfdl(MsduInfo& out, const QByteArray& rfdl, int rel_base) {
    const QByteArray d = rfdl;
    if (d.size() < 7) { pa::warn("gw_2022:truncated", QStringLiteral("RFDL %1B<7B").arg(d.size())); append_summary(out, trl::L(" (RFDL 截断)")); return; }

    // HDC1.0 4-2 表123 头:站点MAC 6B + 统计序号 1B
    {
        MsduFieldNode mac;
        mac.name = QStringLiteral("STA MAC [48b]");
        mac.value = mac_str(get_bits(d, 0, 0, 48));
        mac.rel_start = rel_base; mac.rel_len = 6;
        out.tree.append(mac);
        MsduFieldNode seq;
        seq.name = QStringLiteral("Seq [8b]");
        seq.value = QString::number((quint8)d[6]);
        seq.rel_start = rel_base + 6; seq.rel_len = 1;
        out.tree.append(seq);
    }
    // 拓扑事件:无线发现列表 → DiscoverList(发送节点快照)。HDC1.0 4-2 表123 头只带发送节点 MAC,
    // 发送节点 TEI 在 MPDU 源 TEI:此处登记 {TEI=0, MAC} 占位,由 GW_2022_Parser 拿到
    // mpdu.src_tei 后经 rfdl_bind_sender 回填并学习 TEI→MAC(见 rfdl_learn.h)
    {
        const quint64 sender_mac = (quint64)get_bits(d, 0, 0, 48);
        out.topo_event.kind = TopoEventKind::DiscoverList;
        out.topo_event.sender_mac = sender_mac;
        if (sender_mac) out.topo_event.nodes.append({0, sender_mac});
        out.topo_event.desc = trl::L("无线发现列表: STA %1").arg(mac_str(sender_mac));
    }

    // TLV 循环:信息单元类型(7b)+长度类型(1b)+长度(1/2B)+内容
    int pos = 7;
    int ie_idx = 0;
    while (pos + 1 < d.size()) {
        const quint8 hdr = (quint8)d[pos];
        const quint8 ie_type = hdr & 0x7F;         // 信息单元类型(bit0-6)
        const bool  long_len = (hdr & 0x80) != 0;  // 长度类型(bit7,表125:0=1B 1=2B)
        {
            MsduFieldNode t;
            t.name = QStringLiteral("IE[%1] Type [7b]").arg(ie_idx);
            t.value = QStringLiteral("%1 - %2").arg(ie_type).arg(rfdl_ie_name(ie_type));
            t.rel_start = rel_base + pos; t.rel_len = 1;
            out.tree.append(t);
        }
        ++pos;
        if (pos >= d.size()) break;
        const int len_bytes = long_len ? 2 : 1;
        if (pos + len_bytes > d.size()) { pa::warn("gw_2022:ie_overflow", QStringLiteral("IE len hdr @%1 exceeds %2").arg(pos).arg(d.size())); break; }
        quint32 elen = (quint8)d[pos];
        // 2B 长度小端(低字节在前),与全规约多字节字段约定一致;实抓 0x82 04 00 → 4,
        // 与 MSDULen 精确吻合(大端误读为 1024 会越界截断后续信息单元)
        if (len_bytes == 2) elen = (quint32)(quint8)d[pos] | ((quint32)(quint8)d[pos + 1] << 8);
        {
            MsduFieldNode l;
            l.name = QStringLiteral("IE[%1] Len [%2b]").arg(ie_idx).arg(len_bytes * 8);
            l.value = QString::number(elen);
            l.rel_start = rel_base + pos; l.rel_len = len_bytes;
            out.tree.append(l);
        }
        pos += len_bytes;
        if (pos + elen > d.size()) { pa::warn("gw_2022:ie_overflow", QStringLiteral("IE type=%1 len=%2 exceeds remaining %3").arg(ie_type).arg(elen).arg(d.size()-pos)); break; }
        const QByteArray content = d.mid(pos, elen);
        const int content_abs = rel_base + pos;

        // 按信息单元类型解析内容(表124)
        switch (static_cast<GW_2022_RfdlIeType>(ie_type)) {
        case GW_2022_RfdlIeType::StationAttribute: {  // 站点属性信息(表126,14B 定长)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Station Attribute [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            add_fields(g.children, content, 0, kRfdlAttrSpec, kRfdlAttrSpecN, content_abs);
            // 拓扑采集(表126 站点属性,不改渲染):代理 TEI/上下行接收率/最小接收率/RF 跳数/角色
            // 截断 IE(<12B,最后读 MinRcvRate@byte11)不采拓扑——越界读 0 会被当成
            // 0% 成功率写进节点,字段树仍由 add_fields 正常渲染(静默截断尾部字段)。
            if (content.size() < 12) {
                pa::warn("gw_2022:truncated", QStringLiteral("station attr %1B<12B").arg(content.size()));
                append_summary(out, trl::L(" (站点属性截断)"));
            } else {
            out.topo_event.proxy_tei = (quint16)get_bits(content, 6, 0, 12);
            out.topo_event.rf_role = (quint8)get_bits(content, 7, 4, 4);
            out.topo_event.rf_hop = (quint8)get_bits(content, 8, 4, 4);
            const quint8 up_v   = (quint8)get_bits(content, 9, 0, 8);
            const quint8 down_v = (quint8)get_bits(content, 10, 0, 8);
            const quint8 min_v  = (quint8)get_bits(content, 11, 0, 8);
            out.topo_event.proxy_up_rate   = (up_v   <= 100) ? (qint16)up_v   : -1;
            out.topo_event.proxy_down_rate = (down_v <= 100) ? (qint16)down_v : -1;
            out.topo_event.min_link_rate   = (min_v  <= 100) ? (qint16)min_v  : -1;
            }
            translate_enum(g.children, "Role", kRole, 5);
            annotate_unit(g.children, "ProxyUpRcvRate", QStringLiteral("%"));
            annotate_unit(g.children, "ProxyDownRcvRate", QStringLiteral("%"));
            annotate_unit(g.children, "MinRcvRate", QStringLiteral("%"));
            annotate_unit(g.children, "RFDLPeriod", QStringLiteral("s"));
            break;
        }
        case GW_2022_RfdlIeType::StationRoute: {  // 站点路由信息(表127):每条 16b = TEI 12b + 路由类型 4b
            auto& g = group(out.tree, QStringLiteral("IE[%1] Station Route [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            const int n = elen / 2;
            for (int i = 0; i < n; ++i) {
                const quint16 v = (quint16)get_bits(content, i * 2, 0, 16);
                const quint16 tei = v & 0x0FFF;
                const quint8  rt  = (quint8)((v >> 12) & 0x0F);
                auto& e = group(g.children, QStringLiteral("Route[%1]").arg(i));
                e.rel_start = content_abs + i * 2; e.rel_len = 2;
                MsduFieldNode tn;
                tn.name = QStringLiteral("TEI [12b]");
                tn.value = QString::number(tei);
                tn.rel_start = content_abs + i * 2; tn.rel_len = 2;
                e.children.append(tn);
                MsduFieldNode rn;
                rn.name = QStringLiteral("RouteType [4b]");
                rn.value = (rt <= static_cast<int>(GW_2022_RouteType::Grandparent)) ? QStringLiteral("%1 - %2").arg(rt).arg(trl::L(kRfdlRouteType[rt]))
                                    : QStringLiteral("%1 - %2").arg(rt).arg(trl::L("保留"));
                rn.rel_start = content_abs + i * 2 + 1; rn.rel_len = 1;
                e.children.append(rn);
            }
            break;
        }
        case GW_2022_RfdlIeType::NeighborChannel: {  // 邻居信道信息非位图版(表128/129)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Neighbor Ch Info [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            if (content.size() < 1) { pa::warn("gw_2022:content_short", QStringLiteral("neighbor ch info <1B")); break; }
            const quint8 combo = (quint8)get_bits(content, 0, 0, 4);
            if (combo > static_cast<int>(GW_2022_RfdlComboType::MaxNonBitmap)) {  // 组合类型越界(HDC1.0 4-2 表129 仅 0-9):内容 hex 兜底,避免静默丢弃
                pa::warn("gw_2022:combo_unsupported", QStringLiteral("non-bitmap combo=%1>9").arg(combo));
                g.value = QString(content.toHex(' '));
                break;
            }
            const Gw2022RfdlChCombo& cb = kRfdlNonBitmap[combo];
            const int entry_bits = 12 + cb.rcv + cb.snr + cb.rssi;
            // 表128/129 头:信道信息组合类型(0,0-3,4b)+保留(0,4-7,4b)——此前整字节跳过未渲染
            {
                QStringList sem;
                sem << QStringLiteral("TEI");
                if (cb.rcv) sem << QStringLiteral("Rcv%1b").arg(cb.rcv);
                if (cb.snr) sem << QStringLiteral("SNR%1b").arg(cb.snr);
                if (cb.rssi) sem << QStringLiteral("RSSI%1b").arg(cb.rssi);
                MsduFieldNode& hd = group(g.children, QStringLiteral("ChannelInfoHead"));
                hd.rel_start = content_abs; hd.rel_len = 1;
                MsduFieldNode& ct = group(hd.children, QStringLiteral("ComboType"),
                    trl::L("%1 - %2 (%3b/邻居)").arg(combo)
                        .arg(sem.join(QLatin1Char('+'))).arg(entry_bits));
                ct.rel_start = content_abs; ct.rel_len = 1;
                MsduFieldNode& cr = group(hd.children, QStringLiteral("RSV [4b]"),
                    QString::number(get_bits(content, 0, 4, 4)));
                cr.rel_start = content_abs; cr.rel_len = 1;
            }
            const int total_bits = content.size() * 8;  // 内容绝对末位(邻居自 bit8 起)
            int bitpos = 8;   // 跳过组合类型字节
            int i = 0;
            while (bitpos + entry_bits <= total_bits) {
                auto& e = group(g.children, QStringLiteral("Neighbor[%1]").arg(i));
                bitpos = rfdl_neighbour_bits(e, content, bitpos, cb, content_abs, /*has_tei=*/true,
                                     0, &out.topo_event.rssi_entries,
                                     &out.topo_event.neighbor_rates, &out.topo_event.neighbor_snrs);
                ++i;
            }
            break;
        }
        case GW_2022_RfdlIeType::NeighborChannelBitmap: {  // 邻居信道信息位图版(表136/137)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Neighbor Ch Bitmap [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            if (content.size() < 2) { pa::warn("gw_2022:content_short", QStringLiteral("neighbor ch bitmap %1B<2B").arg(content.size())); break; }
            const quint8 combo = (quint8)get_bits(content, 0, 0, 4);
            if (combo > static_cast<int>(GW_2022_RfdlComboType::MaxBitmap)) {  // 组合类型越界(HDC1.0 4-2 表137 仅 0-10):内容 hex 兜底,避免静默丢弃
                pa::warn("gw_2022:combo_unsupported", QStringLiteral("bitmap combo=%1>10").arg(combo));
                g.value = QString(content.toHex(' '));
                break;
            }
            const Gw2022RfdlChCombo& cb = kRfdlBitmap[combo];
            const int entry_bits = cb.rcv + cb.snr + cb.rssi;
            const int total_bits = content.size() * 8;  // 越界防护基准(与 gw_2026 P1 同)
            // 表136/137 头:信道信息组合类型(0,0-3,4b)+保留(0,4-7,4b)——此前整字节跳过未渲染
            {
                QStringList sem;
                if (cb.rcv) sem << QStringLiteral("Rcv%1b").arg(cb.rcv);
                if (cb.snr) sem << QStringLiteral("SNR%1b").arg(cb.snr);
                if (cb.rssi) sem << QStringLiteral("RSSI%1b").arg(cb.rssi);
                MsduFieldNode& hd = group(g.children, QStringLiteral("ChannelInfoHead"));
                hd.rel_start = content_abs; hd.rel_len = 1;
                MsduFieldNode& ct = group(hd.children, QStringLiteral("ComboType"),
                    trl::L("%1 - %2 (%3b/邻居)").arg(combo)
                        .arg(sem.join(QLatin1Char('+'))).arg(entry_bits));
                ct.rel_start = content_abs; ct.rel_len = 1;
                MsduFieldNode& cr = group(hd.children, QStringLiteral("RSV [4b]"),
                    QString::number(get_bits(content, 0, 4, 4)));
                cr.rel_start = content_abs; cr.rel_len = 1;
            }
            int off = 1;   // 跳过组合类型字节
            int k = 0;
            while (off + 4 <= content.size()) {
                const quint16 start_tei = (quint16)get_bits(content, off, 0, 12);
                const quint8  bmp_size  = (quint8)content[off + 2];
                if (off + 3 + bmp_size > content.size()) { pa::warn("gw_2022:bitmap_overflow", QStringLiteral("bmp_size=%1 exceeds remaining %2").arg(bmp_size).arg(content.size()-off-3)); break; }
                const QByteArray bmp = content.mid(off + 3, bmp_size);
                int nk = 0;
                for (int i = 0; i < bmp.size(); ++i)
                    for (int j = 0; j < 8; ++j)
                        if (bmp[i] & (1u << j)) ++nk;
                auto& kg = group(g.children, QStringLiteral("Group[%1] StartTEI=%2").arg(k).arg(start_tei));
                kg.rel_start = content_abs + off; kg.rel_len = 3 + bmp_size + (nk * entry_bits + 7) / 8;
                // 表136/137 组内:起始TEI 12b(off+0 起)+保留 4b(off+1 bit4-7)+位图大小 1B(off+2)
                MsduFieldNode& st = group(kg.children, QStringLiteral("StartTEI"), QString::number(start_tei));
                st.rel_start = content_abs + off; st.rel_len = 2;
                MsduFieldNode& gr = group(kg.children, QStringLiteral("RSV [4b]"),
                    QString::number(get_bits(content, off + 1, 4, 4)));
                gr.rel_start = content_abs + off + 1; gr.rel_len = 1;
                MsduFieldNode& bl = group(kg.children, QStringLiteral("BitmapSize [8b]"), QString::number(bmp_size));
                bl.rel_start = content_abs + off + 2; bl.rel_len = 1;
                QVector<QPair<int,int>> bm_pos;   // 置位位(位图内字节,位)
                // 位图组(表136/137):hex + 置位 TEI 推导(bit i = StartTEI+i,LSB 在前)
                // + 逐位子节点(仅 bit=1,值标注该 bit 所在的字节号,与下方条目一一对应)
                {
                    QStringList teis;
                    for (int i = 0; i < bmp.size() * 8; ++i)
                        if (bmp[i / 8] & (1u << (i % 8))) {
                            teis << QString::number(start_tei + i);
                            bm_pos.append({i / 8, i % 8});
                        }
                    MsduFieldNode bn;
                    bn.name = QStringLiteral("Bitmap [%1b]").arg(bmp.size() * 8);
                    bn.value = QStringLiteral("0x%1 (TEI: %2)")
                                   .arg(QString(bmp.toHex()))
                                   .arg(teis.isEmpty() ? QStringLiteral("-")
                                                       : teis.join(QLatin1String(",")));
                    bn.rel_start = content_abs + off + 3;
                    bn.rel_len   = bmp.size();
                    for (int i = 0; i < bmp.size() * 8; ++i)
                        if (bmp[i / 8] & (1u << (i % 8))) {
                            MsduFieldNode bp = group(bn.children,
                                QStringLiteral("Neighbor[%1] TEI=%2").arg(i).arg(start_tei + i),
                                trl::L("在位图(第%1字节)").arg(i / 8));
                            bp.rel_start = content_abs + off + 3 + (i / 8);
                            bp.rel_len = 1;
                        }
                    kg.children.append(bn);
                }
                int bitpos = (off + 3 + bmp_size) * 8;  // 邻居信道信息起始位
                for (int i = 0; i < nk; ++i) {
                    // P1 同款越界防护(与 gw_2026 对齐):位图置位数 nk 是发端声明,截断帧可虚大
                    if (bitpos + entry_bits > total_bits) { pa::warn("gw_2022:entry_overflow", QStringLiteral("entry %1bit @%2 exceeds %3").arg(entry_bits).arg(bitpos).arg(total_bits)); break; }
                    auto& e = group(kg.children, trl::L_en("Neighbor[%1] (位图 byte %2 bit %3)")
                        .arg(i).arg(bm_pos[i].first).arg(bm_pos[i].second));
                    const quint16 ntei = (quint16)(start_tei + bm_pos[i].first * 8 + bm_pos[i].second);
                    bitpos = rfdl_neighbour_bits(e, content, bitpos, cb, content_abs, /*has_tei=*/false,
                                                 ntei, &out.topo_event.rssi_entries,
                                                 &out.topo_event.neighbor_rates, &out.topo_event.neighbor_snrs);
                }
                off = (bitpos + 7) / 8;   // 下一组自本组实际消费末尾起(截断时按已解析推进)
                ++k;
            }
            break;
        }
        default: {  // 保留/未知类型:整段 hex
            pa::warn("gw_2022:unknown_ie", QStringLiteral("IE type=%1 len=%2 (hex fallback)").arg(ie_type).arg(elen));
            auto& g = group(out.tree, QStringLiteral("IE[%1] Reserved [%2B]").arg(ie_idx).arg(elen),
                            QString(content.toHex(' ')));
            g.rel_start = content_abs; g.rel_len = elen;
            break;
        }
        }
        pos += elen;
        ++ie_idx;
    }
}

// 系统启动原因(HDC2.0 表45/表66)后缀:只在版本信息字节实际存在时追加。
// 0=正常启动 1=断电重启 2=看门狗复位 3=程序指针异常;4 及以上保留,不追加。
// 版本信息在 MMe 体 b 偏移 42 起,BootReason = b[42]。
static QString boot_reason_suffix(const QByteArray& b) {
    if (b.size() <= 42) return QString();
    switch (static_cast<GW_2022_BootReason>(b[42])) {
    case GW_2022_BootReason::Normal: return trl::L("正常启动");
    case GW_2022_BootReason::PowerLoss: return trl::L("断电重启");
    case GW_2022_BootReason::Watchdog: return trl::L("看门狗复位");
    case GW_2022_BootReason::ProgramFault: return trl::L("程序指针异常");
    default: return QString();
    }
}

// 截断 MMe 的统一提示:说明文字同时进拓扑事件"变更说明"列和字段树,
// 外层 CRC 只覆盖整帧,内部消息长度不足拦不住,保留记录便于排查设备端问题帧。
static QString truncated_note(int need, int got) {
    return trl::L("消息截断：期望至少 %1 字节，实际 %2 字节").arg(need).arg(got);
}
static void add_truncated_node(QVector<MsduFieldNode>& parent, const QString& note) {
    MsduFieldNode tn;
    tn.name = trl::L_en("(消息截断)");
    tn.value = note;
    parent.append(tn);
}

// ================= 按规约解析的应用层报文(HDC1.0-4.3,Q/GDW 12087.43—2020 §5.2-§5.13) =================
// 覆盖 0x0001-0x0004/0x0006/0x0008/0x0011-0x0013/0x0030-0x0036/0x0040/0x0041/0x00A1-0x00A3
// (HDC1.0-4.3 表2 中有格式定义的报文;0x00A0/0x00A4 表2 有 ID 但正文无格式 ⇒ 仍为 hex;
//  0x0020 确认/否认保持原有 hex 不变(图21 画有 16b 选项字而表34 无,以表34 为准;表34 题名原文误作
//  「抄表下行报文格式说明」,按上下文应为「确认/否认报文格式说明」,见 docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md);0x0005/0x00E2/0x00E3/0x00E5-0x00E8 不在 HDC1.0-4.3 表2 中,
//  按 HDC2.0-4.3 解析并标记 2.0,见下方 gw2022_app_hdc20_*)。
// GW_2022 本地独立实现(与 GW_2026 不共享代码、不互相调用,协议解耦)。
// 实现依据(规约审读存疑项的判定,维持现有行为):
//   · 报文头长度:HDC2.0-4.3 表3–8、41、43–46、49、51、53、55、58、60 明写的取值均等于该表固定字段字节数,
//     故 HDC1.0 未写数值的表按固定字段字节数取期望值;
//   · 无方向位的报文(0x0030/0x0036 等)按报文头长度区分上下行(两向固定部分长度不同);0x0034 两向同为 12B ⇒ 按 MSDU 源/目的 TEI;
//   · 多字节 BCD 按低字节在前(HDC2.0-4.3 表14 上报温度、表60 报警门限值明写),台区特征电压/频率同此;
//   · 升级状态位图字节数 = ⌈有效块数/8⌉(§5.9.2.4.5:块数非 8 的整数倍时末字节高位无效);
//   · 附录A(芯片ID 结构)为资料性附录,只作字段拆分参考,不据以标红;
//   · 安全机制非明文 ⇒ 整体回退原文:加密/完整性保护后的报文布局规约未定义,无法按明文字段解析。
// 规则(用户 2026-12-11 18:11 细化,替换上一轮「任一校验失败整体回退」):
//   ① 实际载荷 ≥ 该报文报文头长度(各表取值;未写明数值的按该表字段布局字节数)⇒ 正常解析报文头各字段;
//      实际载荷 < 报文头长度、安全机制非明文 ⇒ 整体回退「(回退为原文)」+ 原文 hex(@0+全长);
//   ② 长度字段/数据项个数声明的数据 > 实际剩余 ⇒ 数据体按实际剩余显示 hex(不再字段级解析),
//      长度字段标红写明「数据长度字段为 X，实际剩余 Y 字节」;
//      声明 < 实际剩余(推断,对称处理)⇒ 按声明长度显示/解析数据体,尾部多出字节单独「多余字节」hex 节点,
//      长度字段同样标红;无长度字段的定长报文多出字节 ⇒「多余字节」节点本身标红;
//   ③ 报文头其他字段不符合规约(版本号≠1、报文头长度与表不符、限定取值不符、端口号不符、方向无法判定)
//      ⇒ 该字段照常显示但标红写明原因;导致后续结构不可信时(报文头长度不符 ⇒ 数据起点不确定;
//      方向无法判定/规约未定义该方向 ⇒ 结构不确定;变长报文头长度不在取值表内)⇒ 已能确定的字段之后
//      按「未解析数据」hex 显示;
//   ④ 数据体内部结构校验失败(个数与长度不符、TLV 铺不满、BCD 非法)⇒ 出错字段标红,
//      从无法继续的位置起「未解析数据」hex;
//   ⑤ 转发数据按「转发数据的规约类型」校验 DL/T 645 / DL/T 698.45 帧(公共模块 common/meter_frame*.h,见下),
//      透明传输/保留取值只显示 hex;
//   ⑥ 规约保留/未定义内容只出 hex(联动,不标红)。
// 标红 = MsduFieldNode::severity = 3(与插件 DissectField::severity 同语义、同前景色),原因附在值后「(原因)」。
// 全部节点的高亮范围取 min(声明长度, 实际可用长度),不越出载荷与所属父节点(gw2022_app_spec_add 的 lim 截取)。
// 字段坐标均相对应用层载荷 b(APP_BASE 4B 之后)的 0 基字节号,与各表「字节号」列一致;
// rel_start = base + 字节号(base = MSDU 帧内载荷起点 head_size + 4)。
// Lua 侧(packet-gw_2022.lua gw2022_app_spec.*)逐字段同口径,探针 gw2022-app-payload-probe 以同一份
// golden 文件比对两边的节点名/值/高亮范围/标红标志。
struct Gw2022AppSpecCtx {
    const QByteArray& b;
    int base;        ///< b[0] 在 MSDU 帧内的偏移
    int n;           ///< 载荷实际字节数
    int rsv = 0;     ///< RSV 序号(按出现顺序,docs/CODING_STYLE.md 1.2 (8))
    QString why;     ///< 整体回退原因
    QString port_err;///< 端口号不符原因(由调用方标在 APP 头 PortNum 节点上)
    Gw2022AppSpecCtx(const QByteArray& d, int bs) : b(d), base(bs), n(int(d.size())) {}
    quint64 bits(int byte, int bit, int len) const { return get_bits(b, byte, bit, len); }
    int u8(int off) const { return (off >= 0 && off < n) ? int((quint8)b[off]) : 0; }
    bool fail(const QString& w) { why = w; return false; }
};

/// 追加字段节点,返回其下标。高亮范围截到 [off, min(off+len, lim)),lim 缺省为载荷长度;截后为空则无高亮。
/// 节点名按 common/app_field_size.h 规则加「[Nb]/[NB]」大小标注(var = 变长字节串,见 gw2022_app_spec_addv)。
static int gw2022_app_spec_add(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name,
                        const QString& value, int off, int len, int lim = -1, bool var = false) {
    MsduFieldNode f;
    f.value = value;
    const int end = (lim < 0 || lim > c.n) ? c.n : lim;
    const int l = qMin(len, end - off);
    if (off >= 0 && l > 0) { f.rel_start = c.base + off; f.rel_len = l; }
    f.name = app_field_size::annotate(name, value.isEmpty(), len, (off >= 0 && l > 0) ? l : 0, var);
    out.append(f);
    return int(out.size()) - 1;
}
/// 变长字节串节点(事件数据/转发数据/位图/ID 信息等):标注实际覆盖字节数「[NB]」
static int gw2022_app_spec_addv(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name,
                        const QString& value, int off, int len, int lim = -1) {
    return gw2022_app_spec_add(out, c, name, value, off, len, lim, true);
}
/// 纯分组节点(无字节映射)
static int gw2022_app_spec_grp(QVector<MsduFieldNode>& out, const QString& name) {
    MsduFieldNode g;
    g.name = name;
    out.append(g);
    return int(out.size()) - 1;
}
/// 标红:severity=3,原因附在值后
/// 标红(下标越界/负值直接忽略:经 meter-frame Ops 暴露给 common 模板,调用方下标不在此文件核对)
static void gw2022_app_spec_err(QVector<MsduFieldNode>& out, int idx, const QString& why) {
    if (idx < 0 || idx >= out.size()) return;
    MsduFieldNode& f = out[idx];
    f.severity = static_cast<quint8>(GW_2022_FieldSeverity::Error);
    f.value = f.value.isEmpty() ? why : QStringLiteral("%1 (%2)").arg(f.value, why);
}
static QString gw2022_app_spec_req(const QString& v) { return trl::L("规约应为 %1").arg(v); }
static QString gw2022_app_spec_hex(const Gw2022AppSpecCtx& c, int off, int len) {
    if (off < 0 || len <= 0 || off >= c.n) return QString();
    return QString(c.b.mid(off, qMin(len, c.n - off)).toHex(' '));
}
static QString gw2022_app_spec_hexnum(quint64 v, int digits) {
    return QStringLiteral("0x%1").arg(v, digits, 16, QChar('0'));
}
/// 应用层地址序:电表/设备类地址小端传输,meter_addr_str 反序显示(电能表/电表地址、设备地址、
/// 发生事件站点地址、电表 MAC、抄读表 MAC、聚合帧目的地址);源/目的 MAC 地址大端传输
/// (注册查询表6/表7、分钟采集),mac_str 帧序显示;台区户变关系识别的 MAC 地址规约明写大端
/// 传输(HDC2.0-4.3 表28),与同组正确隶属 CCO 地址一并帧序;设备 ID 为站点 MAC 身份,大端帧序。
/// 倒序 hex(645/698 地址:低字节在前,显示高字节在前)
static QString gw2022_app_spec_rhex(const Gw2022AppSpecCtx& c, int off, int len) {
    QString s;
    for (int i = len - 1; i >= 0; --i) s += QStringLiteral("%1").arg(c.u8(off + i), 2, 16, QChar('0'));
    return s;
}
// 保留字段:RSV<序号> [Nb],值十进制
static int gw2022_app_spec_rsv(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int byte, int bit, int len) {
    const int nbytes = (bit + len + 7) / 8;
    return gw2022_app_spec_add(out, c, QStringLiteral("RSV%1 [%2b]").arg(c.rsv++).arg(len),
                        QString::number(c.bits(byte, bit, len)), byte, nbytes);
}
// 枚举值:"值 - 含义";未列出的取值为「保留」(不标红)
static QString gw2022_app_spec_enum(int v, std::initializer_list<std::pair<int, QString>> dict) {
    for (const auto& kv : dict)
        if (kv.first == v) return QStringLiteral("%1 - %2").arg(v).arg(kv.second);
    return QStringLiteral("%1 - %2").arg(v).arg(trl::L("保留"));
}
// 转发数据的规约类型(HDC1.0-4.3 表7/表11/表22/表33:0 透明传输 1 DL/T 645—1997 2 DL/T 645—2007
// 3 DL/T 698.45 4-15 保留)。与 HDC2.0 不同:1.0 中 1 = DL/T 645—1997(2.0 改为保留)。
static QString gw2022_app_spec_proto(int v) {
    return gw2022_app_spec_enum(v, {{0, trl::L("透明传输")}, {1, trl::L("DL/T 645—1997")},
                             {2, trl::L("DL/T 645—2007")}, {3, trl::L("DL/T 698.45")}});
}
// 2 字节小端 BCD → 十进制整数(XXX.X / XX.XX 由调用方定小数位);非法 BCD 返回 -1
static int gw2022_app_spec_bcd16(const Gw2022AppSpecCtx& c, int off) {
    const int lo = bcd2dec((quint8)c.u8(off));
    const int hi = bcd2dec((quint8)c.u8(off + 1));
    if (lo < 0 || hi < 0) return -1;
    return hi * 100 + lo;
}
/// 尾部 hex 节点(off 起到 lim),无字节时不加;返回下标或 -1
static int gw2022_app_spec_tail(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name, int off,
                         int lim = -1) {
    const int end = (lim < 0 || lim > c.n) ? c.n : lim;
    if (off < 0 || off >= end) return -1;
    return gw2022_app_spec_add(out, c, name, gw2022_app_spec_hex(c, off, end - off), off, end - off, end, true);
}
static QString gw2022_app_spec_unparsed() { return trl::L_en("未解析数据"); }
static QString gw2022_app_spec_extra_name() { return trl::L_en("多余字节"); }
/// 定长报文(无长度字段)多出的尾部字节:「多余字节」节点本身标红
static void gw2022_app_spec_extra(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int expect) {
    const int i = gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), expect);
    if (i >= 0) gw2022_app_spec_err(out, i, trl::L("载荷长度 %1 字节，按规约应为 %2 字节").arg(c.n).arg(expect));
}
static bool gw2022_app_spec_short(Gw2022AppSpecCtx& c, int need) {
    return c.fail(trl::L("载荷长度 %1 字节，不足报文头长度 %2 字节").arg(c.n).arg(need));
}

// 应用层报文头公共部分:协议版本号(byte0 bit0-5,应为 1)+ 报文头长度(byte0 bit6-7 + byte1 bit0-3)。
// 返回 -1:实际 < 报文头长度(整体回退);0:报文头长度与表不符(已标红,调用方按表布局出报文头后,
// 数据起点不确定 ⇒ 尾部「未解析数据」);1:正常。
static int gw2022_app_spec_head(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int expect) {
    const int need = qMax(expect, 2);
    if (c.n < need) { gw2022_app_spec_short(c, need); return -1; }
    const int ver = (int)c.bits(0, 0, 6);
    const int hlen = (int)c.bits(0, 6, 6);
    const int iv = gw2022_app_spec_add(out, c, trl::L_en("协议版本号 [6b]"), QString::number(ver), 0, 1);
    if (ver != static_cast<int>(GW_2022_AppProtocolVersion::Current)) gw2022_app_spec_err(out, iv, gw2022_app_spec_req(QStringLiteral("1")));
    const int ih = gw2022_app_spec_add(out, c, trl::L_en("报文头长度 [6b]"), QString::number(hlen), 0, 2);
    if (hlen != expect) { gw2022_app_spec_err(out, ih, gw2022_app_spec_req(QString::number(expect))); return 0; }
    return 1;
}
// 变长报文头(按报文头长度取值区分上/下行或格式):hlen 须为 vars 之一。
// 返回 -1 整体回退;0 报文头长度不在取值表内(已标红并输出 byte1 起「未解析数据」);1 正常(hlen 输出)。
static int gw2022_app_spec_head_var(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, std::initializer_list<int> vars,
                             int& hlen) {
    int minv = 64;
    QString txt;
    for (int v : vars) { minv = qMin(minv, v); txt += (txt.isEmpty() ? QString() : QStringLiteral("/")) + QString::number(v); }
    if (c.n < 2) { gw2022_app_spec_short(c, minv); return -1; }
    hlen = (int)c.bits(0, 6, 6);
    bool in = false;
    for (int v : vars) in = in || (v == hlen);
    const int need = in ? hlen : minv;
    if (c.n < need) { gw2022_app_spec_short(c, need); return -1; }
    const int ver = (int)c.bits(0, 0, 6);
    const int iv = gw2022_app_spec_add(out, c, trl::L_en("协议版本号 [6b]"), QString::number(ver), 0, 1);
    if (ver != static_cast<int>(GW_2022_AppProtocolVersion::Current)) gw2022_app_spec_err(out, iv, gw2022_app_spec_req(QStringLiteral("1")));
    const int ih = gw2022_app_spec_add(out, c, trl::L_en("报文头长度 [6b]"), QString::number(hlen), 0, 2);
    if (!in) {
        gw2022_app_spec_err(out, ih, gw2022_app_spec_req(txt));
        gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 1);
        return 0;
    }
    return 1;
}
/// 上/下行无法确定:「传输方向」节点标红 + 自 off 起「未解析数据」
static bool gw2022_app_spec_dir_bad(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, const QString& value,
                             const QString& why, int off) {
    const int i = gw2022_app_spec_add(out, c, trl::L_en("传输方向"), value, -1, 0);
    gw2022_app_spec_err(out, i, why);
    gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), off);
    return true;
}
static QString gw2022_app_spec_no_dir() { return trl::L("无法判定上下行(源/目的 TEI 均非 CCO)"); }

// ================= 转发数据:DL/T 645 / DL/T 698.45 帧校验 =================
// 识别/校验与字段树在公共模块 common/meter_frame.h + common/meter_frame_tree.h(GW_2022 / GW_2026 共用,
// Lua 侧 wireshark_support_plugins/hplc_meter_frame.lua);本文件只负责「规约类型」取值 → 期望规约的映射,
// 以及把本解析器的节点助手适配给公共模板。规则见 meter_frame.h(用户 2026-12-11 裁定)。
//   · 规约类型 1(DL/T 645—1997)与 2(DL/T 645—2007)均按 645 帧结构校验(HDC1.0-4.3 表7/表11);
//   · 规约类型为透明传输/保留:自动识别(645/698 → DLMS HDLC → DLMS wrapper → Modbus),识别不出只显示 hex、不标红;
//   · 并发抄表(HDC1.0-4.3 §5.2.1.2,规约类型 1/2)可连续多帧,逐帧解析为「第N帧」。
struct Gw2022MeterFrameOps {
    static int add(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name, const QString& value,
                   int off, int len, int lim) { return gw2022_app_spec_add(out, c, name, value, off, len, lim); }
    static int addv(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name, const QString& value,
                    int off, int len, int lim) { return gw2022_app_spec_addv(out, c, name, value, off, len, lim); }
    static void err(QVector<MsduFieldNode>& out, int idx, const QString& why) { gw2022_app_spec_err(out, idx, why); }
    static int tail(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, const QString& name, int off, int lim) {
        return gw2022_app_spec_tail(out, c, name, off, lim);
    }
    static QString hex(const Gw2022AppSpecCtx& c, int off, int len) { return gw2022_app_spec_hex(c, off, len); }
    static QString rhex(const Gw2022AppSpecCtx& c, int off, int len) { return gw2022_app_spec_rhex(c, off, len); }
    static QString hexnum(quint64 v, int digits) { return gw2022_app_spec_hexnum(v, digits); }
    static QString req(const QString& v) { return gw2022_app_spec_req(v); }
    static QString unparsed() { return gw2022_app_spec_unparsed(); }
    static QString extra_name() { return gw2022_app_spec_extra_name(); }
};
/// 转发数据 [off, end) 按规约类型 proto 校验,字段挂到 kids;out[ip] 为规约类型节点(不符时标红)
static void gw2022_app_fwd_decode(QVector<MsduFieldNode>& kids, QVector<MsduFieldNode>& out, int ip,
                           const Gw2022AppSpecCtx& c, int proto, int off, int end) {
    // 规约类型 1(645—1997)/2(645—2007)帧结构相同,均期望 645 结构
    const meter_frame::MeterFrameKind want = (proto == static_cast<int>(GW_2022_AppMeterProtocol::Dlt698_45)) ? meter_frame::MeterFrameKind::Dlt698
        : (proto == static_cast<int>(GW_2022_AppMeterProtocol::Dlt645_1997) || proto == static_cast<int>(GW_2022_AppMeterProtocol::Dlt645_2007)) ? meter_frame::MeterFrameKind::Dlt645 : meter_frame::MeterFrameKind::None;
    // 透明传输/保留(及 0x0041 报文内容,proto = -1):want = None ⇒ 自动识别(用户 2026-12-13 20:02 裁定),
    // 识别出挂「识别为 X」+ 完整字段;识别不出不加节点、不标红(只保留原 hex)
    // 645 控制码功能码名称按声明版本(规约类型 1 = DL/T 645—1997、2 = DL/T 645—2007;其余版本未知 = 0)
    const int ver645 = proto == static_cast<int>(GW_2022_AppMeterProtocol::Dlt645_1997) ? 1997 : proto == static_cast<int>(GW_2022_AppMeterProtocol::Dlt645_2007) ? 2007 : 0;
    meter_frame::tree_decode<Gw2022MeterFrameOps>(kids, out, ip, c, want, off, end, ver645);
}
/// 长度字段声明的数据体:il = 长度字段节点,ip = 规约类型节点(-1 = 无规约类型,只出 hex)。
/// 声明 > 实际 ⇒ 按实际剩余 hex、长度字段标红;声明 < 实际 ⇒ 按声明解析 + 「多余字节」、长度字段标红。
static void gw2022_app_spec_body(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int il, int ip, int proto,
                          const QString& name, int off, int declared) {
    const int avail = qMax(0, c.n - off);
    if (declared != avail)
        gw2022_app_spec_err(out, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(declared).arg(avail));
    if (declared > avail) { gw2022_app_spec_tail(out, c, name, off); return; }
    if (declared > 0) {
        const int id = gw2022_app_spec_addv(out, c, name, gw2022_app_spec_hex(c, off, declared), off, declared);
        if (ip >= 0) {
            QVector<MsduFieldNode> kids;
            gw2022_app_fwd_decode(kids, out, ip, c, proto, off, off + declared);
            out[id].children = kids;
        }
    }
    if (declared < avail) gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), off + declared);
}
/// 数据项个数声明的数据体(每项 item 字节或总字节 need):不符时个数字段 ic 标红。返回 true = 可逐项解析
static bool gw2022_app_spec_count(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int ic, int cnt, int off, int need,
                           const QString& name) {
    const int avail = qMax(0, c.n - off);
    if (need != avail)
        gw2022_app_spec_err(out, ic, trl::L("数量 %1 需 %2 字节，实际剩余 %3 字节").arg(cnt).arg(need).arg(avail));
    if (need > avail) { gw2022_app_spec_tail(out, c, name, off); return false; }
    return true;
}

// ---- 0x0001/0x0002/0x0003 抄表(HDC1.0-4.3 表3 下行 / 表10 上行;报文头长度均按布局 8)----
// 方向:0x0001/0x0002 由选项字方向位(byte7 bit0)给出;0x0003 并发抄表的选项字无方向位
// (下行=报文间间隔,上行=报文应答状态),按 MSDU 原始源/目的 TEI 判定,无法判定 ⇒ 方向标红 + byte1 起未解析。
static bool gw2022_app_spec_meter_read(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, quint16 bid, int tei_dir) {
    const bool concurrent = (bid == static_cast<int>(GW_2022_AppBid::TERMINAL_CONCURRENT_METER_READING));
    const int h = gw2022_app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int dir = concurrent ? tei_dir : (int)c.bits(7, 0, 1);
    if (dir < 0) return gw2022_app_spec_dir_bad(out, c, QString(), gw2022_app_spec_no_dir(), 1);
    const int dlen = (int)c.bits(2, 4, 12);
    const int proto = (int)c.bits(2, 0, 4);
    if (dir == static_cast<int>(GW_2022_AppDirection::Downlink) && concurrent) {
        // 表3 byte1 bit4-7 配置字(表4,并发抄表):未应答重试标志(表5)/否认重试标志(表6)/最大重试次数
        gw2022_app_spec_add(out, c, trl::L_en("未应答重试标志 [1b]"),
                     gw2022_app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("不重试")}, {1, trl::L("重试")}}), 1, 1);
        gw2022_app_spec_add(out, c, trl::L_en("否认重试标志 [1b]"),
                     gw2022_app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("不重试")}, {1, trl::L("重试")}}), 1, 1);
        gw2022_app_spec_add(out, c, trl::L_en("最大重试次数 [2b]"), QString::number(c.bits(1, 6, 2)), 1, 1);
    } else if (dir == static_cast<int>(GW_2022_AppDirection::Downlink)) {
        // 表4 配置字:终端主动抄表/路由主动抄表为「保留,置 0」(与 HDC2.0-4.3 表3 不同:2.0 仍列三个标志、要求置 0)
        const int r = gw2022_app_spec_rsv(out, c, 1, 4, 4);
        if (c.bits(1, 4, 4) != 0) gw2022_app_spec_err(out, r, gw2022_app_spec_req(QStringLiteral("0")));
    } else {
        // 表10 byte1 bit4-7 应答状态:当前固定为 0
        const int i = gw2022_app_spec_add(out, c, trl::L_en("应答状态 [4b]"), QString::number(c.bits(1, 4, 4)), 1, 1);
        if (c.bits(1, 4, 4) != 0) gw2022_app_spec_err(out, i, gw2022_app_spec_req(QStringLiteral("0")));
    }
    const int ip = gw2022_app_spec_add(out, c, trl::L_en("转发数据的规约类型 [4b]"), gw2022_app_spec_proto(proto), 2, 1);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(4, 0, 16)), 4, 2);
    if (dir == static_cast<int>(GW_2022_AppDirection::Downlink)) {
        gw2022_app_spec_add(out, c, trl::L_en("设备超时时间"),
                     QString::number(c.u8(6)) + trl::L(" (单位 100ms，采集器为电能表的两倍)"), 6, 1);
        if (concurrent) {
            gw2022_app_spec_add(out, c, trl::L_en("报文间间隔 [10ms]"), QString::number(c.u8(7)), 7, 1);
        } else {
            gw2022_app_spec_add(out, c, trl::L_en("方向位 [1b]"), gw2022_app_spec_enum(0, {{0, trl::L("下行")}}), 7, 1);
            gw2022_app_spec_rsv(out, c, 7, 1, 7);
        }
    } else if (concurrent) {
        gw2022_app_spec_add(out, c, trl::L_en("报文应答状态 [16b]"), gw2022_app_spec_hexnum(c.bits(6, 0, 16), 4), 6, 2);
    } else {
        gw2022_app_spec_rsv(out, c, 6, 0, 8);
        gw2022_app_spec_add(out, c, trl::L_en("方向位 [1b]"), gw2022_app_spec_enum(1, {{1, trl::L("上行")}}), 7, 1);
        gw2022_app_spec_rsv(out, c, 7, 1, 7);
    }
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 8); return true; }
    gw2022_app_spec_body(out, c, il, ip, proto, trl::L_en("转发数据"), 8, dlen);
    return true;
}

// ---- 0x0004 校时(HDC1.0-4.3 表25,仅下行):报文头 4B(表未写数值,按布局 byte0-3)----
static bool gw2022_app_spec_time_sync(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 4);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(2, 4, 12);
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    gw2022_app_spec_rsv(out, c, 2, 0, 4);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("数据长度 [12b]"), QString::number(dlen), 2, 2);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 4); return true; }
    gw2022_app_spec_body(out, c, il, -1, 0, trl::L_en("数据(DATA)"), 4, dlen);
    return true;
}

// ---- 0x0006 通信测试(HDC1.0-4.3 表32,仅下行,STA 不应答):报文头 4B ----
static bool gw2022_app_spec_comm_test(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 4);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(2, 4, 12);
    const int proto = (int)c.bits(2, 0, 4);
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    const int ip = gw2022_app_spec_add(out, c, trl::L_en("转发数据的规约类型 [4b]"), gw2022_app_spec_proto(proto), 2, 1);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 4); return true; }
    gw2022_app_spec_body(out, c, il, ip, proto, trl::L_en("转发数据"), 4, dlen);
    return true;
}

// ---- 0x0008 事件上报(HDC1.0-4.3 表26-31;上下行同格式,报文头 12B,数据自 byte12)----
// 1.0 模块触发事件类型只有 1-4(表30 位图 / 表31 地址);类型 5 温度越限 1.0 无、仅 HDC2.0-4.3 表14 有:
// 按 2.0 表14 解析,并在「STA上报事件类型」值后追加「(HDC2.0 定义)」标记(只标记,不标红;同报文 ID 规则)。
static bool gw2022_app_spec_event(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int dir = (int)c.bits(1, 4, 1);
    const int func = (int)c.bits(1, 6, 6);
    const int dlen = (int)c.bits(2, 4, 12);
    gw2022_app_spec_add(out, c, trl::L_en("方向位 [1b]"),
                 gw2022_app_spec_enum(dir, {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    gw2022_app_spec_add(out, c, trl::L_en("启动位 [1b]"),
                 gw2022_app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("来自从动站")}, {1, trl::L("来自启动站")}}), 1, 1);
    const int ifn = gw2022_app_spec_add(out, c, trl::L_en("功能码 [6b]"), dir == static_cast<int>(GW_2022_AppDirection::Downlink)
        ? gw2022_app_spec_enum(func, {{1, trl::L("CCO 应答确认给 STA")}, {2, trl::L("CCO 下发允许事件主动上报给 STA")},
                               {3, trl::L("CCO 下发禁止事件主动上报给 STA")}, {4, trl::L("CCO 应答事件缓存区满给 STA")}})
        : gw2022_app_spec_enum(func, {{1, trl::L("STA 主动上报事件给 CCO(电表触发)")},
                               {2, trl::L("STA 主动上报事件给 CCO(模块触发)")},
                               {3, trl::L("STA 主动上报事件给 CCO(采集器触发)")}}), 1, 2);
    // 表29:下行功能码 1-4,上行 1-3;不符 ⇒ 标红,数据域结构未定义按 hex
    const bool func_ok = func >= static_cast<int>(GW_2022_EventFuncDownlink::AckConfirm) && func <= (dir == static_cast<int>(GW_2022_AppDirection::Uplink) ? static_cast<int>(GW_2022_EventFuncUplink::CollectorTriggered) : static_cast<int>(GW_2022_EventFuncDownlink::CacheFullAck));
    if (!func_ok) gw2022_app_spec_err(out, ifn, gw2022_app_spec_req(dir ? QStringLiteral("1-3") : QStringLiteral("1-4")));
    const int il = gw2022_app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(4, 0, 16)), 4, 2);
    gw2022_app_spec_add(out, c, trl::L_en("电能表地址"), meter_addr_str(c.bits(6, 0, 48)), 6, 6);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12); return true; }
    const int avail = c.n - 12;
    if (dlen != avail)
        gw2022_app_spec_err(out, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(dlen).arg(avail));
    if (dlen > avail) { gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12); return true; }
    const int lim = 12 + dlen;
    const int type = dlen >= 1 ? c.u8(12) : 0;
    if (dlen == 0) {
        // 无数据域
    } else if (!func_ok) {
        gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12, lim);
    } else if (dir == static_cast<int>(GW_2022_AppDirection::Uplink) && func == static_cast<int>(GW_2022_EventFuncUplink::MeterTriggered)) {
        // HDC1.0-4.3 §5.5:电表触发的事件数据 = 电能表主动上报事件状态字报文(无规约类型字段,透传 hex)
        gw2022_app_spec_tail(out, c, trl::L_en("电能表事件数据"), 12, lim);
    } else if (dir == static_cast<int>(GW_2022_AppDirection::Downlink) || type < static_cast<int>(GW_2022_StaEventType::PowerOffBitmap) || type > static_cast<int>(GW_2022_StaEventType::TempOverLimit)) {
        // 下行报文中无数据(HDC1.0-4.3 §5.5);下行数据域与其他事件类型在 HDC1.0/2.0-4.3 中均未定义:原文 hex
        gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12, lim);
    } else {
        QVector<MsduFieldNode> g;
        QString tv = gw2022_app_spec_enum(type, {{1, trl::L("停电事件(位图)")}, {2, trl::L("上电事件(位图)")},
                                          {3, trl::L("停电事件(地址)")}, {4, trl::L("上电事件(地址)")},
                                          {5, trl::L("温度越限事件")}});
        if (type == static_cast<int>(GW_2022_StaEventType::TempOverLimit)) tv += QStringLiteral(" %1").arg(trl::L("(HDC2.0 定义)"));
        const int it = gw2022_app_spec_add(g, c, trl::L_en("STA上报事件类型"), tv, 12, 1, lim);
        if (type <= static_cast<int>(GW_2022_StaEventType::PowerOnBitmap)) {
            // 表30:起始 TEI(13-14) + 节点位图(15 起,第 1 个 bit 代表起始 TEI);仅列 bit=1
            if (dlen < 3) {
                gw2022_app_spec_err(g, it, trl::L("事件数据长度 %1 字节，不足 HDC1.0-4.3 表30 固定部分 3 字节").arg(dlen));
                gw2022_app_spec_tail(g, c, gw2022_app_spec_unparsed(), 13, lim);
            } else {
                const int start = (int)c.bits(13, 0, 16);
                gw2022_app_spec_add(g, c, trl::L_en("发生事件站点起始TEI"), QString::number(start), 13, 2, lim);
                if (dlen > 3) {
                    const int ib = gw2022_app_spec_addv(g, c, trl::L_en("发生事件的节点位图"),
                                                gw2022_app_spec_hex(c, 15, dlen - 3), 15, dlen - 3, lim);
                    QVector<MsduFieldNode> bm;
                    for (int i = 0; i < (dlen - 3) * 8; ++i) {
                        if (!c.bits(15 + i / 8, i % 8, 1)) continue;
                        gw2022_app_spec_add(bm, c, QStringLiteral("TEI %1 [1b]").arg(start + i),
                                     trl::L("在位图(第%1字节)").arg(i / 8), 15 + i / 8, 1, lim);
                    }
                    g[ib].children = bm;
                }
            }
        } else if (type <= static_cast<int>(GW_2022_StaEventType::PowerOnAddress)) {   // 表31 地址方式(类型 3/4)
            if (dlen < 3) {
                gw2022_app_spec_err(g, it, trl::L("事件数据长度 %1 字节，不足 HDC1.0-4.3 表31 固定部分 3 字节").arg(dlen));
                gw2022_app_spec_tail(g, c, gw2022_app_spec_unparsed(), 13, lim);
            } else {
                const int cnt = (int)c.bits(13, 0, 16);
                const int ic = gw2022_app_spec_add(g, c, trl::L_en("发生事件的电表个数"), QString::number(cnt), 13, 2, lim);
                if (dlen != 3 + 7 * cnt) {
                    // 表31 个数与长度不符:无法确定逐表边界 ⇒ 个数标红,自 byte15 起未解析
                    gw2022_app_spec_err(g, ic, trl::L("电表个数 %1 与数据长度 %2 不符(HDC1.0-4.3 表31 应为 3+7×个数)").arg(cnt).arg(dlen));
                    gw2022_app_spec_tail(g, c, gw2022_app_spec_unparsed(), 15, lim);
                } else {
                    for (int i = 0; i < cnt; ++i) {
                        const int off = 15 + 7 * i;
                        const int m = gw2022_app_spec_grp(g, trl::L_en("电表[%1]").arg(i + 1) + QStringLiteral(" [7B]"));
                        QVector<MsduFieldNode> mk;
                        gw2022_app_spec_add(mk, c, trl::L_en("电表地址"), meter_addr_str(c.bits(off, 0, 48)), off, 6, lim);
                        gw2022_app_spec_add(mk, c, trl::L_en("带电状态"),
                                     gw2022_app_spec_enum(c.u8(off + 6), {{0, trl::L("停电")}, {1, trl::L("未停电")}}), off + 6, 1, lim);
                        g[m].children = mk;
                    }
                }
            }
        } else {
            // HDC2.0-4.3 表14:发生事件站点地址 6B + 上报温度 BCD 2B(XXX.X ℃,小端在前)= 9B(含类型)
            if (dlen != 9)
                gw2022_app_spec_err(g, it, trl::L("温度越限事件数据长度 %1 字节，HDC2.0-4.3 表14 应为 9 字节").arg(dlen));
            if (dlen < 9) {
                gw2022_app_spec_tail(g, c, gw2022_app_spec_unparsed(), 13, lim);
            } else {
                gw2022_app_spec_add(g, c, trl::L_en("发生事件站点地址"), meter_addr_str(c.bits(13, 0, 48)), 13, 6, lim);
                const int t = gw2022_app_spec_bcd16(c, 19);
                if (t < 0) {
                    const int iT = gw2022_app_spec_add(g, c, trl::L_en("上报温度"), gw2022_app_spec_hex(c, 19, 2), 19, 2, lim);
                    gw2022_app_spec_err(g, iT, trl::L("上报温度 BCD 编码非法"));
                } else {
                    gw2022_app_spec_add(g, c, trl::L_en("上报温度"), QStringLiteral("%1.%2 ℃").arg(t / 10).arg(t % 10), 19, 2, lim);
                }
                gw2022_app_spec_tail(g, c, gw2022_app_spec_extra_name(), 21, lim);
            }
        }
        // 事件数据为纯分组(无字节映射),名后标注数据域实际字节数。
        const int ig = gw2022_app_spec_grp(out, trl::L_en("事件数据") + QStringLiteral(" [%1B]").arg(dlen));
        out[ig].children = g;
    }
    if (dlen < avail) gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), lim);
    return true;
}

// ---- 0x0011 查询从节点注册结果(HDC1.0-4.3 表17 下行,报文头按布局 20 / 表20 + 图11 上行,按布局 36)----
// 两向无方向位,以报文头长度区分(规约分别写明取值)。
static bool gw2022_app_spec_reg_query(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    int hlen = 0;
    const int h = gw2022_app_spec_head_var(out, c, {20, 36}, hlen);
    if (h <= static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch);
    const bool up = (hlen == 36);
    // 表17/表20 byte1 bit5-7 从节点注册参数:取值应为 0(表19)
    if (!up) {
        gw2022_app_spec_add(out, c, trl::L_en("强制应答标志 [1b]"),
                     gw2022_app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("STA 正在搜表不应答，搜表完成应答")},
                                                          {1, trl::L("强制应答")}}), 1, 1);
    } else {
        gw2022_app_spec_add(out, c, trl::L_en("状态字段 [1b]"),
                     gw2022_app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("STA 搜表完成")}, {1, trl::L("STA 正在搜表")}}), 1, 1);
    }
    const int ipar = gw2022_app_spec_add(out, c, trl::L_en("从节点注册参数 [3b]"), QString::number(c.bits(1, 5, 3)), 1, 1);
    if (c.bits(1, 5, 3) != 0) gw2022_app_spec_err(out, ipar, gw2022_app_spec_req(QStringLiteral("0")));
    if (!up) {
        gw2022_app_spec_rsv(out, c, 2, 0, 16);
        gw2022_app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(4, 0, 32)), 4, 4);
        gw2022_app_spec_add(out, c, trl::L_en("源MAC地址"), mac_str(c.bits(8, 0, 48)), 8, 6);
        gw2022_app_spec_add(out, c, trl::L_en("目的MAC地址"), mac_str(c.bits(14, 0, 48)), 14, 6);
        gw2022_app_spec_extra(out, c, 20);
        return true;
    }
    const int cnt = c.u8(2);
    const int ic = gw2022_app_spec_add(out, c, trl::L_en("电能表数量"), QString::number(cnt), 2, 1);
    gw2022_app_spec_add(out, c, trl::L_en("产品类型"),
                 gw2022_app_spec_enum(c.u8(3), {{0, trl::L("电能表")}, {1, trl::L("I型采集器")}, {2, trl::L("II型采集器")}}), 3, 1);
    gw2022_app_spec_add(out, c, trl::L_en("设备地址"), meter_addr_str(c.bits(4, 0, 48)), 4, 6);
    gw2022_app_spec_add(out, c, trl::L_en("设备ID"), mac_str(c.bits(10, 0, 48)), 10, 6);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(16, 0, 32)), 16, 4);
    gw2022_app_spec_rsv(out, c, 20, 0, 32);
    gw2022_app_spec_add(out, c, trl::L_en("源MAC地址"), mac_str(c.bits(24, 0, 48)), 24, 6);
    gw2022_app_spec_add(out, c, trl::L_en("目的MAC地址"), mac_str(c.bits(30, 0, 48)), 30, 6);
    // 图11:每只电能表 8B = 电能表地址 6B + 规约类型 1B(表22)+ 模块类型 4bit(表23)+ 保留 4bit
    if (!gw2022_app_spec_count(out, c, ic, cnt, 36, 8 * cnt, trl::L_en("电能表列表"))) return true;
    for (int i = 0; i < cnt; ++i) {
        const int off = 36 + 8 * i;
        const int m = gw2022_app_spec_grp(out, trl::L_en("电能表[%1]").arg(i + 1));
        QVector<MsduFieldNode> mk;
        gw2022_app_spec_add(mk, c, trl::L_en("电能表地址"), meter_addr_str(c.bits(off, 0, 48)), off, 6);
        gw2022_app_spec_add(mk, c, trl::L_en("规约类型"), gw2022_app_spec_proto(c.u8(off + 6)), off + 6, 1);
        gw2022_app_spec_add(mk, c, trl::L_en("模块类型 [4b]"),
                     gw2022_app_spec_enum((int)c.bits(off + 7, 0, 4), {{0, trl::L("电能表通信模块")},
                                                                       {1, trl::L("I型采集器通信模块")},
                                                                       {2, trl::L("II型采集器")}}), off + 7, 1);
        gw2022_app_spec_rsv(mk, c, off + 7, 4, 4);
        out[m].children = mk;
    }
    gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 36 + 8 * cnt);
    return true;
}

// ---- 0x0012 启动从节点注册(HDC1.0-4.3 表14,按布局 8)/ 0x0013 停止从节点注册(表24,按布局 8);仅下行 ----
static bool gw2022_app_spec_reg_start_stop(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, bool start) {
    const int h = gw2022_app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    if (start) {
        // 表14:强制应答标志固定为 0(表15),从节点注册参数固定为 1(表16)
        const int f = gw2022_app_spec_add(out, c, trl::L_en("强制应答标志 [1b]"),
                     gw2022_app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("非强制应答")}, {1, trl::L("强制应答")}}), 1, 1);
        if (c.bits(1, 4, 1) != 0) gw2022_app_spec_err(out, f, gw2022_app_spec_req(QStringLiteral("0")));
        const int p = gw2022_app_spec_add(out, c, trl::L_en("从节点注册参数 [3b]"), QString::number(c.bits(1, 5, 3)), 1, 1);
        if (c.bits(1, 5, 3) != 1) gw2022_app_spec_err(out, p, gw2022_app_spec_req(QStringLiteral("1")));
    } else {
        gw2022_app_spec_rsv(out, c, 1, 4, 4);
    }
    gw2022_app_spec_rsv(out, c, 2, 0, 16);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(4, 0, 32)), 4, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 8);
    else gw2022_app_spec_extra(out, c, 8);
    return true;
}

// ---- 0x0030-0x0036 升级(HDC1.0-4.3 表37-47)----
// 报文头长度表中未写数值,按「报文头(除数据域外)」= 该表固定字段的字节数:
// 表37=20 表38=8 表39=12 表40=12 表41=12 表42=4 表44=8 表45=12 表46=8。
// 勘误(docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md):表41 试运行时间字节号原文 8-12 → 8-11;
// §5.9.1.6 报文ID「0x033」→ 0x0033;表44 前文「下行」→「上行」;表45 题名「开始升级上行…」→「查询站点升级状态上行…」。
static int gw2022_app_spec_upg_id(QVector<MsduFieldNode>& out, const Gw2022AppSpecCtx& c, int off) {
    return gw2022_app_spec_add(out, c, trl::L_en("升级ID"), gw2022_app_spec_hexnum(c.bits(off, 0, 32), 8), off, 4);
}
static bool gw2022_app_spec_upg_start(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    int hlen = 0;
    const int h = gw2022_app_spec_head_var(out, c, {8, 20}, hlen);
    if (h <= static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch);
    if (hlen == 8) {   // 表44 上行(表前文字原文误作「开始升级下行报文数据字段如表44所示」,按 §5.9.2 上行及表44 题名更正为上行)
        gw2022_app_spec_rsv(out, c, 1, 4, 4);
        gw2022_app_spec_rsv(out, c, 2, 0, 8);
        const int rc = c.u8(3);
        gw2022_app_spec_add(out, c, trl::L_en("开始升级结果码"),
                     QStringLiteral("%1 - %2").arg(rc).arg(rc == static_cast<int>(GW_2022_UpgradeStartResult::Success) ? trl::L("处理成功") : trl::L("处理失败")), 3, 1);
        gw2022_app_spec_upg_id(out, c, 4);
        gw2022_app_spec_extra(out, c, 8);
        return true;
    }
    // 表37 下行:升级ID 不应为 0;升级块大小允许取值 100/200/300/400
    const int blk = (int)c.bits(10, 0, 16);
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    gw2022_app_spec_rsv(out, c, 2, 0, 16);
    const int iid = gw2022_app_spec_upg_id(out, c, 4);
    if (c.bits(4, 0, 32) == 0) gw2022_app_spec_err(out, iid, gw2022_app_spec_req(trl::L("非 0")));
    gw2022_app_spec_add(out, c, trl::L_en("升级时间窗"), QStringLiteral("%1 min").arg(c.bits(8, 0, 16)), 8, 2);
    const int ib = gw2022_app_spec_add(out, c, trl::L_en("升级块大小"), QStringLiteral("%1 B").arg(blk), 10, 2);
    if (blk != 100 && blk != 200 && blk != 300 && blk != 400)
        gw2022_app_spec_err(out, ib, gw2022_app_spec_req(QStringLiteral("100/200/300/400")));
    gw2022_app_spec_add(out, c, trl::L_en("升级文件大小"), QStringLiteral("%1 B").arg(c.bits(12, 0, 32)), 12, 4);
    gw2022_app_spec_add(out, c, trl::L_en("文件CRC校验"), gw2022_app_spec_hexnum(c.bits(16, 0, 32), 8), 16, 4);
    gw2022_app_spec_extra(out, c, 20);
    return true;
}
static bool gw2022_app_spec_upg_stop(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {   // 表38,仅下行
    const int h = gw2022_app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    gw2022_app_spec_rsv(out, c, 2, 0, 16);
    gw2022_app_spec_upg_id(out, c, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 8);
    else gw2022_app_spec_extra(out, c, 8);
    return true;
}
static bool gw2022_app_spec_upg_data(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {   // 表39(0x0033 同 HDC1.0-4.3 §5.9.1.6;该节报文ID原文笔误「0x033」,按表2 / HDC2.0 §5.8.1.6 更正为 0x0033 =
// 传输文件数据(单播转本地广播);原文句中名称写「单播」与表2 矛盾,按表2)
    const int h = gw2022_app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int sz = (int)c.bits(2, 0, 16);
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("数据块大小"), QStringLiteral("%1 B").arg(sz), 2, 2);
    gw2022_app_spec_upg_id(out, c, 4);
    gw2022_app_spec_add(out, c, trl::L_en("数据块编号"), QString::number(c.bits(8, 0, 32)), 8, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12); return true; }
    gw2022_app_spec_body(out, c, il, -1, 0, trl::L_en("数据块"), 12, sz);
    return true;
}
static bool gw2022_app_spec_upg_status(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int tei_dir) {
    // 表40 下行 / 表45 上行(表45 题名原文误作「开始升级上行报文数据字段说明」,按图29 上下文更正为
    // 「查询站点升级状态上行报文数据字段说明」):两向报文头均为 12B 且无方向位,按 MSDU 原始源/目的 TEI 判定
    const int h = gw2022_app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    if (tei_dir < 0) return gw2022_app_spec_dir_bad(out, c, QString(), gw2022_app_spec_no_dir(), 1);
    const int n = (int)c.bits(2, 0, 16);
    if (tei_dir == static_cast<int>(GW_2022_AppDirection::Downlink)) {
        gw2022_app_spec_rsv(out, c, 1, 4, 4);
        gw2022_app_spec_add(out, c, trl::L_en("连续查询的块数"), n == static_cast<int>(GW_2022_QueryBlockCount::AllBlocks)
                     ? QStringLiteral("%1 - %2").arg(n).arg(trl::L("查询所有的块状态")) : QString::number(n), 2, 2);
        gw2022_app_spec_add(out, c, trl::L_en("起始块号"), QString::number(c.bits(4, 0, 32)), 4, 4);
        gw2022_app_spec_upg_id(out, c, 8);
        if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12);
        else gw2022_app_spec_extra(out, c, 12);
        return true;
    }
    gw2022_app_spec_add(out, c, trl::L_en("升级状态 [4b]"),
                 gw2022_app_spec_enum((int)c.bits(1, 4, 4), {{0, trl::L("空闲态")}, {1, trl::L("接收进行态")},
                                                      {2, trl::L("接收完成态")}, {3, trl::L("升级进行态")},
                                                      {4, trl::L("试运行态")}}), 1, 1);
    const int ic = gw2022_app_spec_add(out, c, trl::L_en("有效块数"), QString::number(n), 2, 2);
    gw2022_app_spec_add(out, c, trl::L_en("起始块号"), QString::number(c.bits(4, 0, 32)), 4, 4);
    gw2022_app_spec_upg_id(out, c, 8);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12); return true; }
    // 表45(查询站点升级状态上行)/ §5.9.2.4.5:位图从第 0 比特起按有效块数计,字节数 = ⌈有效块数/8⌉
    const int bm = (n + 7) / 8;
    if (!gw2022_app_spec_count(out, c, ic, n, 12, bm, trl::L_en("位图"))) return true;
    if (bm > 0) gw2022_app_spec_addv(out, c, trl::L_en("位图"), gw2022_app_spec_hex(c, 12, bm), 12, bm);
    gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 12 + bm);
    return true;
}
static bool gw2022_app_spec_upg_exec(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {   // 表41,仅下行(试运行时间字节号原文笔误 8-12,按比特位 0-31 / 32 比特及 HDC2.0-4.3 表21 更正为 8-11)
    const int h = gw2022_app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    gw2022_app_spec_add(out, c, trl::L_en("等待复位时间"), QStringLiteral("%1 s").arg(c.bits(2, 0, 16)), 2, 2);
    gw2022_app_spec_upg_id(out, c, 4);
    const quint64 trial = c.bits(8, 0, 32);
    gw2022_app_spec_add(out, c, trl::L_en("试运行时间"), trial == 0
                 ? QStringLiteral("0 s - %1").arg(trl::L("不需要试运行")) : QStringLiteral("%1 s").arg(trial), 8, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12);
    else gw2022_app_spec_extra(out, c, 12);
    return true;
}
// 表43 信息列表元素 ID 含义
static QString gw2022_app_spec_info_id(int id) {
    return QStringLiteral("0x%1 - %2").arg(id, 2, 16, QChar('0')).arg(
        id == static_cast<int>(GW_2022_NodeInfoElementId::VendorId) ? trl::L("厂商编号") : id == static_cast<int>(GW_2022_NodeInfoElementId::VersionInfo) ? trl::L("版本信息") :
        id == static_cast<int>(GW_2022_NodeInfoElementId::Bootloader) ? QStringLiteral("Bootloader") : id == static_cast<int>(GW_2022_NodeInfoElementId::Crc32) ? QStringLiteral("CRC-32") :
        id == static_cast<int>(GW_2022_NodeInfoElementId::FileLength) ? trl::L("文件长度") : id == static_cast<int>(GW_2022_NodeInfoElementId::ProductType) ? trl::L("产品类型") : trl::L("保留"));
}
static bool gw2022_app_spec_upg_info(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    int hlen = 0;
    const int h = gw2022_app_spec_head_var(out, c, {4, 8}, hlen);
    if (h <= static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch);
    const int n = c.u8(3);
    if (hlen == 4) {   // 表42 下行:信息列表 n 个 1B 元素 ID
        gw2022_app_spec_rsv(out, c, 1, 4, 12);
        const int ic = gw2022_app_spec_add(out, c, trl::L_en("信息列表元素个数"), QString::number(n), 3, 1);
        if (!gw2022_app_spec_count(out, c, ic, n, 4, n, trl::L_en("信息列表"))) return true;
        if (n > 0) {
            const int g = gw2022_app_spec_grp(out, trl::L_en("信息列表"));
            QVector<MsduFieldNode> k;
            for (int i = 0; i < n; ++i)
                gw2022_app_spec_add(k, c, trl::L_en("元素ID[%1]").arg(i + 1), gw2022_app_spec_info_id(c.u8(4 + i)), 4 + i, 1);
            out[g].children = k;
        }
        gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 4 + n);
        return true;
    }
    // 表46/47 上行:n 个(元素ID 1B + 元素数据长度 1B + 元素数据),须恰好铺满;
    // 表43 已定义长度的元素(0x00/0x01 2B、0x02 1B、0x03/0x04 4B、0x05 1B)长度不符 ⇒ 长度标红,数据按 hex
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    gw2022_app_spec_rsv(out, c, 2, 0, 8);
    const int ic = gw2022_app_spec_add(out, c, trl::L_en("信息数据列表元素个数"), QString::number(n), 3, 1);
    gw2022_app_spec_upg_id(out, c, 4);
    int off = 8;
    for (int i = 0; i < n; ++i) {
        if (off + 2 > c.n) {
            gw2022_app_spec_err(out, ic, trl::L("信息元素[%1]越界：需要 %2 字节，实际 %3 字节").arg(i + 1).arg(off + 2).arg(c.n));
            gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), off);
            return true;
        }
        const int id = c.u8(off), len = c.u8(off + 1);
        const int g = gw2022_app_spec_grp(out, trl::L_en("信息元素[%1]").arg(i + 1));
        QVector<MsduFieldNode> k;
        gw2022_app_spec_add(k, c, trl::L_en("元素ID"), gw2022_app_spec_info_id(id), off, 1);
        const int il = gw2022_app_spec_add(k, c, trl::L_en("元素数据长度"), QString::number(len), off + 1, 1);
        const int d = off + 2;
        if (d + len > c.n) {
            gw2022_app_spec_err(k, il, trl::L("信息元素[%1]越界：需要 %2 字节，实际 %3 字节").arg(i + 1).arg(d + len).arg(c.n));
            gw2022_app_spec_tail(k, c, gw2022_app_spec_unparsed(), d);
            out[g].children = k;
            return true;
        }
        const int want = (id == static_cast<int>(GW_2022_NodeInfoElementId::VendorId) || id == static_cast<int>(GW_2022_NodeInfoElementId::VersionInfo)) ? 2 : (id == static_cast<int>(GW_2022_NodeInfoElementId::Bootloader) || id == static_cast<int>(GW_2022_NodeInfoElementId::ProductType)) ? 1
                       : (id == static_cast<int>(GW_2022_NodeInfoElementId::Crc32) || id == static_cast<int>(GW_2022_NodeInfoElementId::FileLength)) ? 4 : -1;
        QString v;
        bool bad_ver = false;
        if (want >= 0 && len != want) {
            gw2022_app_spec_err(k, il, trl::L("信息元素 0x%1 数据长度 %2 与 HDC1.0-4.3 表43 规定 %3 字节不符")
                                    .arg(id, 2, 16, QChar('0')).arg(len).arg(want));
            v = gw2022_app_spec_hex(c, d, len);
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::VendorId)) {
            // 厂商编号 2 字节 ASCII(按传输顺序);含不可打印字节(畸形帧 NUL/控制字符/高位)时改出 hex,不把原始字节放进节点值
            const auto pr = [&](int o) { return c.u8(o) >= 0x20 && c.u8(o) <= 0x7E; };
            v = (pr(d) && pr(d + 1)) ? QString::fromLatin1(c.b.mid(d, 2)) : gw2022_app_spec_hex(c, d, 2);
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::Bootloader)) {
            v = QString::number(c.u8(d));               // Bootloader 1 字节 BIN
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::Crc32)) {
            v = gw2022_app_spec_hexnum(c.bits(d, 0, 32), 8);   // CRC-32
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::FileLength)) {
            v = QString::number(c.bits(d, 0, 32));      // 文件长度
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::ProductType)) {
            v = gw2022_app_spec_enum(c.u8(d), {{0, trl::L("电能表")}, {1, trl::L("I型采集器")}, {2, trl::L("II型采集器")}});
        } else if (id == static_cast<int>(GW_2022_NodeInfoElementId::VersionInfo)) {
            // 版本信息 2 字节 BCD(HDC1.0-4.3 表43 未细分):HDC2.0-4.3 表22「硬件版本号和软件版本号各占一个字节」;
            // Ron 2026-12-15 裁定:不拆硬件/软件字节,两字节按传输顺序合成一个 hex 显示,如 01 02 ⇒「0x0102 - 硬件 & 软件版本号」;
            // 长度须为 2(上方已校验);任一字节非 BCD ⇒ 原文 hex 并标红
            const int hw = c.u8(d), sw = c.u8(d + 1);
            if (bcd2dec((quint8)hw) < 0 || bcd2dec((quint8)sw) < 0) { v = gw2022_app_spec_hex(c, d, len); bad_ver = true; }
            else v = QStringLiteral("0x%1%2 - %3").arg(hw, 2, 16, QChar('0')).arg(sw, 2, 16, QChar('0')).arg(trl::L("硬件 & 软件版本号"));
        } else {
            v = gw2022_app_spec_hex(c, d, len);                // 保留元素:原文
        }
        if (len > 0) {
            const int iv = gw2022_app_spec_addv(k, c, trl::L_en("元素数据"), v, d, len);
            if (bad_ver) gw2022_app_spec_err(k, iv, trl::L("版本信息 BCD 编码非法"));
        }
        out[g].children = k;
        off = d + len;
    }
    // 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if (off < c.n)
        gw2022_app_spec_err(out, ic, trl::L("数量 %1 需 %2 字节，实际剩余 %3 字节").arg(n).arg(off - 8).arg(c.n - 8));
    gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), off);
    return true;
}

// ---- 0x0040 抄控器-CCO(HDC1.0-4.3 表69;上下行同格式,无版本号/报文头长度;报文头 3B)----
// 协议类型取值空间与表7 不同(0 = Q/GDW 10376.2),非 645/698,报文内容只出 hex。
static bool gw2022_app_spec_ctrl_cco(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    if (c.n < 3) return gw2022_app_spec_short(c, 3);
    const int len = (int)c.bits(1, 0, 16);
    gw2022_app_spec_add(out, c, trl::L_en("协议类型"), gw2022_app_spec_enum(c.u8(0), {{0, trl::L("Q/GDW 10376.2—2019 协议")}}), 0, 1);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("报文长度"), QString::number(len), 1, 2);
    gw2022_app_spec_body(out, c, il, -1, 0, trl::L_en("报文内容"), 3, len);
    return true;
}
// ---- 0x0041 抄控器数据透传串口转发(HDC1.0-4.3 表72;上下行同格式;报文头 12B)----
// 协议类型仅定义 0 = 透明传输;报文内容按公共模块自动识别 645/698/DLMS/Modbus(用户 2026-12-13 20:02 裁定),
// 识别不出只出 hex、不标红。
static bool gw2022_app_spec_ctrl_serial(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    if (c.n < 12) return gw2022_app_spec_short(c, 12);
    const int len = (int)c.bits(10, 0, 16);
    const int ip = gw2022_app_spec_add(out, c, trl::L_en("协议类型"), gw2022_app_spec_enum(c.u8(0), {{0, trl::L("透明传输")}}), 0, 1);
    gw2022_app_spec_add(out, c, trl::L_en("启动标志 [1b]"),
                 gw2022_app_spec_enum((int)c.bits(1, 0, 1), {{0, trl::L("无需转发到串口")}, {1, trl::L("需要转发到串口")}}), 1, 1);
    gw2022_app_spec_rsv(out, c, 1, 1, 7);
    const quint64 baud = c.bits(2, 0, 32);
    gw2022_app_spec_add(out, c, trl::L_en("串口波特率"), baud == 0
                 ? QStringLiteral("0 - %1").arg(trl::L("默认波特率")) : QString::number(baud), 2, 4);
    gw2022_app_spec_rsv(out, c, 6, 0, 32);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("报文长度"), QString::number(len), 10, 2);
    gw2022_app_spec_body(out, c, il, ip, -1, trl::L_en("报文内容"), 12, len);   // 报文内容自动识别(proto = -1)
    return true;
}

// ---- 0x00A1 台区户变关系识别(HDC1.0-4.3 表49-61;报文头 12B,数据长度 = 载荷剩余)----
// 台区特征信息序列(表58-60):保留 1B + 第一/二/三出线报告数量各 1B + 2B×(数量之和)。
// 返回序列末(不含);序列不完整 ⇒ 已标红并输出未解析数据,返回 -1
// phase = 报文头采集相位(byte1 bit6-7):1/2/3 ⇒ 仅该出线有效,其余出线固定仍发但为脏数据,
// 其出线组标「非有效相线」,特征值 BCD 非法不标红(Ron 2026-12-14 裁定);0 ⇒ 三条出线都有效
static int gw2022_app_spec_seq(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, int off, int feature, int si,
                        int dlen, int need_before, int phase) {
    if (off + 4 > c.n) {
        const int i = gw2022_app_spec_addv(out, c, trl::L_en("台区特征信息序列%1").arg(si), gw2022_app_spec_hex(c, off, c.n - off),
                                   off, c.n - off);
        gw2022_app_spec_err(out, i, trl::L("台区特征信息序列%1不足 4 字节").arg(si));
        return -1;
    }
    const int cnt = c.u8(off + 1) + c.u8(off + 2) + c.u8(off + 3);
    const int g = gw2022_app_spec_grp(out, trl::L_en("台区特征信息序列%1").arg(si));
    QVector<MsduFieldNode> k;
    gw2022_app_spec_rsv(k, c, off, 0, 8);
    gw2022_app_spec_add(k, c, trl::L_en("第一出线报告数量"), QString::number(c.u8(off + 1)), off + 1, 1);
    gw2022_app_spec_add(k, c, trl::L_en("第二出线报告数量"), QString::number(c.u8(off + 2)), off + 2, 1);
    gw2022_app_spec_add(k, c, trl::L_en("第三出线报告数量"), QString::number(c.u8(off + 3)), off + 3, 1);
    if (off + 4 + 2 * cnt > c.n) {
        // 报告数量之和超出剩余:序列标红,数值部分未解析
        gw2022_app_spec_err(out, g, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节")
                                 .arg(dlen).arg(need_before + 4 + 2 * cnt));
        gw2022_app_spec_tail(k, c, gw2022_app_spec_unparsed(), off + 4);
        out[g].children = k;
        return -1;
    }
    int p = off + 4;
    for (int line = 0; line < 3; ++line) {
        const int lc = c.u8(off + 1 + line);
        if (lc == 0) continue;
        const bool dirty = phase != static_cast<int>(GW_2022_AreaCollectPhase::Default) && phase != line + 1;
        const QString ln = trl::L_en("第%1出线").arg(line + 1);
        const int lg = gw2022_app_spec_grp(k, dirty ? QStringLiteral("%1 (%2)").arg(ln, trl::L_en("非有效相线")) : ln);
        QVector<MsduFieldNode> lk;
        for (int i = 0; i < lc; ++i, p += 2) {
            QString v;
            bool bad = false;
            if (feature == static_cast<int>(GW_2022_AreaFeatureType::Voltage)) {         // 表58:BCD XXX.X(V)
                const int x = gw2022_app_spec_bcd16(c, p);
                bad = x < 0;
                v = bad ? gw2022_app_spec_hex(c, p, 2) : QStringLiteral("%1.%2 V").arg(x / 10).arg(x % 10);
            } else if (feature == static_cast<int>(GW_2022_AreaFeatureType::Frequency)) {  // 表59:BCD XX.XX(Hz)
                const int x = gw2022_app_spec_bcd16(c, p);
                bad = x < 0;
                v = bad ? gw2022_app_spec_hex(c, p, 2)
                        : QStringLiteral("%1.%2 Hz").arg(x / 100).arg(x % 100, 2, 10, QChar('0'));
            } else {                    // 表60:有符号 16bit,与 20ms 的偏差,单位 1/3125000 s
                v = QString::number((qint16)c.bits(p, 0, 16)) + trl::L(" (单位 1/3125000 s)");
            }
            const char* pre = feature == static_cast<int>(GW_2022_AreaFeatureType::Voltage) ? "V" : feature == static_cast<int>(GW_2022_AreaFeatureType::Frequency) ? "F" : "T";
            const int iv = gw2022_app_spec_add(lk, c, QStringLiteral("%1%2").arg(QLatin1String(pre)).arg(i + 1), v, p, 2);
            if (bad && !dirty) gw2022_app_spec_err(lk, iv, trl::L("台区特征值 BCD 编码非法"));
        }
        k[lg].children = lk;
    }
    out[g].children = k;
    return p;
}
static bool gw2022_app_spec_area(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int feature = c.u8(10);
    const int ctype = c.u8(11);
    const int dlen = c.n - 12;
    gw2022_app_spec_add(out, c, trl::L_en("方向位 [1b]"),
                 gw2022_app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    gw2022_app_spec_add(out, c, trl::L_en("启动位 [1b]"),
                 gw2022_app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("来自从动站")}, {1, trl::L("来自启动站")}}), 1, 1);
    const int phase = (int)c.bits(1, 6, 2);
    gw2022_app_spec_add(out, c, trl::L_en("采集相位 [2b]"),
                 gw2022_app_spec_enum(phase, {{0, trl::L("默认相位")}, {1, trl::L("CCO 第一出线相位")},
                                                      {2, trl::L("CCO 第二出线相位")}, {3, trl::L("CCO 第三出线相位")}}), 1, 1);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(2, 0, 16)), 2, 2);
    gw2022_app_spec_add(out, c, trl::L_en("MAC地址"), mac_str(c.bits(4, 0, 48)), 4, 6);   // 表49/表53:按传输顺序(大端)显示
    gw2022_app_spec_add(out, c, trl::L_en("特征类型"),
                 gw2022_app_spec_enum(feature, {{1, trl::L("工频电压特征")}, {2, trl::L("工频频率特征")},
                                         {3, trl::L("工频周期特征")}}), 10, 1);
    const int ict = gw2022_app_spec_add(out, c, trl::L_en("采集类型"),
                 gw2022_app_spec_enum(ctype, {{1, trl::L("台区特征采集启动")}, {2, trl::L("台区特征信息收集")},
                                       {3, trl::L("台区特征信息告知")}, {4, trl::L("台区判别结果查询")},
                                       {5, trl::L("台区判别结果信息")}}), 11, 1);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 12); return true; }
    if (ctype == static_cast<int>(GW_2022_AreaCollectType::Start) || ctype == static_cast<int>(GW_2022_AreaCollectType::ResultInfo)) {
        // 表56 = 8B / 表61 = 10B:长度不符 ⇒ 采集类型标红;不足则数据 hex,多出则按表解析 + 多余字节
        const int need = ctype == static_cast<int>(GW_2022_AreaCollectType::Start) ? 8 : 10;
        if (dlen != need)
            gw2022_app_spec_err(out, ict, (ctype == static_cast<int>(GW_2022_AreaCollectType::Start)
                ? trl::L("台区特征采集启动数据长度 %1 字节，HDC1.0-4.3 表56 应为 8 字节")
                : trl::L("台区判别结果信息数据长度 %1 字节，HDC1.0-4.3 表61 应为 10 字节")).arg(dlen));
        if (dlen < need) { gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12); return true; }
        const int g = gw2022_app_spec_grp(out, trl::L_en("数据(DATA)"));
        QVector<MsduFieldNode> k;
        if (ctype == static_cast<int>(GW_2022_AreaCollectType::Start)) {
            gw2022_app_spec_add(k, c, trl::L_en("起始NTB"), QString::number(c.bits(12, 0, 32)), 12, 4);
            gw2022_app_spec_add(k, c, trl::L_en("采集周期"), QStringLiteral("%1 s").arg(c.u8(16)), 16, 1);
            gw2022_app_spec_add(k, c, trl::L_en("采集数量"), QString::number(c.u8(17)), 17, 1);
            gw2022_app_spec_add(k, c, trl::L_en("采集序列号"), QString::number(c.u8(18)), 18, 1);
            gw2022_app_spec_rsv(k, c, 19, 0, 8);
        } else {
            gw2022_app_spec_add(k, c, QStringLiteral("TEI"), QString::number(c.bits(12, 0, 16)), 12, 2);
            gw2022_app_spec_add(k, c, trl::L_en("台区判别过程结束标志"),
                         gw2022_app_spec_enum(c.u8(14), {{0, trl::L("识别进行中")}, {1, trl::L("识别过程结束")}}), 14, 1);
            gw2022_app_spec_add(k, c, trl::L_en("台区识别结果"),
                         gw2022_app_spec_enum(c.u8(15), {{0, trl::L("识别结果未知")}, {1, trl::L("是本台区")},
                                                  {2, trl::L("不是本台区")}}), 15, 1);
            gw2022_app_spec_add(k, c, trl::L_en("正确隶属CCO地址"), mac_str(c.bits(16, 0, 48)), 16, 6);
        }
        out[g].children = k;
        gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 12 + need);
        return true;
    }
    if (ctype == static_cast<int>(GW_2022_AreaCollectType::InfoCollect) || ctype == static_cast<int>(GW_2022_AreaCollectType::ResultQuery)) {
        if (dlen != 0) {
            gw2022_app_spec_err(out, ict, trl::L("采集类型 %1 数据域应为空，实际 %2 字节").arg(ctype).arg(dlen));
            gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 12);
        }
        return true;
    }
    if (ctype == static_cast<int>(GW_2022_AreaCollectType::InfoNotify) && feature >= static_cast<int>(GW_2022_AreaFeatureType::Voltage) && feature <= static_cast<int>(GW_2022_AreaFeatureType::Period)) {   // 表57-60
        if (dlen < 8) {
            gw2022_app_spec_err(out, ict, trl::L("台区特征信息告知数据长度 %1 字节，不足 HDC1.0-4.3 表57 固定部分 8 字节").arg(dlen));
            gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12);
            return true;
        }
        const int mode = (int)c.bits(12, 12, 2);
        const int g = gw2022_app_spec_grp(out, trl::L_en("数据(DATA)"));
        QVector<MsduFieldNode> k;
        gw2022_app_spec_add(k, c, QStringLiteral("TEI [12b]"), QString::number(c.bits(12, 0, 12)), 12, 2);
        // 表57 采集方式:16bit 字的 bit12-13(即 byte13 bit4-5);保留标 13-15 与位宽 2 矛盾,按位宽取 bit14-15
        gw2022_app_spec_add(k, c, trl::L_en("采集方式 [2b]"),
                     gw2022_app_spec_enum(mode, {{1, trl::L("下降沿采集")}, {2, trl::L("上升沿采集")},
                                          {3, trl::L("双沿采集")}}), 13, 1);
        gw2022_app_spec_rsv(k, c, 13, 6, 2);
        gw2022_app_spec_add(k, c, trl::L_en("采集序列号"), QString::number(c.u8(14)), 14, 1);
        // 表57(HDC2.0-4.3 表31)「告知总数量 = 台区特征信息序列包含的数据个数」,按 Ron 2026-12-14 裁定:
        // 采集相位 0 ⇒ 三条出线都有效,应等于该序列三条出线报告数量之和;1/2/3 ⇒ 仅该出线有效,应等于该出线报告数量。
        // 双沿采集序列1、序列2 各自与告知总数量比对(不相加);不符 ⇒ 告知总数量标红写明采集相位与应有值;
        // 序列头不足 4 字节(报告数量未知)不比对
        const int tot = c.u8(15);
        const int itot = gw2022_app_spec_add(k, c, trl::L_en("告知总数量"), QString::number(tot), 15, 1);
        const auto check_tot = [&](int so, int si) {
            if (so + 4 > c.n) return;
            const int want = phase == static_cast<int>(GW_2022_AreaCollectPhase::Default) ? c.u8(so + 1) + c.u8(so + 2) + c.u8(so + 3) : c.u8(so + phase);
            if (want == tot) return;
            if (phase == static_cast<int>(GW_2022_AreaCollectPhase::Default))
                gw2022_app_spec_err(k, itot, trl::L("采集相位 0（三条出线均有效）：告知总数量 %1 应等于台区特征信息序列%2三条出线报告数量之和 %3")
                                     .arg(tot).arg(si).arg(want));
            else
                gw2022_app_spec_err(k, itot, trl::L("采集相位 %1（仅第%1出线有效）：告知总数量 %2 应等于台区特征信息序列%3第%1出线报告数量 %4")
                                     .arg(phase).arg(tot).arg(si).arg(want));
        };
        check_tot(20, 1);
        gw2022_app_spec_add(k, c, trl::L_en("起始采集NTB1"), QString::number(c.bits(16, 0, 32)), 16, 4);
        int p = gw2022_app_spec_seq(k, c, 20, feature, 1, dlen, 8, phase);
        // 表57:仅工频周期双沿采集带 起始采集NTB2 + 序列2
        if (p >= 0 && feature == static_cast<int>(GW_2022_AreaFeatureType::Period) && mode == static_cast<int>(GW_2022_AreaCollectMode::BothEdges)) {
            if (p + 4 > c.n) {
                // 起始采集NTB2 不足 4 字节或完全缺失(序列1 恰好结束于载荷末尾):一律出该节点并标红
                // (缺失时 0 字节、无高亮,同 gw2022_app_spec_seq 对恰好缺失序列头的口径),序列2 随之缺失
                const int i = gw2022_app_spec_add(k, c, trl::L_en("起始采集NTB2"), gw2022_app_spec_hex(c, p, c.n - p),
                                                  p, c.n - p);
                gw2022_app_spec_err(k, i, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节")
                                              .arg(dlen).arg(p + 4 - 12));
                p = -1;
            } else {
                gw2022_app_spec_add(k, c, trl::L_en("起始采集NTB2"), QString::number(c.bits(p, 0, 32)), p, 4);
                check_tot(p + 4, 2);
                p = gw2022_app_spec_seq(k, c, p + 4, feature, 2, dlen, p + 4 - 12, phase);
            }
        }
        out[g].children = k;
        if (p >= 0 && p < c.n) {
            const int i = gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), p);
            gw2022_app_spec_err(out, i, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节").arg(dlen).arg(p - 12));
        }
        return true;
    }
    // 采集类型/特征类型为保留值:数据域结构未定义,原文 hex
    gw2022_app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12);
    return true;
}

// ---- 0x00A2 查询ID信息(HDC1.0-4.3 表63 下行 / 表65 上行,表67 芯片ID,表68 设备类型)----
static bool gw2022_app_spec_query_id(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    if (c.n < 2) return gw2022_app_spec_short(c, 4);
    const int dir = (int)c.bits(1, 4, 1);
    const int idt = (int)c.bits(1, 5, 3);
    int hlen = 4;
    if (dir == static_cast<int>(GW_2022_AppDirection::Downlink)) {
        const int h = gw2022_app_spec_head(out, c, 4);
        if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
        hlen = h;   // 0 = 报文头长度不符
    } else {
        // 表65 报文头(除数据域外)含不含「ID长度N」未写明:接受 4/5;ID长度N 在 byte4,实际须 ≥ 5
        if (c.n < 5) return gw2022_app_spec_short(c, 5);
        int hl = 0;
        const int h = gw2022_app_spec_head_var(out, c, {4, 5}, hl);
        if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
        if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) {
            // 报文头长度不在取值表(4/5,按规约取值不放宽)内 ⇒ 规则③:已能确定的字段(方向位/ID类型/报文序号,位置固定与头长无关)
           // 照常输出,其后自 byte4「未解析数据」(head_var 已出的 byte1 起未解析数据撤回)
            if (!out.isEmpty() && app_field_size::strip_size_suffix(out.last().name) == gw2022_app_spec_unparsed()) out.removeLast();
            hlen = 0;
        }
    }
    gw2022_app_spec_add(out, c, trl::L_en("方向位 [1b]"), gw2022_app_spec_enum(dir, {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    gw2022_app_spec_add(out, c, trl::L_en("ID类型 [3b]"),
                 gw2022_app_spec_enum(idt, {{0, trl::L("模块ID(同历史扩展协议兼容)")}, {1, trl::L("芯片ID")},
                                     {2, trl::L("模块ID")}}), 1, 1);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(2, 0, 16)), 2, 2);
    if (dir == static_cast<int>(GW_2022_AppDirection::Downlink) || hlen == 0) {
        if (hlen == 0) gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 4);
        else gw2022_app_spec_extra(out, c, 4);
        return true;
    }
    const int n = c.u8(4);
    const int in = gw2022_app_spec_add(out, c, trl::L_en("ID长度N"), QString::number(n), 4, 1);
    const int want = idt == static_cast<int>(GW_2022_QueryIdType::ChipId) ? 24 : (idt == static_cast<int>(GW_2022_QueryIdType::ModuleIdCompat) || idt == static_cast<int>(GW_2022_QueryIdType::ModuleId)) ? 11 : -1;   // 表65:芯片ID 24B,模块ID 11B
    if (want >= 0 && n != want) gw2022_app_spec_err(out, in, gw2022_app_spec_req(QString::number(want)));
    // ID信息 N 字节 + 设备类型 1B
    const int avail = c.n - 5;
    if (n + 1 > avail) {
        gw2022_app_spec_err(out, in, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(n).arg(qMax(0, avail - 1)));
        gw2022_app_spec_tail(out, c, trl::L_en("ID信息"), 5);
        return true;
    }
    if (idt == static_cast<int>(GW_2022_QueryIdType::ChipId) && n == 24) {
        // 表67 芯片ID信息格式:字节号 1 基 → 载荷偏移 5 + (字节号-1)
        const int g = gw2022_app_spec_addv(out, c, trl::L_en("ID信息"), gw2022_app_spec_hex(c, 5, n), 5, n);
        QVector<MsduFieldNode> k;
        gw2022_app_spec_add(k, c, trl::L_en("固定值(字节1-3)"), gw2022_app_spec_hex(c, 5, 3), 5, 3);
        gw2022_app_spec_add(k, c, trl::L_en("固定值(字节4-6，中国电力科学研究院)"), gw2022_app_spec_hex(c, 8, 3), 8, 3);
        gw2022_app_spec_add(k, c, trl::L_en("设备类型"),
                     gw2022_app_spec_enum(c.u8(11), {{1, trl::L("窄带载波通信单元")}, {2, trl::L("高速载波通信单元")},
                                              {3, trl::L("双模通信单元")}}), 11, 1);
        gw2022_app_spec_add(k, c, trl::L_en("厂商代码"), gw2022_app_spec_hex(c, 12, 2), 12, 2);
        gw2022_app_spec_add(k, c, trl::L_en("芯片型号"), gw2022_app_spec_hex(c, 14, 2), 14, 2);
        gw2022_app_spec_add(k, c, trl::L_en("设备序列号"), gw2022_app_spec_hex(c, 16, 5), 16, 5);
        gw2022_app_spec_add(k, c, trl::L_en("校验码"), gw2022_app_spec_hex(c, 21, 8), 21, 8);
        out[g].children = k;
    } else if (n > 0) {
        gw2022_app_spec_addv(out, c, trl::L_en("ID信息"), gw2022_app_spec_hex(c, 5, n), 5, n);
    }
    gw2022_app_spec_add(out, c, trl::L_en("设备类型"),
                 gw2022_app_spec_enum(c.u8(5 + n), {{1, trl::L("抄控器")}, {2, trl::L("终端本地通信单元")},
                                             {3, trl::L("单相电表通信单元")}, {4, trl::L("中继器")},
                                             {5, trl::L("II型采集器")}, {6, trl::L("I型采集器单元")},
                                             {7, trl::L("三相电表通信单元")}}), 5 + n, 1);
    // 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if (6 + n < c.n)
        gw2022_app_spec_err(out, in, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(n).arg(c.n - 6));
    gw2022_app_spec_tail(out, c, gw2022_app_spec_extra_name(), 6 + n);
    return true;
}

// ---- 0x00A3 精准校时(HDC1.0-4.3 表62,仅下行;报文头 8B)----
static bool gw2022_app_spec_precise_time(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(1, 4, 12);
    const int il = gw2022_app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 1, 2);
    gw2022_app_spec_add(out, c, trl::L_en("报文序号 [8b]"), QString::number(c.u8(3)), 3, 1);
    gw2022_app_spec_add(out, c, QStringLiteral("NTB"), QString::number(c.bits(4, 0, 32)), 4, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 8); return true; }
    gw2022_app_spec_body(out, c, il, -1, 0, trl::L_en("数据(DATA)"), 8, dlen);
    return true;
}

/// 本组按规约解析的业务 ID 及其报文端口号(HDC1.0-4.3 表2);不在本组返回 0
static int gw2022_app_spec_port(quint16 bid) {
    switch (static_cast<GW_2022_AppBid>(bid)) {
        case GW_2022_AppBid::TERMINAL_METER_READING: case GW_2022_AppBid::ROUTER_METER_READING: case GW_2022_AppBid::TERMINAL_CONCURRENT_METER_READING: case GW_2022_AppBid::TIME_SYNC: case GW_2022_AppBid::COMM_TEST: case GW_2022_AppBid::EVENT_REPORT:
        case GW_2022_AppBid::QUERY_SLAVE_REGISTRATION: case GW_2022_AppBid::START_SLAVE_REGISTRATION: case GW_2022_AppBid::STOP_SLAVE_REGISTRATION: case GW_2022_AppBid::METER_CONTROLLER_CCO: case GW_2022_AppBid::METER_CONTROLLER_SERIAL_FORWARDING:
        case GW_2022_AppBid::TRANSFORMER_AREA_RELATION: case GW_2022_AppBid::QUERY_ID_INFO: case GW_2022_AppBid::PRECISE_TIME_SYNC:
            return static_cast<int>(GW_2022_PortNum::MANAGEMENT_METER_READING);
        case GW_2022_AppBid::START_UPGRADE: case GW_2022_AppBid::STOP_UPGRADE: case GW_2022_AppBid::TRANSFER_FILE_DATA: case GW_2022_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: case GW_2022_AppBid::QUERY_NODE_UPGRADE_STATUS: case GW_2022_AppBid::EXECUTE_UPGRADE: case GW_2022_AppBid::QUERY_NODE_INFO:
            return static_cast<int>(GW_2022_PortNum::UPGRADE);
        default:
            return 0;
    }
}
/// 仅有下行报文的业务 ID(规约写明 STA 不应答/无上行报文)
static bool gw2022_app_spec_downlink_only(quint16 bid) {
    switch (static_cast<GW_2022_AppBid>(bid)) {
        case GW_2022_AppBid::TIME_SYNC: case GW_2022_AppBid::COMM_TEST: case GW_2022_AppBid::START_SLAVE_REGISTRATION: case GW_2022_AppBid::STOP_SLAVE_REGISTRATION: case GW_2022_AppBid::STOP_UPGRADE: case GW_2022_AppBid::TRANSFER_FILE_DATA:
        case GW_2022_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: case GW_2022_AppBid::EXECUTE_UPGRADE: case GW_2022_AppBid::PRECISE_TIME_SYNC:
            return true;
        default:
            return false;
    }
}

/// 安全机制非明文 ⇒ 整体回退原因(安全机制 = 报文 ID 高 4bit,HDC1.0-4.3 / HDC2.0-4.3 表2 同义)
static QString gw2022_app_spec_sec_why(int sec_mode) {
    return trl::L("安全机制为 %1(非明文)，载荷不按明文结构解析").arg(sec_mode);
}
/// 端口号不符:APP 头 PortNum 字段标红写明原因(载荷结构由业务 ID 决定;解析成功与整体回退均标)
static void gw2022_app_spec_mark_port(QVector<MsduFieldNode>& nodes, const QString& why) {
    if (why.isEmpty()) return;
    for (auto& pc : nodes)
        if (pc.name.startsWith(QStringLiteral("Port Number"))) {
            pc.severity = static_cast<quint8>(GW_2022_FieldSeverity::Error);
            pc.value += QStringLiteral(" (%1)").arg(why);
        }
}

/// 按规约解析一帧应用层载荷。tei_dir:MSDU 原始源 TEI=1 ⇒ 0(下行),原始目的 TEI=1 ⇒ 1(上行),否则 -1。
/// 返回 false = 整体回退(c.why 为原因,out 作废);c.port_err 非空 = 端口号不符(调用方标在 APP 头 PortNum 上)。
static bool gw2022_app_spec_parse(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c, quint16 bid,
                           int port, int sec_mode, int tei_dir) {
    // 端口号先于安全机制判定:整体回退(非明文/载荷短于报文头)时端口号不符照样由调用方标红
    if (port != gw2022_app_spec_port(bid))
        c.port_err = trl::L("报文端口号 0x%1 与 HDC1.0-4.3 表2 规定 0x%2 不符")
                         .arg(port, 2, 16, QChar('0')).arg(gw2022_app_spec_port(bid), 2, 16, QChar('0'));
    if (sec_mode != static_cast<int>(GW_2022_SecurityMode::Plain))
        return c.fail(gw2022_app_spec_sec_why(sec_mode));
    if (gw2022_app_spec_downlink_only(bid) && tei_dir == static_cast<int>(GW_2022_AppDirection::Uplink))
        return gw2022_app_spec_dir_bad(out, c, trl::L("上行"), trl::L("规约未定义该报文的上行格式"), 0);
    // 仅下行报文:方向无法判定(源/目的 TEI 均非 CCO)与 0x0003 并发抄表/0x0034 同口径:「传输方向」标红 + 未解析数据(复核意见四,2026-12-14)
    // 0x0033 本地广播除外:由 STA 转发(原始源 TEI 为 STA、目的为广播),源/目的均非 CCO 是正常情形
    if (gw2022_app_spec_downlink_only(bid) && bid != static_cast<int>(GW_2022_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST) && tei_dir < 0)
        return gw2022_app_spec_dir_bad(out, c, QString(), gw2022_app_spec_no_dir(), 0);
    switch (static_cast<GW_2022_AppBid>(bid)) {
        case GW_2022_AppBid::TERMINAL_METER_READING: case GW_2022_AppBid::ROUTER_METER_READING: case GW_2022_AppBid::TERMINAL_CONCURRENT_METER_READING: return gw2022_app_spec_meter_read(out, c, bid, tei_dir);
        case GW_2022_AppBid::TIME_SYNC: return gw2022_app_spec_time_sync(out, c);
        case GW_2022_AppBid::COMM_TEST: return gw2022_app_spec_comm_test(out, c);
        case GW_2022_AppBid::EVENT_REPORT: return gw2022_app_spec_event(out, c);
        case GW_2022_AppBid::QUERY_SLAVE_REGISTRATION: return gw2022_app_spec_reg_query(out, c);
        case GW_2022_AppBid::START_SLAVE_REGISTRATION: return gw2022_app_spec_reg_start_stop(out, c, true);
        case GW_2022_AppBid::STOP_SLAVE_REGISTRATION: return gw2022_app_spec_reg_start_stop(out, c, false);
        case GW_2022_AppBid::START_UPGRADE: return gw2022_app_spec_upg_start(out, c);
        case GW_2022_AppBid::STOP_UPGRADE: return gw2022_app_spec_upg_stop(out, c);
        case GW_2022_AppBid::TRANSFER_FILE_DATA: case GW_2022_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: return gw2022_app_spec_upg_data(out, c);
        case GW_2022_AppBid::QUERY_NODE_UPGRADE_STATUS: return gw2022_app_spec_upg_status(out, c, tei_dir);
        case GW_2022_AppBid::EXECUTE_UPGRADE: return gw2022_app_spec_upg_exec(out, c);
        case GW_2022_AppBid::QUERY_NODE_INFO: return gw2022_app_spec_upg_info(out, c);
        case GW_2022_AppBid::METER_CONTROLLER_CCO: return gw2022_app_spec_ctrl_cco(out, c);
        case GW_2022_AppBid::METER_CONTROLLER_SERIAL_FORWARDING: return gw2022_app_spec_ctrl_serial(out, c);
        case GW_2022_AppBid::TRANSFORMER_AREA_RELATION: return gw2022_app_spec_area(out, c);
        case GW_2022_AppBid::QUERY_ID_INFO: return gw2022_app_spec_query_id(out, c);
        case GW_2022_AppBid::PRECISE_TIME_SYNC: return gw2022_app_spec_precise_time(out, c);
        default: return c.fail(QString());
    }
}

/// 整体回退:回退原因 + 载荷原文 hex(两者同高亮整个载荷);载荷为空时只留原因
static void gw2022_app_spec_fallback(QVector<MsduFieldNode>& out, const QString& why, const QByteArray& b,
                              int app_base, bool event_pkt) {
    MsduFieldNode w;
    w.name = trl::L_en("(回退为原文)");
    w.value = why;
    if (!b.isEmpty()) { w.rel_start = app_base; w.rel_len = int(b.size()); }
    app_field_size::annotate_raw(w);   // 「(回退为原文) [NB]」
    out.append(w);
    if (b.isEmpty()) return;
    MsduFieldNode raw;
    raw.name = event_pkt ? QStringLiteral("EventPacket Payload") : QStringLiteral("Payload");
    raw.value = QString(b.toHex(' '));
    raw.rel_start = app_base;
    raw.rel_len   = int(b.size());
    app_field_size::annotate_raw(raw);   // 「Payload [NB]」/「EventPacket Payload [NB]」
    out.append(raw);
}


// ================= HDC1.0-4.3 表2 没有、仅 HDC2.0-4.3 表2 有的报文 ID(用户 2026-12-12 规则) =================
// 用户原话:「HDC 1.0没有的报文ID，且只有HDC 2.0有可以使用2.0解析，但是要在报文ID字段树中标记出2.0」。
// 清单(HDC2.0-4.3 表2 有、HDC1.0-4.3 表2 无):0x0005 单向业务报文(表57,上行表16)、0x00E2 分钟采集任务配置
// (表41-43)、0x00E3 分钟采集任务数据读取(表44/45)、0x00E5 多用户应用聚合帧(表58/59)、0x00E6 告警温度门限配置
// (表60,上行表16)、0x00E7 采集任务数据汇聚读取/设置(表46-52)、0x00E8 数据项抄读汇聚(表53-56)。
// 解析方式与 GW_2026 当前对该 ID 的解析逐节点对等(0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8 为原有内联标注口径,
// 0x00E6 下行为表60 标红/局部 hex 口径),在 GW_2022 本地独立复制(gw2022_app_hdc20_* / gw2022_app_spec_temp_threshold),
// 不调用 GW_2026 代码(协议解耦);报文 ID 字段(PacketID)值后追加「(HDC2.0 定义)」标记(只标记,不标红)。
// 非标 ID(0x00B0-0x00B3/0x00C1/0x00CC)、1.0 表2 有但无格式的 0x00A0/0x00A4 不属此类,保持载荷 hex。
/// 仅 HDC2.0-4.3 表2 有的 ID 的保留字段节点名(docs/CODING_STYLE.md 字段树保留字段命名:RSV + 序号,禁 Reserved 全称)。
/// 先出占位名「RSV# [Nb]」,整条报文解析完后由 gw2022_app_hdc20_rsv_number 按出现顺序(字段树先序)从 0 编号,
/// Lua 侧 gw2022_app_spec.hdc20_rsv / hdc20_rsv_number 同口径。
static QString gw2022_app_hdc20_rsv(int bits) { return QStringLiteral("RSV# [%1b]").arg(bits); }
static void gw2022_app_hdc20_rsv_walk(QVector<MsduFieldNode>& nodes, int& n) {
    for (auto& nd : nodes) {
        if (nd.name.startsWith(QStringLiteral("RSV# ")))
            nd.name = QStringLiteral("RSV%1").arg(n++) + nd.name.mid(4);
        gw2022_app_hdc20_rsv_walk(nd.children, n);
    }
}
/// 对 nodes[from..] 按出现顺序给占位 RSV 编号
static void gw2022_app_hdc20_rsv_number(QVector<MsduFieldNode>& nodes, int from) {
    int n = 0;
    for (int i = from; i < nodes.size(); ++i) {
        if (nodes[i].name.startsWith(QStringLiteral("RSV# ")))
            nodes[i].name = QStringLiteral("RSV%1").arg(n++) + nodes[i].name.mid(4);
        gw2022_app_hdc20_rsv_walk(nodes[i].children, n);
    }
}

/// 仅 HDC2.0-4.3 表2 有(HDC1.0-4.3 表2 无)的业务报文 ID
static bool gw2022_app_hdc20_only(quint16 bid) {
    switch (static_cast<GW_2022_AppBid>(bid)) {
        case GW_2022_AppBid::UNIDIRECTIONAL_SERVICE: case GW_2022_AppBid::MINUTE_COLLECT_TASK_CONFIG: case GW_2022_AppBid::MINUTE_COLLECT_TASK_READ: case GW_2022_AppBid::MULTI_USER_AGGREGATE_FRAME: case GW_2022_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: case GW_2022_AppBid::COLLECT_TASK_AGGREGATE_RW: case GW_2022_AppBid::DATA_ITEM_AGGREGATE_READ:
            return true;
        default:
            return false;
    }
}

// 应用层报文公共头(HDC2.0-4.3 应用层报文头,逐表布局见 表16/41/44/57/58/60 等):
// byte0 bits0-5 协议版本号(应=1);
// byte0 bits6-7 + byte1 bits0-3 报文头长度(6bit,各表期望值不同,取值应为 2/4/6/8/14/15/16/20/23);
// byte1 bits4-7 由各表另行定义(保留/方向位/重试标志),由各分支按其表渲染。
// 返回报文头长度(6bit);载荷不足 2B 时返回 -1 且不加节点。
static int gw2022_app_hdc20_head(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2) return -1;
    const int ver  = (int)get_bits(b, 0, 0, 6);
    const int hlen = (int)get_bits(b, 0, 6, 6);
    MsduFieldNode f;
    f.name = trl::L_en("协议版本号 [6b]");
    f.value = QStringLiteral("%1%2").arg(ver).arg(
        ver == static_cast<int>(GW_2022_AppProtocolVersion::Current) ? QString() : trl::L(" (异常,规约应为 %1)").arg(1));
    f.rel_start = app_base; f.rel_len = 1;
    out.append(f);
    f.name = trl::L_en("报文头长度 [6b]");
    f.value = QString::number(hlen);
    f.rel_start = app_base; f.rel_len = 2;
    out.append(f);
    return hlen;
}

// 方向位节点(byte1 bit4,0=下行/1=上行):按方向位分派的分支显式展示
static void gw2022_app_hdc20_dir_bit(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2) return;
    const quint64 d = get_bits(b, 1, 4, 1);
    MsduFieldNode f;
    f.name = trl::L_en("方向位 [1b]");
    f.value = QStringLiteral("%1 - %2").arg(d).arg(d ? trl::L("上行") : trl::L("下行"));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
}

// 应用层异常统一内联标注:在同层最后一个名为 name(已本地化)的字段值后追加 note。
// 找不到时退化为追加一个同名节点,保证异常不丢。
static void gw2022_app_hdc20_annotate(QVector<MsduFieldNode>& out, const QString& name, const QString& note) {
    for (int i = out.size() - 1; i >= 0; --i) {
        if (out[i].name == name) { out[i].value += note; return; }
    }
    MsduFieldNode f;
    f.name = name;
    f.value = note.trimmed();
    out.append(f);
}

// 报文头长度与规约期望值不符时在「报文头长度」值后内联标注(防御性解析,不影响后续字段)
static void gw2022_app_hdc20_hlen_anomaly(QVector<MsduFieldNode>& out, int hlen, int expect) {
    if (hlen < 0 || hlen == expect) return;
    gw2022_app_hdc20_annotate(out, trl::L_en("报文头长度 [6b]"),
                   trl::L(" (异常,规约应为 %1)").arg(expect));
}

// 确认/否认报文体(HDC2.0-4.3 表16):方向位(1,4,1) 确认位(1,5,1) 保留(1,6,2) + 报文序号(2,0,16)。
// GW_2022 中仅 0x0005(§5.15.2)、0x00E6(§5.17.2)的上行确认使用(0x0020 在 GW_2022 保持载荷 hex)。调用方保证 b.size() >= 4。
static void gw2022_app_hdc20_confirm_body(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    gw2022_app_hdc20_dir_bit(out, b, app_base);
    MsduFieldNode f;
    f.name = trl::L_en("确认位 [1b]");
    f.value = QStringLiteral("%1 - %2").arg(get_bits(b, 1, 5, 1)).arg(
        get_bits(b, 1, 5, 1) ? trl::L("确认") : trl::L("否认"));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
    f.name = gw2022_app_hdc20_rsv(2);
    f.value = QString::number(get_bits(b, 1, 6, 2));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
    f.name = trl::L_en("报文序号 [16b]");
    f.value = QString::number(get_bits(b, 2, 0, 16));
    f.rel_start = app_base + 2; f.rel_len = 2;
    out.append(f);
}

// 0x0005 / 0x00E6 上行(方向位=1):按表16 确认报文解析。返回 true 表示已按上行处理。
static bool gw2022_app_hdc20_uplink_confirm(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2 || get_bits(b, 1, 4, 1) == static_cast<int>(GW_2022_AppDirection::Downlink)) return false;
    MsduFieldNode n;
    n.name = trl::L_en("上行报文格式");
    n.value = trl::L("确认报文(HDC2.0-4.3 表16)");
    out.append(n);
    if (b.size() < 4) {
        gw2022_app_hdc20_head(out, b, app_base);
        add_truncated_node(out, truncated_note(4, b.size()));
        return true;
    }
    const int hlen = gw2022_app_hdc20_head(out, b, app_base);
    // 经此路径解析的报文同样是表16 确认报文,补表16 头长异常校验(期望值 4);已截断的短帧路径不加
    gw2022_app_hdc20_hlen_anomaly(out, hlen, 4);
    gw2022_app_hdc20_confirm_body(out, b, app_base);
    return true;
}

/// 6 字节 BCD 冻结时刻(YY-MM-DD-HH-MM-SS)→ "YY-MM-DD HH:MM:SS";非法 BCD 显示 "?"
static QString gw2022_app_hdc20_bcd_time(const QByteArray& six) {
    if (six.size() < 6) return QString();
    auto part = [](quint8 b) {
        const int v = bcd2dec(b);
        return v < 0 ? QStringLiteral("?") : QString::number(v).rightJustified(2, QChar('0'));
    };
    const quint8* q = reinterpret_cast<const quint8*>(six.constData());
    return QStringLiteral("%1-%2-%3 %4:%5:%6")
        .arg(part(q[0])).arg(part(q[1])).arg(part(q[2]))
        .arg(part(q[3])).arg(part(q[4])).arg(part(q[5]));
}

// ---- 0x00E6 告警温度门限配置下行(HDC2.0-4.3 表60;报文头长度 2,载荷定长 4B)----
// 上行(§5.17.2)为表16 确认报文,由调用方先经 gw2022_app_hdc20_uplink_confirm 分派(方向位=1),不经此处。
// 规则同本组:实际 < 2 ⇒ 整体回退;协议版本号≠1 / 报文头长度≠2 ⇒ 该字段标红,后者使数据起点不确定 ⇒
// byte2 起「未解析数据」;实际 2-3B ⇒ 报警门限值按实际字节出 hex 并标红;实际 > 4B ⇒「多余字节」标红;
// 数据 BCD 非法 ⇒ 报警门限值显示原文 hex 并标红(同 0x0008 表14 上报温度)。
static bool gw2022_app_spec_temp_threshold(QVector<MsduFieldNode>& out, Gw2022AppSpecCtx& c) {
    const int h = gw2022_app_spec_head(out, c, 2);
    if (h < static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) return false;
    gw2022_app_spec_rsv(out, c, 1, 4, 4);
    if (h == static_cast<int>(GW_2022_AppHeadState::HeadLenMismatch)) { gw2022_app_spec_tail(out, c, gw2022_app_spec_unparsed(), 2); return true; }
    const QString name = trl::L_en("报警门限值 [BCD XXX.X ℃]");
    const QString len_why = trl::L("载荷长度 %1 字节，按规约应为 %2 字节").arg(c.n).arg(4);
    if (c.n < 4) {
        const int i = gw2022_app_spec_addv(out, c, name, gw2022_app_spec_hex(c, 2, c.n - 2), 2, c.n - 2);
        gw2022_app_spec_err(out, i, len_why);
        return true;
    }
    // 小端在前:byte2 = 个位/小数位,byte3 = 百位/十位 ⇒ XXX.X
    const int t = gw2022_app_spec_bcd16(c, 2);
    if (t < 0) {
        const int i = gw2022_app_spec_add(out, c, name, gw2022_app_spec_hex(c, 2, 2), 2, 2);
        gw2022_app_spec_err(out, i, trl::L("报警门限值 BCD 编码非法"));
    } else {
        gw2022_app_spec_add(out, c, name, QStringLiteral("%1.%2 ℃").arg(t / 10).arg(t % 10), 2, 2);
    }
    gw2022_app_spec_extra(out, c, 4);
    return true;
}

/// HDC2.0-only 报文统一入口(按 GW_2026 当前该 ID 的解析方式本地复制;不调用 GW_2026 代码)。
/// 返回 false = 未按格式解析(调用方补载荷原文 hex,与 GW_2026 同口径)。
static bool gw2022_app_hdc20_parse(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base, quint16 business_id) {
    bool parsed = true;
    switch (static_cast<GW_2022_AppBid>(business_id)) {
    case GW_2022_AppBid::UNIDIRECTIONAL_SERVICE: {
        // 单向业务下发(HDC2.0-4.3 表57):规约类型(2,0,4) + 转发数据长度(2,4,4)+(3,0,8)=12b
        // + 报文序号(4,0,16);载荷(转发数据)自 byte6 起。
        // 上行(§5.15.2)为表16 确认报文:byte1 bit4 方向位=1 时按表16 解析(下行该位为保留=0)
        if (gw2022_app_hdc20_uplink_confirm(out, b, app_base)) break;
        if (b.size() < 6) { add_truncated_node(out, truncated_note(6, b.size())); parsed = false; break; }
        const int hlen = gw2022_app_hdc20_head(out, b, app_base);
        // HDC2.0-4.3 表57 未直接给报文头长度数值;固定布局为头 2B + 规约类型与长度 2B
        // + 报文序号 2B,转发数据自 byte6 起,故报文头长度(除数据长度外)期望为 6
        gw2022_app_hdc20_hlen_anomaly(out, hlen, 6);
        // 表57: byte1 bits4-7 保留
        {
            MsduFieldNode r;
            r.name = gw2022_app_hdc20_rsv(4);
            r.value = QString::number(get_bits(b, 1, 4, 4));
            r.rel_start = app_base + 1; r.rel_len = 1;
            out.append(r);
        }
        quint8 proto = (quint8)get_bits(b, 2, 0, 4);
        // get_bits 为 LSB-first:byte2 bit4-7 为低 4bit,byte3 为高 8bit
        const quint16 dlen = (quint16)get_bits(b, 2, 4, 12);
        MsduFieldNode f;
        f.name = trl::L_en("转发数据的规约类型 [4b]");
        f.value = QStringLiteral("%1 - %2").arg(proto).arg(
            proto == static_cast<int>(GW_2022_Hdc20MeterProtocol::Transparent) ? trl::L("透明传输") :
            proto == static_cast<int>(GW_2022_Hdc20MeterProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
            proto == static_cast<int>(GW_2022_Hdc20MeterProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
        f.rel_start = app_base + 2; f.rel_len = 1;
        out.append(f);
        f.name = trl::L_en("转发数据长度 [12b]");
        f.value = QString::number(dlen);
        f.rel_start = app_base + 2; f.rel_len = 2;
        out.append(f);
        f.name = trl::L_en("报文序号 [16b]");
        f.value = QString::number(get_bits(b, 4, 0, 16));
        f.rel_start = app_base + 4; f.rel_len = 2;
        out.append(f);
        f.name = trl::L_en("转发数据");
        const int dlen_avail = qMin<int>(dlen, b.size() - 6);
        f.value = QString(b.mid(6, dlen_avail).toHex(' '));
        f.rel_start = app_base + 6; f.rel_len = dlen_avail;
        f.name = app_field_size::annotate(f.name, false, f.rel_len, f.rel_len, true);   // 变长字节串「[NB]」
        out.append(f);
        if (dlen > dlen_avail) {
            add_truncated_node(out, truncated_note(6 + dlen, b.size()));
        } else if (dlen < b.size() - 6) {
            // 声明长度小于余量:多余尾字节未消费,标注(不静默丢弃)
            gw2022_app_hdc20_annotate(out, trl::L_en("转发数据长度 [12b]"),
                           trl::L(" (异常,实际余量 %1)").arg(b.size() - 6));
        }
        break;
    }
    case GW_2022_AppBid::MINUTE_COLLECT_TASK_CONFIG: {
        // 分钟采集任务配置(HDC2.0-4.3 表41-43):下行=报文头长度16,上行=15(无方向位);
        // 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3
        if (b.size() < 2) { parsed = false; break; }
        const int hdr_len = gw2022_app_hdc20_head(out, b, app_base);
        // HDC2.0-4.3 表41 下行报文头长度应为 16,表43 上行应为 15;
        // 既非 16 又非 15 时在报文头长度值后内联异常再置解析失败(与 0x00E7 兜底分支同口径)
        if (hdr_len != 16 && hdr_len != 15) {
            gw2022_app_hdc20_annotate(out, trl::L_en("报文头长度 [6b]"),
                           trl::L(" (异常,规约应为 %1)").arg(QStringLiteral("16/15")));
            parsed = false;
            break;
        }
        // 表41/43: byte1 bits4-7 保留(移到头长守卫之后:头长不符时不渲染)
        {
            MsduFieldNode r;
            r.name = gw2022_app_hdc20_rsv(4);
            r.value = QString::number(get_bits(b, 1, 4, 4));
            r.rel_start = app_base + 1; r.rel_len = 1;
            out.append(r);
        }
        if (hdr_len == 16) {
            // HDC2.0-4.3 表41/42 下行:报文序号(2-5) + 任务配置信息(6+):目的MAC/任务号/
            // byte13(启动删除+协议类型+表类型+保留)/采集周期/数据项个数n/n×(标识4B+回复长度1B)
            if (b.size() < 16) { add_truncated_node(out, truncated_note(16, b.size())); break; }
            {
                MsduFieldNode f;
                f.name = trl::L_en("报文序号 [32b]");
                f.value = QString::number(get_bits(b, 2, 0, 32));
                f.rel_start = app_base + 2; f.rel_len = 4;
                out.append(f);
            }
            auto& cfg = group(out, trl::L_en("任务配置信息"));
            {
                MsduFieldNode f;
                f.name = trl::L_en("目的MAC地址");
                f.value = mac_str(get_bits(b, 6, 0, 48));
                f.rel_start = app_base + 6; f.rel_len = 6;
                cfg.children.append(f);
                f.name = trl::L_en("任务号");
                const int task = (quint8)b[12];
                f.value = QStringLiteral("%1 - %2").arg(task).arg(
                    task == static_cast<int>(GW_2022_Hdc20TaskId::All) ? trl::L("全部任务") :
                    task <= static_cast<int>(GW_2022_Hdc20TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
                f.rel_start = app_base + 12; f.rel_len = 1;
                cfg.children.append(f);
                const quint8 b13 = (quint8)b[13];
                f.name = trl::L_en("启动/删除标志 [1b]");
                f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                    (b13 & 0x1) ? trl::L("启用") : trl::L("删除"));
                f.rel_start = app_base + 13; f.rel_len = 1;
                cfg.children.append(f);
                const int ptype = (b13 >> 1) & 0x7;
                f.name = trl::L_en("协议类型 [3b]");
                f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                    ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                    ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                f.rel_start = app_base + 13; f.rel_len = 1;
                cfg.children.append(f);
                const int mtype = (b13 >> 4) & 0x3;
                f.name = trl::L_en("表类型 [2b]");
                f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                    mtype == static_cast<int>(GW_2022_Hdc20MeterType::SinglePhase) ? trl::L("单相表") :
                    mtype == static_cast<int>(GW_2022_Hdc20MeterType::ThreePhase) ? trl::L("三相表") :
                    mtype == static_cast<int>(GW_2022_Hdc20MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
                f.rel_start = app_base + 13; f.rel_len = 1;
                cfg.children.append(f);
                f.name = gw2022_app_hdc20_rsv(2);
                f.value = QString::number((b13 >> 6) & 0x3);
                f.rel_start = app_base + 13; f.rel_len = 1;
                cfg.children.append(f);
                f.name = trl::L_en("采集周期");
                f.value = QStringLiteral("%1 min").arg((quint8)b[14]);
                f.rel_start = app_base + 14; f.rel_len = 1;
                cfg.children.append(f);
                const int n = (quint8)b[15];
                f.name = trl::L_en("数据项个数n");
                f.value = QString::number(n);
                f.rel_start = app_base + 15; f.rel_len = 1;
                cfg.children.append(f);
                // 表42 注2: 数据项个数 n 最大 16 个
                if (n > 16) {
                    gw2022_app_hdc20_annotate(cfg.children, trl::L("数据项个数n"),
                                   trl::L(" (异常,规约最大 %1)").arg(16));
                }
                const int n_parse = qMin(n, 16);
                // n_parse×(数据项标识4B + 回复长度1B)
                int off = 16;
                int i = 0;
                for (; i < n_parse && off + 5 <= b.size(); ++i) {
                    auto& ig = group(cfg.children,
                        trl::L_en("数据项[%1]").arg(i + 1));
                    MsduFieldNode f2;
                    f2.name = trl::L_en("数据项标识");
                    f2.value = QString(b.mid(off, 4).toHex(' '));
                    f2.rel_start = app_base + off; f2.rel_len = 4;
                    ig.children.append(f2);
                    f2.name = trl::L_en("数据项回复长度");
                    f2.value = QString::number((quint8)b[off + 4]);
                    f2.rel_start = app_base + off + 4; f2.rel_len = 1;
                    ig.children.append(f2);
                    off += 5;
                }
                // 循环提前停(已解析项数 < 声明项数)即真截断;恰好铺满不算
                if (i < n_parse)
                    add_truncated_node(cfg.children,
                        truncated_note(off + 5 * (n_parse - i), b.size()));
            }
        } else {  // hdr_len == 15:头长守卫已排除其他取值
            // HDC2.0-4.3 表43 上行:报文序号(2-5) + 源MAC(6-11) + 任务号(12) +
            // byte13(启动删除+结果+保留) + 采集周期(14)
            if (b.size() < 15) { add_truncated_node(out, truncated_note(15, b.size())); break; }
            {
                MsduFieldNode f;
                f.name = trl::L_en("报文序号 [32b]");
                f.value = QString::number(get_bits(b, 2, 0, 32));
                f.rel_start = app_base + 2; f.rel_len = 4;
                out.append(f);
                f.name = trl::L_en("源MAC地址");
                f.value = mac_str(get_bits(b, 6, 0, 48));
                f.rel_start = app_base + 6; f.rel_len = 6;
                out.append(f);
                f.name = trl::L_en("任务号");
                const int task = (quint8)b[12];
                f.value = QStringLiteral("%1 - %2").arg(task).arg(
                    task == static_cast<int>(GW_2022_Hdc20TaskId::All) ? trl::L("全部任务") :
                    task <= static_cast<int>(GW_2022_Hdc20TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
                f.rel_start = app_base + 12; f.rel_len = 1;
                out.append(f);
                const quint8 b13 = (quint8)b[13];
                f.name = trl::L_en("启动/删除标志 [1b]");
                f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                    (b13 & 0x1) ? trl::L("启用") : trl::L("删除"));
                f.rel_start = app_base + 13; f.rel_len = 1;
                out.append(f);
                f.name = trl::L_en("结果 [1b]");
                f.value = QStringLiteral("%1 - %2").arg((b13 >> 1) & 0x1).arg(
                    ((b13 >> 1) & 0x1) ? trl::L("设置失败") : trl::L("设置成功"));
                f.rel_start = app_base + 13; f.rel_len = 1;
                out.append(f);
                f.name = gw2022_app_hdc20_rsv(6);
                f.value = QString::number((b13 >> 2) & 0x3F);
                f.rel_start = app_base + 13; f.rel_len = 1;
                out.append(f);
                f.name = trl::L_en("采集周期");
                f.value = QStringLiteral("%1 min").arg((quint8)b[14]);
                f.rel_start = app_base + 14; f.rel_len = 1;
                out.append(f);
            }
        }
        break;
    }
    case GW_2022_AppBid::MINUTE_COLLECT_TASK_READ: {
        // 分钟采集任务数据读取(HDC2.0-4.3 表44/45):byte1 bit4 方向位(0下行/1上行)
        if (b.size() < 2) { parsed = false; break; }
        const int e3_hlen = gw2022_app_hdc20_head(out, b, app_base);
        const bool down = get_bits(b, 1, 4, 1) == static_cast<int>(GW_2022_AppDirection::Downlink);
        gw2022_app_hdc20_hlen_anomaly(out, e3_hlen, down ? 20 : 23);
        gw2022_app_hdc20_dir_bit(out, b, app_base);
        // 表44/45: byte1 bits5-7 保留(上下行同位),紧跟方向位,截断时也显示
        {
            MsduFieldNode r;
            r.name = gw2022_app_hdc20_rsv(3);
            r.value = QString::number((int)get_bits(b, 1, 5, 3));
            r.rel_start = app_base + 1; r.rel_len = 1;
            out.append(r);
        }
        if (down) {
            // HDC2.0-4.3 表44 下行:报文序号(2-5) + byte6(协议类型+电表类型+保留) +
            // 目的MAC(7-12) + 任务号(13) + 冻结时刻(14-19)
            if (b.size() < 20) { add_truncated_node(out, truncated_note(20, b.size())); break; }
            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [32b]");
            f.value = QString::number(get_bits(b, 2, 0, 32));
            f.rel_start = app_base + 2; f.rel_len = 4;
            out.append(f);
            const quint8 b6 = (quint8)b[6];
            const int ptype = b6 & 0x7;
            f.name = trl::L_en("协议类型 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            const int mtype = (b6 >> 3) & 0x3;
            f.name = trl::L_en("电表类型 [2b]");
            f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::SinglePhase) ? trl::L("单相") :
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::ThreePhase) ? trl::L("三相") :
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            f.name = gw2022_app_hdc20_rsv(3);
            f.value = QString::number((b6 >> 5) & 0x7);
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("目的MAC地址");
            f.value = mac_str(get_bits(b, 7, 0, 48));
            f.rel_start = app_base + 7; f.rel_len = 6;
            out.append(f);
            f.name = trl::L_en("任务号");
            f.value = QString::number((quint8)b[13]);
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("冻结时刻 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(14, 6));
            f.rel_start = app_base + 14; f.rel_len = 6;
            out.append(f);
        } else {
            // HDC2.0-4.3 表45 上行:报文序号(2-5) + byte6(协议类型+电表类型+响应结果) +
            // 源MAC(7-12) + 任务号(13) + 冻结时刻(14-19) + 报文条数(20) + 数据长度(21-22) + 数据内容
            if (b.size() < 23) { add_truncated_node(out, truncated_note(23, b.size())); break; }

            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [32b]");
            f.value = QString::number(get_bits(b, 2, 0, 32));
            f.rel_start = app_base + 2; f.rel_len = 4;
            out.append(f);
            const quint8 b6 = (quint8)b[6];
            const int ptype = b6 & 0x7;
            f.name = trl::L_en("协议类型 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                ptype == static_cast<int>(GW_2022_Hdc20MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            const int mtype = (b6 >> 3) & 0x3;
            f.name = trl::L_en("电表类型 [2b]");
            f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::SinglePhase) ? trl::L("单相") :
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::ThreePhase) ? trl::L("三相") :
                mtype == static_cast<int>(GW_2022_Hdc20MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            const int rslt = (b6 >> 5) & 0x7;
            f.name = trl::L_en("响应结果 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(rslt).arg(
                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::Success) ? trl::L("响应成功") :
                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::TaskNotFound) ? trl::L("任务不存在") :
                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::NoFrozenData) ? trl::L("无冻结数据") :
                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::OtherReason) ? trl::L("其他原因") : trl::L("保留"));
            f.rel_start = app_base + 6; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("源MAC地址");
            f.value = mac_str(get_bits(b, 7, 0, 48));
            f.rel_start = app_base + 7; f.rel_len = 6;
            out.append(f);
            f.name = trl::L_en("任务号");
            f.value = QString::number((quint8)b[13]);
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("冻结时刻 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(14, 6));
            f.rel_start = app_base + 14; f.rel_len = 6;
            out.append(f);
            f.name = trl::L_en("报文条数");
            f.value = QString::number((quint8)b[20]);
            f.rel_start = app_base + 20; f.rel_len = 1;
            out.append(f);
            const int e3_dlen = (int)(quint16)get_bits(b, 21, 0, 16);
            f.name = trl::L_en("数据长度 [16b]");
            f.value = QString::number(e3_dlen);
            f.rel_start = app_base + 21; f.rel_len = 2;
            out.append(f);
            // 数据内容按数据长度(21-22)定界
            const int e3_avail = qMin(e3_dlen, (int)b.size() - 23);
            f.name = trl::L_en("数据内容");
            f.value = QString(b.mid(23, e3_avail).toHex(' '));
            f.rel_start = app_base + 23; f.rel_len = e3_avail;
            f.name = app_field_size::annotate(f.name, false, f.rel_len, f.rel_len, true);   // 变长字节串「[NB]」
            out.append(f);
            if (e3_dlen > e3_avail) {
                add_truncated_node(out, truncated_note(23 + e3_dlen, b.size()));
            } else if (e3_dlen < (int)b.size() - 23) {
                gw2022_app_hdc20_annotate(out, trl::L_en("数据长度 [16b]"),
                               trl::L(" (异常,实际余量 %1)").arg(b.size() - 23));
            }
        }
        break;
    }
    case GW_2022_AppBid::MULTI_USER_AGGREGATE_FRAME: {
        // 多用户应用聚合帧(HDC2.0-4.3 表58/59):保留(2) + 聚合帧数量(3) + DATA域
        // n×(目的地址6B + 长度L 2B + DATA L B)
        if (b.size() < 4) { parsed = false; break; }
        const int e5_hlen = gw2022_app_hdc20_head(out, b, app_base);
        gw2022_app_hdc20_hlen_anomaly(out, e5_hlen, 4);
        MsduFieldNode f;
        f.name = gw2022_app_hdc20_rsv(4);
        f.value = QString::number((int)get_bits(b, 1, 4, 4));
        f.rel_start = app_base + 1; f.rel_len = 1;
        out.append(f);
        f.name = gw2022_app_hdc20_rsv(8);
        f.value = QString::number((quint8)b[2]);
        f.rel_start = app_base + 2; f.rel_len = 1;
        out.append(f);
        const int n = (quint8)b[3];
        f.name = trl::L_en("聚合帧数量");
        f.value = QString::number(n);
        f.rel_start = app_base + 3; f.rel_len = 1;
        out.append(f);
        int off = 4;
        int i = 0;
        for (; i < n && off + 8 <= b.size(); ++i) {
            auto& ag = group(out, trl::L_en("聚合帧[%1]").arg(i + 1));
            const int L = (int)((quint16)((quint8)b[off + 6] | ((quint16)(quint8)b[off + 7] << 8)));
            MsduFieldNode f2;
            f2.name = trl::L_en("目的地址");
            f2.value = meter_addr_str(get_bits(b, off, 0, 48));
            f2.rel_start = app_base + off; f2.rel_len = 6;
            ag.children.append(f2);
            f2.name = trl::L_en("长度L [16b]");
            f2.value = QString::number(L);
            f2.rel_start = app_base + off + 6; f2.rel_len = 2;
            ag.children.append(f2);
            if (off + 8 + L <= b.size()) {
                f2.name = trl::L_en("DATA");
                f2.value = QString(b.mid(off + 8, L).toHex(' '));
                f2.rel_start = app_base + off + 8; f2.rel_len = L;
                f2.name = app_field_size::annotate(f2.name, false, f2.rel_len, f2.rel_len, true);   // 变长字节串「[NB]」
                ag.children.append(f2);
            } else {
                add_truncated_node(ag.children, truncated_note(off + 8 + L, b.size()));
            }
            off += 8 + L;
        }
        // 外层提前停且非因条目内截断(off 已越界)时标注
        if (i < n && off <= b.size())
            add_truncated_node(out, truncated_note(off + 8, b.size()));
        break;
    }
    case GW_2022_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: {
        // 告警温度门限配置(HDC2.0-4.3 §5.17)。
        // 上行(§5.17.2)为表16 确认报文:byte1 bit4 方向位=1 时按表16 解析(下行该位为保留=0)
        if (gw2022_app_hdc20_uplink_confirm(out, b, app_base)) break;
        // 下行按表60,口径同 §5.2-§5.12 按规约解析的报文(gw2022_app_spec_temp_threshold):
        // 非法字段标红 + 局部 hex,仅实际 < 报文头长度整体回退
        Gw2022AppSpecCtx ctx(b, app_base);
        QVector<MsduFieldNode> e6;
        if (gw2022_app_spec_temp_threshold(e6, ctx)) out += e6;
        else gw2022_app_spec_fallback(out, ctx.why, b, app_base, false);
        break;
    }
    case GW_2022_AppBid::COLLECT_TASK_AGGREGATE_RW: {
        // 采集任务数据汇聚读取/设置(HDC2.0-4.3 表46-52)。
        // 设置下行(HDC2.0-4.3 表46/47):报文头长度 6;设置上行(HDC2.0-4.3 表48):报文头长度 15;
        // 读取下行(HDC2.0-4.3 表49/50):报文头长度 4 + 方向位(1,4)=0;
        // 读取上行(HDC2.0-4.3 表51/52):报文头长度 14 + 方向位(1,4)=1 + 数据压缩标志(1,5-7)。
        // 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3。
        if (b.size() < 2) { parsed = false; break; }
        const int hdr_len = gw2022_app_hdc20_head(out, b, app_base);
        const bool dir_bit = get_bits(b, 1, 4, 1) != static_cast<int>(GW_2022_AppDirection::Downlink);
        const bool set_down = hdr_len == 6;
        const bool read_down = hdr_len == 4 && !dir_bit;
        if (set_down) {
            // HDC2.0-4.3 表46/47 设置下行:报文序号(2-5) + 电表MAC(6-11) + 任务号(12) +
            // byte13(添加删除+协议类型+设备类型+任务类型+保留) + 采集周期(14) + 数据项(15+)
            if (b.size() < 16) { add_truncated_node(out, truncated_note(16, b.size())); break; }
            // 表46: byte1 bits4-7 保留
            {
                MsduFieldNode r;
                r.name = gw2022_app_hdc20_rsv(4);
                r.value = QString::number(get_bits(b, 1, 4, 4));
                r.rel_start = app_base + 1; r.rel_len = 1;
                out.append(r);
            }

            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [32b]");
            f.value = QString::number(get_bits(b, 2, 0, 32));
            f.rel_start = app_base + 2; f.rel_len = 4;
            out.append(f);
            // HDC2.0-4.3 5.14(表46-56)的「电表MAC地址」「抄读表MAC地址」按电表地址语义小端反序显示,
            // 与 5.13(表41-45)源/目的 MAC 的帧序口径不同:规范未写明本组字节序,暂按电表地址处理;
            // 本组其余 MAC 字段同此口径。
            f.name = trl::L_en("电表MAC地址");
            f.value = meter_addr_str(get_bits(b, 6, 0, 48));
            f.rel_start = app_base + 6; f.rel_len = 6;
            out.append(f);
            f.name = trl::L_en("任务号");
            const int task = (quint8)b[12];
            f.value = QStringLiteral("%1 - %2").arg(task).arg(
                task == static_cast<int>(GW_2022_Hdc20TaskId::All) ? trl::L("全部任务") :
                task <= static_cast<int>(GW_2022_Hdc20TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
            f.rel_start = app_base + 12; f.rel_len = 1;
            out.append(f);
            const quint8 b13 = (quint8)b[13];
            f.name = trl::L_en("添加/删除标志 [1b]");
            f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                (b13 & 0x1) ? trl::L("添加") : trl::L("删除"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            const int ptype = (b13 >> 1) & 0x7;
            f.name = trl::L_en("协议类型 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            const int dtype = (b13 >> 4) & 0x3;
            f.name = trl::L_en("设备类型 [2b]");
            f.value = QStringLiteral("%1 - %2").arg(dtype).arg(
                dtype == static_cast<int>(GW_2022_Hdc20DeviceType::Meter) ? trl::L("电表") :
                dtype == static_cast<int>(GW_2022_Hdc20DeviceType::Module) ? trl::L("模块") : trl::L("保留"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("任务类型 [1b]");
            f.value = QStringLiteral("%1 - %2").arg((b13 >> 6) & 0x1).arg(
                ((b13 >> 6) & 0x1) ? trl::L("主动上报") : trl::L("被动抄读"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = gw2022_app_hdc20_rsv(1);
            f.value = QString::number((b13 >> 7) & 0x1);
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            // 表47: 任务类型=主动上报时该字段为采集周期(单位 15 秒);被动采集时无实际意义
            f.name = trl::L_en("采集周期");
            f.value = QStringLiteral("%1 ×15s").arg((quint8)b[14]);
            if (((b13 >> 6) & 0x1) == 0) f.value += trl::L(" (被动采集,无实际意义)");
            f.rel_start = app_base + 14; f.rel_len = 1;
            out.append(f);
            const int n = (quint8)b[15];
            f.name = trl::L_en("数据项个数n");
            f.value = QString::number(n);
            f.rel_start = app_base + 15; f.rel_len = 1;
            out.append(f);
            int off = 16;
            int i = 0;
            for (; i < n && off + 5 <= b.size(); ++i) {
                auto& ig = group(out, trl::L_en("数据项[%1]").arg(i + 1));
                MsduFieldNode f2;
                f2.name = trl::L_en("数据项标识");
                f2.value = QString(b.mid(off, 4).toHex(' '));
                f2.rel_start = app_base + off; f2.rel_len = 4;
                ig.children.append(f2);
                f2.name = trl::L_en("数据项回复长度");
                f2.value = QString::number((quint8)b[off + 4]);
                f2.rel_start = app_base + off + 4; f2.rel_len = 1;
                ig.children.append(f2);
                off += 5;
            }
            if (i < n)
                add_truncated_node(out,
                    truncated_note(off + 5 * (n - i), b.size()));
        } else if (read_down) {
            // HDC2.0-4.3 表49/50 读取下行:报文序号(2-3,16b) + 冻结时标(4-9) + 抄读表个数(10) +
            // 每表:MAC 6B + 任务个数 1B + 任务号列表
            if (b.size() < 11) { add_truncated_node(out, truncated_note(11, b.size())); break; }
            gw2022_app_hdc20_dir_bit(out, b, app_base);
            // 表49: byte1 bit4 方向位(0=下行), bits5-7 保留
            {
                MsduFieldNode r;
                r.name = gw2022_app_hdc20_rsv(3);
                r.value = QString::number(get_bits(b, 1, 5, 3));
                r.rel_start = app_base + 1; r.rel_len = 1;
                out.append(r);
            }

            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [16b]");
            f.value = QString::number(get_bits(b, 2, 0, 16));
            f.rel_start = app_base + 2; f.rel_len = 2;
            out.append(f);
            f.name = trl::L_en("冻结时标 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(4, 6));
            f.rel_start = app_base + 4; f.rel_len = 6;
            out.append(f);
            const int n = (quint8)b[10];
            f.name = trl::L_en("抄读表个数");
            f.value = QString::number(n);
            f.rel_start = app_base + 10; f.rel_len = 1;
            out.append(f);
            int off = 11;
            int i = 0;
            bool inner_trunc = false;
            for (; i < n && off + 7 <= b.size(); ++i) {
                auto& mg = group(out, trl::L_en("抄读表[%1]").arg(i + 1));
                MsduFieldNode f2;
                // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
                f2.name = trl::L_en("MAC地址");
                f2.value = meter_addr_str(get_bits(b, off, 0, 48));
                f2.rel_start = app_base + off; f2.rel_len = 6;
                mg.children.append(f2);
                const int tcnt = (quint8)b[off + 6];
                f2.name = trl::L_en("任务个数");
                f2.value = QString::number(tcnt);
                f2.rel_start = app_base + off + 6; f2.rel_len = 1;
                mg.children.append(f2);
                off += 7;
                int t = 0;
                for (; t < tcnt && off < b.size(); ++t, ++off) {
                    MsduFieldNode f3;
                    f3.name = trl::L_en("任务号%1").arg(t + 1);
                    f3.value = QString::number((quint8)b[off]);
                    f3.rel_start = app_base + off; f3.rel_len = 1;
                    mg.children.append(f3);
                }
                // 循环是否提前停=真截断;恰好铺满缓冲区末尾(off==b.size())不算截断
                if (tcnt > 0 && t < tcnt) {
                    add_truncated_node(mg.children,
                        truncated_note(off + (tcnt - t), b.size()));
                    inner_trunc = true;
                }
            }
            if (i < n && !inner_trunc)
                add_truncated_node(out, truncated_note(off + 7, b.size()));
        } else if (hdr_len == 15) {
            // HDC2.0-4.3 表48 设置上行:报文序号(2-5) + 电表MAC(6-11) + 任务号(12) +
            // byte13(添加删除+结果+保留) + 采集周期(14)
            if (b.size() < 15) { add_truncated_node(out, truncated_note(15, b.size())); break; }
            // 表48: byte1 bits4-7 保留
            {
                MsduFieldNode r;
                r.name = gw2022_app_hdc20_rsv(4);
                r.value = QString::number(get_bits(b, 1, 4, 4));
                r.rel_start = app_base + 1; r.rel_len = 1;
                out.append(r);
            }

            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [32b]");
            f.value = QString::number(get_bits(b, 2, 0, 32));
            f.rel_start = app_base + 2; f.rel_len = 4;
            out.append(f);
            // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
            f.name = trl::L_en("电表MAC地址");
            f.value = meter_addr_str(get_bits(b, 6, 0, 48));
            f.rel_start = app_base + 6; f.rel_len = 6;
            out.append(f);
            f.name = trl::L_en("任务号");
            const int task = (quint8)b[12];
            f.value = QStringLiteral("%1 - %2").arg(task).arg(
                task == static_cast<int>(GW_2022_Hdc20TaskId::All) ? trl::L("全部任务") :
                task <= static_cast<int>(GW_2022_Hdc20TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
            f.rel_start = app_base + 12; f.rel_len = 1;
            out.append(f);
            const quint8 b13 = (quint8)b[13];
            f.name = trl::L_en("添加/删除标志 [1b]");
            f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                (b13 & 0x1) ? trl::L("添加") : trl::L("删除"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("结果 [1b]");
            f.value = QStringLiteral("%1 - %2").arg((b13 >> 1) & 0x1).arg(
                ((b13 >> 1) & 0x1) ? trl::L("设置失败") : trl::L("设置成功"));
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = gw2022_app_hdc20_rsv(6);
            f.value = QString::number((b13 >> 2) & 0x3F);
            f.rel_start = app_base + 13; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("采集周期");   // 表48: 单位 15 秒(无条件)
            f.value = QStringLiteral("%1 ×15s").arg((quint8)b[14]);
            f.rel_start = app_base + 14; f.rel_len = 1;
            out.append(f);
        } else if (dir_bit && hdr_len == 14) {
            // HDC2.0-4.3 表51/52 读取上行:byte1(方向位+数据压缩标志) + 报文序号(2-3) +
            // 冻结时标(4-9) + CRC16(10-11) + 响应数据整体长度(12-13) + 电表响应数据(14+)
            if (b.size() < 14) { add_truncated_node(out, truncated_note(14, b.size())); break; }
            gw2022_app_hdc20_dir_bit(out, b, app_base);
            const int comp = (int)get_bits(b, 1, 5, 3);
            MsduFieldNode f;
            f.name = trl::L_en("数据压缩标志 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(comp).arg(
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) ? trl::L("不启用") :
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lz4) ? trl::L("LZ4算法") :
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lzma) ? trl::L("LZMA") : trl::L("保留"));
            f.rel_start = app_base + 1; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("报文序号 [16b]");
            f.value = QString::number(get_bits(b, 2, 0, 16));
            f.rel_start = app_base + 2; f.rel_len = 2;
            out.append(f);
            f.name = trl::L_en("冻结时标 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(4, 6));
            f.rel_start = app_base + 4; f.rel_len = 6;
            out.append(f);
            // CRC16 校验(HDC2.0-4.3 表51:范围从响应数据长度到数据结束,即 byte12 起到末尾)
            {
                const quint16 stored = (quint16)((quint8)b[10] | ((quint16)(quint8)b[11] << 8));
                const int crc_range_start = 12;   // 响应数据整体长度 + 电表响应数据
                const int crc_len = b.size() - crc_range_start;
                quint16 calc = 0;
                if (crc_len > 0)
                    calc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + crc_range_start, crc_len);
                f.name = trl::L_en("CRC16校验 [MODBUS]");
                f.value = QStringLiteral("0x%1 %2")
                    .arg(stored, 4, 16, QChar('0'))
                    .arg(stored == calc ? QStringLiteral("OK") : QStringLiteral("FAIL"));
                f.rel_start = app_base + 10; f.rel_len = 2;
                out.append(f);
            }
            const int resp_len = (int)(quint16)((quint8)b[12] | ((quint16)(quint8)b[13] << 8));
            f.name = trl::L_en("响应数据整体长度 [16b]");
            f.value = QString::number(resp_len);
            f.rel_start = app_base + 12; f.rel_len = 2;
            out.append(f);
            if (resp_len != b.size() - 14) {
                // 声明长度与实际电表响应数据区长度不符(防御性标注,不截断解析)
                gw2022_app_hdc20_annotate(out, trl::L_en("响应数据整体长度 [16b]"),
                               trl::L(" (异常,实际 %1)").arg(b.size() - 14));
            }
            if (comp == static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) && b.size() > 14) {
                // 未压缩:按HDC2.0-4.3 表52 只解析首个电表的首个任务与首个数据项;
                // 表52 未给任务内数据项个数,帧内无法唯一确定任务内数据项结束位置,
                // 也不足以确定后续电表边界,故不猜测边界:其余字节一律以任务[*]/
                // 数据项[*]占位展示(用户 2026-12-05 裁定,按简单彻底的方案)。
                int off = 14;
                if (off + 8 <= b.size()) {
                    auto& mg = group(out, trl::L_en("电表[%1]响应").arg(1));
                    const quint8 b0 = (quint8)b[off];
                    MsduFieldNode f2;
                    const int ptype = b0 & 0xF;
                    f2.name = trl::L_en("协议类型 [4b]");
                    f2.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                        ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                        ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    f2.name = trl::L_en("设备类型 [1b]");
                    f2.value = QStringLiteral("%1 - %2").arg((b0 >> 4) & 0x1).arg(
                        ((b0 >> 4) & 0x1) ? trl::L("模块") : trl::L("电表"));
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    f2.name = gw2022_app_hdc20_rsv(3);
                    f2.value = QString::number((b0 >> 5) & 0x7);
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
                    f2.name = trl::L_en("电表MAC地址");
                    f2.value = meter_addr_str(get_bits(b, off + 1, 0, 48));
                    f2.rel_start = app_base + off + 1; f2.rel_len = 6;
                    mg.children.append(f2);
                    const int tcnt = (quint8)b[off + 7];
                    f2.name = trl::L_en("任务个数");
                    f2.value = QString::number(tcnt);
                    f2.rel_start = app_base + off + 7; f2.rel_len = 1;
                    mg.children.append(f2);
                    off += 8;
                    bool trunc = false;
                    if (tcnt > 0) {
                        if (off + 2 > b.size()) { trunc = true; }
                        else {
                            auto& tg = group(mg.children, trl::L_en("任务[%1]响应").arg(1));
                            MsduFieldNode f3;
                            f3.name = trl::L_en("任务号");
                            f3.value = QString::number((quint8)b[off]);
                            f3.rel_start = app_base + off; f3.rel_len = 1;
                            tg.children.append(f3);
                            const int rslt = (quint8)b[off + 1];
                            f3.name = trl::L_en("响应结果");
                            f3.value = QStringLiteral("%1 - %2").arg(rslt).arg(
                                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::Success) ? trl::L("响应成功") :
                                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::TaskNotFound) ? trl::L("任务不存在") :
                                rslt == static_cast<int>(GW_2022_Hdc20CollectResult::NoFrozenData) ? trl::L("无冻结数据") : trl::L("保留"));
                            f3.rel_start = app_base + off + 1; f3.rel_len = 1;
                            tg.children.append(f3);
                            off += 2;
                            // 只解析首个数据项:长度由帧内声明,读前先做边界检查,
                            // 声明长度超出剩余字节时不得越界读,只附截断说明并消费余下字节。
                            // 结果非 0(任务不存在/无冻结数据)时任务后无数据项。
                            if (rslt == static_cast<int>(GW_2022_Hdc20CollectResult::Success)) {
                                if (off >= b.size()) {
                                    // 成功任务后已无任何字节可读长度字节时按截断标注
                                    // (与 0x00E8 同款处理对齐:已配置任务按表42 数据项个数
                                    // n>=1,成功响应按表52 应至少含 1 项)。
                                    add_truncated_node(tg.children,
                                        truncated_note(off + 1, b.size()));
                                } else {
                                    const int ilen = (quint8)b[off];
                                    if (off + 1 + ilen <= b.size()) {
                                        f3.name = trl::L_en("数据项%1长度").arg(1);
                                        f3.value = QString::number(ilen);
                                        f3.rel_start = app_base + off; f3.rel_len = 1;
                                        tg.children.append(f3);
                                        f3.name = trl::L_en("数据项%1数据").arg(1);
                                        f3.value = QString(b.mid(off + 1, ilen).toHex(' '));
                                        f3.rel_start = app_base + off + 1; f3.rel_len = ilen;
                                        f3.name = app_field_size::annotate(f3.name, false, f3.rel_len, f3.rel_len, true);   // 变长字节串「[NB]」
                                        tg.children.append(f3);
                                        off += 1 + ilen;
                                    } else {
                                        // 声明长度越界:按截断标注并消费余下字节
                                        // (与 0x00E8 同款处理对齐),不再另出占位节点
                                        add_truncated_node(tg.children,
                                            truncated_note(off + 1 + ilen, b.size()));
                                        off = b.size();
                                    }
                                }
                            }
                        }
                    }
                    // 其余字节一律占位:后续数据项、后续任务、后续电表均不解析,
                    // 任务[*]/数据项[*]节点覆盖全部剩余字节、对应高亮。
                    // 例外:任务个数为 0 时电表 1 已完整(恰 8B),余下字节属后续电表:
                    // 不足 8B 是截断的下一电表头,不占位,留给末尾截断标注;
                    // 足 8B 则在 APP 层以 电表[*]响应 占位,不挂到电表[1]的任务下。
                    const bool remainder_is_truncated_meter =
                        (tcnt == 0 && (int)b.size() - off < 8);
                    if (!trunc && tcnt == 0 && off < b.size()
                        && !remainder_is_truncated_meter) {
                        auto& pg = group(out, trl::L_en("电表[*]响应"));
                        pg.rel_start = app_base + off; pg.rel_len = b.size() - off;
                        MsduFieldNode f3;
                        f3.name = trl::L_en("电表[*]数据");
                        f3.value = QString(b.mid(off).toHex(' '));
                        f3.rel_start = app_base + off; f3.rel_len = b.size() - off;
                        f3.name = app_field_size::annotate(f3.name, false, f3.rel_len, f3.rel_len, true);   // 变长字节串「[NB]」
                        pg.children.append(f3);
                        off = b.size();
                    }
                    if (!trunc && off < b.size() && !remainder_is_truncated_meter) {
                        auto& pg = group(mg.children, trl::L_en("任务[*]响应"));
                        pg.rel_start = app_base + off; pg.rel_len = b.size() - off;
                        MsduFieldNode f3;
                        f3.name = trl::L_en("数据项[*]数据");
                        f3.value = QString(b.mid(off).toHex(' '));
                        f3.rel_start = app_base + off; f3.rel_len = b.size() - off;
                        f3.name = app_field_size::annotate(f3.name, false, f3.rel_len, f3.rel_len, true);   // 变长字节串「[NB]」
                        pg.children.append(f3);
                        off = b.size();
                    }
                    if (trunc) {
                        add_truncated_node(mg.children, truncated_note(off + 2, b.size()));
                        off = b.size();
                    }
                }
                if (off < b.size())
                    add_truncated_node(out,
                        truncated_note(off + 8, b.size()));   // 剩余字节不足一条电表响应(8B)
            } else if (comp != static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) && b.size() > 14) {
                // 压缩载荷:仅标注算法,不做解压(无 LZ4/LZMA 依赖)
                MsduFieldNode f2;
                f2.name = trl::L_en("电表响应数据(压缩)");
                f2.value = QStringLiteral("%1 - %2")
                               .arg(QString(b.mid(14).toHex(' ')))
                               .arg(comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lz4) ? trl::L("LZ4算法") : trl::L("LZMA"));
                f2.rel_start = app_base + 14; f2.rel_len = b.size() - 14;
                f2.name = app_field_size::annotate(f2.name, false, f2.rel_len, f2.rel_len, true);   // 变长字节串「[NB]」
                out.append(f2);
            }
        } else {
            // 不是 6/15/4/14 之一:报文头长度与任何分支不符
            gw2022_app_hdc20_annotate(out, trl::L_en("报文头长度 [6b]"),
                           trl::L(" (异常,规约应为 %1)").arg(QStringLiteral("6/15/4/14")));
            parsed = false;
        }
        break;
    }
    case GW_2022_AppBid::DATA_ITEM_AGGREGATE_READ: {
        // 数据项抄读汇聚(HDC2.0-4.3 表53-56)。下行(HDC2.0-4.3 表53/54):报文序号(2-3) + 冻结时标(4-9) +
        // 抄读表个数(10) + 每表:MAC 6B + 数据项个数 1B + n×数据项标识 1B;
        // 上行(HDC2.0-4.3 表55/56):同 0x00E7 读取上行结构(方向位+压缩标志+序号+时标+CRC16+长度+响应)。
        // HDC2.0-4.3 表55 报文头长度标注 12 与字段布局 14 字节不一致——用户 12-05 裁定按实际
        // 报文字段长度取 14(与同布局的表51 一致);上下行以方向位(1,4)区分,不依赖报文头长度。
        if (b.size() < 2) { parsed = false; break; }
        const int e8_hlen = gw2022_app_hdc20_head(out, b, app_base);
        const bool dir_bit = get_bits(b, 1, 4, 1) != static_cast<int>(GW_2022_AppDirection::Downlink);
        // 表53(下行)头长 4;表55(上行)按字段布局 byte0-13 共 14(按字段布局计数);
        // 按字段顺序解析(不依赖头长),此处仅记录异常
        gw2022_app_hdc20_hlen_anomaly(out, e8_hlen, dir_bit ? 14 : 4);
        gw2022_app_hdc20_dir_bit(out, b, app_base);
        if (!dir_bit) {
            // HDC2.0-4.3 表53/54 下行
            if (b.size() < 11) { add_truncated_node(out, truncated_note(11, b.size())); break; }
            // 表53: byte1 bit4 方向位(0=下行), bits5-7 保留
            {
                MsduFieldNode r;
                r.name = gw2022_app_hdc20_rsv(3);
                r.value = QString::number(get_bits(b, 1, 5, 3));
                r.rel_start = app_base + 1; r.rel_len = 1;
                out.append(r);
            }

            MsduFieldNode f;
            f.name = trl::L_en("报文序号 [16b]");
            f.value = QString::number(get_bits(b, 2, 0, 16));
            f.rel_start = app_base + 2; f.rel_len = 2;
            out.append(f);
            f.name = trl::L_en("冻结时标 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(4, 6));
            f.rel_start = app_base + 4; f.rel_len = 6;
            out.append(f);
            const int n = (quint8)b[10];
            f.name = trl::L_en("抄读表个数");
            f.value = QString::number(n);
            f.rel_start = app_base + 10; f.rel_len = 1;
            out.append(f);
            int off = 11;
            int i = 0;
            bool inner_trunc = false;
            for (; i < n && off + 7 <= b.size(); ++i) {
                auto& mg = group(out, trl::L_en("抄读表[%1]").arg(i + 1));
                MsduFieldNode f2;
                // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
                f2.name = trl::L_en("MAC地址");
                f2.value = meter_addr_str(get_bits(b, off, 0, 48));
                f2.rel_start = app_base + off; f2.rel_len = 6;
                mg.children.append(f2);
                const int icnt = (quint8)b[off + 6];
                f2.name = trl::L_en("数据项个数");
                f2.value = QString::number(icnt);
                f2.rel_start = app_base + off + 6; f2.rel_len = 1;
                mg.children.append(f2);
                off += 7;
                int t = 0;
                for (; t < icnt && off < b.size(); ++t, ++off) {
                    MsduFieldNode f3;
                    f3.name = trl::L_en("数据项标识%1").arg(t + 1);
                    f3.value = QString(b.mid(off, 1).toHex());
                    f3.rel_start = app_base + off; f3.rel_len = 1;
                    mg.children.append(f3);
                }
                if (icnt > 0 && t < icnt) {
                    add_truncated_node(mg.children,
                        truncated_note(off + (icnt - t), b.size()));
                    inner_trunc = true;
                }
            }
            if (i < n && !inner_trunc)
                add_truncated_node(out, truncated_note(off + 7, b.size()));
        } else if (dir_bit) {
            // HDC2.0-4.3 表55/56 上行:byte1(方向位+数据压缩标志) + 报文序号(2-3) +
            // 冻结时标(4-9) + CRC16(10-11) + 响应数据整体长度(12-13) + 电表响应(14+)
            if (b.size() < 14) { add_truncated_node(out, truncated_note(14, b.size())); break; }
            const int comp = (int)get_bits(b, 1, 5, 3);
            MsduFieldNode f;
            f.name = trl::L_en("数据压缩标志 [3b]");
            f.value = QStringLiteral("%1 - %2").arg(comp).arg(
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) ? trl::L("不启用") :
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lz4) ? trl::L("LZ4算法") :
                comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lzma) ? trl::L("LZMA") : trl::L("保留"));
            f.rel_start = app_base + 1; f.rel_len = 1;
            out.append(f);
            f.name = trl::L_en("报文序号 [16b]");
            f.value = QString::number(get_bits(b, 2, 0, 16));
            f.rel_start = app_base + 2; f.rel_len = 2;
            out.append(f);
            f.name = trl::L_en("冻结时标 [BCD]");
            f.value = gw2022_app_hdc20_bcd_time(b.mid(4, 6));
            f.rel_start = app_base + 4; f.rel_len = 6;
            out.append(f);
            {
                const quint16 stored = (quint16)((quint8)b[10] | ((quint16)(quint8)b[11] << 8));
                const int crc_range_start = 12;
                const int crc_len = b.size() - crc_range_start;
                quint16 calc = 0;
                if (crc_len > 0)
                    calc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + crc_range_start, crc_len);
                f.name = trl::L_en("CRC16校验 [MODBUS]");
                f.value = QStringLiteral("0x%1 %2")
                    .arg(stored, 4, 16, QChar('0'))
                    .arg(stored == calc ? QStringLiteral("OK") : QStringLiteral("FAIL"));
                f.rel_start = app_base + 10; f.rel_len = 2;
                out.append(f);
            }
            const int resp_len = (int)(quint16)((quint8)b[12] | ((quint16)(quint8)b[13] << 8));
            f.name = trl::L_en("响应数据整体长度 [16b]");
            f.value = QString::number(resp_len);
            f.rel_start = app_base + 12; f.rel_len = 2;
            out.append(f);
            if (resp_len != b.size() - 14) {
                // 声明长度与实际电表响应数据区长度不符(防御性标注,不截断解析)
                gw2022_app_hdc20_annotate(out, trl::L_en("响应数据整体长度 [16b]"),
                               trl::L(" (异常,实际 %1)").arg(b.size() - 14));
            }
            if (comp == static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) && b.size() > 14) {
                // HDC2.0-4.3 表56 未压缩:电表N响应 = byte0(协议/设备类型) + MAC(1-6) + 数据项个数(7)
                // + n×(长度1B + 数据)
                int off = 14;
                int mi = 0;
                while (off + 8 <= b.size()) {
                    auto& mg = group(out, trl::L_en("电表[%1]响应").arg(mi + 1));
                    const quint8 b0 = (quint8)b[off];
                    MsduFieldNode f2;
                    const int ptype = b0 & 0xF;
                    f2.name = trl::L_en("协议类型 [4b]");
                    f2.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                        ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                        ptype == static_cast<int>(GW_2022_Hdc20AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    f2.name = trl::L_en("设备类型 [1b]");
                    f2.value = QStringLiteral("%1 - %2").arg((b0 >> 4) & 0x1).arg(
                        ((b0 >> 4) & 0x1) ? trl::L("模块") : trl::L("电表"));
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    f2.name = gw2022_app_hdc20_rsv(3);
                    f2.value = QString::number((b0 >> 5) & 0x7);
                    f2.rel_start = app_base + off; f2.rel_len = 1;
                    mg.children.append(f2);
                    // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
                    f2.name = trl::L_en("电表MAC地址");
                    f2.value = meter_addr_str(get_bits(b, off + 1, 0, 48));
                    f2.rel_start = app_base + off + 1; f2.rel_len = 6;
                    mg.children.append(f2);
                    const int icnt = (quint8)b[off + 7];
                    f2.name = trl::L_en("数据项个数");
                    f2.value = QString::number(icnt);
                    f2.rel_start = app_base + off + 7; f2.rel_len = 1;
                    mg.children.append(f2);
                    off += 8;
                    for (int t = 0; t < icnt; ++t) {
                        if (off + 1 > b.size()) {
                            // 数据项长度字节本身缺失:此处即真截断,就地标注
                            add_truncated_node(mg.children,
                                truncated_note(off + 1, b.size()));
                            off = b.size();
                            break;
                        }
                        const int ilen = (quint8)b[off];
                        MsduFieldNode f3;
                        f3.name = trl::L_en("数据项%1长度").arg(t + 1);
                        f3.value = QString::number(ilen);
                        f3.rel_start = app_base + off; f3.rel_len = 1;
                        mg.children.append(f3);
                        if (off + 1 + ilen <= b.size()) {
                            f3.name = trl::L_en("数据项%1数据").arg(t + 1);
                            f3.value = QString(b.mid(off + 1, ilen).toHex(' '));
                            f3.rel_start = app_base + off + 1; f3.rel_len = ilen;
                            f3.name = app_field_size::annotate(f3.name, false, f3.rel_len, f3.rel_len, true);   // 变长字节串「[NB]」
                            mg.children.append(f3);
                            off += 1 + ilen;
                        } else {
                            add_truncated_node(mg.children, truncated_note(off + 1 + ilen, b.size()));
                            off = b.size();
                            break;
                        }
                    }
                    ++mi;
                }
                if (off < b.size())
                    add_truncated_node(out,
                        truncated_note(off + 8, b.size()));   // 剩余字节不足一条电表响应(8B)
            } else if (comp != static_cast<int>(GW_2022_Hdc20CompressMode::Disabled) && b.size() > 14) {
                MsduFieldNode f2;
                f2.name = trl::L_en("电表响应数据(压缩)");
                f2.value = QStringLiteral("%1 - %2")
                               .arg(QString(b.mid(14).toHex(' ')))
                               .arg(comp == static_cast<int>(GW_2022_Hdc20CompressMode::Lz4) ? trl::L("LZ4算法") : trl::L("LZMA"));
                f2.rel_start = app_base + 14; f2.rel_len = b.size() - 14;
                f2.name = app_field_size::annotate(f2.name, false, f2.rel_len, f2.rel_len, true);   // 变长字节串「[NB]」
                out.append(f2);
            }
        }
        break;
    }
        default:
            parsed = false;
            break;
    }
    return parsed;
}

// ================= 主解析 =================
MsduInfo GW_2022_MsduParser::parse(const QByteArray& body) {
    MsduInfo out;
    out.present = false;
    out.simple_head = false;
    if (body.size() < 8) { pa::warn("gw_2022:content_short", QStringLiteral("body %1B<8B").arg(body.size())); return out; }

    const quint8* p = reinterpret_cast<const quint8*>(body.constData());
    // 单跳帧判定:版本字段(字节0 低4位)==1 为单跳帧协议(表2/5.1.1.4.2);
    // 0 为标准帧协议,其余为保留(旧实现只判 bit0,保留奇数值会误判)
    bool simple = (p[0] & 0x0F) == static_cast<int>(GW_2022_MsduHeadVersion::SingleHop);

    if (simple) {
        out.simple_head = true;
        add_fields(out.tree, body, 0, kMsduBaseSSpec, kMsduBaseSSpecN);
        // MSDUType 简头字典(表12):0 发现列表消息 128 应用层报文 129 IPv4 报文
        translate_enum_sparse(out.tree, "MSDUType", {
            {0, QStringLiteral("Discovery List Message")},
            {128, QStringLiteral("Application Level Message")},
            {129, QStringLiteral("IPv4 Message")},
        });
        quint8 msdu_type = (quint8)get_bits_unchecked(p, 1, 0, 8);
        int   msdu_len   = (int)get_bits_unchecked(p, 2, 0, 11);
        if (msdu_len > body.size() - 4) msdu_len = body.size() - 4;  // 防声明长度越界
        QByteArray msdu_body = body.mid(4, msdu_len);
        if (static_cast<GW_2022_MsduSType>(msdu_type) == GW_2022_MsduSType::DISCOVERY_LIST) {
            // 消息类型0 = 无线发现列表(HDC1.0 4-2 表123),按 TLV 逐字段解析
            out.summary = trl::L("发现列表消息");
            parse_rfdl(out, msdu_body, 4);   // RFDL 载荷自单跳头(4B)之后
        } else {
            out.summary = trl::L("单跳 MSDU 类型 %1").arg(msdu_type);
        }
        // ---- 单跳帧尾 4B ICV(CRC32)校验(HDC1.0:一个 MAC 帧由 MAC 帧头、MSDU 与完整性校验值组成,
        //      规约无单跳例外)----
        // 与标准 MSDU_BASE 路径同口径:MSDU 数据区(msdu_len 字节)之后 4B,计算覆盖 msdu_len 字节
        // (crc32_le 遍历 len-4 字节,末 4B 是 CRC 自身);msdu_len<=0 或 ICV 字节不足时不产生节点(N-A)。
        if (msdu_len > 0) {
            const int crc_off = 4 + msdu_len;
            out.total_len = crc_off + 4;
            if (crc_off + 4 <= body.size()) {
                quint32 stored = (quint8)body[crc_off]
                    | ((quint32)(quint8)body[crc_off + 1] << 8)
                    | ((quint32)(quint8)body[crc_off + 2] << 16)
                    | ((quint32)(quint8)body[crc_off + 3] << 24);
                quint32 calc = crc32_le(reinterpret_cast<const quint8*>(msdu_body.constData()),
                                        msdu_len + 4);
                MsduFieldNode crc;
                crc.name = QStringLiteral("MSDU CRC32");
                crc.value = QStringLiteral("0x%1 %2")
                    .arg(stored, 8, 16, QChar('0'))
                    .arg(stored == calc ? QStringLiteral("OK") : QStringLiteral("FAIL"));
                if (stored != calc)
                    pa::warn("gw_2022:crc_fail", QStringLiteral("MSDU CRC32 stored=0x%1 calc=0x%2").arg(stored,8,16,QChar('0')).arg(calc,8,16,QChar('0')));
                crc.rel_start = crc_off;
                crc.rel_len   = 4;
                out.tree.append(crc);
            }
        }
        out.present = true;
        return msdu_crc_gate(out);
    }

    // ---- 标准 MSDU_BASE(16B 头, MACAddrFlag=1 时 28B)----
    if (body.size() < 16) { pa::warn("gw_2022:content_short", QStringLiteral("body %1B<16B").arg(body.size())); return out; }
    add_fields(out.tree, body, 0, kMsduBaseSpec, kMsduBaseSpecN);
    annotate_msdu_base(out.tree);   // 标志/枚举字段加数值解释
    out.msdu_seq = (quint16)get_bits_unchecked(p, 5, 0, 16);   // MSDU Seq(MSDUIndex)
    // 原始发起/终点 TEI(长头 MSDU_BASE;供列表 Orig 列与方向判定)
    out.msdu_src_tei  = (int)get_bits_unchecked(p, 0, 4, 12);
    out.msdu_dst_tei  = (int)get_bits_unchecked(p, 2, 0, 12);
    out.msdu_send_type = (int)get_bits_unchecked(p, 3, 4, 4);   // 广播类型判定
    out.route_hops_left     = (quint8)get_bits_unchecked(p, 10, 4, 4); // 路由剩余跳数(表4 byte10 bit4-7)
    out.broadcast_direction = (quint8)get_bits_unchecked(p, 11, 0, 2); // 广播方向(国网表7:0双向/1下行/2上行)
    out.restart_count  = (quint8)get_bits_unchecked(p, 9, 3, 4); // RestartCount(国网 MSDU 头 byte9 bits3-6,发送方重启次数)
    quint8 msdu_type   = (quint8)get_bits_unchecked(p, 7, 0, 8);
    int    msdu_len    = (int)get_bits_unchecked(p, 8, 0, 11);
    bool   mac_flag    = get_bits_unchecked(p, 11, 3, 1) != 0;
    int    head_size   = mac_flag ? 28 : 16;

    if (mac_flag && body.size() >= 28) {
        add_fields(out.tree, body, 0, kMsduMacSpec, 2);
        // 提取源/目的 MAC(48-bit),供 TEI→MAC 映射表与列表地址显示
        out.msdu_src_mac = get_bits_unchecked(p, 16, 0, 48);
        out.msdu_dst_mac = get_bits_unchecked(p, 22, 0, 48);
    }

    // MSDU 数据区从 head_size 起;头不完整(mac_flag 但 body<28)时无法解析,直接放弃
    if (body.size() < head_size) {
        pa::warn("gw_2022:truncated", QStringLiteral("body %1B < head_size %2").arg(body.size()).arg(head_size));
        out.present = false;
        return out;
    }
    if (msdu_len > body.size() - head_size) {
        pa::warn("gw_2022:truncated", QStringLiteral("msdu_len %1 > avail %2").arg(msdu_len).arg(body.size()-head_size));
        // 声明长度超出实际帧长:异常帧,标记但跳过深解析(避免 MMe/APP 子字段越界)
        out.present = true;
        out.summary = trl::L("MSDU 截断(长度 %1 > 可用 %2)")
                          .arg(msdu_len).arg(body.size() - head_size);
        return out;
    }
    QByteArray msdu_body = body.mid(head_size, msdu_len);
    out.present = true;

    if (static_cast<GW_2022_MsduType>(msdu_type) == GW_2022_MsduType::NET_MANAGEMENT) {
        // ---- 网络管理消息:MMe_BASE(4B) ----
        if (msdu_body.size() < 4) {
            pa::warn("gw_2022:truncated", QStringLiteral("MMe body %1B<4B").arg(msdu_body.size()));
            out.summary = trl::L("MMe (截断)");
            return out;
        }
        quint8 mm_type = (quint8)get_bits(msdu_body, 0, 0, 8);
        out.mme_type = mm_type;
        out.summary = mme_type_name(mm_type);
        auto& root = group(out.tree, QStringLiteral("MMe: %1").arg(mme_type_name(mm_type, true)));

        // MMe_BASE 头 4B = [MMType 2B(小端)][RSV 2B];真实帧如 08 00 00 00。
        // MMType 字段行(数值 + 类型名,高亮指向 MMe_BASE 前 2 字节)
        {
            MsduFieldNode mt;
            mt.name = QStringLiteral("MMType [16b]");
            quint16 mmv = (quint16)get_bits(msdu_body, 0, 0, 16);
            mt.value = QStringLiteral("%1 - %2").arg(mmv).arg(out.summary);
            mt.rel_start = head_size;   // MMe_BASE 位于 msdu_body[0],相对 body 起点
            mt.rel_len   = 2;           // MMType 占 2 字节
            root.children.append(mt);
        }
        // RSV 16bit(byte2-3)
        MsduFieldNode rsv;
        rsv.name  = QStringLiteral("RSV [16b]");
        rsv.value = QString::number(get_bits(msdu_body, 2, 0, 16));
        rsv.rel_start = head_size + 2;
        rsv.rel_len   = 2;
        root.children.append(rsv);

        // body 从 MMeHeadSize=4 起
        QByteArray b = msdu_body.mid(4);
        switch (static_cast<GW_2022_MMeType>(mm_type)) {
            case GW_2022_MMeType::MME_ASSOC_REQ: {
                // MMeAssocReq(关联请求),字段按 51321/表60 结构:
                // 固定区(0..23)→ 厂家自定义信息(24-41)→ 站点版本信息
                // (42-51,组)→ 复位计数/代理类型/端到端序号(52..60)→ 管理ID
                add_fields(root.children, b, 0, kAssocReqSpec, kAssocReqSpecN, head_size + 4);
                // STAMACAddr(0,0,48):关联请求源 TEI 未知(0)时,供 Source 列显示 STA-X [MAC]
                out.sta_mac = get_bits(b, 0, 0, 48);
                // 拓扑事件:关联请求(STA 正在入网;TEI 未分配,用 tei=0 承载 MAC);
                // 体不足 6B 时 MAC 读不全(越界读 0 记一条全零事件),跳过事件生成。
                if (b.size() < 6) {
                    pa::warn("gw_2022:truncated", QStringLiteral("assoc req %1B<6B").arg(b.size()));
                    append_summary(out, trl::L(" (关联请求截断)"));
                } else {
                out.topo_event.kind = TopoEventKind::AssocReq;
                out.topo_event.nodes.append({0, out.sta_mac});
                // STA 重启检测用:关联请求由 STA 本人发出,MSDU 头 RestartCount 即该 STA 的;
                // 0xFF=无此字段不检测
                if (out.restart_count != kRestartCountInvalid)
                    out.topo_event.restart_count = (int)out.restart_count;
                out.topo_event.desc = trl::L("关联请求: STA %1 正在入网")
                    .arg(mac_str(out.sta_mac));
                if (const QString reason = boot_reason_suffix(b); !reason.isEmpty())
                    out.topo_event.desc = trl::L("关联请求: STA %1 正在入网（%2）")
                        .arg(mac_str(out.sta_mac)).arg(reason);
                }
                MsduFieldNode mn;
                mn.name  = QStringLiteral("ManufacturerInfo [144b]");
                mn.value = bytes_hex(b, 24, 18);
                mn.rel_start = head_size + 4 + 24;
                mn.rel_len   = 18;
                root.children.append(mn);
                // 站点版本信息(513211 表66)
                auto& ver = group(root.children, trl::L_en("站点版本信息"));
                add_fields(ver.children, b, 42, kStaVerSpec, kStaVerSpecN, head_size + 4);
                for (auto& v : ver.children) {
                    // 软件版本号:BCD(与本地通信模块接口协议一致)
                    if (v.name.startsWith(QStringLiteral("SoftwareVersion")))
                        v.value += QStringLiteral(" (BCD)");
                    // 厂商代码:ASCII(表66;值为 2 字节 ASCII)
                    else if (v.name.startsWith(QStringLiteral("ManufacturerID"))) {
                        const QByteArray as = b.mid(48, 2);
                        QString a;
                        for (char c : as) a += c >= 0x20 && c < 0x7F ? c : '.';
                        v.value = QStringLiteral("\"%1\" (0x%2)")
                                      .arg(a).arg(quint16(v.value.toUInt(nullptr, 16)),
                                                  4, 16, QChar('0'));
                    }
                }
                apply_dicts(ver.children);   // 系统启动原因字典(表67)
                add_fields(root.children, b, 0, kAssocReqTailSpec, kAssocReqTailSpecN,
                           head_size + 4);
                apply_dicts(root.children);
                // 相线可信程度说明(参考南网6.8.14):第一/第二/第三相线依次高/中/低可信
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("CandidateLinePhase0")))
                        ch.value += trl::L(" (高可信)");
                    else if (ch.name.startsWith(QStringLiteral("CandidateLinePhase1")))
                        ch.value += trl::L(" (中可信)");
                    else if (ch.name.startsWith(QStringLiteral("CandidateLinePhase2")))
                        ch.value += trl::L(" (低可信)");
                }
                // 代理类型(表69):0=站点动态选择的代理,其它保留
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("ProxyType"))) {
                        quint8 pt = (quint8)get_bits(b, 56, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(pt).arg(
                            pt == static_cast<int>(GW_2022_ProxyType::StaDynamic) ? trl::L("站点动态选择的代理")
                                    : trl::L("保留"));
                    }
                }
                MsduFieldNode mid;
                mid.name  = QStringLiteral("ManagementID [192b]");
                mid.value = bytes_hex(b, 64, 24);
                mid.rel_start = head_size + 4 + 64;
                mid.rel_len   = 24;
                root.children.append(mid);
                break;
            }
            case GW_2022_MMeType::MME_ASSOC_CNF: {
                // MMeAssocCnf(关联确认):固定头到 b[40],RouteInfo 从 b[40] 起
                add_fields(root.children, b, 0, kAssocCnfSpec, kAssocCnfSpecN, head_size + 4);
                // 拓扑事件:关联确认(STA 入网 + 代理 + CCO MAC);仅成功(0=成功,0x0A=再次入网成功)时更新拓扑
                // 截断体(<18B)不采拓扑——assoc_res@12、sta_tei@14、link@15、proxy_tei@16-17
                // 读不全时越界读 0 会被当成入网成功;字段树与 RouteInfo 不受影响。
                if (b.size() >= 18) {
                    const quint8 assoc_res = (quint8)get_bits(b, 12, 0, 8);
                    const quint64 sta_mac = get_bits(b, 0, 0, 48);
                    const quint64 cco_mac = get_bits(b, 6, 0, 48);
                    const quint16 sta_tei = (quint16)get_bits(b, 14, 0, 12);
                    const quint16 proxy_tei = (quint16)get_bits(b, 16, 0, 12);
                    if (assoc_res != static_cast<int>(GW_2022_AssocResult::Success) && assoc_res != static_cast<int>(GW_2022_AssocResult::ReAssocSuccess)) {
                        // 关联失败:不更新拓扑(但保留字段解析)
                    } else {
                    out.topo_event.kind = TopoEventKind::AssocCnf;
                    // 链路类型(关联确认 kAssocCnfSpec byte15 bit4):0=HPLC载波/1=HRF无线,确认 STA 接入方式
                    out.topo_event.link_type = (int)get_bits(b, 15, 4, 1);
                    out.topo_event.is_rf = (get_bits(b, 15, 4, 1) != LinkTypeRf);
                    out.topo_event.is_rf_known = true;
                    if (cco_mac) out.topo_event.cco_mac = cco_mac;
                    if (sta_tei && sta_mac) out.topo_event.nodes.append({sta_tei, sta_mac});
                    if (sta_tei && proxy_tei) out.topo_event.routes.append({sta_tei, proxy_tei});
                    out.topo_event.desc = trl::L("关联确认: STA TEI=%1 入网 代理=%2")
                        .arg(sta_tei)
                        .arg(proxy_tei ? QString::number(proxy_tei) : QStringLiteral("-"));
                    }
                } else {
                    pa::warn("gw_2022:truncated", QStringLiteral("assoc cnf %1B<18B").arg(b.size()));
                    append_summary(out, trl::L(" (关联确认截断)"));
                }
                apply_dicts(root.children);
                annotate_unit(root.children, "STAReAssocTime", QStringLiteral("ms"));
                // 修正 AssocResult 可读文本
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("AssocResult")))
                        ch.value = assoc_result_str((quint8)get_bits(b, 12, 0, 8));
                }
                int off = 40;  // 路由表信息起点(表74;MMeHeadSize 4 + 固定 36)
                if (b.size() >= off + 8) {
                    const int rel0 = head_size + 4 + 40;
                    quint16 sta_sum  = (quint16)get_bits(b, off + 0, 0, 16);
                    quint16 pco_sum  = (quint16)get_bits(b, off + 2, 0, 16);
                    quint16 route_sz = (quint16)get_bits(b, off + 4, 0, 16);
                    quint16 rsv3     = (quint16)get_bits(b, off + 6, 0, 16);
                    // 路由信息头(表74):直连站点数/直连代理数/路由表大小/保留
                    auto& route = group(root.children, QStringLiteral("RouteInfo"),
                                        QStringLiteral("%1 B").arg(route_sz));
                    MsduFieldNode r1;
                    r1.name  = QStringLiteral("StraightSTASum [16b]");
                    r1.value = QString::number(sta_sum);
                    r1.rel_start = rel0 + 0; r1.rel_len = 2;
                    route.children.append(r1);
                    MsduFieldNode r2;
                    r2.name  = QStringLiteral("StraightPCOSum [16b]");
                    r2.value = QString::number(pco_sum);
                    r2.rel_start = rel0 + 2; r2.rel_len = 2;
                    route.children.append(r2);
                    MsduFieldNode r3;
                    r3.name  = QStringLiteral("RouteInfoTableSize [16b]");
                    r3.value = QStringLiteral("%1 B").arg(route_sz);
                    r3.rel_start = rel0 + 4; r3.rel_len = 2;
                    route.children.append(r3);
                    MsduFieldNode r4;
                    r4.name  = QStringLiteral("RSV3 [16b]");
                    r4.value = QString::number(rsv3);
                    r4.rel_start = rel0 + 6; r4.rel_len = 2;
                    route.children.append(r4);
                    off += 8;
                    // 直连站点表(表75 前半):2B/条 = TEI(12b)+链路类型(1b)+保留(3b)
                    for (int i = 0; i < sta_sum && off + 2 <= b.size(); ++i) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        off += 2;
                        MsduFieldNode sn;
                        sn.name = QStringLiteral("STA[%1]").arg(i);
                        sn.value = QStringLiteral("TEI=%1 LinkType=%2")
                                       .arg(e & 0x0FFF).arg((e >> 12) & 0x01);
                        sn.rel_start = rel0 + 8 + 2 * i;
                        sn.rel_len   = 2;
                        route.children.append(sn);
                    }
                    // 直连代理表(表75 后半):代理 2B(TEI12+链路1+保留3)+子站点数
                    // 2B + 子站点 2B/条(TEI12+保留4b)
                    for (int i = 0; i < pco_sum && off + 4 <= b.size(); ++i) {
                        quint16 tei    = (quint16)get_bits(b, off + 0, 0, 12);
                        quint8  plink  = (quint8)get_bits(b, off + 1, 4, 1);
                        quint16 child  = (quint16)get_bits(b, off + 2, 0, 16);
                        MsduFieldNode pn;
                        pn.name = QStringLiteral("PCO[%1]").arg(tei);
                        pn.value = QStringLiteral("LinkType=%1 childSum=%2")
                                       .arg(plink).arg(child);
                        pn.rel_start = rel0 + 8 + 2 * sta_sum + i * 4;
                        pn.rel_len   = 4;
                        route.children.append(pn);
                        off += 4;
                        for (int j = 0; j < child && off + 2 <= b.size(); ++j) {
                            quint16 ctei = (quint16)get_bits(b, off, 0, 16);
                            off += 2;
                            MsduFieldNode cn;
                            cn.name = QStringLiteral("Child[%1]").arg(j);
                            cn.value = QStringLiteral("TEI=%1").arg(ctei & 0x0FFF);
                            cn.rel_start = pn.rel_start + 4 + 2 * j;
                            cn.rel_len   = 2;
                            pn.children.append(cn);
                        }
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_ASSOC_GATHER_IND: {
                // MMeAssocGatherInd(关联汇总指示,5134):固定头 16B(表76)
                // + 站点信息表(表78,每条 8B=MAC6+TEI12b+保留4b,16 起)
                add_fields(root.children, b, 0, kAssocGatherIndSpec,
                           kAssocGatherIndSpecN, head_size + 4);
                apply_dicts(root.children);
                // 结果(51342):固定 0=允许加入网络,其它无效
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("AssocResult"))) continue;
                    quint8 ar = (quint8)get_bits(b, 0, 0, 8);
                    ch.value = QStringLiteral("%1 - %2").arg(ar).arg(
                        ar == static_cast<int>(GW_2022_AssocGatherResult::Allowed) ? QStringLiteral("Allowed to join network")
                                : QStringLiteral("Invalid"));
                }
                int sta_num = (int)get_bits(b, 11, 0, 8);  // 汇总站点数(51347)
                int off = 16;                              // 站点信息起点
                // 拓扑事件:关联汇总(批量站点入网 + 代理);仅 AssocResult=0(允许加入网络)时更新拓扑
                // 体不足 16B(固定头口径)时结果字节读 0 撞上成功语义,跳过事件生成。
                const quint8 gar = (quint8)get_bits(b, 0, 0, 8);
                const quint16 gproxy_tei = (quint16)get_bits(b, 8, 0, 12);
                const bool g_ok = (gar == static_cast<int>(GW_2022_AssocGatherResult::Allowed));
                if (g_ok && b.size() < 16) {
                    pa::warn("gw_2022:truncated", QStringLiteral("assoc gather ind %1B<16B").arg(b.size()));
                    append_summary(out, trl::L(" (关联汇总截断)"));
                }
                if (g_ok && b.size() >= 16) {
                    const quint64 gcco_mac = (quint64)get_bits(b, 2, 0, 48);
                    out.topo_event.kind = TopoEventKind::AssocGatherInd;
                    if (gcco_mac) out.topo_event.cco_mac = gcco_mac;
                    out.topo_event.desc = trl::L("关联汇总: %1 个站点入网 代理=%2")
                        .arg(sta_num)
                        .arg(gproxy_tei ? QString::number(gproxy_tei) : QStringLiteral("-"));
                }
                if (sta_num > 0 && off + 8 <= b.size()) {
                    auto& sgi = group(root.children,
                                      QStringLiteral("STAInfo [%1]").arg(sta_num));
                    for (int i = 0; i < sta_num && off + 8 <= b.size(); ++i) {
                        const int rel0 = head_size + 4 + off;
                        const quint64 gsta_mac = (quint64)get_bits(b, off, 0, 48);
                        const quint16 gsta_tei = (quint16)get_bits(b, off + 6, 0, 12);
                        if (g_ok) {
                            if (gsta_tei && gsta_mac) out.topo_event.nodes.append({gsta_tei, gsta_mac});
                            if (gsta_tei && gproxy_tei) out.topo_event.routes.append({gsta_tei, gproxy_tei});
                        }
                        auto& ns = group(sgi.children,
                                         QStringLiteral("NewSTA[%1]").arg(i));
                        MsduFieldNode mac;
                        mac.name  = QStringLiteral("STAMACAddr [48b]");
                        mac.value = mac_str(gsta_mac);
                        mac.rel_start = rel0; mac.rel_len = 6;
                        ns.children.append(mac);
                        MsduFieldNode tei;
                        tei.name  = QStringLiteral("STATEI [12b]");
                        tei.value = QString::number(gsta_tei);
                        tei.rel_start = rel0 + 6; tei.rel_len = 2;
                        ns.children.append(tei);
                        MsduFieldNode rv;
                        rv.name  = QStringLiteral("RSV0 [4b]");
                        rv.value = QString::number((quint8)get_bits(b, off + 7, 4, 4));
                        rv.rel_start = rel0 + 7; rv.rel_len = 1;
                        ns.children.append(rv);
                        off += 8;
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_CHANGE_PROXY_REQ:
                add_fields(root.children, b, 0, kChangeProxyReqSpec, kChangeProxyReqSpecN, head_size + 4);
                // 拓扑事件:代理变更请求(仅记录入表,不更新拓扑;待确认后更新)
                {
                    const quint16 sta_tei = (quint16)get_bits(b, 0, 0, 12);
                    const quint16 new_proxy = (quint16)get_bits(b, 2, 0, 12);
                    const quint16 old_proxy = (quint16)get_bits(b, 12, 0, 12);
                    // OldProxyTEI 在 byte12 起 12 位(占 byte12-13),读满三个 TEI 需 14B
                    constexpr int kNeed = 14;
                    if (b.size() < kNeed) {
                        // 截断帧仍记一条(只入事件表,不改拓扑,同原逻辑),但只写截断原因,
                        // 不写读成 0 的代理 TEI,免得显示成"-→-"像无代理的正常事件
                        const QString note = truncated_note(kNeed, b.size());
                        pa::warn("gw_2022:truncated",
                                 QStringLiteral("change proxy req %1B<%2B").arg(b.size()).arg(kNeed));
                        append_summary(out, trl::L(" (代理变更请求截断)"));
                        add_truncated_node(root.children, note);
                        out.topo_event.kind = TopoEventKind::ChangeProxyReq;
                        out.topo_event.desc = (b.size() >= 2 && sta_tei)
                            ? note + QStringLiteral(" (STA TEI=%1)").arg(sta_tei)
                            : note;
                    } else if (sta_tei) {
                        out.topo_event.kind = TopoEventKind::ChangeProxyReq;
                        out.topo_event.desc = trl::L("代理变更请求: STA TEI=%1 %2→%3")
                            .arg(sta_tei)
                            .arg(old_proxy ? QString::number(old_proxy) : QStringLiteral("-"))
                            .arg(new_proxy ? QString::number(new_proxy) : QStringLiteral("-"));
                    }
                }
                apply_dicts(root.children);
                // 代理类型(表81):0=站点动态选择的代理,其他保留 / 0=station-dynamic proxy, else reserved
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("ProxyType"))) {
                        quint8 pt = (quint8)get_bits(b, 14, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(pt).arg(
                            pt == static_cast<int>(GW_2022_ProxyType::StaDynamic) ? trl::L("站点动态选择的代理") : trl::L("保留"));
                    }
                }
                break;
            case GW_2022_MMeType::MME_CHANGE_PROXY_BITMAP_CNF: {
                // MMeChangeProxyBitMapCnf:固定头到 b[20],随后 BitMap(BitMapSize 字节)
                add_fields(root.children, b, 0, kChangeProxyBitMapCnfSpec, kChangeProxyBitMapCnfSpecN, head_size + 4);
                apply_dicts(root.children);
                int bm_size = (int)get_bits(b, 2, 0, 16);
                if (bm_size > 0 && b.size() >= 20 + bm_size) {
                    auto& bmg = group(root.children, QStringLiteral("ProxyChildSTA BitMap [%1B]").arg(bm_size));
                    QByteArray bm = b.mid(20, bm_size);
                    // 拓扑事件:批量代理变更确认;仅 Result=0(成功)时更新拓扑
                    const quint8 bmres = (quint8)get_bits(b, 0, 0, 8);
                    const quint16 bmproxy_tei = (quint16)get_bits(b, 6, 0, 12);
                    const bool bm_ok = (bmres == static_cast<int>(GW_2022_ChangeProxyResult::Success));
                    int bm_cnt = 0;
                    if (bm_ok) {
                        out.topo_event.kind = TopoEventKind::ChangeProxyCnf;
                        // 链路类型(位图确认 kChangeProxyBitMapCnfSpec):0=HPLC载波/1=HRF无线
                        out.topo_event.is_rf = (get_bits(b, 5, 4, 1) != LinkTypeRf);
                        out.topo_event.is_rf_known = true;
                        out.topo_event.link_type = (int)get_bits(b, 5, 4, 1);
                    }
                    QString teis;
                    for (int i = 0; i < bm.size(); ++i) {
                        quint8 byte = (quint8)bm[i];
                        for (int j = 0; j < 8; ++j) {
                            if (byte & (1u << j)) {
                                const quint16 ctei = (quint16)(8 * i + j);
                                teis += QString("%1, ").arg(ctei);
                                if (bm_ok && ctei && bmproxy_tei) {
                                    out.topo_event.routes.append({ctei, bmproxy_tei});
                                    ++bm_cnt;
                                }
                            }
                        }
                    }
                    if (bm_ok) {
                        out.topo_event.desc = trl::L("代理变更(批量): %1 个站点代理→%2")
                            .arg(bm_cnt)
                            .arg(bmproxy_tei ? QString::number(bmproxy_tei) : QStringLiteral("-"));
                    }
                    MsduFieldNode bl;
                    bl.name  = QStringLiteral("ChildSTATEI");
                    bl.value = teis.isEmpty() ? QStringLiteral("(none)") : teis;
                    bmg.children.append(bl);
                }
                break;
            }
            case GW_2022_MMeType::MME_HEARTBEAT_CHECK: {
                // MMeHeartBeatCheck:bitmap → TEI 列表
                add_fields(root.children, b, 0, kHeartBeatSpec, kHeartBeatSpecN, head_size + 4);
                apply_dicts(root.children);
                int bm_size = (int)get_bits(b, 6, 0, 16);
                if (bm_size > 0 && b.size() >= 8 + bm_size) {
                    QByteArray bm = b.mid(8, bm_size);
                    const int rel0 = head_size + 4 + 8;  // bitmap 相对 body 起点
                    auto& hlg = group(root.children, QStringLiteral("DiscoverSTAList"));
                    int order = 0;
                    for (int i = 0; i < bm.size(); ++i) {
                        quint8 byte = (quint8)bm[i];
                        QString teis;
                        for (int j = 0; j < 8; ++j) {
                            if (!(byte & (1u << j))) continue;
                            if (!teis.isEmpty()) teis += QStringLiteral(", ");
                            teis += QString::number(8 * i + j);
                            ++order;
                        }
                        if (teis.isEmpty()) continue;   // 该字节无置位
                        MsduFieldNode dl;
                        dl.name  = QStringLiteral("DiscoverSTATEI[%1]").arg(i);
                        dl.value = teis;
                        dl.rel_start = rel0 + i;   // 该字节
                        dl.rel_len   = 1;
                        hlg.children.append(dl);
                    }
                    if (order == 0) {
                        MsduFieldNode dl;
                        dl.name  = QStringLiteral("DiscoverSTATEI");
                        dl.value = QStringLiteral("(none)");
                        hlg.children.append(dl);
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_DISCOVER_NODE_LIST: {
                // MMeDiscoverNodeList
                add_fields(root.children, b, 0, kDiscoverNodeListSpec, kDiscoverNodeListSpecN, head_size + 4);
                // 学习 TEI→MAC:STATEI→MACAddr、CCOMACAddr(TEI=1)
                if (b.size() >= 16) {
                    const quint16 sta_tei = (quint16)get_bits(b, 0, 0, 12);
                    const quint64 sta_mac = get_bits(b, 4, 0, 48);
                    const quint64 cco_mac = get_bits(b, 10, 0, 48);
                    const quint16 proxy_tei = (quint16)get_bits(b, 1, 4, 12);
                    if (sta_tei != 0 && sta_mac)
                        out.tei_mac_pairs.append({sta_tei, sta_mac});
                    if (cco_mac)
                        out.tei_mac_pairs.append({1, cco_mac});
                    // 拓扑事件:发现列表(节点 + 代理关系 + CCO MAC)
                    out.topo_event.kind = TopoEventKind::DiscoverList;
                    out.topo_event.cco_mac = cco_mac;
                    // CCO 重启检测用:MSDU 头 RestartCount(发送方重启次数);
                    // 只有 CCO 本人发出(src_tei == kTeiCco)的发现列表才采用,STA 中继转发的
                    // 发现列表其 RestartCount 是中继 STA 的,不能用于 CCO 重启判断;
                    // 0xFF=无此字段不检测
                    if (out.restart_count != kRestartCountInvalid && out.msdu_src_tei == kTeiCco)
                        out.topo_event.restart_count = (int)out.restart_count;
                    if (sta_tei && sta_mac) out.topo_event.nodes.append({sta_tei, sta_mac});
                    if (sta_tei && proxy_tei) out.topo_event.routes.append({sta_tei, proxy_tei});
                    // 成功率:ProxyCommRate(上行)/ProxyDownCommRate(下行)为百分比,
                    // 填入 comm_rates 供 TopoState 更新通讯成功率状态(对齐南网)。
                    // comm_rates 整条只在上行、下行都读满时发(体 ≥20B):
                    // CommRateInfo 的 up/down 是 quint8、无 -1 哨兵,缺下行发半条
                    // 没法表达"未知";低于 20B 的体不发 comm_rates。
                    if (b.size() >= 20) {
                        const quint8 up_rate = (quint8)get_bits(b, 18, 0, 8);
                        const quint8 down_rate = (quint8)get_bits(b, 19, 0, 8);
                        if (sta_tei && (up_rate <= 100 || down_rate <= 100)) {
                            CommRateInfo cr;
                            cr.tei = sta_tei;
                            cr.up = (quint8)qMin<quint8>(up_rate, 100);
                            cr.down = (quint8)qMin<quint8>(down_rate, 100);
                            out.topo_event.comm_rates.append(cr);
                        }
                    }
                    out.topo_event.desc = trl::L("发现列表: STA TEI=%1 代理=%2")
                        .arg(sta_tei)
                        .arg(proxy_tei ? QString::number(proxy_tei) : QStringLiteral("-"));
                    // 载波组(表95 byte18/19/28):与代理站点通信成功率/下行/最小 → proxy_comm_rate/down/min_comm_rate
                    // (独立于 RFDL proxy_* 与 0x005E comm_rates;值 0-100,超出无效=-1)
                    // 成功率读数分档:上行读满需 19B、下行 20B、最小 29B;不够时对应
                    // 字段保持 -1(未知),不读 0 写进拓扑。只门读数,不跳过整个事件
                    // (16B 体内的 TEI/MAC/代理关系/邻居位图是真值)。
                    {
                        const qint32 up_v  = (b.size() >= 19)
                            ? (qint32)(quint8)get_bits(b, 18, 0, 8) : -1;
                        const qint32 dwn_v = (b.size() >= 20)
                            ? (qint32)(quint8)get_bits(b, 19, 0, 8) : -1;
                        const qint16 min_v = (b.size() >= 29)
                            ? (qint16)(quint8)get_bits(b, 28, 0, 8) : -1;
                        out.topo_event.proxy_comm_rate      = (up_v  >= 0 && up_v  <= 100) ? up_v  : -1;
                        out.topo_event.proxy_down_comm_rate = (dwn_v >= 0 && dwn_v <= 100) ? dwn_v : -1;
                        out.topo_event.min_comm_rate        = (min_v >= 0 && min_v <= 100) ? min_v : -1;
                        if (b.size() < 29) {
                            pa::warn("gw_2022:truncated", QStringLiteral("discover list rates %1B<29B").arg(b.size()));
                            append_summary(out, trl::L(" (成功率截断)"));
                        }
                    }
                }
                apply_dicts(root.children);
                // 成功率字段带 %(与 Python log "ProxyCommRate: 85%" 一致)
                annotate_unit(root.children, "ProxyCommRate", QStringLiteral("%"));
                annotate_unit(root.children, "MinCommRate", QStringLiteral("%"));
                annotate_unit(root.children, "ProxyDownCommRate", QStringLiteral("%"));
                annotate_unit(root.children, "EvaluateBeginTimeout", QStringLiteral("s"));
                annotate_unit(root.children, "ProxyChannelQuality", QStringLiteral("dB"));
                int up_route_num = (int)get_bits(b, 23, 0, 8);
                int bitmap_size  = (int)get_bits(b, 26, 0, 16);
                int node_num     = (int)get_bits(b, 20, 0, 16);
                int off = 32;  // 固定头 32B(MMeHead 4 + DiscoverNodeList 28)
                // UpRoute 条目:2B/条 NextHopTEI(0,0,12) + RouteType(1,4,4)
                // 与 Python MMe_UpRouteInfo 一致;RouteTypeDict 含义翻译
                // 同步提取 NextHopTEI 入 topo_event.up_routes,供 TopoState 识别
                // 上行路径变化(对齐南网)
                if (up_route_num > 0 && off + up_route_num * 2 <= b.size()) {
                    const quint16 ur_sta_tei = (quint16)get_bits(b, 0, 0, 12);
                    auto& upg = group(root.children, QStringLiteral("UpRouteEntryList [%1]").arg(up_route_num));
                    for (int i = 0; i < up_route_num; ++i) {
                        quint16 tei = (quint16)get_bits(b, off, 0, 12);
                        quint8  rtype = (quint8)get_bits(b, off + 1, 4, 4);
                        // 仅代理主路径(RouteType=3)为该 STA 父节点,其余路由类型忽略
                        if (ur_sta_tei && tei && rtype == static_cast<int>(GW_2022_RouteType::ProxyMainPath))
                            out.topo_event.up_routes.append({ur_sta_tei, tei});
                        int abs0 = head_size + 4 + off;   // 条目相对 body 起点
                        off += 2;
                        // 每条目分组
                        auto& ug = group(upg.children,
                                         QStringLiteral("UpRoute[%1]").arg(i));
                        MsduFieldNode nh;
                        nh.name  = QStringLiteral("NextHopTEI [12b]");
                        nh.value = QString::number(tei);
                        nh.rel_start = abs0;      // bit0-11 跨 2B
                        nh.rel_len   = 2;
                        ug.children.append(nh);
                        MsduFieldNode rt;
                        rt.name = QStringLiteral("RouteType [4b]");
                        // 表98 路由类型(中文 key,随界面语言;勿用 QLatin1String 直出中文)
                        static const char* rtd[] = {
                            "错误路由类型", "同级路由类型", "上级路由类型",
                            "代理主路径路由类型", "上上级路由类型"};
                        rt.value = (rtype <= static_cast<int>(GW_2022_RouteType::Grandparent))
                            ? QStringLiteral("%1 - %2").arg(rtype)
                                .arg(trl::L(QString::fromUtf8(rtd[rtype])))
                            : QString::number(rtype);
                        rt.rel_start = abs0 + 1;  // byte1 高 4bit
                        rt.rel_len   = 1;
                        ug.children.append(rt);
                    }
                }
                // ---- 发现站点列表位图(按字节分字段解析,勿与接收信息合并) ----
                QByteArray bm;
                int bm_base = -1;   // bitmap 相对 body 起点(供高亮)
                if (bitmap_size > 0 && off + bitmap_size <= b.size()) {
                    bm_base = head_size + 4 + off;
                    bm = b.mid(off, bitmap_size);
                    off += bitmap_size;
                }
                bool bm_any = false;
                int  nset = 0;
                QVector<QStringList> per_byte(bm.size());
                for (int i = 0; i < bm.size(); ++i) {
                    quint8 byte = (quint8)bm[i];
                    for (int j = 0; j < 8; ++j) {
                        if (!(byte & (1u << j))) continue;
                        per_byte[i] << QStringLiteral("TEI%1").arg(8 * i + j);
                        ++nset;
                    }
                    if (!per_byte[i].isEmpty()) bm_any = true;
                }
                // 邻居表:位图置位 TEI 即该 STA 发现的邻居,供 TopoState 按 STA 更新邻居表
                // 全 0 位图(nset==0)也要上报(空 neighbor_teis),以清空该 STA 的旧邻居
                {
                    const quint16 bm_sta_tei = (quint16)get_bits(b, 0, 0, 12);
                    if (bm_sta_tei) {
                        out.topo_event.discover_src_tei = bm_sta_tei;
                        out.topo_event.neighbor_teis.reserve(nset);
                        for (int i = 0; i < bm.size(); ++i) {
                            const quint8 byte = (quint8)bm[i];
                            for (int j = 0; j < 8; ++j) {
                                if (byte & (1u << j))
                                    out.topo_event.neighbor_teis.append((quint16)(8 * i + j));
                            }
                        }
                    }
                }
                if (!bm_any) {
                    // 全 0(如 bitmap size=1 且 bitmap[0]=0)→ NULL
                    MsduFieldNode bl;
                    bl.name = QStringLiteral("DiscoverySTAList BitMap [%1B]")
                                  .arg(bm.size());
                    bl.value = QStringLiteral("NULL");
                    if (bm_base >= 0) { bl.rel_start = bm_base; bl.rel_len = bm.size(); }
                    root.children.append(bl);
                } else {
                    // 逐字节一行:DiscoverySTABitMap[i] [8b] = TEI0, TEI7 …
                    auto& bmg = group(root.children,
                                      QStringLiteral("DiscoverySTAList BitMap [%1B]")
                                          .arg(bm.size()));
                    for (int i = 0; i < bm.size(); ++i) {
                        if (per_byte[i].isEmpty()) continue;   // 空字节跳过
                        MsduFieldNode bl;
                        bl.name = QStringLiteral("DiscoverySTABitMap[%1] [8b]").arg(i);
                        bl.value = per_byte[i].join(QStringLiteral(", "));
                        if (bm_base >= 0) { bl.rel_start = bm_base + i; bl.rel_len = 1; }
                        bmg.children.append(bl);
                    }
                }

                // ---- 接收发现列表信息(表99:置位 TEI 各一条,1B 计数) ----
                QByteArray cnts;
                int cnts_base = -1;  // 计数区相对 body 起点(供高亮)
                if (node_num > 0 && off + node_num <= b.size()) {
                    cnts_base = head_size + 4 + off;
                    cnts = b.mid(off, node_num);
                }
                int order = 0;
                if (bm_any && nset > 0) {
                    auto& rgi = group(root.children,
                                      QStringLiteral("ReceivedDiscoveryInfo [%1]")
                                          .arg(nset));
                    for (int i = 0; i < bm.size(); ++i) {
                        quint8 byte = (quint8)bm[i];
                        for (int j = 0; j < 8; ++j) {
                            if (!(byte & (1u << j))) continue;
                            const int tei = 8 * i + j;
                            MsduFieldNode rc;
                            // 每条含义:数量 - TEx
                            rc.name = QStringLiteral("ReceivedDiscoverCount[%1]")
                                          .arg(order);
                            if (order < cnts.size()) {
                                rc.value = QStringLiteral("%1 - TEI%2")
                                               .arg((quint8)cnts[order]).arg(tei);
                                if (cnts_base >= 0) {
                                    rc.rel_start = cnts_base + order;
                                    rc.rel_len   = 1;
                                }
                            } else {
                                rc.value = QStringLiteral("? - TEI%1").arg(tei);
                            }
                            rgi.children.append(rc);
                            ++order;
                        }
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_SUCCESS_RATE_REPORT: {
                add_fields(root.children, b, 0, kSuccessRateSpec, kSuccessRateSpecN, head_size + 4);
                apply_dicts(root.children);
                int sta_num = (int)get_bits(b, 2, 0, 16);
                int off = 4;
                // 拓扑事件:成功率上报(STA 与上级的上下行成功率)
                out.topo_event.kind = TopoEventKind::SuccessRate;
                if (sta_num > 0) {
                    auto& crg = group(root.children, QStringLiteral("CommRateInfoList [%1]").arg(sta_num));
                    for (int i = 0; i < sta_num && off + 4 <= b.size(); ++i) {
                        quint16 tei = (quint16)get_bits(b, off + 0, 0, 12);
                        quint8  rsv = (quint8)get_bits(b, off + 1, 4, 4);
                        quint8  down = (quint8)b[off + 2];
                        quint8  up   = (quint8)b[off + 3];
                        out.topo_event.comm_rates.append({tei, down, up});
                        int abs0 = head_size + 4 + off;   // 条目相对 body 起点
                        off += 4;
                        // 对齐 Python log 权威形态:
                        //   MMe_CommRateInfo STATEI: 2 DownCommRate: 100% UpCommRate: 100%
                        auto& en = group(crg.children,
                                         QStringLiteral("STA[%1]").arg(tei));
                        MsduFieldNode st;
                        st.name  = QStringLiteral("STATEI [12b]");
                        st.value = QString::number(tei);
                        st.rel_start = abs0;
                        st.rel_len   = 2;      // bit0-11 跨 2B
                        en.children.append(st);
                        MsduFieldNode rv;
                        rv.name  = QStringLiteral("RSV0 [4b]");
                        rv.value = QString::number(rsv);
                        rv.rel_start = abs0 + 1;   // 条目 byte1 高 4bit
                        rv.rel_len   = 1;
                        en.children.append(rv);
                        MsduFieldNode dl;
                        dl.name  = QStringLiteral("DownCommRate");
                        dl.value = QStringLiteral("%1%").arg(down);
                        dl.rel_start = abs0 + 2;   // 条目 byte2:下行成功率
                        dl.rel_len   = 1;
                        en.children.append(dl);
                        MsduFieldNode ul;
                        ul.name  = QStringLiteral("UpCommRate");
                        ul.value = QStringLiteral("%1%").arg(up);
                        ul.rel_start = abs0 + 3;   // 条目 byte3:上行成功率
                        ul.rel_len   = 1;
                        en.children.append(ul);
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_CHANGE_PROXY_CNF: {
                // MMeChangeProxyCnf(代理变更确认):固定 20B + 子站点 2B×ChildSum
                add_fields(root.children, b, 0, kChangeProxyCnfSpec,
                           kChangeProxyCnfSpecN, head_size + 4);
                // 拓扑事件:代理变更确认(STA 换代理);仅 Result=0(成功)时更新拓扑
                // 体不足 20B(固定头口径)时结果字节读 0 撞上成功语义,跳过事件生成。
                if (b.size() < 20) {
                    pa::warn("gw_2022:truncated", QStringLiteral("change proxy cnf %1B<20B").arg(b.size()));
                    append_summary(out, trl::L(" (代理变更确认截断)"));
                } else {
                    const quint8 pres = (quint8)get_bits(b, 0, 0, 8);
                    const quint16 sta_tei = (quint16)get_bits(b, 4, 0, 12);
                    const quint16 proxy_tei = (quint16)get_bits(b, 6, 0, 12);
                    if (pres != static_cast<int>(GW_2022_ChangeProxyResult::Success)) {
                        // 变更失败:不更新拓扑(但保留字段解析)
                    } else {
                    out.topo_event.kind = TopoEventKind::ChangeProxyCnf;
                    // 链路类型(代理变更确认 kChangeProxyCnfSpec):0=HPLC载波/1=HRF无线
                    out.topo_event.is_rf = (get_bits(b, 5, 4, 1) != LinkTypeRf);
                    out.topo_event.is_rf_known = true;
                    out.topo_event.link_type = (int)get_bits(b, 5, 4, 1);
                    if (sta_tei && proxy_tei) out.topo_event.routes.append({sta_tei, proxy_tei});
                    out.topo_event.desc = trl::L("代理变更: STA TEI=%1 代理→%2")
                        .arg(sta_tei)
                        .arg(proxy_tei ? QString::number(proxy_tei) : QStringLiteral("-"));
                    }
                }
                apply_dicts(root.children);
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("Result"))) continue;
                    quint8 res = (quint8)get_bits(b, 0, 0, 8);
                    ch.value = QStringLiteral("%1 - %2").arg(res).arg(
                        res == static_cast<int>(GW_2022_ChangeProxyResult::Success) ? QStringLiteral("Success")
                                 : QStringLiteral("Fail"));
                }
                int child_sum = (int)get_bits(b, 16, 0, 16);
                int off = 20;   // 子站点表起点
                if (child_sum > 0 && off + 2 <= b.size()) {
                    auto& cg = group(root.children,
                                     QStringLiteral("ProxyChildSTA [%1]").arg(child_sum));
                    for (int i = 0; i < child_sum && off + 2 <= b.size(); ++i) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        MsduFieldNode cn;
                        cn.name = QStringLiteral("Child[%1]").arg(i);
                        cn.value = QStringLiteral("TEI=%1").arg(e & 0x0FFF);  // 表87:子站点=TEI12b+保留4b,无链路类型
                        cn.rel_start = head_size + 4 + off;
                        cn.rel_len   = 2;
                        cg.children.append(cn);
                        off += 2;
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_LEAVE_IND: {
                // MMeLeaveInd(离线指示):固定 16B + 离线站点 MAC 6B×N
                add_fields(root.children, b, 0, kLeaveIndSpec, kLeaveIndSpecN,
                           head_size + 4);
                annotate_unit(root.children, "LeaveDelayTime", QStringLiteral("s"));  // 表91:延迟时间,单位秒 / seconds
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("Reason"))) continue;
                    quint16 r = (quint16)get_bits(b, 0, 0, 16);
                    static const char* rsn[] = {
                        "CCO decides STA offline",
                        "Network layers exceeded upper limit",
                        "STA not in whitelist"};
                    ch.value = (r <= 2)
                        ? QStringLiteral("%1 - %2").arg(r).arg(QLatin1String(rsn[r]))
                        : QString::number(r);
                }
                int n = (int)get_bits(b, 2, 0, 16);
                int off = 16;
                // 拓扑事件:离网指示(按 MAC 标记离网)
                out.topo_event.kind = TopoEventKind::LeaveInd;
                // 固定头 16B(Reason 2 + LeaveSTANum 2 + LeaveDelayTime 2 + RSV0 10),之后 6B×n 个 MAC
                constexpr int kHead = 16;
                if (b.size() < kHead) {
                    // 固定头不全,站点数不可信:记一条只写截断原因的记录,不标任何站点离网
                    const QString note = truncated_note(kHead, b.size());
                    pa::warn("gw_2022:truncated",
                             QStringLiteral("leave ind %1B<%2B").arg(b.size()).arg(kHead));
                    append_summary(out, trl::L(" (离线指示截断)"));
                    add_truncated_node(root.children, note);
                    out.topo_event.desc = note;
                    break;
                }
                if (n > 0 && off + 6 <= b.size()) {
                    auto& lg = group(root.children,
                                     QStringLiteral("LeaveSTAMACList [%1]").arg(n));
                    for (int i = 0; i < n && off + 6 <= b.size(); ++i) {
                        const quint64 lmac = (quint64)get_bits(b, off, 0, 48);
                        out.topo_event.leaves.append(lmac);
                        MsduFieldNode mac;
                        mac.name  = QStringLiteral("LeaveSTAMAC [48b]");
                        mac.value = mac_str(lmac);
                        mac.rel_start = head_size + 4 + off;
                        mac.rel_len   = 6;
                        lg.children.append(mac);
                        off += 6;
                    }
                    out.topo_event.desc = trl::L("离线指示: %1 个站点离线").arg(out.topo_event.leaves.size());
                }
                // MAC 列表不足声明的 n 个:已读全的 MAC 照常标离网,说明里写实际个数并标注截断
                const int need = kHead + 6 * n;
                if (b.size() < need) {
                    const QString note = trl::L("消息截断：声明 %1 个站点，期望 %2 字节，实际 %3 字节")
                                             .arg(n).arg(need).arg(b.size());
                    pa::warn("gw_2022:truncated",
                             QStringLiteral("leave ind %1B<%2B (n=%3)").arg(b.size()).arg(need).arg(n));
                    append_summary(out, trl::L(" (离线指示截断)"));
                    add_truncated_node(root.children, note);
                    out.topo_event.desc = trl::L("离线指示: %1 个站点离线").arg(out.topo_event.leaves.size())
                                          + QStringLiteral(" (") + note + QStringLiteral(")");
                }
                break;
            }
            case GW_2022_MMeType::MME_NETWORK_CONFLICT_REPORT: {
                // MMeNetworkConflictReport(网络冲突上报):固定 8B + 邻居网络号
                // NIDSize(规范=3)×NeighbourNetWorkCount
                add_fields(root.children, b, 0, kNetworkConflictSpec,
                           kNetworkConflictSpecN, head_size + 4);
                int cnt = (int)get_bits(b, 6, 0, 8);
                int nid_sz = (int)get_bits(b, 7, 0, 8);
                int off = 8;
                if (nid_sz > 0 && cnt > 0 && off + nid_sz <= b.size()) {
                    auto& ng = group(root.children,
                                     QStringLiteral("NeighbourNetworkNIDList [%1]")
                                         .arg(cnt));
                    for (int i = 0; i < cnt && off + nid_sz <= b.size(); ++i) {
                        quint32 nid = (quint32)get_bits(b, off, 0, nid_sz * 8);
                        MsduFieldNode nd;
                        nd.name  = QStringLiteral("NeighbourNID[%1]").arg(i);
                        nd.value = QStringLiteral("0x%1")
                                       .arg(nid, nid_sz * 2, 16, QChar('0'));
                        nd.rel_start = head_size + 4 + off;
                        nd.rel_len   = nid_sz;
                        ng.children.append(nd);
                        off += nid_sz;
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_RF_CHANNEL_CONFLICT_REPORT: {
                // MMeRFChannelConflictReport(无线信道冲突上报,表121/122):CCO MAC + 邻居数;
                // 邻居网络条目 = 每邻居 1 字节(该邻居无线信道号)
                add_fields(root.children, b, 0, kRFChannelConflictSpec,
                           kRFChannelConflictSpecN, head_size + 4);
                int cnt = (int)get_bits(b, 6, 0, 8);
                int ch_off = 7;
                if (cnt > 0 && ch_off + cnt <= b.size()) {
                    auto& rg = group(root.children,
                                     QStringLiteral("NeighbourRFNetworkList [%1]")
                                         .arg(cnt));
                    for (int i = 0; i < cnt; ++i) {
                        quint8 ch = (quint8)b[ch_off + i];
                        MsduFieldNode nd;
                        nd.name  = QStringLiteral("Neighbour[%1]").arg(i);
                        nd.value = QStringLiteral("ch=%1").arg(ch);
                        nd.rel_start = head_size + 4 + ch_off + i;
                        nd.rel_len   = 1;
                        rg.children.append(nd);
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_ROUTE_REQUEST: {
                // MMeRouteRequest(路由请求):头 7B + LoadData(4B×N RoutePath)
                add_fields(root.children, b, 0, kRouteReqReplyHeadSpec,
                           kRouteReqReplyHeadSpecN, head_size + 4);
                add_fields(root.children, b, 0, kRouteRequestTailSpec,
                           kRouteRequestTailSpecN, head_size + 4);
                apply_dicts(root.children);
                annotate_route_loaddata(root.children, b, head_size + 4);
                break;
            }
            case GW_2022_MMeType::MME_ROUTE_REPLY: {
                // MMeRouteReply(路由回复):头 7B + LoadData(4B×N RoutePath)
                add_fields(root.children, b, 0, kRouteReqReplyHeadSpec,
                           kRouteReqReplyHeadSpecN, head_size + 4);
                add_fields(root.children, b, 0, kRouteReplyTailSpec,
                           kRouteReplyTailSpecN, head_size + 4);
                apply_dicts(root.children);
                annotate_route_loaddata(root.children, b, head_size + 4);
                break;
            }
            case GW_2022_MMeType::MME_ROUTE_ERROR: {
                // MMeRouteError(路由错误):固定 7B + 不可达站点 2B×N
                add_fields(root.children, b, 0, kRouteErrorSpec,
                           kRouteErrorSpecN, head_size + 4);
                int n = (int)get_bits(b, 6, 0, 8);
                int off = 7;
                if (n > 0 && off + 2 <= b.size()) {
                    auto& ug = group(root.children,
                                     QStringLiteral("UnReachableSTAList [%1]").arg(n));
                    for (int i = 0; i < n && off + 2 <= b.size(); ++i) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        MsduFieldNode sn;
                        sn.name  = QStringLiteral("UnReachableSTA[%1]").arg(i);
                        sn.value = QStringLiteral("TEI=%1").arg(e & 0x0FFF);  // 表117:不可达站点=2B TEI,无链路类型
                        sn.rel_start = head_size + 4 + off;
                        sn.rel_len   = 2;
                        ug.children.append(sn);
                        off += 2;
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_ROUTE_ACK: {
                // MMeRouteAck(路由应答):固定 8B
                add_fields(root.children, b, 0, kRouteAckSpec, kRouteAckSpecN,
                           head_size + 4);
                break;
            }
            case GW_2022_MMeType::MME_LINK_CONFIRM_REQUEST: {
                // MMeLinkConfirmRequest(链路确认请求):固定 7B + 应答站点 2B×N
                add_fields(root.children, b, 0, kLinkConfirmRequestSpec,
                           kLinkConfirmRequestSpecN, head_size + 4);
                int n = (int)get_bits(b, 6, 0, 8);
                int off = 7;
                if (n > 0 && off + 2 <= b.size()) {
                    auto& ag = group(root.children,
                                     QStringLiteral("AckSTAList [%1]").arg(n));
                    for (int i = 0; i < n && off + 2 <= b.size(); ++i) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        MsduFieldNode sn;
                        sn.name  = QStringLiteral("AckSTA[%1]").arg(i);
                        sn.value = QStringLiteral("TEI=%1").arg(e & 0x0FFF);  // 表119:确认站点=2B TEI,无链路类型
                        sn.rel_start = head_size + 4 + off;
                        sn.rel_len   = 2;
                        ag.children.append(sn);
                        off += 2;
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_LINK_CONFIRM_RESPONSE: {
                // MMeLinkConfirmResponse(链路确认回应):固定 8B
                add_fields(root.children, b, 0, kLinkConfirmResponseSpec,
                           kLinkConfirmResponseSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("RoutePriorityFlag")))
                        continue;
                    quint8 f = (quint8)get_bits(b, 3, 0, 1);
                    ch.value = QStringLiteral("%1 - %2").arg(f).arg(
                        f == static_cast<int>(GW_2022_RoutePriorityFlag::High) ? QStringLiteral("Have high priority")
                               : QStringLiteral("Normal priority"));
                }
                break;
            }
            case GW_2022_MMeType::MME_DIAGNOSE: {
                // MMeDiagnose(网络诊断,表109):芯片厂商 ID(表110,0x00-0x14)+ 厂家自定义(可变长)
                add_fields(root.children, b, 0, kDiagnoseSpec, kDiagnoseSpecN,
                           head_size + 4);
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("ChipManufacID")))
                        continue;
                    quint16 v = (quint16)get_bits(b, 0, 0, 16);
                    // 表110 芯片厂商 ID:0x06 与 0x13 均为 "RS"(规约原文如此,非笔误)
                    static const char* mf[] = {
                        "Reserved", "HS", "ES", "TC", "LH", "HT", "RS", "SW", "SC",
                        "YM", "QJ", "HZ", "ZC", "SP", "PE", "NR", "SL", "MT", "SI", "RS", "XY"};
                    ch.value = (v <= static_cast<int>(GW_2022_ChipVendorId::MaxDefined))
                        ? QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(mf[v]))
                        : QStringLiteral("%1 - Reserved").arg(v);
                }
                // 厂家自定义区(表109:byte2 起,可变长)——此前不可见,现以 hex 呈现
                if (b.size() > 2) {
                    MsduFieldNode d;
                    d.name = QStringLiteral("Vendor Data [%1B]").arg(b.size() - 2);
                    d.value = QString(b.mid(2).toHex(' '));
                    d.rel_start = head_size + 4 + 2;
                    d.rel_len   = b.size() - 2;
                    root.children.append(d);
                }
                break;
            }
            case GW_2022_MMeType::MME_ZERO_CROSS_NTB_COLLECT_IND: {
                // MMeZeroCrossNTBCollectInd(过零NTB采集指示):固定 8B
                add_fields(root.children, b, 0, kZeroCrossCollectSpec,
                           kZeroCrossCollectSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("NTBCollectionMode"))) {
                        // 采集站点(表105):0=指定单站点 1=指定全网站点 其他=保留 / 0=single,1=all,else reserved
                        quint8 m = (quint8)get_bits(b, 2, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(m).arg(
                            m == static_cast<int>(GW_2022_ZeroCrossCollectMode::SingleSta) ? QStringLiteral("Appointed single STA")
                          : m == static_cast<int>(GW_2022_ZeroCrossCollectMode::AllSta) ? QStringLiteral("All STAs collect zero-cross NTB")
                                   : QStringLiteral("Reserved"));
                    } else if (ch.name.startsWith(
                                   QStringLiteral("NTBCollectionPeriod"))) {
                        // 采集周期(表106):0=二分之一电力线周期 1=一个电力线周期 其他=保留 / 0=half cycle,1=one cycle,else reserved
                        quint8 p = (quint8)get_bits(b, 3, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(p).arg(
                            p == static_cast<int>(GW_2022_ZeroCrossCollectPeriod::HalfCycle) ? QStringLiteral("Half power line cycle")
                          : p == static_cast<int>(GW_2022_ZeroCrossCollectPeriod::OneCycle) ? QStringLiteral("One power line cycle")
                                   : QStringLiteral("Reserved"));
                    }
                }
                break;
            }
            case GW_2022_MMeType::MME_ZERO_CROSS_NTB_REPORT: {
                // MMeZeroCrossNTBReport(过零NTB上报):固定 10B + 差分 NTB
                // (12bit 打包:偶序号 = b0|(b1&0F)<<8 吃1B;奇序号=(b0>>4)|(b1<<4)
                // 吃2B;LineA/B/C 依次各消费各自计数)
                add_fields(root.children, b, 0, kZeroCrossReportSpec,
                           kZeroCrossReportSpecN, head_size + 4);
                const int la = (int)get_bits(b, 3, 0, 8);
                const int lb = (int)get_bits(b, 4, 0, 8);
                const int lc = (int)get_bits(b, 5, 0, 8);
                const int total = (int)get_bits(b, 2, 0, 8);
                int la_show = (la == total && total > 0) ? la - 1 : la;  // 与 Python 一致
                QByteArray tab = b.mid(10);
                int cur = 0;
                // 12bit 差分 NTB 按"条目序号"奇偶交替解码:偶序号吃 1B(低 8bit +
                // 下一字节低 4bit),奇序号吃 2B(高 4bit + 下一字节)。分支依据必须是
                // 条目序号奇偶,而非当前字节位置 cur 的奇偶(LineA/B/C 连续解码,
                // 跨行起始奇偶按上一行累计计数翻转,与 Python 完全一致);否则
                // 消费字节数错位会越过 tab 末尾触发 qbytearray.h:594 断言。
                auto read12 = [&tab, &cur](bool even) -> quint16 {
                    if (cur + 1 >= tab.size()) return 0;  // 越界保护:需 cur、cur+1 两字节
                    quint16 v;
                    if (even) {
                        v = (quint16)(quint8)tab[cur]
                          | (quint16)(((quint8)tab[cur + 1] & 0x0F) << 8);
                        cur += 1;
                    } else {
                        v = (quint16)((quint8)tab[cur] >> 4)
                          | (quint16)((quint8)tab[cur + 1] << 4);
                        cur += 2;
                    }
                    return v;
                };
                auto diff_group = [&](QVector<MsduFieldNode>& out, const char* nm,
                                      int cnt, bool start_even) {
                    if (cnt <= 0) return;
                    auto& g = group(out, QStringLiteral("%1 Diff NTB List [%2]")
                                             .arg(QLatin1String(nm)).arg(cnt));
                    for (int i = 0; i < cnt; ++i) {
                        MsduFieldNode d;
                        d.name  = QStringLiteral("DiffNTB[%1]").arg(i);
                        const bool even = start_even ? (i % 2 == 0) : (i % 2 == 1);
                        d.value = QString::number(read12(even));
                        g.children.append(d);
                    }
                };
                diff_group(root.children, "LineA", la_show, /*start_even=*/true);
                diff_group(root.children, "LineB", lb, /*start_even=*/(la % 2) == 0);
                diff_group(root.children, "LineC", lc, /*start_even=*/((la + lb) % 2) == 0);
                break;
            }
            default: {
                MsduFieldNode un;
                un.name = trl::L_en("(未实现子类型)");
                un.value = QString(b.toHex(' '));
                root.children.append(un);
                break;
            }
        }
    } else if (static_cast<GW_2022_MsduType>(msdu_type) == GW_2022_MsduType::APPLICATION) {
        // ---- 应用层报文:APP_BASE(4B) ----
        // APP_BASE 不足 4B(端口号 1B + 报文 ID 2B + 控制字 1B):与 MMe 同款守卫,不出字段树,
        // 避免安全机制/回退等节点高亮指向载荷之外(get_bits 虽不越界读,但高亮元数据会越出 MSDU)
        if (msdu_body.size() < 4) {
            pa::warn("gw_2022:truncated", QStringLiteral("APP body %1B<4B").arg(msdu_body.size()));
            out.summary = trl::L("应用报文 (截断)");
            return out;
        }
        // PacketID(16b) = 高 4bit 安全机制(HDC1.0-4.3 表2:0 明文 1 机密性 2 完整性 3 全面保护)
        // + 低 12bit 业务报文 ID;报文名称、按规约解析均按低 12bit 业务 ID。
        quint16 packet_id   = (quint16)get_bits(msdu_body, 1, 0, 16);
        quint16 business_id = packet_id & kAppBusinessIdMask;   // 低 12bit:业务报文 ID
        quint8  sec_mode    = (quint8)(packet_id >> 12);         // 高 4bit:安全机制
        auto sec_mode_name = [](quint8 m) -> QString {
            switch (static_cast<GW_2022_SecurityMode>(m)) {
            case GW_2022_SecurityMode::Plain: return trl::L("明文传输");
            case GW_2022_SecurityMode::Confidentiality: return trl::L("数据机密性保护");
            case GW_2022_SecurityMode::Integrity: return trl::L("数据完整性保护");
            case GW_2022_SecurityMode::FullProtection: return trl::L("数据全面保护");
            default: return trl::L("保留");
            }
        };
        out.summary = trl::L("应用报文 %1 (0x%2)")
                          .arg(packet_id_name(business_id))
                          .arg(packet_id, 4, 16, QChar('0'));
        auto& root = group(out.tree, QStringLiteral("APP"));
        add_fields(root.children, msdu_body, 0, kAppBaseSpec, kAppBaseSpecN, head_size);
        // PacketID / PortNum 字段行加注释(表 2 报文 ID 含义、报文端口号)
        for (auto& c : root.children) {
            if (c.name.startsWith(QStringLiteral("Packet ID"))) {
                c.value += QStringLiteral(" - %1").arg(packet_id_name(business_id));
                // HDC1.0-4.3 表2 无、仅 HDC2.0-4.3 表2 有的 ID:按 2.0 解析,报文 ID 值后标记(只标记,不标红)
                if (gw2022_app_hdc20_only(business_id))
                    c.value += QStringLiteral(" %1").arg(trl::L("(HDC2.0 定义)"));
            } else if (c.name.startsWith(QStringLiteral("Port Number"))) {
                QString pn = app_port_name((quint8)get_bits(msdu_body, 0, 0, 8));
                if (!pn.isEmpty())
                    c.value += QStringLiteral(" - %1").arg(pn);
            }
        }
        // 安全机制节点(PacketID 高 4bit;HDC1.0-4.3 表2),紧跟 PacketID 行
        {
            MsduFieldNode sec;
            sec.name = trl::L_en("安全机制 [4b]");
            sec.value = QStringLiteral("%1 - %2").arg(sec_mode).arg(sec_mode_name(sec_mode));
            // get_bits 为 LSB-first:packet_id = msdu_body[1] | msdu_body[2]<<8,高 4bit 在 msdu_body[2] 高半字节
            sec.rel_start = head_size + 2;
            sec.rel_len   = 1;
            int at = root.children.size();
            for (int i = 0; i < root.children.size(); ++i)
                if (root.children[i].name.startsWith(QStringLiteral("Packet ID"))) { at = i + 1; break; }
            root.children.insert(at, sec);
        }
        // APP 载荷 = msdu_body[4:](APP_BASE 4B 之后);msdu_body 在 body 起点 head_size,载荷起点 + 4
        const QByteArray b = msdu_body.mid(4);
        const int app_base = head_size + 4;
        const bool event_pkt = business_id == static_cast<quint16>(GW_2022_AppBid::EVENT_REPORT);
        // HDC1.0-4.3 §5.2-§5.13 有格式定义的报文(gw2022_app_spec_port 非 0):按规约解析,非法字段标红并按规则
        // 局部 hex;仅「实际 < 报文头长度」与「安全机制非明文」整体回退原文 hex + 回退原因(用户 2026-12-11 规则)。
        // HDC1.0-4.3 表2 无、仅 HDC2.0-4.3 表2 有的 ID(gw2022_app_hdc20_only):按 HDC2.0-4.3 解析并在 PacketID 标记 2.0;
        // 其余 ID(0x0020/0x00A0/0x00A4/非标 ID/未定义 ID)保持原有载荷 hex 原文。
        if (gw2022_app_spec_port(business_id) != 0) {
            // 上/下行判定(无方向位的报文用):MSDU 原始源 TEI=1(CCO)⇒ 下行,原始目的 TEI=1 ⇒ 上行
            const int tei_dir = out.msdu_src_tei == kTeiCco ? 0 : (out.msdu_dst_tei == kTeiCco ? 1 : -1);
            Gw2022AppSpecCtx ctx(b, app_base);
            QVector<MsduFieldNode> spec;
            if (gw2022_app_spec_parse(spec, ctx, business_id, (int)get_bits(msdu_body, 0, 0, 8),
                                      sec_mode, tei_dir)) {
                root.children += spec;
            } else {
                gw2022_app_spec_fallback(root.children, ctx.why, b, app_base, event_pkt);
            }
            // 端口号与 HDC1.0-4.3 表2 不符:APP 头 PortNum 字段标红写明原因(解析成功与整体回退均标)
            gw2022_app_spec_mark_port(root.children, ctx.port_err);
        } else if (gw2022_app_hdc20_only(business_id)) {
            // HDC1.0-4.3 表2 无、仅 HDC2.0-4.3 表2 有的 ID:按 HDC2.0-4.3 解析(与 GW_2026 该 ID 当前口径对等,本地复制);
            // 未按格式解析时补载荷原文 hex(同 GW_2026)。
            // 与上方 HDC1.0 spec 路径同一规则(用户 2026-12-11):① 端口号须为 HDC2.0-4.3 表2 规定的 0x11
            // (七个 ID 同端口),不符 ⇒ PortNum 标红写明原因,载荷照常解析;② 安全机制非明文 ⇒ 整体回退
            // 「(回退为原文)」+ 载荷原文 hex(密文不按明文结构、方向位解析)。
            const int port = (int)get_bits(msdu_body, 0, 0, 8);
            if (port != static_cast<int>(GW_2022_PortNum::MANAGEMENT_METER_READING))
                gw2022_app_spec_mark_port(root.children,
                    trl::L("报文端口号 0x%1 与 HDC2.0-4.3 表2 规定 0x%2 不符")
                        .arg(port, 2, 16, QChar('0')).arg(static_cast<int>(GW_2022_PortNum::MANAGEMENT_METER_READING), 2, 16, QChar('0')));
            if (sec_mode != static_cast<int>(GW_2022_SecurityMode::Plain)) {
                gw2022_app_spec_fallback(root.children, gw2022_app_spec_sec_why(sec_mode), b, app_base, false);
            } else {
                const int from = root.children.size();
                const bool hdc20_ok = gw2022_app_hdc20_parse(root.children, b, app_base, business_id);
                // 建完后统一补比特位/字节数标注(Lua hdc20 size_tree 同口径);下方补的「Payload」原文构造处标「[NB]」
                app_field_size::annotate_tree(root.children, from);
                if (!hdc20_ok) {
                    MsduFieldNode raw;
                    raw.name = QStringLiteral("Payload");
                    raw.value = QString(b.toHex(' '));
                    if (!b.isEmpty()) { raw.rel_start = app_base; raw.rel_len = int(b.size()); }   // 0 字节载荷不设高亮
                    app_field_size::annotate_raw(raw);   // 「Payload [NB]」(0 字节不标)
                    root.children.append(raw);
                }
                gw2022_app_hdc20_rsv_number(root.children, from);
            }
        } else {
            // 其余 ID(0x0020/0x00A0/0x00A4/非标/未定义):APP 载荷统一 hex 原文。0x0008 事件上报已走上方
            // spec 分支(整体回退时由 gw2022_app_spec_fallback 出「EventPacket Payload」),此处不会出现事件报文
            MsduFieldNode raw;
            raw.name = QStringLiteral("Payload");
            raw.value = QString(b.toHex(' '));
            if (!b.isEmpty()) { raw.rel_start = app_base; raw.rel_len = int(b.size()); }   // 0 字节载荷不设高亮
            app_field_size::annotate_raw(raw);   // 「Payload [NB]」(0 字节不标)
            root.children.append(raw);
        }
    } else if (static_cast<GW_2022_MsduType>(msdu_type) == GW_2022_MsduType::IP) {
        // ---- IP 报文(表10:49):独立于应用层报文(48),内部格式见应用层分册,此处仅呈现 hex ----
        out.summary = trl::L("IP 报文");
        auto& ipg = group(out.tree, QStringLiteral("IP"));
        MsduFieldNode raw;
        raw.name = QStringLiteral("IP Payload");
        raw.value = QString(msdu_body.toHex(' '));
        raw.rel_start = head_size;
        raw.rel_len   = msdu_body.size();
        ipg.children.append(raw);
    } else {
        out.summary = trl::L("MSDU 类型 %1").arg(msdu_type);
    }

    // ---- MSDU 帧尾 4B CRC32 ----
    // 位置:MSDU 数据区(MSDULen)之后紧接 4B;计算范围 = MSDU 数据区 msdu_len 字节
    // (与 Python MSDU_BASE 校验一致:cal_crc32(MSDU_Body, MSDULen+4),
    //  即遍历 MSDULen 字节, poly=0xEDB88320, init=0xFFFFFFFF, 末取反)
    if (msdu_len > 0) {
        const int crc_off = head_size + msdu_len;
        // MSDU 帧总长 = 头 + 数据区 + CRC 4B(不含 PB 填充);供整体高亮
        out.total_len = crc_off + 4;
        // msdu_len<=0:CRC32 遍历 len-4 会 0 次迭代 ⇒ 恒得 0,与全零存储字段"相等"而误报 OK。
        // 无有效载荷时不产生 CRC 节点(三态 N-A),不得判 OK(用户 2026-11 裁决)。
        if (msdu_len > 0 && crc_off + 4 <= body.size()) {
            quint32 stored = (quint8)body[crc_off]
                | ((quint32)(quint8)body[crc_off + 1] << 8)
                | ((quint32)(quint8)body[crc_off + 2] << 16)
                | ((quint32)(quint8)body[crc_off + 3] << 24);
// crc32_le 内部遍历 len-4 字节;此处传 载荷+4(全长)即校验载荷区,
// 末 4B 为本 CRC 自身(crc.h 约定,勿传 payload_len/msdu_len 否则少算 4B)
            quint32 calc = crc32_le(
                reinterpret_cast<const quint8*>(msdu_body.constData()),
                msdu_len + 4);
            MsduFieldNode crc;
            crc.name = QStringLiteral("MSDU CRC32");
            crc.value = QStringLiteral("0x%1 %2")
                .arg(stored, 8, 16, QChar('0'))
                .arg(stored == calc ? QStringLiteral("OK")
                                    : QStringLiteral("FAIL"));
            if (stored != calc)
                pa::warn("gw_2022:crc_fail", QStringLiteral("MSDU CRC32 stored=0x%1 calc=0x%2").arg(stored,8,16,QChar('0')).arg(calc,8,16,QChar('0')));
            crc.rel_start = crc_off;
            crc.rel_len   = 4;
            out.tree.append(crc);
        }
    }
    // 逐事件发送方 MAC:与重启次数同源(MSDU 头源 MAC);短头无 MAC 时留 0,
    // TopoState 回落到事件 nodes 首条;多站/级联每段/每站解析各填各的,
    // 合并时随 TopoEvent 对象整体拷贝,不混、不丢。
    if (out.topo_event.kind != TopoEventKind::Other && out.msdu_src_mac)
        out.topo_event.sender_mac = out.msdu_src_mac;
    // 用户 2026-11 裁决:「MSDU CRC 正确就显示原摘要,否则为空」「MSDU CRC32 FAIL 也标红(与 PB 同等待遇)」
    // ⇒ 仅当 MSDU 帧尾 4B CRC32(HDC2.0 表7 数据帧可变区域之后)校验失败时降级:摘要清空、
    //   字段树只留 `MSDU CRC32 … FAIL` 证据节点;红行判据由 packetlistmodel 用同一份
    //   common/msdu_crc_state.h 派生。CRC 缺失(不足 4B/无该字段)不算失败,维持现状。
    return msdu_crc_gate(out);
}

// ===== i18n:文件级 中→英 显示词典(仅显示翻译;未命中回退中文) =====
namespace {

struct I18nReg {
    I18nReg() {
        trl::register_en("网络诊断", "MMeDiagnose");
        trl::register_en("在位图(第%1字节)", "In Bitmap (Byte %1)");
        trl::register_en("Neighbor[%1] (位图 byte %2 bit %3)", "Neighbor[%1] (bitmap byte %2 bit %3)");
        trl::register_en("关联确认", "MMeAssocCnf");
        trl::register_en("关联汇总指示", "MMeAssocGatherInd");
        trl::register_en("关联请求", "MMeAssocReq");
        trl::register_en("代理变更确认位图版", "MMeChangeProxyBitMapCnf");
        trl::register_en("代理变更确认", "MMeChangeProxyCnf");
        trl::register_en("代理变更请求", "MMeChangeProxyReq");
        trl::register_en("发现列表", "MMeDiscoverNodeList");
        trl::register_en("心跳检测", "MMeHeartBeatCheck");
        trl::register_en("离线指示", "MMeLeaveInd");
        trl::register_en("链路确认请求", "MMeLinkConfirmRequest");
        trl::register_en("链路确认响应", "MMeLinkConfirmResponse");
        trl::register_en("网络冲突上报", "MMeNetworkConflictReport");
        trl::register_en("无线信道冲突上报", "MMeRFChannelConflictReport");
        trl::register_en("路由确认", "MMeRouteAck");
        trl::register_en("路由错误", "MMeRouteError");
        trl::register_en("路由应答", "MMeRouteReply");
        trl::register_en("路由请求", "MMeRouteRequest");
        trl::register_en("通信成功率上报", "MMeSuccessRateReport");
        trl::register_en("过零NTB采集指示", "MMeZeroCrossNTBCollectInd");
        trl::register_en("过零NTB上报", "MMeZeroCrossNTBReport");
        trl::register_en(" (RFDL 截断)", " (RFDL truncated)");
        trl::register_en(" (站点属性截断)", " (Station Attribute truncated)");
        trl::register_en(" (关联确认截断)", " (Assoc confirm truncated)");
        trl::register_en(" (成功率截断)", " (Success Rate truncated)");
        trl::register_en(" (关联请求截断)", " (Assoc Request truncated)");
        trl::register_en(" (代理变更确认截断)", " (Change Proxy Confirm truncated)");
        trl::register_en(" (关联汇总截断)", " (Assoc Gather truncated)");
        trl::register_en("发现列表消息", "Discovery List Message");
        trl::register_en("无线发现列表: STA %1", "RF Discovery List: STA %1");
        trl::register_en("单跳 MSDU 类型 %1", "Simple MSDU type %1");
        trl::register_en("MSDU 截断(长度 %1 > 可用 %2)", "MSDU truncated (len %1 > avail %2)");
        trl::register_en("MMe (截断)", "MMe (truncated)");
        trl::register_en("应用报文 (截断)", "Application Packet (truncated)");
        trl::register_en("应用报文 %1 (0x%2)", "APP %1 (0x%2)");
        trl::register_en("IP 报文", "IP Packet");
        trl::register_en("MSDU 类型 %1", "MSDUType %1");
        trl::register_en("终端主动抄表", "Terminal meter reading");
        trl::register_en("路由主动抄表", "Router meter reading");
        trl::register_en("终端主动并发抄表", "Terminal concurrent meter reading");
        trl::register_en("终端主动并发抄表（非标）", "Terminal concurrent meter reading (non-standard)");
        trl::register_en("校时", "Time sync");
        trl::register_en("站点版本信息", "STA Version Info");
        trl::register_en("错误路由类型", "Incorrect Route");
        trl::register_en("同级路由类型", "Same-Level Route");
        trl::register_en("上级路由类型", "Upper-Level Route");
        trl::register_en("代理主路径路由类型", "Proxy Main Path Route");
        trl::register_en("上上级路由类型", "Upper-Upper-Level Route");
        trl::register_en("站点动态选择的代理", "Proxy chosen by the STA");
        trl::register_en("通信测试", "Comm test");
        trl::register_en("事件上报", "Event report");
        trl::register_en("查询从节点主动注册", "Query slave node registration");
        trl::register_en("启动从节点主动注册", "Start slave node registration");
        trl::register_en("停止从节点主动注册", "Stop slave node registration");
        trl::register_en("确认/否认", "ACK/NACK");
        trl::register_en("开始升级", "Start upgrade");
        trl::register_en("停止升级", "Stop upgrade");
        trl::register_en("传输文件数据", "Transfer file data");
        trl::register_en("传输文件数据(单播转本地广播)", "Transfer file data (unicast to local broadcast)");
        trl::register_en("查询站点升级状态", "Query node upgrade status");
        trl::register_en("执行升级", "Execute upgrade");
        trl::register_en("查询站点信息", "Query node info");
        trl::register_en("抄控器 CCO", "Meter-reading controller CCO");
        trl::register_en("抄控器数据透传串口转发", "Meter-reading controller transparent serial forwarding");
        trl::register_en("鉴权安全", "Authentication security");
        trl::register_en("台区户变关系识别", "Transformer-area relation detection");
        trl::register_en("查询ID信息", "Query ID info");
        trl::register_en("精准校时", "Precise time sync");
        trl::register_en("配电信息上报", "Distribution info report");
        trl::register_en("存储采集扩展配置", "Storage collection extended configuration");
        trl::register_en("存储采集扩展配置（非标）", "Storage collection extended configuration (non-standard)");
        trl::register_en("存储数据广播时规", "Storage data broadcast schedule");
        trl::register_en("存储数据广播时规（非标）", "Storage data broadcast schedule (non-standard)");
        trl::register_en("存储数据同步配置", "Storage data sync configuration");
        trl::register_en("存储数据同步配置（非标）", "Storage data sync configuration (non-standard)");
        trl::register_en("认证", "Authentication");
        trl::register_en("认证（非标）", "Authentication (non-standard)");
        trl::register_en("存储 HRF 中继心跳", "Store HRF relay heartbeat");
        trl::register_en("存储 HRF 中继心跳（非标）", "Store HRF relay heartbeat (non-standard)");
        trl::register_en("(未实现)", "(Not implemented)");
        trl::register_en("管理/抄表端口", "Management / meter-reading port");
        trl::register_en("升级端口", "Upgrade port");
        trl::register_en("安全端口", "Security port");
        trl::register_en("(未实现子类型)", "(Not implemented subtype)");
        trl::register_en(" (高可信)", " (high confidence)");
        trl::register_en(" (中可信)", " (medium confidence)");
        trl::register_en(" (低可信)", " (low confidence)");
        // 拓扑事件变更说明(TOPO 路由变更表 desc)
        trl::register_en("关联请求: STA %1 正在入网", "Assoc request: STA %1 joining");
        trl::register_en("关联请求: STA %1 正在入网（%2）", "Assoc request: STA %1 joining (%2)");
        trl::register_en("正常启动", "Normal Boot");
        trl::register_en("断电重启", "PowerOff Boot");
        trl::register_en("看门狗复位", "WatchDog Boot");
        trl::register_en("程序指针异常", "PC exception Boot");
        trl::register_en("关联确认: STA TEI=%1 入网 代理=%2", "Assoc confirm: STA TEI=%1 joined, proxy=%2");
        trl::register_en("关联汇总: %1 个站点入网 代理=%2", "Assoc gather: %1 stations joined, proxy=%2");
        trl::register_en("发现列表: STA TEI=%1 代理=%2", "Discover list: STA TEI=%1 proxy=%2");
        trl::register_en("代理变更: STA TEI=%1 代理→%2", "Proxy change: STA TEI=%1 proxy→%2");
        trl::register_en("代理变更请求: STA TEI=%1 %2→%3", "Proxy change request: STA TEI=%1 %2→%3");
        trl::register_en("代理变更(批量): %1 个站点代理→%2", "Proxy change (batch): %1 stations proxy→%2");
        trl::register_en("离线指示: %1 个站点离线", "Leave indication: %1 stations left");
        trl::register_en("消息截断：期望至少 %1 字节，实际 %2 字节", "Message truncated: expected at least %1 bytes, got %2");
        trl::register_en("消息截断：声明 %1 个站点，期望 %2 字节，实际 %3 字节", "Message truncated: %1 stations declared, expected %2 bytes, got %3");
        trl::register_en("(消息截断)", "(Message truncated)");
        trl::register_en(" (代理变更请求截断)", " (Change Proxy Request truncated)");
        trl::register_en(" (离线指示截断)", " (Leave Indication truncated)");
        trl::register_en("%1 - %2 (%3b/邻居)", "%1 - %2 (%3b/neighbor)");
        // ---- HDC1.0-4.3 按规约解析的应用层报文(gw2022_app_spec_* / gw2022_app_fwd_*)及安全机制 ----
        trl::register_en("保留", "Reserved");
        trl::register_en("规约应为 %1", "Spec Requires %1");
        trl::register_en("透明传输", "Transparent Transmission");
        trl::register_en("DL/T 645—1997", "DL/T 645—1997");
        trl::register_en("DL/T 645—2007", "DL/T 645—2007");
        trl::register_en("DL/T 698.45", "DL/T 698.45");
        trl::register_en("未解析数据", "Unparsed Data");
        trl::register_en("多余字节", "Extra Bytes");
        trl::register_en("载荷长度 %1 字节，按规约应为 %2 字节", "Payload Is %1 Bytes, Spec Requires %2 Bytes");
        trl::register_en("载荷长度 %1 字节，不足报文头长度 %2 字节", "Payload Is %1 Bytes, Shorter than the Header Length of %2 Bytes");
        trl::register_en("协议版本号 [6b]", "Protocol Version [6b]");
        trl::register_en("报文头长度 [6b]", "Header Length [6b]");
        trl::register_en("传输方向", "Transfer Direction");
        trl::register_en("无法判定上下行(源/目的 TEI 均非 CCO)", "Cannot Determine Direction (Neither Source Nor Destination TEI Is CCO)");
        meter_frame::register_i18n();   // 公共模块 Modbus / DLMS / 自动识别文案(common/meter_frame_tree.h)
        trl::register_en("帧不完整：需要 %1 字节，实际 %2 字节", "Incomplete Frame: Needs %1 Bytes, Got %2");
        trl::register_en("起始符", "Start Byte");
        trl::register_en("地址域 A0-A5", "Address A0-A5");
        trl::register_en("控制码 C", "Control Code C");
        trl::register_en("数据长度 L", "Data Length L");
        trl::register_en("数据长度字段为 %1，实际剩余 %2 字节", "Data Length Field Is %1, but %2 Bytes Remain");
        trl::register_en("数据域(+33H)", "Data Field (+33H)");
        trl::register_en("校验码 CS", "Checksum CS");
        trl::register_en("CS 计算值 %1，帧中 %2", "CS Calculated %1, Frame Has %2");
        trl::register_en("结束符", "End Byte");
        trl::register_en("校验结果", "Check Result");
        trl::register_en("校验正确", "Check Passed");
        trl::register_en("长度域 L", "Length Field L");
        trl::register_en("%1 字节", "%1 Bytes");
        trl::register_en("控制域 C", "Control Field C");
        trl::register_en("地址特征 AF", "Address Flag AF");
        trl::register_en("服务器地址 SA", "Server Address SA");
        trl::register_en("客户机地址 CA", "Client Address CA");
        trl::register_en("帧头校验 HCS", "Header Check HCS");
        trl::register_en("HCS 计算值 %1，帧中 %2", "HCS Calculated %1, Frame Has %2");
        trl::register_en("用户数据 APDU", "User Data APDU");
        trl::register_en("帧校验 FCS", "Frame Check FCS");
        trl::register_en("FCS 计算值 %1，帧中 %2", "FCS Calculated %1, Frame Has %2");
        trl::register_en("声明 %1，实际帧结构无法识别", "Declared %1, Frame Structure Not Recognized");
        trl::register_en("声明 %1，实际帧结构为 %2", "Declared %1, Actual Frame Structure Is %2");
        trl::register_en("帧后多出 %1 字节", "%1 Extra Bytes After Frame");
        trl::register_en("前导 FE×%1", "Preamble FE×%1");
        trl::register_en("第%1帧", "Frame %1");
        trl::register_en("数量 %1 需 %2 字节，实际剩余 %3 字节", "Count %1 Needs %2 Bytes, but %3 Bytes Remain");
        trl::register_en("未应答重试标志 [1b]", "No-Response Retry Flag [1b]");
        trl::register_en("不重试", "No Retry");
        trl::register_en("重试", "Retry");
        trl::register_en("否认重试标志 [1b]", "Deny Retry Flag [1b]");
        trl::register_en("最大重试次数 [2b]", "Max Retry Count [2b]");
        trl::register_en("应答状态 [4b]", "Response Status [4b]");
        trl::register_en("转发数据的规约类型 [4b]", "Forward Data Protocol Type [4b]");
        trl::register_en("转发数据长度 [12b]", "Forward Data Length [12b]");
        trl::register_en("报文序号 [16b]", "Message Sequence [16b]");
        trl::register_en("设备超时时间", "Device Timeout");
        trl::register_en(" (单位 100ms，采集器为电能表的两倍)", " (unit 100ms, collector timeout is twice the meter timeout)");
        trl::register_en("报文间间隔 [10ms]", "Inter-Message Interval [10ms]");
        trl::register_en("方向位 [1b]", "Direction Bit [1b]");
        trl::register_en("下行", "Downlink");
        trl::register_en("报文应答状态 [16b]", "Message Response Status [16b]");
        trl::register_en("上行", "Uplink");
        trl::register_en("转发数据", "Forward Data");
        trl::register_en("数据长度 [12b]", "Data Length [12b]");
        trl::register_en("数据(DATA)", "Data (DATA)");
        trl::register_en("启动位 [1b]", "Start Bit [1b]");
        trl::register_en("来自从动站", "From Responder");
        trl::register_en("来自启动站", "From Initiator");
        trl::register_en("功能码 [6b]", "Function Code [6b]");
        trl::register_en("CCO 应答确认给 STA", "CCO Acknowledges STA");
        trl::register_en("CCO 下发允许事件主动上报给 STA", "CCO Enables STA Event Reporting");
        trl::register_en("CCO 下发禁止事件主动上报给 STA", "CCO Disables STA Event Reporting");
        trl::register_en("CCO 应答事件缓存区满给 STA", "CCO Replies Event Buffer Full to STA");
        trl::register_en("STA 主动上报事件给 CCO(电表触发)", "STA Reports Event to CCO (Meter Triggered)");
        trl::register_en("STA 主动上报事件给 CCO(模块触发)", "STA Reports Event to CCO (Module Triggered)");
        trl::register_en("STA 主动上报事件给 CCO(采集器触发)", "STA Reports Event to CCO (Collector Triggered)");
        trl::register_en("电能表地址", "Meter MAC Address");
        trl::register_en("电能表事件数据", "Meter Event Data");
        trl::register_en("STA上报事件类型", "STA Event Type");
        trl::register_en("停电事件(位图)", "Power-Off Event (Bitmap)");
        trl::register_en("上电事件(位图)", "Power-On Event (Bitmap)");
        trl::register_en("停电事件(地址)", "Power-Off Event (Address)");
        trl::register_en("上电事件(地址)", "Power-On Event (Address)");
        trl::register_en("事件数据长度 %1 字节，不足 HDC1.0-4.3 表30 固定部分 3 字节", "Event Data Is %1 Bytes, Shorter than the Fixed Part of HDC1.0-4.3 Table 30 (3 Bytes)");
        trl::register_en("发生事件站点起始TEI", "Event Start TEI");
        trl::register_en("发生事件的节点位图", "Event Node Bitmap");
        trl::register_en("事件数据长度 %1 字节，不足 HDC1.0-4.3 表31 固定部分 3 字节", "Event Data Is %1 Bytes, Shorter than the Fixed Part of HDC1.0-4.3 Table 31 (3 Bytes)");
        trl::register_en("发生事件的电表个数", "Event Meter Count");
        trl::register_en("电表个数 %1 与数据长度 %2 不符(HDC1.0-4.3 表31 应为 3+7×个数)", "Meter Count %1 Does Not Match Data Length %2 (HDC1.0-4.3 Table 31: 3+7×Count)");
        trl::register_en("电表[%1]", "Meter[%1]");
        trl::register_en("电表地址", "Meter Address");
        trl::register_en("带电状态", "Power State");
        trl::register_en("停电", "Power Off");
        trl::register_en("未停电", "Powered");
        trl::register_en("事件数据", "Event Data");
        trl::register_en("强制应答标志 [1b]", "Forced Response Flag [1b]");
        trl::register_en("STA 正在搜表不应答，搜表完成应答", "No Reply While STA Searching Meters, Reply When Done");
        trl::register_en("强制应答", "Forced Response");
        trl::register_en("状态字段 [1b]", "Status Field [1b]");
        trl::register_en("STA 搜表完成", "STA Meter Search Done");
        trl::register_en("STA 正在搜表", "STA Searching Meters");
        trl::register_en("从节点注册参数 [3b]", "Slave Registration Parameter [3b]");
        trl::register_en("报文序号 [32b]", "Message Sequence [32b]");
        trl::register_en("源MAC地址", "Source MAC Address");
        trl::register_en("目的MAC地址", "Destination MAC Address");
        trl::register_en("电能表数量", "Meter Count");
        trl::register_en("产品类型", "Product Type");
        trl::register_en("电能表", "Electricity Meter");
        trl::register_en("I型采集器", "Type I Data Collector");
        trl::register_en("II型采集器", "Type II Data Collector");
        trl::register_en("设备地址", "Device Address");
        trl::register_en("设备ID", "Device ID");
        trl::register_en("电能表列表", "Meter List");
        trl::register_en("电能表[%1]", "Meter[%1]");
        trl::register_en("规约类型", "Protocol Type");
        trl::register_en("模块类型 [4b]", "Module Type [4b]");
        trl::register_en("电能表通信模块", "Meter Communication Module");
        trl::register_en("I型采集器通信模块", "Type I Collector Communication Module");
        trl::register_en("非强制应答", "Not Forced");
        trl::register_en("升级ID", "Upgrade ID");
        trl::register_en("开始升级结果码", "Start Upgrade Result Code");
        trl::register_en("处理成功", "Succeeded");
        trl::register_en("处理失败", "Failed");
        trl::register_en("非 0", "Non-Zero");
        trl::register_en("升级时间窗", "Upgrade Time Window");
        trl::register_en("升级块大小", "Upgrade Block Size");
        trl::register_en("升级文件大小", "Upgrade File Size");
        trl::register_en("文件CRC校验", "File CRC");
        trl::register_en("数据块大小", "Data Block Size");
        trl::register_en("数据块编号", "Data Block Number");
        trl::register_en("数据块", "Data Block");
        trl::register_en("连续查询的块数", "Queried Block Count");
        trl::register_en("查询所有的块状态", "Query All Blocks");
        trl::register_en("起始块号", "Start Block Number");
        trl::register_en("升级状态 [4b]", "Upgrade State [4b]");
        trl::register_en("空闲态", "Idle");
        trl::register_en("接收进行态", "Receiving");
        trl::register_en("接收完成态", "Receive Complete");
        trl::register_en("升级进行态", "Upgrading");
        trl::register_en("试运行态", "Trial Run");
        trl::register_en("有效块数", "Valid Block Count");
        trl::register_en("位图", "Bitmap");
        trl::register_en("等待复位时间", "Reset Delay");
        trl::register_en("试运行时间", "Trial Run Time");
        trl::register_en("不需要试运行", "No Trial Run");
        trl::register_en("厂商编号", "Vendor Code");
        trl::register_en("版本信息", "Version Info");
        trl::register_en("文件长度", "File Length");
        trl::register_en("信息列表元素个数", "Info List Element Count");
        trl::register_en("信息列表", "Info List");
        trl::register_en("元素ID[%1]", "Element ID[%1]");
        trl::register_en("信息数据列表元素个数", "Info Data List Element Count");
        trl::register_en("信息元素[%1]越界：需要 %2 字节，实际 %3 字节", "Info Element[%1] Out of Range: Needs %2 Bytes, Got %3");
        trl::register_en("信息元素[%1]", "Info Element[%1]");
        trl::register_en("元素ID", "Element ID");
        trl::register_en("元素数据长度", "Element Data Length");
        trl::register_en("信息元素 0x%1 数据长度 %2 与 HDC1.0-4.3 表43 规定 %3 字节不符", "Info Element 0x%1 Data Length %2 Does Not Match HDC1.0-4.3 Table 43 (%3 Bytes)");
        trl::register_en("元素数据", "Element Data");
        trl::register_en("协议类型", "Protocol Type");
        trl::register_en("Q/GDW 10376.2—2019 协议", "Q/GDW 10376.2—2019 Protocol");
        trl::register_en("报文长度", "Message Length");
        trl::register_en("报文内容", "Message Content");
        trl::register_en("启动标志 [1b]", "Start Flag [1b]");
        trl::register_en("无需转发到串口", "No Serial Forwarding");
        trl::register_en("需要转发到串口", "Forward to Serial Port");
        trl::register_en("串口波特率", "Serial Baud Rate");
        trl::register_en("默认波特率", "Default Baud Rate");
        trl::register_en("台区特征信息序列%1", "Feature Sequence %1");
        trl::register_en("台区特征信息序列%1不足 4 字节", "Feature Sequence %1 Shorter than 4 Bytes");
        trl::register_en("第一出线报告数量", "Line 1 Report Count");
        trl::register_en("第二出线报告数量", "Line 2 Report Count");
        trl::register_en("第三出线报告数量", "Line 3 Report Count");
        trl::register_en("采集相位 0（三条出线均有效）：告知总数量 %1 应等于台区特征信息序列%2三条出线报告数量之和 %3", "Collection Phase 0 (All Three Lines Valid): Notified Total Count %1 Should Equal Feature Sequence %2 Line Report Count Sum %3");
        trl::register_en("采集相位 %1（仅第%1出线有效）：告知总数量 %2 应等于台区特征信息序列%3第%1出线报告数量 %4", "Collection Phase %1 (Only Line %1 Valid): Notified Total Count %2 Should Equal Feature Sequence %3 Line %1 Report Count %4");
        trl::register_en("非有效相线", "Not the Valid Phase Line");
        trl::register_en("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节", "Feature Notification Data Is %1 Bytes, Sequences Require %2 Bytes");
        trl::register_en("第%1出线", "Line %1");
        trl::register_en(" (单位 1/3125000 s)", " (unit 1/3125000 s)");
        trl::register_en("台区特征值 BCD 编码非法", "Invalid BCD in Area Feature Value");
        trl::register_en("采集相位 [2b]", "Collection Phase [2b]");
        trl::register_en("默认相位", "Default Phase");
        trl::register_en("CCO 第一出线相位", "CCO Line 1 Phase");
        trl::register_en("CCO 第二出线相位", "CCO Line 2 Phase");
        trl::register_en("CCO 第三出线相位", "CCO Line 3 Phase");
        trl::register_en("MAC地址", "MAC Address");
        trl::register_en("特征类型", "Feature Type");
        trl::register_en("工频电压特征", "Mains Voltage Feature");
        trl::register_en("工频频率特征", "Mains Frequency Feature");
        trl::register_en("工频周期特征", "Mains Period Feature");
        trl::register_en("采集类型", "Collection Type");
        trl::register_en("台区特征采集启动", "Start Feature Collection");
        trl::register_en("台区特征信息收集", "Collect Feature Info");
        trl::register_en("台区特征信息告知", "Feature Info Notification");
        trl::register_en("台区判别结果查询", "Area Identification Query");
        trl::register_en("台区判别结果信息", "Area Identification Result");
        trl::register_en("台区特征采集启动数据长度 %1 字节，HDC1.0-4.3 表56 应为 8 字节", "Feature Collection Start Data Is %1 Bytes, HDC1.0-4.3 Table 56 Requires 8 Bytes");
        trl::register_en("台区判别结果信息数据长度 %1 字节，HDC1.0-4.3 表61 应为 10 字节", "Area Identification Result Data Is %1 Bytes, HDC1.0-4.3 Table 61 Requires 10 Bytes");
        trl::register_en("起始NTB", "Start NTB");
        trl::register_en("采集数量", "Collection Count");
        trl::register_en("采集序列号", "Collection Sequence Number");
        trl::register_en("台区判别过程结束标志", "Identification Finished Flag");
        trl::register_en("识别进行中", "In Progress");
        trl::register_en("识别过程结束", "Finished");
        trl::register_en("台区识别结果", "Area Identification Result");
        trl::register_en("识别结果未知", "Unknown");
        trl::register_en("是本台区", "Same Area");
        trl::register_en("不是本台区", "Different Area");
        trl::register_en("正确隶属CCO地址", "Correct CCO Address");
        trl::register_en("采集类型 %1 数据域应为空，实际 %2 字节", "Collection Type %1 Requires Empty Data, Got %2 Bytes");
        trl::register_en("台区特征信息告知数据长度 %1 字节，不足 HDC1.0-4.3 表57 固定部分 8 字节", "Feature Notification Data Is %1 Bytes, Shorter than the Fixed Part of HDC1.0-4.3 Table 57 (8 Bytes)");
        trl::register_en("采集方式 [2b]", "Collection Mode [2b]");
        trl::register_en("下降沿采集", "Falling Edge");
        trl::register_en("上升沿采集", "Rising Edge");
        trl::register_en("双沿采集", "Both Edges");
        trl::register_en("告知总数量", "Notified Total Count");
        trl::register_en("起始采集NTB1", "Start Collection NTB1");
        trl::register_en("起始采集NTB2", "Start Collection NTB2");
        trl::register_en("ID类型 [3b]", "ID Type [3b]");
        trl::register_en("模块ID(同历史扩展协议兼容)", "Module ID (Legacy Extension Compatible)");
        trl::register_en("芯片ID", "Chip ID");
        trl::register_en("模块ID", "Module ID");
        trl::register_en("ID长度N", "ID Length N");
        trl::register_en("ID信息", "ID Info");
        trl::register_en("固定值(字节1-3)", "Fixed Value (Bytes 1-3)");
        trl::register_en("固定值(字节4-6，中国电力科学研究院)", "Fixed Value (Bytes 4-6, CEPRI)");
        trl::register_en("设备类型", "Device Type");
        trl::register_en("窄带载波通信单元", "Narrowband PLC Unit");
        trl::register_en("高速载波通信单元", "High-Speed PLC Unit");
        trl::register_en("双模通信单元", "Dual-Mode Communication Unit");
        trl::register_en("厂商代码", "Vendor Code");
        trl::register_en("芯片型号", "Chip Model");
        trl::register_en("设备序列号", "Device Serial Number");
        trl::register_en("校验码", "Check Code");
        trl::register_en("抄控器", "Collector");
        trl::register_en("终端本地通信单元", "Terminal Local Communication Unit");
        trl::register_en("单相电表通信单元", "Single-Phase Meter Communication Unit");
        trl::register_en("中继器", "Repeater");
        trl::register_en("I型采集器单元", "Type I Collector Unit");
        trl::register_en("三相电表通信单元", "3-Phase Meter Comm Unit");
        trl::register_en("报文序号 [8b]", "Message Sequence [8b]");
        trl::register_en("安全机制为 %1(非明文)，载荷不按明文结构解析", "Security Mechanism %1 (Not Plaintext), Payload Not Parsed as Plaintext");
        trl::register_en("报文端口号 0x%1 与 HDC1.0-4.3 表2 规定 0x%2 不符", "Port Number 0x%1 Does Not Match HDC1.0-4.3 Table 2 (0x%2)");
        trl::register_en("报文端口号 0x%1 与 HDC2.0-4.3 表2 规定 0x%2 不符", "Port Number 0x%1 Does Not Match HDC2.0-4.3 Table 2 (0x%2)");
        trl::register_en("规约未定义该报文的上行格式", "Spec Defines No Uplink Format for This Message");
        trl::register_en("(回退为原文)", "(Raw Fallback)");
        trl::register_en("明文传输", "Plaintext Transmission");
        trl::register_en("数据机密性保护", "Data Confidentiality Protection");
        trl::register_en("数据完整性保护", "Data Integrity Protection");
        trl::register_en("数据全面保护", "Full Data Protection");
        trl::register_en("安全机制 [4b]", "Security Mechanism [4b]");
        // ---- 仅 HDC2.0-4.3 表2 有的 ID(0x0005/0x00E2/0x00E3/0x00E5/0x00E6/0x00E7/0x00E8,gw2022_app_hdc20_*)及报文 ID 2.0 标记 ----
        trl::register_en("(HDC2.0 定义)", "(Defined in HDC2.0)");
        trl::register_en(" (异常,实际 %1)", " (invalid, actual %1)");
        trl::register_en(" (异常,实际余量 %1)", " (invalid, actual remaining %1)");
        trl::register_en(" (异常,规约应为 %1)", " (invalid, spec %1)");
        trl::register_en(" (异常,规约最大 %1)", " (invalid, spec max %1)");
        trl::register_en(" (被动采集,无实际意义)", " (passive collection, not meaningful)");
        trl::register_en("CRC16校验 [MODBUS]", "CRC16 Check [MODBUS]");
        trl::register_en("DATA", "DATA");
        trl::register_en("LZ4算法", "LZ4 Algorithm");
        trl::register_en("LZMA", "LZMA");
        trl::register_en("三相", "Three Phase");
        trl::register_en("三相表", "Three-Phase Meter");
        trl::register_en("上行报文格式", "Uplink Format");
        trl::register_en("不启用", "Not Enabled");
        trl::register_en("主动上报", "Active Report");
        trl::register_en("任务[%1]响应", "Task [%1] Response");
        trl::register_en("任务[*]响应", "Task [*] Response");
        trl::register_en("任务不存在", "Task Not Found");
        trl::register_en("任务个数", "Task Count");
        trl::register_en("任务号", "Task Number");
        trl::register_en("任务号%1", "Task Number %1");
        trl::register_en("任务类型 [1b]", "Task Type [1b]");
        trl::register_en("任务配置信息", "Task Config Info");
        trl::register_en("全部任务", "All Tasks");
        trl::register_en("其他原因", "Other Reason");
        trl::register_en("其他表计", "Other Meter");
        trl::register_en("冻结时刻 [BCD]", "Freeze Time [BCD]");
        trl::register_en("冻结时标 [BCD]", "Freeze Timestamp [BCD]");
        trl::register_en("分钟采集任务数据读取", "Minute Collection Task Data Read");
        trl::register_en("分钟采集任务配置", "Minute Collection Task Config");
        trl::register_en("删除", "Delete");
        trl::register_en("协议类型 [3b]", "Protocol Type [3b]");
        trl::register_en("协议类型 [4b]", "Protocol Type [4b]");
        trl::register_en("单向业务报文", "Unidirectional Service Message");
        trl::register_en("单相", "Single Phase");
        trl::register_en("单相表", "Single-Phase Meter");
        trl::register_en("否认", "NACK");
        trl::register_en("启动/删除标志 [1b]", "Start/Delete Flag [1b]");
        trl::register_en("启用", "Enabled");
        trl::register_en("告警温度门限配置", "Alarm Temperature Threshold Config");
        trl::register_en("响应成功", "Response OK");
        trl::register_en("响应数据整体长度 [16b]", "Response Data Total Length [16b]");
        trl::register_en("响应结果", "Response Result");
        trl::register_en("响应结果 [3b]", "Response Result [3b]");
        trl::register_en("多用户应用聚合帧", "Multi-User Aggregate Frame");
        trl::register_en("抄读表[%1]", "Read Meter [%1]");
        trl::register_en("抄读表个数", "Read Meter Count");
        trl::register_en("报文条数", "Message Count");
        trl::register_en("报警门限值 BCD 编码非法", "Invalid BCD in Alarm Threshold");
        trl::register_en("温度越限事件", "Over-Temperature Event");
        trl::register_en("硬件 & 软件版本号", "Hardware & Software Version");
        trl::register_en("版本信息 BCD 编码非法", "Invalid BCD in Version Info");
        trl::register_en("上报温度 BCD 编码非法", "Invalid BCD in Reported Temperature");
        trl::register_en("发生事件站点地址", "Event Station Address");
        trl::register_en("上报温度", "Reported Temperature");
        trl::register_en("温度越限事件数据长度 %1 字节，HDC2.0-4.3 表14 应为 9 字节", "Over-Temperature Event Data Is %1 Bytes, HDC2.0-4.3 Table 14 Requires 9 Bytes");
        trl::register_en("报警门限值 [BCD XXX.X ℃]", "Alarm Threshold [BCD XXX.X ℃]");
        trl::register_en("数据内容", "Data Content");
        trl::register_en("数据压缩标志 [3b]", "Data Compression Flag [3b]");
        trl::register_en("数据长度 [16b]", "Data Length [16b]");
        trl::register_en("数据项%1数据", "Data Item %1 Data");
        trl::register_en("数据项%1长度", "Data Item %1 Length");
        trl::register_en("数据项[%1]", "Data Item [%1]");
        trl::register_en("数据项[*]数据", "Data Item [*] Data");
        trl::register_en("数据项个数", "Data Item Count");
        trl::register_en("数据项个数n", "Data Item Count n");
        trl::register_en("数据项回复长度", "Data Item Reply Length");
        trl::register_en("数据项抄读汇聚", "Data Item Reading Aggregation");
        trl::register_en("数据项标识", "Data Item ID");
        trl::register_en("数据项标识%1", "Data Item ID %1");
        trl::register_en("无冻结数据", "No Freeze Data");
        trl::register_en("有效", "Valid");
        trl::register_en("模块", "Module");
        trl::register_en("添加", "Add");
        trl::register_en("添加/删除标志 [1b]", "Add/Delete Flag [1b]");
        trl::register_en("电表", "Meter");
        trl::register_en("电表MAC地址", "Meter MAC Address");
        trl::register_en("电表[%1]响应", "Meter [%1] Response");
        trl::register_en("电表[*]响应", "Meter [*] Response");
        trl::register_en("电表[*]数据", "Meter [*] Data");
        trl::register_en("电表响应数据(压缩)", "Meter Response Data (Compressed)");
        trl::register_en("电表类型 [2b]", "Meter Type [2b]");
        trl::register_en("目的地址", "Destination Address");
        trl::register_en("确认", "ACK");
        trl::register_en("确认位 [1b]", "Confirm Bit [1b]");
        trl::register_en("确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)");
        trl::register_en("结果 [1b]", "Result [1b]");
        trl::register_en("聚合帧[%1]", "Aggregate Frame [%1]");
        trl::register_en("聚合帧数量", "Aggregate Frame Count");
        trl::register_en("表类型 [2b]", "Meter Type [2b]");
        trl::register_en("被动抄读", "Passive Reading");
        trl::register_en("设备类型 [1b]", "Device Type [1b]");
        trl::register_en("设备类型 [2b]", "Device Type [2b]");
        trl::register_en("设置失败", "Set Failed");
        trl::register_en("设置成功", "Set OK");
        trl::register_en("采集任务数据汇聚读取/设置", "Collection Task Data Aggregation Read/Set");
        trl::register_en("采集周期", "Collection Period");
        trl::register_en("长度L [16b]", "Length L [16b]");
    }
};
const I18nReg g_i18n_reg_msdu;

}  // namespace
