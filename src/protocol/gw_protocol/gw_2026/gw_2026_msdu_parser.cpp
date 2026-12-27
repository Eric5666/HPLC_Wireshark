/// @file msduparser.cpp
/// @brief MSDU 解析器实现
/// @details 字段位域坐标与 Python MSDU_Class.py 的 BitDefine 定义一一对应。
///          解析 = 公共头(MSDU_BASE/MSDU_BASE_S) + 类型分支(MMe / APP)。
#include "gw_2026_msdu_parser.h"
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
// ================= 公共头字段表(Python MSDU_BASE;HDC 2.0 表3) =================
// 3 字段:聚合MAC帧标识(4,5,1)、发送帧序号(11,4,12 跨字节)、
// 链路标识符(15,0,8);原 RSV1(11,4,12) 被发送帧序号占用,RSV3(15) 改为链路标识符。
static const FieldSpec kMsduBaseSpec[] = {
    {"Version",             0, 0, 4,  Fmt::DEC},
    {"SourceTEI",           0, 4, 12, Fmt::DEC},
    {"DestinationTEI",      2, 0, 12, Fmt::DEC},
    {"SendType",            3, 4, 4,  Fmt::DEC},
    {"MaxSendCountLimit",   4, 0, 5,  Fmt::DEC},
    {"AggregateMacFlag",    4, 5, 1,  Fmt::DEC},   ///< 聚合MAC帧标识(表3;正文亦称"复合MAC帧标识")
    {"RSV0",                4, 6, 2,  Fmt::DEC},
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
    {"SendFrameSeq",       11, 4, 12, Fmt::DEC},   ///< 发送帧序号(表3;00=不参与成功率统计)
    {"NetSN",              13, 0, 8,  Fmt::DEC},
    {"RSV2",               14, 0, 8,  Fmt::DEC},
    {"LinkID",             15, 0, 8,  Fmt::DEC},   ///< 链路标识符(表3;载波SOF的LinkID已移至此处)
};
static const int kMsduBaseSpecN = int(sizeof(kMsduBaseSpec) / sizeof(kMsduBaseSpec[0]));

// 扩展 MAC 地址字段(仅在 MACAddrFlag=1 时追加)
static const FieldSpec kMsduMacSpec[] = {
    {"SourceMACAddr",      16, 0, 48, Fmt::MAC},
    {"DestinationMACAddr", 22, 0, 48, Fmt::MAC},
};

// ================= MMe 公共头(MMe_BASE):MMType(0,0,16) RSV(2,0,16) =================
static QString mme_type_name(quint16 t, bool en = false) {  // en:字段树分组名恒英文;缺省摘要/值双语
    const auto pick = [en](const char* zh) { return en ? trl::L_en(zh) : trl::L(zh); };
    switch (static_cast<GW_2026_MMeType>(t)) {
        case GW_2026_MMeType::MME_ASSOC_REQ: return pick("关联请求");
        case GW_2026_MMeType::MME_ASSOC_CNF: return pick("关联确认");
        case GW_2026_MMeType::MME_ASSOC_GATHER_IND: return pick("关联汇总指示");
        case GW_2026_MMeType::MME_CHANGE_PROXY_REQ: return pick("代理变更请求");
        case GW_2026_MMeType::MME_CHANGE_PROXY_CNF: return pick("代理变更确认");
        case GW_2026_MMeType::MME_CHANGE_PROXY_BITMAP_CNF: return pick("代理变更确认位图版");
        case GW_2026_MMeType::MME_LEAVE_IND: return pick("离线指示");
        case GW_2026_MMeType::MME_HEARTBEAT_CHECK: return pick("心跳检测");
        case GW_2026_MMeType::MME_RESERVED_08: return pick("保留(0x08)");  // 表40:保留
        case GW_2026_MMeType::MME_SUCCESS_RATE_REPORT: return pick("通信成功率上报");
        case GW_2026_MMeType::MME_NETWORK_CONFLICT_REPORT: return pick("网络冲突上报");
        case GW_2026_MMeType::MME_ZERO_CROSS_NTB_COLLECT_IND: return pick("过零NTB采集指示");
        case GW_2026_MMeType::MME_ZERO_CROSS_NTB_REPORT: return pick("过零NTB上报");
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_REQ: return pick("信道评估请求");
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_REJECT: return pick("信道评估拒绝");
        case GW_2026_MMeType::MME_GROUP_REQ: return pick("分组请求");
        case GW_2026_MMeType::MME_GROUP_CNF: return pick("分组确认");
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_PARAM_UPDATE: return pick("信道评估参数更新");
        case GW_2026_MMeType::MME_DIAGNOSE: return pick("网络诊断");
        case GW_2026_MMeType::MME_RF_CHANNEL_CONFLICT_REPORT: return pick("无线信道冲突上报");
        default:   return QStringLiteral("Unknown(0x%1)").arg(t, 4, 16, QChar('0'));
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
    if (v <= static_cast<int>(GW_2026_AssocResult::RfPcoLimitExceeded)) return QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(names[v]));
    return QString::number(v);
}

// BRU SNR 档位描述(表59/表15):0=无效;v(1-15) 区间 (-13+3v, -10+3v] dB
static QString bru_snr_desc(quint8 v) {
    if (v == static_cast<int>(GW_2026_BruSnrCode::Invalid)) return QStringLiteral("0 - Invalid");
    return QStringLiteral("%1 (%2~%3dB]").arg(v).arg(-13 + 3 * v).arg(-10 + 3 * v);
}
// 将 32bit(8×4bit) BRU SNR 值渲染为逗号分隔档位串
static QString bru_snr_32_desc(quint64 v) {
    QStringList dbs;
    for (int b = 0; b < 8; ++b)
        dbs << bru_snr_desc(quint8((v >> (4 * b)) & 0xF));
    return dbs.join(QLatin1String(","));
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
    switch (static_cast<GW_2026_AppBid>(id)) {
        case GW_2026_AppBid::TERMINAL_METER_READING: return trl::L("终端主动抄表");
        case GW_2026_AppBid::ROUTER_METER_READING: return trl::L("路由主动抄表");
        case GW_2026_AppBid::TERMINAL_CONCURRENT_METER_READING: return trl::L("终端主动并发抄表");
        case GW_2026_AppBid::TERMINAL_CONCURRENT_METER_READING_EXT: return trl::L("终端主动并发抄表（非标）");
        case GW_2026_AppBid::TIME_SYNC: return trl::L("校时");
        case GW_2026_AppBid::UNIDIRECTIONAL_SERVICE: return trl::L("单向业务报文");
        case GW_2026_AppBid::COMM_TEST: return trl::L("通信测试");
        case GW_2026_AppBid::EVENT_REPORT: return trl::L("事件上报");
        case GW_2026_AppBid::QUERY_SLAVE_REGISTRATION: return trl::L("查询从节点主动注册");
        case GW_2026_AppBid::START_SLAVE_REGISTRATION: return trl::L("启动从节点主动注册");
        case GW_2026_AppBid::STOP_SLAVE_REGISTRATION: return trl::L("停止从节点主动注册");
        case GW_2026_AppBid::CONFIRM_DENY: return trl::L("确认/否认");
        case GW_2026_AppBid::START_UPGRADE: return trl::L("开始升级");
        case GW_2026_AppBid::STOP_UPGRADE: return trl::L("停止升级");
        case GW_2026_AppBid::TRANSFER_FILE_DATA: return trl::L("传输文件数据");
        case GW_2026_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: return trl::L("传输文件数据(单播转本地广播)");
        case GW_2026_AppBid::QUERY_NODE_UPGRADE_STATUS: return trl::L("查询站点升级状态");
        case GW_2026_AppBid::EXECUTE_UPGRADE: return trl::L("执行升级");
        case GW_2026_AppBid::QUERY_NODE_INFO: return trl::L("查询站点信息");
        case GW_2026_AppBid::METER_CONTROLLER_CCO: return trl::L("抄控器 CCO");
        case GW_2026_AppBid::METER_CONTROLLER_SERIAL_FORWARDING: return trl::L("抄控器数据透传串口转发");
        case GW_2026_AppBid::AUTH_SECURITY: return trl::L("鉴权安全");
        case GW_2026_AppBid::TRANSFORMER_AREA_RELATION: return trl::L("台区户变关系识别");
        case GW_2026_AppBid::QUERY_ID_INFO: return trl::L("查询ID信息");
        case GW_2026_AppBid::PRECISE_TIME_SYNC: return trl::L("精准校时");
        case GW_2026_AppBid::DISTRIBUTION_INFO_REPORT: return trl::L("配电信息上报");
        // 以下为 Python 已实现但"表 2"未单列的应用报文(扩展补充)，其中六个 ID 为非标 ID
        // （不在 HDC2.0 与 HDC1.0 中，用户 2026-12-05 06:57 确认），显示名加注"（非标）"
        case GW_2026_AppBid::STORAGE_COLLECT_EXT_CONFIG: return trl::L("存储采集扩展配置（非标）");
        case GW_2026_AppBid::STORAGE_DATA_BROADCAST_SCHEDULE: return trl::L("存储数据广播时规（非标）");
        case GW_2026_AppBid::STORAGE_DATA_SYNC_CONFIG: return trl::L("存储数据同步配置（非标）");
        case GW_2026_AppBid::AUTHENTICATION: return trl::L("认证（非标）");
        case GW_2026_AppBid::STORE_HRF_RELAY_HEARTBEAT: return trl::L("存储 HRF 中继心跳（非标）");
        case GW_2026_AppBid::MINUTE_COLLECT_TASK_CONFIG: return trl::L("分钟采集任务配置");
        case GW_2026_AppBid::MINUTE_COLLECT_TASK_READ: return trl::L("分钟采集任务数据读取");
        case GW_2026_AppBid::MULTI_USER_AGGREGATE_FRAME: return trl::L("多用户应用聚合帧");
        case GW_2026_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: return trl::L("告警温度门限配置");
        case GW_2026_AppBid::COLLECT_TASK_AGGREGATE_RW: return trl::L("采集任务数据汇聚读取/设置");
        case GW_2026_AppBid::DATA_ITEM_AGGREGATE_READ: return trl::L("数据项抄读汇聚");
        default:     return trl::L("(未实现)");
    }
}

/// APP PortNum → 端口注释(表 2 报文端口号列)
static QString app_port_name(quint8 port) {
    switch (static_cast<GW_2026_PortNum>(port)) {
        case GW_2026_PortNum::MANAGEMENT_METER_READING: return trl::L("管理/抄表端口");
        case GW_2026_PortNum::UPGRADE: return trl::L("升级端口");
        case GW_2026_PortNum::SECURITY: return trl::L("安全端口");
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
    // HDC 2.0 新增字段注释(表3)
    annotate_flag(nodes, "AggregateMacFlag",
                  "No Following MAC Frame", "One More MAC Frame Follows");
}

static const char* kDeviceType[] = {
    nullptr, "抄控器", "融合终端本地通信单元",
    "电表通信单元", "中继器", "II型采集器",
    "I型采集器", "三相电表通信单元"};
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
// 载波频段值(取值见 4-1 表19 通信频段:0-2 有效;值3 语义收回为保留,混网互操作注意;
// 新增 4/5/6;7 保留)
static const char* kCarrierFreq[] = {
    "1.953-11.963MHz", "2.441-5.615MHz", "0.781-2.930MHz", "Reserved",
    "0.781-5.615MHz", "0.781-11.963MHz", "6.103-11.963MHz", "Reserved"};

/// 把组内翻译应用到一组已 add_fields 的兄弟字段
static void apply_dicts(QVector<MsduFieldNode>& nodes) {
    // 设备类型(表41 byte17)字典含中文,经 trl::L 走 i18n(Latin-1 拼不下中文)
    for (auto& n : nodes) {
        if (!n.name.startsWith(QLatin1String("DeviceType"))) continue;
        bool ok = false;
        const int v = n.value.toInt(&ok);
        if (ok && v >= 0 && v < 8 && kDeviceType[v])
            n.value = QStringLiteral("%1 - %2").arg(v).arg(trl::L(kDeviceType[v]));
    }
    translate_enum(nodes, "MACAddrType", kMacAddrType, 2);
    translate_enum(nodes, "ModuleType", kModuleType, 3);
    // V6 表41 byte16: bit0-1 相线(所属相线) / bit2-3、bit4-5 备选相位
    translate_enum(nodes, "LinePhase", kLinePhase, 4);
    translate_enum(nodes, "AltLinePhase", kLinePhase, 4);
    translate_enum(nodes, "LinkType", kLinkType, 2);
    translate_enum(nodes, "BootReason", kBootReason, 4);
    translate_enum(nodes, "Reason", kReason, 2);
    translate_enum(nodes, "Role", kRole, 5);
    // 载波频段(4-1 表19,8 值:3/7 保留)
    translate_enum(nodes, "CarrierFreq", kCarrierFreq, 8);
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
    // V6 表41 byte16: 相线(0-1)/备选相位0(2-3)/备选相位1(4-5),保留(6-7)
    {"LinePhase",       16, 0, 2,  Fmt::DEC},
    {"AltLinePhase0",   16, 2, 2,  Fmt::DEC},
    {"AltLinePhase1",   16, 4, 2,  Fmt::DEC},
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
    // 载波频段 3bit(表44 关联确认 byte15 bit5-7,原 1bit 保留位被占用,byte15 无保留行)
    {"CarrierFreq",     15, 5, 3,  Fmt::DEC},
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
    // 关联汇总指示(HDC 2.0 表48,相对 b=MMeHeadSize 起)
    {"AssocResult",      0, 0, 8,  Fmt::DEC},
    {"STALevel",         1, 0, 8,  Fmt::DEC},
    {"CCOMACAddr",       2, 0, 48, Fmt::MAC},
    {"ProxyTEI",         8, 0, 12, Fmt::DEC},
    // 载波频段 3bit(表48 关联汇总 byte9 bit4-6,原 2bit;保留缩为 bit7 1bit)
    {"CarrierFreq",      9, 4, 3,  Fmt::DEC},
    {"RSV0",             9, 7, 1,  Fmt::DEC},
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

// ---- MMeChannelAssessReq (0x11,表98) / MMeChannelAssessReject (0x12,表99) ----
// 两报文体前 3B 同构:源TEI(0,12) + 目的TEI(2,12);byte3 分支不同:
// 表98 = 子载波分组大小(2bit) + 训练序列频段标识(3bit) + 保留(3bit);
// 表99 = 拒绝原因(8bit)。V6 拆分表98/99,8bit 子载波分组大小改 2bit。
static const FieldSpec kChannelAssessReqSpec[] = {
    {"SourceTEI",          0, 0, 12, Fmt::DEC},   // 表98: byte0 全8位 + byte1 bit0-3
    {"DestinationTEI",     1, 4, 12, Fmt::DEC},   // 表98: byte1 bit4-7 + byte2 全8位
    {"SubCarrierGroupSize", 3, 0, 2, Fmt::DEC},   // 表98: 0-3 = 4/6/8/12 个子载波一组
    {"TrainSeqFreqBand",   3, 2, 3, Fmt::DEC},    // 表98: 训练序列频段标识(0/1/2/4/5/6 有效,3/7 保留)
    {"RSV",                3, 5, 3, Fmt::DEC},    // 表98: 保留
};
static const int kChannelAssessReqSpecN = int(sizeof(kChannelAssessReqSpec) / sizeof(kChannelAssessReqSpec[0]));

static const FieldSpec kChannelAssessRejectSpec[] = {
    {"SourceTEI",          0, 0, 12, Fmt::DEC},   // 表99: byte0 全8位 + byte1 bit0-3
    {"DestinationTEI",     1, 4, 12, Fmt::DEC},   // 表99: byte1 bit4-7 + byte2 全8位
    {"RejectReason",       3, 0, 8,  Fmt::DEC},   // 表99: 拒绝原因(0x0 未定义/0x1 节点正在评估/0x2 评估节点已满)
};
static const int kChannelAssessRejectSpecN = int(sizeof(kChannelAssessRejectSpec) / sizeof(kChannelAssessRejectSpec[0]));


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

// ---- MMeDiagnose (0x4F):芯片厂商 ID ----
static const FieldSpec kDiagnoseSpec[] = {
    {"ChipManufacID",     0, 0, 16, Fmt::DEC},
};
static const int kDiagnoseSpecN = int(sizeof(kDiagnoseSpec) / sizeof(kDiagnoseSpec[0]));

// ---- MMeZeroCrossNTBCollectInd (0x0B):固定 8B ----
// 表76: TEI=12bit(字节0 bit0-7 + 字节1 bit0-3), RSV=4bit(字节1 bit4-7)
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
    {"EdgeInfo",           1, 4, 2,  Fmt::DEC},
    {"RSV0",              1, 6, 2,  Fmt::DEC},
    {"TotalCount",        2, 0, 8,  Fmt::DEC},
    {"LineATotalCount",   3, 0, 8,  Fmt::DEC},
    {"LineBTotalCount",   4, 0, 8,  Fmt::DEC},
    {"LineCTotalCount",   5, 0, 8,  Fmt::DEC},
    {"NTBBase",           6, 0, 32, Fmt::DEC},
};
static const int kZeroCrossReportSpecN = int(sizeof(kZeroCrossReportSpec) / sizeof(kZeroCrossReportSpec[0]));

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

// 应用层报文公共头(HDC2.0-4.3 应用层报文头,逐表布局见 表16/41/44/57/58/60 等):
// byte0 bits0-5 协议版本号(应=1);
// byte0 bits6-7 + byte1 bits0-3 报文头长度(6bit,各表期望值不同,取值应为 2/4/6/8/14/15/16/20/23);
// byte1 bits4-7 由各表另行定义(保留/方向位/重试标志),由各分支按其表渲染。
// 返回报文头长度(6bit);载荷不足 2B 时返回 -1 且不加节点。
static int add_app_head_fields(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2) return -1;
    const int ver  = (int)get_bits(b, 0, 0, 6);
    const int hlen = (int)get_bits(b, 0, 6, 6);
    MsduFieldNode f;
    f.name = trl::L_en("协议版本号 [6b]");
    f.value = QStringLiteral("%1%2").arg(ver).arg(
        ver == static_cast<int>(GW_2026_AppProtocolVersion::Current) ? QString() : trl::L(" (异常,规约应为 %1)").arg(1));
    f.rel_start = app_base; f.rel_len = 1;
    out.append(f);
    f.name = trl::L_en("报文头长度 [6b]");
    f.value = QString::number(hlen);
    f.rel_start = app_base; f.rel_len = 2;
    out.append(f);
    return hlen;
}

// 方向位节点(byte1 bit4,0=下行/1=上行):按方向位分派的分支显式展示
static void add_dir_bit_node(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2) return;
    const quint64 d = get_bits(b, 1, 4, 1);
    MsduFieldNode f;
    f.name = trl::L_en("方向位 [1b]");
    f.value = QStringLiteral("%1 - %2").arg(d).arg(d ? trl::L("上行") : trl::L("下行"));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
}

static QString truncated_note(int need, int got);
static void add_truncated_node(QVector<MsduFieldNode>& parent, const QString& note);
static void add_hdr_len_anomaly(QVector<MsduFieldNode>& out, int hlen, int expect);

// 内联标注口径报文(0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8、0x0020 及 0x0005/0x00E6 上行确认)的保留字段节点名
// (docs/CODING_STYLE.md 字段树保留字段命名:RSV + 序号,禁 Reserved 全称;与 GW_2022 gw2022_app_hdc20_rsv 同算法)。
// 先出占位名「RSV# [Nb]」,整条报文解析完后由 app_ia_rsv_number 按出现顺序(字段树先序)从 0 编号;
// Lua 侧 app_spec.ia_rsvf / ia_rsv_number 同口径。
static QString app_ia_rsv(int bits) { return QStringLiteral("RSV# [%1b]").arg(bits); }
static void app_ia_rsv_walk(QVector<MsduFieldNode>& nodes, int& n) {
    for (auto& nd : nodes) {
        if (nd.name.startsWith(QStringLiteral("RSV# ")))
            nd.name = QStringLiteral("RSV%1").arg(n++) + nd.name.mid(4);
        app_ia_rsv_walk(nd.children, n);
    }
}
/// 对 nodes[from..] 按出现顺序给占位 RSV 编号
static void app_ia_rsv_number(QVector<MsduFieldNode>& nodes, int from) {
    int n = 0;
    for (int i = from; i < nodes.size(); ++i) {
        if (nodes[i].name.startsWith(QStringLiteral("RSV# ")))
            nodes[i].name = QStringLiteral("RSV%1").arg(n++) + nodes[i].name.mid(4);
        app_ia_rsv_walk(nodes[i].children, n);
    }
}

// 确认/否认报文体(HDC2.0-4.3 表16):方向位(1,4,1) 确认位(1,5,1) 保留(1,6,2) + 报文序号(2,0,16)。
// 图21 画有 16b 选项字而表16 无(与 HDC1.0 图21/表34 同一矛盾),以字段说明表16 为准,不解析选项字;
// 见 docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md。
// 0x0020 确认/否认本体,以及 0x0005(§5.15.2)、0x00E6(§5.17.2)的上行确认共用。调用方保证 b.size() >= 4。
static void add_confirm_body(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    add_dir_bit_node(out, b, app_base);
    MsduFieldNode f;
    f.name = trl::L_en("确认位 [1b]");
    f.value = QStringLiteral("%1 - %2").arg(get_bits(b, 1, 5, 1)).arg(
        get_bits(b, 1, 5, 1) ? trl::L("确认") : trl::L("否认"));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
    f.name = app_ia_rsv(2);
    f.value = QString::number(get_bits(b, 1, 6, 2));
    f.rel_start = app_base + 1; f.rel_len = 1;
    out.append(f);
    f.name = trl::L_en("报文序号 [16b]");
    f.value = QString::number(get_bits(b, 2, 0, 16));
    f.rel_start = app_base + 2; f.rel_len = 2;
    out.append(f);
}

// 0x0005 / 0x00E6 上行(方向位=1):按表16 确认报文解析。返回 true 表示已按上行处理。
static bool try_uplink_confirm(QVector<MsduFieldNode>& out, const QByteArray& b, int app_base) {
    if (b.size() < 2 || get_bits(b, 1, 4, 1) == static_cast<int>(GW_2026_AppDirection::Downlink)) return false;
    MsduFieldNode n;
    n.name = trl::L_en("上行报文格式");
    n.value = trl::L("确认报文(HDC2.0-4.3 表16)");
    out.append(n);
    if (b.size() < 4) {
        add_app_head_fields(out, b, app_base);
        add_truncated_node(out, truncated_note(4, b.size()));
        return true;
    }
    const int hlen = add_app_head_fields(out, b, app_base);
    // 经此路径解析的报文同样是表16 确认报文,补表16 头长异常校验(期望值 4);已截断的短帧路径不加
    add_hdr_len_anomaly(out, hlen, 4);
    add_confirm_body(out, b, app_base);
    return true;
}

// 应用层异常统一内联标注:在同层最后一个名为 name(已本地化)的字段值后追加 note。
// 找不到时退化为追加一个同名节点,保证异常不丢。
static void annotate_field(QVector<MsduFieldNode>& out, const QString& name, const QString& note) {
    for (int i = out.size() - 1; i >= 0; --i) {
        if (out[i].name == name) { out[i].value += note; return; }
    }
    MsduFieldNode f;
    f.name = name;
    f.value = note.trimmed();
    out.append(f);
}

// 报文头长度与规约期望值不符时在「报文头长度」值后内联标注(防御性解析,不影响后续字段)
static void add_hdr_len_anomaly(QVector<MsduFieldNode>& out, int hlen, int expect) {
    if (hlen < 0 || hlen == expect) return;
    annotate_field(out, trl::L_en("报文头长度 [6b]"),
                   trl::L(" (异常,规约应为 %1)").arg(expect));
}

// ================= MSDU_BASE_S 简头(HDC 2.0 表2) =================
// HDC 2.0 新增聚合MAC帧标识(3,7,1);原 RSV1(3,3,5) 相应缩为 (3,3,4)。
static const FieldSpec kMsduBaseSSpec[] = {
    {"Version",   0, 0, 4,  Fmt::DEC},
    {"RSV0",      0, 4, 4,  Fmt::DEC},
    {"MSDUType",  1, 0, 8,  Fmt::DEC},
    {"MSDULen",   2, 0, 11, Fmt::DEC},
    {"RSV1",      3, 3, 4,  Fmt::DEC},
    {"AggregateMacFlag", 3, 7, 1, Fmt::DEC},   ///< 聚合MAC帧标识(表2;正文亦称"复合")
};
static const int kMsduBaseSSpecN = int(sizeof(kMsduBaseSSpec) / sizeof(kMsduBaseSSpec[0]));

// ================= 无线发现列表(RFDL, 表85-97) =================
// 单跳帧(MSDU_BASE_S)消息类型0 = 无线发现列表(表85),TLV 结构。
// 参考:§5.1.3 单跳MAC帧头(表2) / §5.3.17 无线发现列表报文(表85-97)。

/// 邻居节点信道信息组合类型字段位宽(表89 非位图/表97 位图;载波发现列表用表63/表71)
struct RfdlChCombo {
    quint8 rcv;   ///< 接收率位宽(0/6/8)
    quint8 snr;   ///< 平均信噪比位宽(0/4/6)
    quint8 rssi;  ///< 信号强度位宽(0/4/6/8)
    quint8 bru;   ///< BRU SNR 位宽(0/32;表63 combo10/表71 combo11 载波发现列表专用,
                  ///< 32bit=8×4bit,-10~35dB 3dB 步进,见表59)
};

// 表89(5.3.17 无线发现列表,单跳帧消息类型0):非位图版(每条固定含 TEI 12b),组合 0-9
static const RfdlChCombo kRfdlNonBitmap[] = {
    {8,0,0,0}, {0,4,0,0}, {0,0,8,0}, {0,0,4,0}, {8,4,0,0},
    {6,0,6,0}, {0,6,6,0}, {8,6,6,0}, {0,4,4,0}, {8,0,4,0},
};
// 表97(5.3.17.5):位图版(无 TEI,由位图索引定位),组合 0-10
static const RfdlChCombo kRfdlBitmap[] = {
    {8,0,0,0}, {0,4,0,0}, {0,0,8,0}, {0,0,4,0}, {8,4,0,0},
    {8,0,8,0}, {0,6,6,0}, {8,6,6,0}, {8,4,4,0}, {0,4,4,0}, {8,0,4,0},
};
// 表63(5.3.10 载波发现列表,单跳帧消息类型1):非位图版,组合 0-10,
// combo10 = TEI12+BRUSNR32(表59),其余 0-9 与表89 相同
static const RfdlChCombo kCarrierRfdlNonBitmap[] = {
    {8,0,0,0}, {0,4,0,0}, {0,0,8,0}, {0,0,4,0}, {8,4,0,0},
    {6,0,6,0}, {0,6,6,0}, {8,6,6,0}, {0,4,4,0}, {8,0,4,0},
    {0,0,0,32},
};
// 表71(5.3.10.5):载波位图版,组合 0-11,combo11 = BRUSNR32(表59),其余 0-10 与表97 相同
static const RfdlChCombo kCarrierRfdlBitmap[] = {
    {8,0,0,0}, {0,4,0,0}, {0,0,8,0}, {0,0,4,0}, {8,4,0,0},
    {8,0,8,0}, {0,6,6,0}, {8,6,6,0}, {8,4,4,0}, {0,4,4,0}, {8,0,4,0},
    {0,0,0,32},
};
static const int kRfdlNonBitmapN = int(sizeof(kRfdlNonBitmap)/sizeof(kRfdlNonBitmap[0]));
static const int kRfdlBitmapN    = int(sizeof(kRfdlBitmap)/sizeof(kRfdlBitmap[0]));
static const int kCarrierRfdlNonBitmapN = int(sizeof(kCarrierRfdlNonBitmap)/sizeof(kCarrierRfdlNonBitmap[0]));
static const int kCarrierRfdlBitmapN    = int(sizeof(kCarrierRfdlBitmap)/sizeof(kCarrierRfdlBitmap[0]));

/// 信息单元类型名(表85 无线/表57 载波)
static QString rfdl_ie_name(quint8 t) {
    switch (static_cast<GW_2026_RfdlIeType>(t)) {
    case GW_2026_RfdlIeType::StationAttribute: return QStringLiteral("Station Attribute");
    case GW_2026_RfdlIeType::StationRoute: return QStringLiteral("Station Route");
    case GW_2026_RfdlIeType::NeighborChannel: return QStringLiteral("Neighbor Ch Info (non-bitmap)");
    case GW_2026_RfdlIeType::NeighborChannelBitmap: return QStringLiteral("Neighbor Ch Info (bitmap)");
    default: return QStringLiteral("Reserved");
    }
}

/// 路由类型(表61):0 错误 1 同级 2 上级 3 代理主路径 4 上上级
/// 经 trl::L 走 i18n(中/英),避免 QLatin1String 对 UTF-8 中文的误解码。
static const char* kRfdlRouteType[] = {
    "错误路由类型", "同级路由类型", "上级路由类型",
    "代理主路径路由类型", "上上级路由类型"};

// 站点属性信息(表86):14B 定长,字节对齐(无线发现列表 §5.3.17.2)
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

// 站点属性信息(表58):23B 定长,字节对齐(载波发现列表 §5.3.10.2)
static const FieldSpec kCarrierRfdlAttrSpec[] = {
    {"STATEI",            0, 0, 12, Fmt::DEC},   // 发送站点 TEI
    {"ProxyTEI",          1, 4, 12, Fmt::DEC},   // 代理 TEI
    {"Role",              3, 0, 4,  Fmt::DEC},   // 角色
    {"Level",             3, 4, 4,  Fmt::DEC},   // 层级
    {"CCOMACAddr",        4, 0, 48, Fmt::MAC},   // CCO MAC 地址
    {"CandidateLinePhase",10, 0, 6, Fmt::DEC},   // 相线
    {"ProxyChannelQuality",11, 0, 8, Fmt::DEC},  // 代理站点信道质量(原始 SNR)
    {"ProxyCommRate",     12, 0, 8, Fmt::DEC},   // 代理站点通信成功率 %
    {"ProxyDownCommRate", 13, 0, 8, Fmt::DEC},   // 代理站点下行通信成功率 %
    {"RouteTimeout",      14, 0, 16, Fmt::DEC},  // 路由周期到期剩余时间(s)
    {"MinCommRate",       16, 0, 8, Fmt::DEC},   // 最小通信成功率 %
    {"RFDLPeriod",        17, 0, 8, Fmt::DEC},   // 发现列表周期(s)
    {"RcvAgingCycles",    18, 0, 8, Fmt::DEC},   // 接收率老化周期个数
    {"ProxyBRUSnr",       19, 0, 32, Fmt::HEX8},  // 代理 BRU SNR 信息(表59,8×4bit;档位渲染见下)
};
static const int kCarrierRfdlAttrSpecN = int(sizeof(kCarrierRfdlAttrSpec)/sizeof(kCarrierRfdlAttrSpec[0]));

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

/// 渲染一条邻居信道信息(位流内,自 bitpos 起),返回下一条起始位;
/// 调用方须保证 bitpos+整条位宽不越界(本函数不做边界检查,与 get_bits_unchecked 一致)
static int rfdl_neighbour_bits(MsduFieldNode& parent, const QByteArray& c,
                               int bitpos, const RfdlChCombo& cb,
                               int cbase_abs, bool has_tei, bool carrier,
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
        // 接收率长度(表64 载波/表90 无线):6b=实际/2, 8b=实际(单位 %)
        const quint64 pct = (cb.rcv == 6) ? v * 2 : v;
        rfdl_bit_field(parent, "RcvRate", c, bp, cb.rcv, cbase_abs,
                       QStringLiteral("%1 (%2%)").arg(v).arg(pct));
        // 拓扑采集:该邻居上行成功率%(方向=邻居→我;6b=量化/2,8b=实际)
        if (rates_out && tei)
            rates_out->append({tei, (quint8)pct});
        bp += cb.rcv;
    }
    if (cb.snr) {
        // SNR 映射两簇不同(勿混):无线=表91(6bit 连续,量化值=SNR+6)/表92(4bit 非均匀,-6 起至 >25);
        // 载波=表65(6bit 连续,量化值=SNR+10)/表66(4bit 3dB 步进,-10 起,15 档 >35)
        // (表65/66/91/92 均为"≤起点时量化值=0,>起点时量化值=起点绝对值+X"式连续/分段映射,勿互套格式)
        const quint64 v = get_bits(c, bp / 8, bp % 8, cb.snr);
        QString sv;
        if (v == 0) {
            sv = carrier ? QStringLiteral("%1 (SNR≤-10dB)").arg(v)
                         : QStringLiteral("%1 (SNR≤-6dB)").arg(v);
        } else if (carrier) {
            sv = (cb.snr == 6) ? QStringLiteral("%1 (SNR=%2dB)").arg(v).arg(int(v) - 10)
                               : ((v == 15) ? QStringLiteral("%1 (SNR>35dB)").arg(v)
                                            : QStringLiteral("%1 (SNR %2~%3dB)").arg(v).arg(int(v) * 3 - 13).arg(int(v) * 3 - 10));
        } else if (cb.snr == 6) {
            sv = QStringLiteral("%1 (SNR=%2dB)").arg(v).arg(int(v) - 6);
        } else {
            // 表92 非均匀:1-11 档 2dB 步进,12-14 档 3dB 步进(上界 -4,-2,0,2,4,6,8,10,12,14,16,19,22,25)
            static const int hi[14] = { -4, -2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 19, 22, 25 };
            const int lo = (v == 1) ? -6 : hi[v - 2];
            sv = (v == 15) ? QStringLiteral("%1 (SNR>25dB)").arg(v)
                           : QStringLiteral("%1 (SNR %2~%3dB)").arg(v).arg(lo).arg(hi[v - 1]);
        }
        rfdl_bit_field(parent, "SNR", c, bp, cb.snr, cbase_abs, sv);
        // 拓扑采集:该邻居 SNR(dB,区间下限;两簇映射与文案一致)
        if (snrs_out && tei) {
            int snr_db = 0;
            if (cb.snr == 6) {
                snr_db = (v == 0) ? (carrier ? -10 : -6) : int(v) - (carrier ? 10 : 6);
            } else if (carrier) {
                snr_db = (v == 0) ? -10 : (v >= 15 ? 35 : int(v) * 3 - 13);
            } else {
                static const int hi[14] = { -4, -2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 19, 22, 25 };
                snr_db = (v == 0) ? -6 : (v >= 15 ? 25 : ((v == 1) ? -6 : hi[v - 2]));
            }
            snrs_out->append({tei, (qint16)snr_db});
        }
        bp += cb.snr;
    }
    if (cb.rssi) {
        // RSSI 映射两簇不同(勿混):无线=表93(8bit 量化值=RSSI+110)/表94(4bit 非均匀,-105 起)/表95(6bit 2dB 步进,-110 起);
        // 载波=表67(8bit 量化值=RSSI+100,-100 起)/表68(4bit 非均匀,-95 起)/表69(6bit 2dB 步进,-100 起)
        const quint64 v = get_bits(c, bp / 8, bp % 8, cb.rssi);
        // 拓扑采集:该邻居信号强度 dBm(档位下限;gw 两簇映射与文案一致)
        if (rssi_out && tei) {
            int dbm = 0;
            if (cb.rssi == 8)      dbm = int(v) - (carrier ? 100 : 110);
            else if (cb.rssi == 6) dbm = (v == 0) ? -(carrier ? 100 : 110)
                                                  : int(v) * 2 - (carrier ? 100 : 110);
            else if (carrier) {    // 表68(载波 4bit)档位下限
                static const int kLo[14] = {-95, -86, -80, -74, -68, -62, -56,
                                            -48, -42, -36, -30, -20, -10, 0};
                dbm = (v == 0) ? -95 : (v >= 15 ? 10 : kLo[v - 1]);
            } else {               // 表94(无线 4bit)档位下限
                static const int kLo[14] = {-105, -95, -86, -80, -74, -68, -62,
                                            -56, -48, -42, -36, -30, -20, -10};
                dbm = (v == 0) ? -105 : (v >= 15 ? 0 : kLo[v - 1]);
            }
            rssi_out->append({tei, dbm});
        }
        QString rv;
        if (cb.rssi == 8) {
            rv = QStringLiteral("%1 (RSSI=%2dBm)").arg(v).arg(int(v) - (carrier ? 100 : 110));
        } else if (cb.rssi == 6) {
            const int base = carrier ? 100 : 110;
            rv = (v == 0) ? QStringLiteral("%1 (RSSI≤-%2dBm)").arg(v).arg(base)
                          : QStringLiteral("%1 (RSSI %2~%3dBm)").arg(v).arg(int(v) * 2 - base).arg(int(v) * 2 - base + 2);
        } else if (carrier) {
            // 表68(载波 4bit):0=RSSI≤-95;1:-95~-86;2:-86~-80;3:-80~-74;4:-74~-68;5:-68~-62;
            //   6:-62~-56;7:-56~-48;8:-48~-42;9:-42~-36;10:-36~-30;11:-30~-20;12:-20~-10;
            //   13:-10~0;14:0~10;15=RSSI>10 (dBm)
            static const int kLo[14] = {-95, -86, -80, -74, -68, -62, -56,
                                        -48, -42, -36, -30, -20, -10, 0};
            static const int kHi[14] = {-86, -80, -74, -68, -62, -56, -48,
                                        -42, -36, -30, -20, -10, 0, 10};
            if (v == 0)       rv = QStringLiteral("%1 (RSSI≤-95dBm)").arg(v);
            else if (v == 15) rv = QStringLiteral("%1 (RSSI>10dBm)").arg(v);
            else              rv = QStringLiteral("%1 (RSSI=%2~%3dBm)").arg(v).arg(kLo[v - 1]).arg(kHi[v - 1]);
        } else {
            // 表94(无线 4bit):0=RSSI≤-105;1:-105~-95;2:-95~-86;3:-86~-80;4:-80~-74;5:-74~-68;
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
        rfdl_bit_field(parent, "RSSI", c, bp, cb.rssi, cbase_abs, rv);
        bp += cb.rssi;
    }
    if (cb.bru) {
        // 表59:32bit = 8×4bit BRU SNR(BRU0-7),档位 0=无效;1-15 区间 (-13+3v,-10+3v] dB
        const quint64 v = get_bits(c, bp / 8, bp % 8, 32);
        rfdl_bit_field(parent, "BRUSNR", c, bp, 32, cbase_abs,
                       QStringLiteral("0x%1 (dB: %2)")
                           .arg(v, 8, 16, QChar('0')).arg(bru_snr_32_desc(v)));
        bp += 32;
    }
    return bp;
}

/// 解析无线/载波发现列表(RFDL)载荷,挂到 out.tree;rfdl=载荷本身,rel_base=其在 body 中的偏移;
/// carrier=false: HDC2.0 4-2 表85 无线发现列表(单跳帧消息类型0,组合表 HDC2.0 4-2 表89/表97,无 BRU 变体);
/// carrier=true : HDC2.0 4-2 表57 载波发现列表(单跳帧消息类型1,组合表 HDC2.0 4-2 表63/表71,combo10/11 含 BRUSNR32)
static void parse_rfdl(MsduInfo& out, const QByteArray& rfdl, int rel_base, bool carrier) {
    const QByteArray d = rfdl;
    if (d.size() < 7) { pa::warn("gw_2026:truncated", QStringLiteral("RFDL %1B<7B").arg(d.size())); append_summary(out, trl::L(" (RFDL 截断)")); return; }

    // HDC2.0 4-2 表85/表57 头:站点MAC 6B + 统计序号 1B
    // 发送节点 MAC(HDC2.0 4-2 表57/表85 头 @0-5):载波站点属性 IE 的 TEI 与之配对(见 IE0 载波分支)
    const quint64 sender_mac = (quint64)get_bits(d, 0, 0, 48);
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
    // 拓扑事件:无线/载波发现列表 → DiscoverList(发送节点快照)。头只带发送节点 MAC,
    // 发送节点 TEI 在 MPDU 源 TEI:此处登记 {TEI=0, MAC} 占位,由协议解析器拿到
    // mpdu.src_tei 后经 rfdl_bind_sender 回填并学习 TEI→MAC(见 rfdl_learn.h)。
    // 载波版站点属性 IE 自带发送方 TEI 的学习对照旧保留(两者同值时回填去重)。
    out.topo_event.kind = TopoEventKind::DiscoverList;
    out.topo_event.sender_mac = sender_mac;
    if (sender_mac) out.topo_event.nodes.append({0, sender_mac});
    out.topo_event.desc = (carrier ? trl::L("载波发现列表: STA %1") : trl::L("无线发现列表: STA %1"))
                              .arg(mac_str(sender_mac));

    // TLV 循环:信息单元类型(7b)+长度类型(1b)+长度(1/2B)+内容
    int pos = 7;
    int ie_idx = 0;
    while (pos + 1 < d.size()) {
        const quint8 hdr = (quint8)d[pos];
        const quint8 ie_type = hdr & 0x7F;         // 信息单元类型(bit0-6)
        const bool  long_len = (hdr & 0x80) != 0;  // 长度类型(bit7,表85 无线/表57 载波:0=1B 1=2B)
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
        if (pos + len_bytes > d.size()) { pa::warn("gw_2026:ie_overflow", QStringLiteral("IE len hdr @%1 exceeds %2").arg(pos).arg(d.size())); break; }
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
        if (pos + elen > d.size()) { pa::warn("gw_2026:ie_overflow", QStringLiteral("IE type=%1 len=%2 exceeds remaining %3").arg(ie_type).arg(elen).arg(d.size()-pos)); break; }
        const QByteArray content = d.mid(pos, elen);
        const int content_abs = rel_base + pos;

        // 按信息单元类型解析内容(表85 无线/表57 载波)
        switch (static_cast<GW_2026_RfdlIeType>(ie_type)) {
        case GW_2026_RfdlIeType::StationAttribute: {  // 站点属性信息(无线:表86 14B / 载波:表58 23B)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Station Attribute [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            if (carrier) {
                // 载波发现列表(msg_type 1)站点属性:HDC2.0 4-2 表58 23B
                add_fields(g.children, content, 0, kCarrierRfdlAttrSpec, kCarrierRfdlAttrSpecN, content_abs);
                // 截断 IE(<17B,最后读 MinCommRate@byte16)不采拓扑——越界读 0 会被当成
                // 0% 成功率写进节点,TEI→MAC 学习也一并跳过(elen=8 时 sender_tei 读真值也会学进假对);
                // 字段树仍由 add_fields 正常渲染(静默截断尾部字段)。
                if (content.size() < 17) {
                    pa::warn("gw_2026:truncated", QStringLiteral("station attr %1B<17B").arg(content.size()));
                    append_summary(out, trl::L(" (站点属性截断)"));
                } else {
                // TEI→MAC 学习(HDC2.0 4-2 表57/表58:头 MAC@0-5 为发送节点 MAC,IE TEI@0 为发送节点 TEI):
                // 单跳 MSDU 无 MSDU_BASE 头,头对覆盖不到;无线版 HDC2.0 4-2 表86 IE 无发送方 TEI,
                // 其 TEI 由 MPDU 源 TEI 回填(rfdl_bind_sender,见 parse_rfdl 头部)。
                const quint16 sender_tei = (quint16)get_bits(content, 0, 0, 12);
                if (sender_tei && sender_mac) out.tei_mac_pairs.append({sender_tei, sender_mac});
                out.topo_event.proxy_tei = (quint16)get_bits(content, 1, 4, 12);
                const quint8 up_v  = (quint8)get_bits(content, 12, 0, 8);
                const quint8 dwn_v = (quint8)get_bits(content, 13, 0, 8);
                const quint8 min_v = (quint8)get_bits(content, 16, 0, 8);
                out.topo_event.proxy_comm_rate      = (up_v  <= 100) ? (qint32)up_v  : -1;
                out.topo_event.proxy_down_comm_rate = (dwn_v <= 100) ? (qint32)dwn_v : -1;
                out.topo_event.min_comm_rate        = (min_v <= 100) ? (qint16)min_v : -1;
                }
                annotate_unit(g.children, "ProxyCommRate", QStringLiteral("%"));
                annotate_unit(g.children, "ProxyDownCommRate", QStringLiteral("%"));
                annotate_unit(g.children, "MinCommRate", QStringLiteral("%"));
                annotate_unit(g.children, "ProxyChannelQuality", QStringLiteral("dB"));
                annotate_unit(g.children, "RouteTimeout", QStringLiteral("s"));
                annotate_unit(g.children, "RFDLPeriod", QStringLiteral("s"));
                // 代理 BRU SNR(表59,byte19-22,32b):8×4bit 档位渲染,0=无效/1-15 区间 (-13+3v,-10+3v] dB
                for (auto& ch : g.children) {
                    if (ch.name.startsWith(QStringLiteral("ProxyBRUSnr"))) {
                        const quint64 v = get_bits(content, 19, 0, 32);
                        ch.value = QStringLiteral("0x%1 (dB: %2)")
                                       .arg(v, 8, 16, QChar('0')).arg(bru_snr_32_desc(v));
                    }
                }
            } else {
                // 无线发现列表(msg_type 0)站点属性:表86 14B
                add_fields(g.children, content, 0, kRfdlAttrSpec, kRfdlAttrSpecN, content_abs);
                // 截断 IE(<12B,最后读 MinRcvRate@byte11)不采拓扑——越界读 0 会被当成
                // 0% 成功率写进节点,字段树仍由 add_fields 正常渲染(静默截断尾部字段)。
                if (content.size() < 12) {
                    pa::warn("gw_2026:truncated", QStringLiteral("station attr %1B<12B").arg(content.size()));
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
            }
            break;
        }
        case GW_2026_RfdlIeType::StationRoute: {  // 站点路由信息(载波表60/无线表87):每条 16b = TEI 12b + 路由类型 4b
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
                rn.value = (rt <= static_cast<int>(GW_2026_RouteType::Grandparent)) ? QStringLiteral("%1 - %2").arg(rt).arg(trl::L(kRfdlRouteType[rt]))
                                    : QStringLiteral("%1 - %2").arg(rt).arg(trl::L("保留"));
                rn.rel_start = content_abs + i * 2 + 1; rn.rel_len = 1;
                e.children.append(rn);
            }
            break;
        }
        case GW_2026_RfdlIeType::NeighborChannel: {  // 邻居信道信息非位图版(表88 无线/表62 载波,组合表 表89/表63)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Neighbor Ch Info [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            if (content.size() < 1) { pa::warn("gw_2026:content_short", QStringLiteral("neighbor ch info <1B")); break; }
            const quint8 combo = (quint8)get_bits(content, 0, 0, 4);
            const RfdlChCombo* tbl = carrier ? kCarrierRfdlNonBitmap : kRfdlNonBitmap;
            const int tbl_n = carrier ? kCarrierRfdlNonBitmapN : kRfdlNonBitmapN;
            if (combo >= tbl_n) {  // 组合类型越界(表89 仅0-9/表63 仅0-10):内容 hex 兜底,避免静默丢弃
                pa::warn("gw_2026:combo_unsupported", QStringLiteral("non-bitmap combo=%1>%2").arg(combo).arg(tbl_n-1));
                g.value = QString(content.toHex(' '));
                break;
            }
            const RfdlChCombo& cb = tbl[combo];
            const int entry_bits = 12 + cb.rcv + cb.snr + cb.rssi + cb.bru;
            // 表88/表62 头:信道信息组合类型(0,0-3,4b)+保留(0,4-7,4b)——此前整字节跳过未渲染
            {
                QStringList sem;
                sem << QStringLiteral("TEI");
                if (cb.rcv) sem << QStringLiteral("Rcv%1b").arg(cb.rcv);
                if (cb.snr) sem << QStringLiteral("SNR%1b").arg(cb.snr);
                if (cb.rssi) sem << QStringLiteral("RSSI%1b").arg(cb.rssi);
                if (cb.bru) sem << QStringLiteral("BRUSNR%1b").arg(cb.bru);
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
                bitpos = rfdl_neighbour_bits(e, content, bitpos, cb, content_abs, /*has_tei=*/true, carrier,
                                             0, &out.topo_event.rssi_entries,
                                             &out.topo_event.neighbor_rates, &out.topo_event.neighbor_snrs);
                ++i;
            }
            break;
        }
        case GW_2026_RfdlIeType::NeighborChannelBitmap: {  // 邻居信道信息位图版(表96 无线/表70 载波,组合表 表97/表71)
            auto& g = group(out.tree, QStringLiteral("IE[%1] Neighbor Ch Bitmap [%2B]").arg(ie_idx).arg(elen));
            g.rel_start = content_abs; g.rel_len = elen;
            if (content.size() < 2) { pa::warn("gw_2026:content_short", QStringLiteral("neighbor ch bitmap %1B<2B").arg(content.size())); break; }
            const quint8 combo = (quint8)get_bits(content, 0, 0, 4);
            const RfdlChCombo* tbl = carrier ? kCarrierRfdlBitmap : kRfdlBitmap;
            const int tbl_n = carrier ? kCarrierRfdlBitmapN : kRfdlBitmapN;
            if (combo >= tbl_n) {  // 组合类型越界(表97 仅0-10/表71 仅0-11):内容 hex 兜底,避免静默丢弃
                pa::warn("gw_2026:combo_unsupported", QStringLiteral("bitmap combo=%1>%2").arg(combo).arg(tbl_n-1));
                g.value = QString(content.toHex(' '));
                break;
            }
            const RfdlChCombo& cb = tbl[combo];
            const int entry_bits = cb.rcv + cb.snr + cb.rssi + cb.bru;
            // 表96/表70 头:信道信息组合类型(0,0-3,4b)+保留(0,4-7,4b)——此前整字节跳过未渲染
            {
                QStringList sem;
                if (cb.rcv) sem << QStringLiteral("Rcv%1b").arg(cb.rcv);
                if (cb.snr) sem << QStringLiteral("SNR%1b").arg(cb.snr);
                if (cb.rssi) sem << QStringLiteral("RSSI%1b").arg(cb.rssi);
                if (cb.bru) sem << QStringLiteral("BRUSNR%1b").arg(cb.bru);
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
            const int total_bits = content.size() * 8;  // 越界防护基准(P1:位图 nk 声明可虚大)
            int off = 1;   // 跳过组合类型字节
            int k = 0;
            while (off + 4 <= content.size()) {
                const quint16 start_tei = (quint16)get_bits(content, off, 0, 12);
                const quint8  bmp_size  = (quint8)content[off + 2];
                if (off + 3 + bmp_size > content.size()) { pa::warn("gw_2026:bitmap_overflow", QStringLiteral("bmp_size=%1 exceeds remaining %2").arg(bmp_size).arg(content.size()-off-3)); break; }
                const QByteArray bmp = content.mid(off + 3, bmp_size);
                int nk = 0;
                for (int i = 0; i < bmp.size(); ++i)
                    for (int j = 0; j < 8; ++j)
                        if (bmp[i] & (1u << j)) ++nk;
                auto& kg = group(g.children, QStringLiteral("Group[%1] StartTEI=%2").arg(k).arg(start_tei));
                kg.rel_start = content_abs + off; kg.rel_len = 3 + bmp_size + (nk * entry_bits + 7) / 8;
                // 表96/表70 组内:起始TEI 12b(off+0 起)+保留 4b(off+1 bit4-7)+位图大小 1B(off+2)
                MsduFieldNode& st = group(kg.children, QStringLiteral("StartTEI"), QString::number(start_tei));
                st.rel_start = content_abs + off; st.rel_len = 2;
                MsduFieldNode& gr = group(kg.children, QStringLiteral("RSV [4b]"),
                    QString::number(get_bits(content, off + 1, 4, 4)));
                gr.rel_start = content_abs + off + 1; gr.rel_len = 1;
                MsduFieldNode& bl = group(kg.children, QStringLiteral("BitmapSize [8b]"), QString::number(bmp_size));
                bl.rel_start = content_abs + off + 2; bl.rel_len = 1;
                QVector<QPair<int,int>> bm_pos;   // 置位位(位图内字节,位)
                // 位图[k] 本体显式成行(表96/表70):原始值 + 置位 TEI 推导,bit i = StartTEI+i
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
                    // 位图逐位(仅 bit=1,与下方条目一一对应):值标注该 bit 所在的
                    // 字节号(位图内第 i/8 字节);TEI = 起始TEI + i(位序 LSB 在前,表96/表70)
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
                // 邻居表(位图版):位图置位 TEI 即该 STA 发现的邻居(discover_src_tei 由 mainwindow 用 FC src_tei 填)
                // 全 0 位图也置 neighbor_teis_present,以清空该 STA 的旧邻居
                out.topo_event.neighbor_teis_present = true;
                out.topo_event.neighbor_teis.reserve(out.topo_event.neighbor_teis.size() + nk);
                for (int i = 0; i < bmp.size(); ++i) {
                    const quint8 byte = (quint8)bmp[i];
                    for (int j = 0; j < 8; ++j)
                        if (byte & (1u << j))
                            out.topo_event.neighbor_teis.append((quint16)(start_tei + 8 * i + j));
                }
                int bitpos = (off + 3 + bmp_size) * 8;  // 邻居信道信息起始位
                for (int i = 0; i < nk; ++i) {
                    // P1:位图置位数 nk 是发端声明,截断/恶意帧下可虚大于剩余内容,
                    // rfdl_neighbour_bits 无边界检查,必须先做位预算守卫
                    if (bitpos + entry_bits > total_bits) { pa::warn("gw_2026:entry_overflow", QStringLiteral("entry %1bit @%2 exceeds %3").arg(entry_bits).arg(bitpos).arg(total_bits)); break; }
                    auto& e = group(kg.children, trl::L_en("Neighbor[%1] (位图 byte %2 bit %3)")
                        .arg(i).arg(bm_pos[i].first).arg(bm_pos[i].second));
                    const quint16 ntei = (quint16)(start_tei
                        + bm_pos[i].first * 8 + bm_pos[i].second);
                    bitpos = rfdl_neighbour_bits(e, content, bitpos, cb, content_abs, /*has_tei=*/false, carrier,
                                                 ntei, &out.topo_event.rssi_entries,
                                                 &out.topo_event.neighbor_rates, &out.topo_event.neighbor_snrs);
                }
                off = (bitpos + 7) / 8;   // 下一组自本组实际消费末尾起(截断时按已解析推进)
                ++k;
            }
            break;
        }
        default: {  // 保留/未知类型:整段 hex
            pa::warn("gw_2026:unknown_ie", QStringLiteral("IE type=%1 len=%2 (hex fallback)").arg(ie_type).arg(elen));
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

// ── 信道评估参数更新报文(MMeChannelAssessParamUpdate,表100-102;MMe 0x0015) ──
// byte0: BRUSNR有效标志(0,0,1) + SAT配置长度(0,1-7,0=无SAT配置);
// 标志=1 时后随 4B BRU SNR 信息表(表59:8×4bit,档位 0=无效/1-15 区间 (-13+3v,-10+3v] dB);
// SAT 配置(sat_len 字节)固定头 2B(表100):
//   byte0: SAT ID(0,0,1b) + SAT模式(0,1,1b) + 单子载波组大小(0,2-3,2b) + 保留(0,4-7)
//   byte1: TMI(1,0-3,4b) + 数据载荷增益(1,4-7,4b)
//   模式0:子载波选择表(表101:段数4b+N+1段×8b) / 模式1:比特加载表(表102:段数5b+N+1段×4组×2b)
static void parse_channel_eval(MsduInfo& out, const QByteArray& c, int rel_base) {
    if (c.size() < 1) { pa::warn("gw_2026:content_short", QStringLiteral("channel eval <1B")); return; }
    const int bru_valid = (int)get_bits(c, 0, 0, 1);
    const int sat_len   = (int)get_bits(c, 0, 1, 7);
    MsduFieldNode& h = group(out.tree, QStringLiteral("Channel Eval Param [%1B]").arg(c.size()));
    h.rel_start = rel_base; h.rel_len = c.size();
    {
        MsduFieldNode& f0 = group(h.children, QStringLiteral("Head [8b]"),
            QStringLiteral("BRUSNR valid=%1, SAT len=%2").arg(bru_valid).arg(sat_len));
        f0.rel_start = rel_base; f0.rel_len = 1;
    }
    int off = 1;
    if (bru_valid) {  // BRU SNR 信息表(表59)
        if (off + 4 > c.size()) { pa::warn("gw_2026:content_short", QStringLiteral("BRU SNR @%1 exceeds %2").arg(off).arg(c.size())); return; }
        const quint64 v = get_bits(c, off, 0, 32);
        MsduFieldNode& br = group(h.children, QStringLiteral("BRU SNR [32b]"),
            QStringLiteral("0x%1 (dB: %2)").arg(v, 8, 16, QChar('0')).arg(bru_snr_32_desc(v)));
        br.rel_start = rel_base + off; br.rel_len = 4;
        off += 4;
    }
    if (sat_len <= 0 || off + sat_len > c.size()) { pa::warn("gw_2026:content_short", QStringLiteral("SAT len=%1 @%2 exceeds %3").arg(sat_len).arg(off).arg(c.size())); return; }
    const QByteArray sat = c.mid(off, sat_len);
    MsduFieldNode& sc = group(h.children, QStringLiteral("SAT Config [%1B]").arg(sat_len));
    sc.rel_start = rel_base + off; sc.rel_len = sat_len;
    if (sat.size() < 2) { pa::warn("gw_2026:content_short", QStringLiteral("SAT %1B<2B").arg(sat.size())); return; }
    const int sat_id   = (int)get_bits(sat, 0, 0, 1);   // 表100:四字段共 1B,非整字节 ID
    const int sat_mode = (int)get_bits(sat, 0, 1, 1);
    const int grp_size = (int)get_bits(sat, 0, 2, 2);
    // 表100:单子载波组大小 0/1/2/3 = 4/6/8/12 个一组(V6 表98,非 4/8/12/16)
    static const int kGrpSizePerGroup[] = {4, 6, 8, 12};
    // 载荷调制参数(表100,5bit):按 LSB-first,bit7 为低位、次字节 bit0-3 为高 4 位;
    // sat[0] bit4-6 为保留。bit7 始终在 SAT 配置块第 0 字节:SAT 块起点=报文 byte1
    // (BRU SNR 无效)或 byte5(BRU SNR 有效,先跳过 4B 表59 BRU SNR 信息表)。
    const int tmi      = (int)(get_bits(sat, 0, 7, 1) | (get_bits(sat, 1, 0, 4) << 1));
    const int gain     = (int)get_bits(sat, 1, 4, 4);
    MsduFieldNode& s0 = group(sc.children, QStringLiteral("SAT ID"), QString::number(sat_id));
    s0.rel_start = rel_base + off; s0.rel_len = 1;
    MsduFieldNode& s1 = group(sc.children, QStringLiteral("SAT Mode"),
        QStringLiteral("%1 - %2").arg(sat_mode).arg(sat_mode == static_cast<int>(GW_2026_SatMode::SubcarrierSelect)
            ? QStringLiteral("Subcarrier Select Table") : QStringLiteral("Bit Loading Table")));
    s1.rel_start = rel_base + off; s1.rel_len = 1;
    MsduFieldNode& s2 = group(sc.children, QStringLiteral("Subcarrier Group Size"),
        QStringLiteral("%1 (%2/group)").arg(grp_size)
            .arg((grp_size >= static_cast<int>(GW_2026_SubcarrierGroupSize::Group4) && grp_size <= static_cast<int>(GW_2026_SubcarrierGroupSize::Group12)) ? kGrpSizePerGroup[grp_size] : 0));  // 0/1/2/3 → 4/6/8/12 个一组
    s2.rel_start = rel_base + off; s2.rel_len = 1;
    MsduFieldNode& s3 = group(sc.children, trl::L_en("载荷调制参数 [5b]"), QString::number(tmi));
    s3.rel_start = rel_base + off + 1; s3.rel_len = 1;
    MsduFieldNode& s4 = group(sc.children, QStringLiteral("Data Payload Gain [4b]"), QString::number(gain));
    s4.rel_start = rel_base + off + 1; s4.rel_len = 1;
    // 表101(子载波选择表,基线源 260823 原文):"子载波段个数 4bit……此字段表示有(N+1)个
    // 连续子载波段","子载波段0..N 各 8bit,每个 bit 对应 1 个子载波组,0 不使用/1 使用"
    // → 段索引从 0 起(无起始段字段),逐位=子载波组使能位图;表102 每组 2bit 为阶数值,非位图
    const int seg_cnt_bits = (sat_mode == static_cast<int>(GW_2026_SatMode::SubcarrierSelect)) ? 4 : 5;
    if (sat.size() >= 3) {
        const int seg_cnt = (int)get_bits(sat, 2, 0, seg_cnt_bits) + 1;
        const int tbl_bytes = qMin(1 + seg_cnt, sat.size() - 2);  // 段数字节 + N+1 段
        MsduFieldNode& st = group(sc.children,
            QStringLiteral("%1 [%2 seg]").arg(sat_mode == static_cast<int>(GW_2026_SatMode::SubcarrierSelect)
                ? QStringLiteral("Subcarrier Select") : QStringLiteral("Bit Loading")).arg(seg_cnt),
            QString::fromLatin1(sat.mid(2, tbl_bytes).toHex(' ').toUpper()));
        st.rel_start = rel_base + off + 2; st.rel_len = tbl_bytes;
        if (sat_mode == static_cast<int>(GW_2026_SatMode::SubcarrierSelect)) {
            // 子载波段 k(=字节序号) 内 bit j → 子载波组 k*8+j;仅列使用(bit=1),
            // 值标注该 bit 所在的字节号(=段号);LSB 在前
            for (int k = 0; k < tbl_bytes - 1; ++k) {
                const quint8 byte = (quint8)sat[3 + k];   // sat[2]=段数字节,段自 sat[3] 起
                for (int j = 0; j < 8; ++j) {
                    if (!(byte & (1u << j))) continue;
                    MsduFieldNode sn;
                    sn.name = trl::L_en("Segment[%1]").arg(k * 8 + j);
                    sn.value = trl::L("在位图(第%1字节)").arg(k);
                    sn.rel_start = rel_base + off + 3 + k; sn.rel_len = 1;
                    st.children.append(sn);
                }
            }
        } else {
            // 表102(比特加载表):每 2bit 一个子载波组的阶数值(0-3,非位图,逐组列值)
            for (int k = 0; k < tbl_bytes - 1; ++k) {
                const quint8 byte = (quint8)sat[3 + k];
                // 阶数含义(表102 比特加载表:0 不使用 1 BPSK 2 QPSK 3 16QAM)
                static const char* const kBitLoadZh[] = { "不使用", "BPSK", "QPSK", "16QAM" };
                for (int j = 0; j < 4; ++j) {
                    const int v = (byte >> (2 * j)) & 0x03;
                    MsduFieldNode sn;
                    sn.name = trl::L_en("Group[%1]").arg(k * 4 + j);
                    sn.value = QStringLiteral("%1 - %2").arg(v).arg(trl::L(kBitLoadZh[v]));
                    sn.rel_start = rel_base + off + 3 + k; sn.rel_len = 1;
                    st.children.append(sn);
                }
            }
        }
    }
}

// 系统启动原因(HDC2.0 表42 站点版本信息字 byte0)后缀:只在版本信息字节实际存在时追加。
// 0=正常启动 1=断电重启 2=看门狗复位 3=程序指针异常;4 及以上保留,不追加。
// 版本信息在 MMe 体 b 偏移 42 起,BootReason = b[42]。
static QString boot_reason_suffix(const QByteArray& b) {
    if (b.size() <= 42) return QString();
    switch (static_cast<GW_2026_BootReason>(b[42])) {
    case GW_2026_BootReason::Normal: return trl::L("正常启动");
    case GW_2026_BootReason::PowerLoss: return trl::L("断电重启");
    case GW_2026_BootReason::Watchdog: return trl::L("看门狗复位");
    case GW_2026_BootReason::ProgramFault: return trl::L("程序指针异常");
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

/// 6 字节 BCD 冻结时刻(YY-MM-DD-HH-MM-SS)→ "YY-MM-DD HH:MM:SS";非法 BCD 显示 "?"
static QString bcd_timestamp(const QByteArray& six) {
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

// ================= 按规约解析的应用层报文(HDC2.0-4.3 §5.2-§5.12) =================
// 覆盖 0x0001-0x0004/0x0006/0x0008/0x0011-0x0013/0x0030-0x0036/0x0040/0x0041/0x00A1-0x00A3;
// 0x00E6 下行(表60)同口径(app_spec_temp_threshold,由下方 switch 在上行表16 分派之后调用)。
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
// 全部节点的高亮范围取 min(声明长度, 实际可用长度),不越出载荷与所属父节点(app_spec_add 的 lim 截取)。
// 实现依据(规约审读存疑项的判定,维持现有行为):
//   · 报文头长度:HDC2.0-4.3 表3–8、41、43–46、49、51、53、55、58、60 明写的取值均等于该表固定字段字节数,
//     未写数值的表(表16 等)按固定字段字节数取期望值;
//   · 无方向位的报文(0x0030/0x0036 等)按报文头长度区分上下行(两向固定部分长度不同);0x0034 两向同为 12B ⇒ 按 MSDU 源/目的 TEI;
//   · 多字节 BCD 按低字节在前(HDC2.0-4.3 表14 上报温度、表60 报警门限值明写),台区特征电压/频率同此;
//   · 升级状态位图字节数 = ⌈有效块数/8⌉(表24 有效块数说明:块数非 8 的整数倍时末字节高位无效);
//   · 附录A(芯片ID 结构)为资料性附录,只作字段拆分参考,不据以标红;
//   · 安全机制非明文 ⇒ 整体回退原文:加密/完整性保护后的报文布局规约未定义,无法按明文字段解析。
// 字段坐标均相对应用层载荷 b(APP_BASE 4B 之后)的 0 基字节号,与各表「字节号」列一致;
// rel_start = base + 字节号(base = MSDU 帧内载荷起点 head_size + 4)。
// Lua 侧(packet-gw_2026.lua app_spec.*)逐字段同口径,探针 gw2026-app-payload-probe 以同一份
// golden 文件比对两边的节点名/值/高亮范围/标红标志。
struct AppSpecCtx {
    const QByteArray& b;
    int base;        ///< b[0] 在 MSDU 帧内的偏移
    int n;           ///< 载荷实际字节数
    int rsv = 0;     ///< RSV 序号(按出现顺序,docs/CODING_STYLE.md 1.2 (8))
    QString why;     ///< 整体回退原因
    QString port_err;///< 端口号不符原因(由调用方标在 APP 头 PortNum 节点上)
    AppSpecCtx(const QByteArray& d, int bs) : b(d), base(bs), n(int(d.size())) {}
    quint64 bits(int byte, int bit, int len) const { return get_bits(b, byte, bit, len); }
    int u8(int off) const { return (off >= 0 && off < n) ? int((quint8)b[off]) : 0; }
    bool fail(const QString& w) { why = w; return false; }
};

/// 追加字段节点,返回其下标。高亮范围截到 [off, min(off+len, lim)),lim 缺省为载荷长度;截后为空则无高亮。
/// 节点名按 common/app_field_size.h 规则加「[Nb]/[NB]」大小标注(var = 变长字节串,见 app_spec_addv)。
static int app_spec_add(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name,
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
static int app_spec_addv(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name,
                        const QString& value, int off, int len, int lim = -1) {
    return app_spec_add(out, c, name, value, off, len, lim, true);
}
/// 纯分组节点(无字节映射)
static int app_spec_grp(QVector<MsduFieldNode>& out, const QString& name) {
    MsduFieldNode g;
    g.name = name;
    out.append(g);
    return int(out.size()) - 1;
}
/// 标红:severity=3,原因附在值后
/// (下标越界/负值直接忽略:本函数经 Gw2026MeterFrameOps 暴露给 common 模板,调用方下标不在此文件核对)
static void app_spec_err(QVector<MsduFieldNode>& out, int idx, const QString& why) {
    if (idx < 0 || idx >= out.size()) return;
    MsduFieldNode& f = out[idx];
    f.severity = static_cast<quint8>(GW_2026_FieldSeverity::Error);
    f.value = f.value.isEmpty() ? why : QStringLiteral("%1 (%2)").arg(f.value, why);
}
static QString app_spec_req(const QString& v) { return trl::L("规约应为 %1").arg(v); }
static QString app_spec_hex(const AppSpecCtx& c, int off, int len) {
    if (off < 0 || len <= 0 || off >= c.n) return QString();
    return QString(c.b.mid(off, qMin(len, c.n - off)).toHex(' '));
}
static QString app_spec_hexnum(quint64 v, int digits) {
    return QStringLiteral("0x%1").arg(v, digits, 16, QChar('0'));
}
/// 应用层地址序:电表/设备类地址小端传输,meter_addr_str 反序显示(电能表/电表地址、设备地址、
/// 发生事件站点地址、电表 MAC、抄读表 MAC、聚合帧目的地址);源/目的 MAC 地址大端传输
/// (注册查询表6/表7、分钟采集),mac_str 帧序显示;台区户变关系识别的 MAC 地址规约明写大端
/// 传输(HDC2.0-4.3 表28),与同组正确隶属 CCO 地址一并帧序;设备 ID 为站点 MAC 身份,大端帧序。
/// 倒序 hex(645/698 地址:低字节在前,显示高字节在前)
static QString app_spec_rhex(const AppSpecCtx& c, int off, int len) {
    QString s;
    for (int i = len - 1; i >= 0; --i) s += QStringLiteral("%1").arg(c.u8(off + i), 2, 16, QChar('0'));
    return s;
}
// 保留字段:RSV<序号> [Nb],值十进制
static int app_spec_rsv(QVector<MsduFieldNode>& out, AppSpecCtx& c, int byte, int bit, int len) {
    const int nbytes = (bit + len + 7) / 8;
    return app_spec_add(out, c, QStringLiteral("RSV%1 [%2b]").arg(c.rsv++).arg(len),
                        QString::number(c.bits(byte, bit, len)), byte, nbytes);
}
// 枚举值:"值 - 含义";未列出的取值为「保留」(不标红)
static QString app_spec_enum(int v, std::initializer_list<std::pair<int, QString>> dict) {
    for (const auto& kv : dict)
        if (kv.first == v) return QStringLiteral("%1 - %2").arg(v).arg(kv.second);
    return QStringLiteral("%1 - %2").arg(v).arg(trl::L("保留"));
}
// 转发数据的规约类型(HDC2.0-4.3 表3/表4/表15:0 透明传输 1 保留 2 DL/T 645—2007 3 DL/T 698.45)
static QString app_spec_proto(int v) {
    return app_spec_enum(v, {{0, trl::L("透明传输")}, {2, trl::L("DL/T 645—2007")},
                             {3, trl::L("DL/T 698.45")}});
}
// 2 字节小端 BCD → 十进制整数(XXX.X / XX.XX 由调用方定小数位);非法 BCD 返回 -1
static int app_spec_bcd16(const AppSpecCtx& c, int off) {
    const int lo = bcd2dec((quint8)c.u8(off));
    const int hi = bcd2dec((quint8)c.u8(off + 1));
    if (lo < 0 || hi < 0) return -1;
    return hi * 100 + lo;
}
/// 尾部 hex 节点(off 起到 lim),无字节时不加;返回下标或 -1
static int app_spec_tail(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name, int off,
                         int lim = -1) {
    const int end = (lim < 0 || lim > c.n) ? c.n : lim;
    if (off < 0 || off >= end) return -1;
    return app_spec_add(out, c, name, app_spec_hex(c, off, end - off), off, end - off, end, true);
}
static QString app_spec_unparsed() { return trl::L_en("未解析数据"); }
static QString app_spec_extra_name() { return trl::L_en("多余字节"); }
/// 定长报文(无长度字段)多出的尾部字节:「多余字节」节点本身标红
static void app_spec_extra(QVector<MsduFieldNode>& out, AppSpecCtx& c, int expect) {
    const int i = app_spec_tail(out, c, app_spec_extra_name(), expect);
    if (i >= 0) app_spec_err(out, i, trl::L("载荷长度 %1 字节，按规约应为 %2 字节").arg(c.n).arg(expect));
}
static bool app_spec_short(AppSpecCtx& c, int need) {
    return c.fail(trl::L("载荷长度 %1 字节，不足报文头长度 %2 字节").arg(c.n).arg(need));
}

// 应用层报文头公共部分:协议版本号(byte0 bit0-5,应为 1)+ 报文头长度(byte0 bit6-7 + byte1 bit0-3)。
// 返回 -1:实际 < 报文头长度(整体回退);0:报文头长度与表不符(已标红,调用方按表布局出报文头后,
// 数据起点不确定 ⇒ 尾部「未解析数据」);1:正常。
static int app_spec_head(QVector<MsduFieldNode>& out, AppSpecCtx& c, int expect) {
    const int need = qMax(expect, 2);
    if (c.n < need) { app_spec_short(c, need); return -1; }
    const int ver = (int)c.bits(0, 0, 6);
    const int hlen = (int)c.bits(0, 6, 6);
    const int iv = app_spec_add(out, c, trl::L_en("协议版本号 [6b]"), QString::number(ver), 0, 1);
    if (ver != static_cast<int>(GW_2026_AppProtocolVersion::Current)) app_spec_err(out, iv, app_spec_req(QStringLiteral("1")));
    const int ih = app_spec_add(out, c, trl::L_en("报文头长度 [6b]"), QString::number(hlen), 0, 2);
    if (hlen != expect) { app_spec_err(out, ih, app_spec_req(QString::number(expect))); return 0; }
    return 1;
}
// 变长报文头(按报文头长度取值区分上/下行或格式):hlen 须为 vars 之一。
// 返回 -1 整体回退;0 报文头长度不在取值表内(已标红并输出 byte1 起「未解析数据」);1 正常(hlen 输出)。
static int app_spec_head_var(QVector<MsduFieldNode>& out, AppSpecCtx& c, std::initializer_list<int> vars,
                             int& hlen) {
    int minv = 64;
    QString txt;
    for (int v : vars) { minv = qMin(minv, v); txt += (txt.isEmpty() ? QString() : QStringLiteral("/")) + QString::number(v); }
    if (c.n < 2) { app_spec_short(c, minv); return -1; }
    hlen = (int)c.bits(0, 6, 6);
    bool in = false;
    for (int v : vars) in = in || (v == hlen);
    const int need = in ? hlen : minv;
    if (c.n < need) { app_spec_short(c, need); return -1; }
    const int ver = (int)c.bits(0, 0, 6);
    const int iv = app_spec_add(out, c, trl::L_en("协议版本号 [6b]"), QString::number(ver), 0, 1);
    if (ver != static_cast<int>(GW_2026_AppProtocolVersion::Current)) app_spec_err(out, iv, app_spec_req(QStringLiteral("1")));
    const int ih = app_spec_add(out, c, trl::L_en("报文头长度 [6b]"), QString::number(hlen), 0, 2);
    if (!in) {
        app_spec_err(out, ih, app_spec_req(txt));
        app_spec_tail(out, c, app_spec_unparsed(), 1);
        return 0;
    }
    return 1;
}
/// 上/下行无法确定:「传输方向」节点标红 + 自 off 起「未解析数据」
static bool app_spec_dir_bad(QVector<MsduFieldNode>& out, AppSpecCtx& c, const QString& value,
                             const QString& why, int off) {
    const int i = app_spec_add(out, c, trl::L_en("传输方向"), value, -1, 0);
    app_spec_err(out, i, why);
    app_spec_tail(out, c, app_spec_unparsed(), off);
    return true;
}
static QString app_spec_no_dir() { return trl::L("无法判定上下行(源/目的 TEI 均非 CCO)"); }

// ================= 转发数据:DL/T 645 / DL/T 698.45 帧校验 =================
// 识别/校验与字段树在公共模块 common/meter_frame.h + common/meter_frame_tree.h(GW_2022 / GW_2026 共用,
// Lua 侧 wireshark_support_plugins/hplc_meter_frame.lua);本文件只负责「规约类型」取值 → 期望规约的映射,
// 以及把本解析器的节点助手适配给公共模板。规则见 meter_frame.h(用户 2026-12-11 裁定)。
//   · 规约类型为透明传输/保留:自动识别(645/698 → DLMS HDLC → DLMS wrapper → Modbus),识别不出只显示 hex、不标红;
//   · 并发抄表(§5.2.1.2)可连续多帧,逐帧解析为「第N帧」。
struct Gw2026MeterFrameOps {
    static int add(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name, const QString& value,
                   int off, int len, int lim) { return app_spec_add(out, c, name, value, off, len, lim); }
    static int addv(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name, const QString& value,
                    int off, int len, int lim) { return app_spec_addv(out, c, name, value, off, len, lim); }
    static void err(QVector<MsduFieldNode>& out, int idx, const QString& why) { app_spec_err(out, idx, why); }
    static int tail(QVector<MsduFieldNode>& out, const AppSpecCtx& c, const QString& name, int off, int lim) {
        return app_spec_tail(out, c, name, off, lim);
    }
    static QString hex(const AppSpecCtx& c, int off, int len) { return app_spec_hex(c, off, len); }
    static QString rhex(const AppSpecCtx& c, int off, int len) { return app_spec_rhex(c, off, len); }
    static QString hexnum(quint64 v, int digits) { return app_spec_hexnum(v, digits); }
    static QString req(const QString& v) { return app_spec_req(v); }
    static QString unparsed() { return app_spec_unparsed(); }
    static QString extra_name() { return app_spec_extra_name(); }
};
/// 转发数据 [off, end) 按规约类型 proto 校验,字段挂到 kids;out[ip] 为规约类型节点(不符时标红)
static void app_fwd_decode(QVector<MsduFieldNode>& kids, QVector<MsduFieldNode>& out, int ip,
                           const AppSpecCtx& c, int proto, int off, int end) {
    const meter_frame::MeterFrameKind want = (proto == static_cast<int>(GW_2026_AppMeterProtocol::Dlt698_45)) ? meter_frame::MeterFrameKind::Dlt698
        : (proto == static_cast<int>(GW_2026_AppMeterProtocol::Dlt645_2007)) ? meter_frame::MeterFrameKind::Dlt645 : meter_frame::MeterFrameKind::None;
    // 透明传输/保留(及 0x0041 报文内容,proto = -1):want = None ⇒ 自动识别(用户 2026-12-13 20:02 裁定),
    // 识别出挂「识别为 X」+ 完整字段;识别不出不加节点、不标红(只保留原 hex)
    // 645 控制码功能码名称:规约类型 2 = DL/T 645—2007;其余(透明/保留/自动识别)版本未知 = 0
    meter_frame::tree_decode<Gw2026MeterFrameOps>(kids, out, ip, c, want, off, end, proto == static_cast<int>(GW_2026_AppMeterProtocol::Dlt645_2007) ? 2007 : 0);
}
/// 长度字段声明的数据体:il = 长度字段节点,ip = 规约类型节点(-1 = 无规约类型,只出 hex)。
/// 声明 > 实际 ⇒ 按实际剩余 hex、长度字段标红;声明 < 实际 ⇒ 按声明解析 + 「多余字节」、长度字段标红。
static void app_spec_body(QVector<MsduFieldNode>& out, AppSpecCtx& c, int il, int ip, int proto,
                          const QString& name, int off, int declared) {
    const int avail = qMax(0, c.n - off);
    if (declared != avail)
        app_spec_err(out, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(declared).arg(avail));
    if (declared > avail) { app_spec_tail(out, c, name, off); return; }
    if (declared > 0) {
        const int id = app_spec_addv(out, c, name, app_spec_hex(c, off, declared), off, declared);
        if (ip >= 0) {
            QVector<MsduFieldNode> kids;
            app_fwd_decode(kids, out, ip, c, proto, off, off + declared);
            out[id].children = kids;
        }
    }
    if (declared < avail) app_spec_tail(out, c, app_spec_extra_name(), off + declared);
}
/// 数据项个数声明的数据体(每项 item 字节或总字节 need):不符时个数字段 ic 标红。返回 true = 可逐项解析
static bool app_spec_count(QVector<MsduFieldNode>& out, AppSpecCtx& c, int ic, int cnt, int off, int need,
                           const QString& name) {
    const int avail = qMax(0, c.n - off);
    if (need != avail)
        app_spec_err(out, ic, trl::L("数量 %1 需 %2 字节，实际剩余 %3 字节").arg(cnt).arg(need).arg(avail));
    if (need > avail) { app_spec_tail(out, c, name, off); return false; }
    return true;
}

// ---- 0x0001/0x0002/0x0003 抄表(HDC2.0-4.3 表3 下行 / 表4 上行;报文头长度均应为 8)----
// 方向:0x0001/0x0002 由选项字方向位(byte7 bit0)给出;0x0003 并发抄表的选项字无方向位
// (下行=报文间间隔,上行=报文应答状态),按 MSDU 原始源/目的 TEI 判定,无法判定 ⇒ 方向标红 + byte1 起未解析。
static bool app_spec_meter_read(QVector<MsduFieldNode>& out, AppSpecCtx& c, quint16 bid, int tei_dir) {
    const bool concurrent = (bid == static_cast<int>(GW_2026_AppBid::TERMINAL_CONCURRENT_METER_READING));
    const int h = app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int dir = concurrent ? tei_dir : (int)c.bits(7, 0, 1);
    if (dir < 0) return app_spec_dir_bad(out, c, QString(), app_spec_no_dir(), 1);
    const int dlen = (int)c.bits(2, 4, 12);
    const int proto = (int)c.bits(2, 0, 4);
    if (dir == static_cast<int>(GW_2026_AppDirection::Downlink)) {
        // 表3 byte1 bit4-7:未应答重试标志/否认重试标志/最大重试次数,仅并发抄表有效,其他抄表方式应置 0
        const int a = app_spec_add(out, c, trl::L_en("未应答重试标志 [1b]"),
                     app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("不重试")}, {1, trl::L("重试")}}), 1, 1);
        const int d = app_spec_add(out, c, trl::L_en("否认重试标志 [1b]"),
                     app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("不重试")}, {1, trl::L("重试")}}), 1, 1);
        const int m = app_spec_add(out, c, trl::L_en("最大重试次数 [2b]"), QString::number(c.bits(1, 6, 2)), 1, 1);
        if (!concurrent) {
            if (c.bits(1, 4, 1)) app_spec_err(out, a, app_spec_req(QStringLiteral("0")));
            if (c.bits(1, 5, 1)) app_spec_err(out, d, app_spec_req(QStringLiteral("0")));
            if (c.bits(1, 6, 2)) app_spec_err(out, m, app_spec_req(QStringLiteral("0")));
        }
    } else {
        // 表4 byte1 bit4-7 应答状态:取值应为 0
        const int i = app_spec_add(out, c, trl::L_en("应答状态 [4b]"), QString::number(c.bits(1, 4, 4)), 1, 1);
        if (c.bits(1, 4, 4) != 0) app_spec_err(out, i, app_spec_req(QStringLiteral("0")));
    }
    const int ip = app_spec_add(out, c, trl::L_en("转发数据的规约类型 [4b]"), app_spec_proto(proto), 2, 1);
    const int il = app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(4, 0, 16)), 4, 2);
    if (dir == static_cast<int>(GW_2026_AppDirection::Downlink)) {
        app_spec_add(out, c, trl::L_en("设备超时时间"),
                     QString::number(c.u8(6)) + trl::L(" (STA 单位 100ms，采集器单位 200ms)"), 6, 1);
        if (concurrent) {
            app_spec_add(out, c, trl::L_en("报文间间隔 [10ms]"), QString::number(c.u8(7)), 7, 1);
        } else {
            app_spec_add(out, c, trl::L_en("方向位 [1b]"), app_spec_enum(0, {{0, trl::L("下行")}}), 7, 1);
            app_spec_rsv(out, c, 7, 1, 7);
        }
    } else if (concurrent) {
        app_spec_add(out, c, trl::L_en("报文应答状态 [16b]"), app_spec_hexnum(c.bits(6, 0, 16), 4), 6, 2);
    } else {
        app_spec_rsv(out, c, 6, 0, 8);
        app_spec_add(out, c, trl::L_en("方向位 [1b]"), app_spec_enum(1, {{1, trl::L("上行")}}), 7, 1);
        app_spec_rsv(out, c, 7, 1, 7);
    }
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 8); return true; }
    app_spec_body(out, c, il, ip, proto, trl::L_en("转发数据"), 8, dlen);
    return true;
}

// ---- 0x0004 校时(HDC2.0-4.3 表9,仅下行):报文头 4B(表未写数值,按布局 byte0-3)----
static bool app_spec_time_sync(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 4);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(2, 4, 12);
    app_spec_rsv(out, c, 1, 4, 4);
    app_spec_rsv(out, c, 2, 0, 4);
    const int il = app_spec_add(out, c, trl::L_en("数据长度 [12b]"), QString::number(dlen), 2, 2);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 4); return true; }
    app_spec_body(out, c, il, -1, 0, trl::L_en("数据(DATA)"), 4, dlen);
    return true;
}

// ---- 0x0006 通信测试(HDC2.0-4.3 表15,仅下行):报文头 4B ----
static bool app_spec_comm_test(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 4);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(2, 4, 12);
    const int proto = (int)c.bits(2, 0, 4);
    app_spec_rsv(out, c, 1, 4, 4);
    const int ip = app_spec_add(out, c, trl::L_en("转发数据的规约类型 [4b]"), app_spec_proto(proto), 2, 1);
    const int il = app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 4); return true; }
    app_spec_body(out, c, il, ip, proto, trl::L_en("转发数据"), 4, dlen);
    return true;
}

// ---- 0x0008 事件上报(HDC2.0-4.3 表10-14;上下行同格式,报文头 12B,数据自 byte12)----
static bool app_spec_event(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int dir = (int)c.bits(1, 4, 1);
    const int func = (int)c.bits(1, 6, 6);
    const int dlen = (int)c.bits(2, 4, 12);
    app_spec_add(out, c, trl::L_en("方向位 [1b]"),
                 app_spec_enum(dir, {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    app_spec_add(out, c, trl::L_en("启动位 [1b]"),
                 app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("来自从动站")}, {1, trl::L("来自启动站")}}), 1, 1);
    const int ifn = app_spec_add(out, c, trl::L_en("功能码 [6b]"), dir == static_cast<int>(GW_2026_AppDirection::Downlink)
        ? app_spec_enum(func, {{1, trl::L("CCO 应答确认给 STA")}, {2, trl::L("CCO 下发允许事件主动上报给 STA")},
                               {3, trl::L("CCO 下发禁止事件主动上报给 STA")}, {4, trl::L("CCO 应答事件缓存区满给 STA")}})
        : app_spec_enum(func, {{1, trl::L("STA 主动上报事件给 CCO(电表触发)")},
                               {2, trl::L("STA 主动上报事件给 CCO(模块触发)")},
                               {3, trl::L("STA 主动上报事件给 CCO(采集器触发)")}}), 1, 2);
    // 表11:下行功能码 1-4,上行 1-3;不符 ⇒ 标红,数据域结构未定义按 hex
    const bool func_ok = func >= static_cast<int>(GW_2026_EventFuncDownlink::AckConfirm) && func <= (dir == static_cast<int>(GW_2026_AppDirection::Uplink) ? static_cast<int>(GW_2026_EventFuncUplink::CollectorTriggered) : static_cast<int>(GW_2026_EventFuncDownlink::CacheFullAck));
    if (!func_ok) app_spec_err(out, ifn, app_spec_req(dir ? QStringLiteral("1-3") : QStringLiteral("1-4")));
    const int il = app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 2, 2);
    app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(4, 0, 16)), 4, 2);
    app_spec_add(out, c, trl::L_en("电能表地址"), meter_addr_str(c.bits(6, 0, 48)), 6, 6);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 12); return true; }
    const int avail = c.n - 12;
    if (dlen != avail)
        app_spec_err(out, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(dlen).arg(avail));
    if (dlen > avail) { app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12); return true; }
    const int lim = 12 + dlen;
    const int type = dlen >= 1 ? c.u8(12) : 0;
    if (dlen == 0) {
        // 无数据域
    } else if (!func_ok) {
        app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12, lim);
    } else if (dir == static_cast<int>(GW_2026_AppDirection::Uplink) && func == static_cast<int>(GW_2026_EventFuncUplink::MeterTriggered)) {
        // §5.5.1.2:电表触发的事件数据 = 电能表应答的主动上报事件状态字报文(无规约类型字段,透传 hex)
        app_spec_tail(out, c, trl::L_en("电能表事件数据"), 12, lim);
    } else if (dir == static_cast<int>(GW_2026_AppDirection::Downlink) || type < static_cast<int>(GW_2026_StaEventType::PowerOffBitmap) || type > static_cast<int>(GW_2026_StaEventType::TempOverLimit)) {
        // 下行数据域与其他事件类型在 HDC2.0-4.3 中未定义:原文 hex
        app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12, lim);
    } else {
        QVector<MsduFieldNode> g;
        const int it = app_spec_add(g, c, trl::L_en("STA上报事件类型"),
                     app_spec_enum(type, {{1, trl::L("停电事件(位图)")}, {2, trl::L("上电事件(位图)")},
                                          {3, trl::L("停电事件(地址)")}, {4, trl::L("上电事件(地址)")},
                                          {5, trl::L("温度越限事件")}}), 12, 1, lim);
        if (type <= static_cast<int>(GW_2026_StaEventType::PowerOnBitmap)) {
            // 表12:起始 TEI(13-14) + 节点位图(15 起,第 1 个 bit 代表起始 TEI);仅列 bit=1
            if (dlen < 3) {
                app_spec_err(g, it, trl::L("事件数据长度 %1 字节，不足 HDC2.0-4.3 表12 固定部分 3 字节").arg(dlen));
                app_spec_tail(g, c, app_spec_unparsed(), 13, lim);
            } else {
                const int start = (int)c.bits(13, 0, 16);
                app_spec_add(g, c, trl::L_en("发生事件站点起始TEI"), QString::number(start), 13, 2, lim);
                if (dlen > 3) {
                    const int ib = app_spec_addv(g, c, trl::L_en("发生事件的节点位图"),
                                                app_spec_hex(c, 15, dlen - 3), 15, dlen - 3, lim);
                    QVector<MsduFieldNode> bm;
                    for (int i = 0; i < (dlen - 3) * 8; ++i) {
                        if (!c.bits(15 + i / 8, i % 8, 1)) continue;
                        app_spec_add(bm, c, QStringLiteral("TEI %1 [1b]").arg(start + i),
                                     trl::L("在位图(第%1字节)").arg(i / 8), 15 + i / 8, 1, lim);
                    }
                    g[ib].children = bm;
                }
            }
        } else if (type <= static_cast<int>(GW_2026_StaEventType::PowerOnAddress)) {
            if (dlen < 3) {
                app_spec_err(g, it, trl::L("事件数据长度 %1 字节，不足 HDC2.0-4.3 表13 固定部分 3 字节").arg(dlen));
                app_spec_tail(g, c, app_spec_unparsed(), 13, lim);
            } else {
                const int cnt = (int)c.bits(13, 0, 16);
                const int ic = app_spec_add(g, c, trl::L_en("发生事件的电表个数"), QString::number(cnt), 13, 2, lim);
                if (dlen != 3 + 7 * cnt) {
                    // 表13 个数与长度不符:无法确定逐表边界 ⇒ 个数标红,自 byte15 起未解析
                    app_spec_err(g, ic, trl::L("电表个数 %1 与数据长度 %2 不符(HDC2.0-4.3 表13 应为 3+7×个数)").arg(cnt).arg(dlen));
                    app_spec_tail(g, c, app_spec_unparsed(), 15, lim);
                } else {
                    for (int i = 0; i < cnt; ++i) {
                        const int off = 15 + 7 * i;
                        const int m = app_spec_grp(g, trl::L_en("电表[%1]").arg(i + 1) + QStringLiteral(" [7B]"));
                        QVector<MsduFieldNode> mk;
                        app_spec_add(mk, c, trl::L_en("电表地址"), meter_addr_str(c.bits(off, 0, 48)), off, 6, lim);
                        app_spec_add(mk, c, trl::L_en("带电状态"),
                                     app_spec_enum(c.u8(off + 6), {{0, trl::L("停电")}, {1, trl::L("未停电")}}), off + 6, 1, lim);
                        g[m].children = mk;
                    }
                }
            }
        } else {
            // 表14:发生事件站点地址 6B + 上报温度 BCD 2B(XXX.X ℃,小端在前)= 9B(含类型)
            if (dlen != 9)
                app_spec_err(g, it, trl::L("温度越限事件数据长度 %1 字节，HDC2.0-4.3 表14 应为 9 字节").arg(dlen));
            if (dlen < 9) {
                app_spec_tail(g, c, app_spec_unparsed(), 13, lim);
            } else {
                app_spec_add(g, c, trl::L_en("发生事件站点地址"), meter_addr_str(c.bits(13, 0, 48)), 13, 6, lim);
                const int t = app_spec_bcd16(c, 19);
                if (t < 0) {
                    const int iT = app_spec_add(g, c, trl::L_en("上报温度"), app_spec_hex(c, 19, 2), 19, 2, lim);
                    app_spec_err(g, iT, trl::L("上报温度 BCD 编码非法"));
                } else {
                    app_spec_add(g, c, trl::L_en("上报温度"), QStringLiteral("%1.%2 ℃").arg(t / 10).arg(t % 10), 19, 2, lim);
                }
                app_spec_tail(g, c, app_spec_extra_name(), 21, lim);
            }
        }
        // 事件数据为纯分组(无字节映射),名后标注数据域实际字节数。
        const int ig = app_spec_grp(out, trl::L_en("事件数据") + QStringLiteral(" [%1B]").arg(dlen));
        out[ig].children = g;
    }
    if (dlen < avail) app_spec_tail(out, c, app_spec_extra_name(), lim);
    return true;
}

// ---- 0x0011 查询从节点注册结果(HDC2.0-4.3 表6 下行,报文头长度应为 20 / HDC2.0-4.3 表7 + 图11 上行,应为 36)----
// 两向无方向位,以报文头长度区分(规约分别写明取值)。
static bool app_spec_reg_query(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    int hlen = 0;
    const int h = app_spec_head_var(out, c, {20, 36}, hlen);
    if (h <= static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch);
    const bool up = (hlen == 36);
    // 表6/表7 byte1 bit5-7 从节点注册参数:取值应为 0
    if (!up) {
        app_spec_add(out, c, trl::L_en("强制应答标志 [1b]"),
                     app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("STA 正在搜表不应答，搜表完成应答")},
                                                          {1, trl::L("强制应答")}}), 1, 1);
    } else {
        app_spec_add(out, c, trl::L_en("状态字段 [1b]"),
                     app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("STA 搜表完成")}, {1, trl::L("STA 正在搜表")}}), 1, 1);
    }
    const int ipar = app_spec_add(out, c, trl::L_en("从节点注册参数 [3b]"), QString::number(c.bits(1, 5, 3)), 1, 1);
    if (c.bits(1, 5, 3) != 0) app_spec_err(out, ipar, app_spec_req(QStringLiteral("0")));
    if (!up) {
        app_spec_rsv(out, c, 2, 0, 16);
        app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(4, 0, 32)), 4, 4);
        app_spec_add(out, c, trl::L_en("源MAC地址"), mac_str(c.bits(8, 0, 48)), 8, 6);
        app_spec_add(out, c, trl::L_en("目的MAC地址"), mac_str(c.bits(14, 0, 48)), 14, 6);
        app_spec_extra(out, c, 20);
        return true;
    }
    const int cnt = c.u8(2);
    const int ic = app_spec_add(out, c, trl::L_en("电能表数量"), QString::number(cnt), 2, 1);
    app_spec_add(out, c, trl::L_en("产品类型"),
                 app_spec_enum(c.u8(3), {{0, trl::L("电能表")}, {1, trl::L("I型采集器")}, {2, trl::L("II型采集器")}}), 3, 1);
    app_spec_add(out, c, trl::L_en("设备地址"), meter_addr_str(c.bits(4, 0, 48)), 4, 6);
    app_spec_add(out, c, trl::L_en("设备ID"), mac_str(c.bits(10, 0, 48)), 10, 6);
    app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(16, 0, 32)), 16, 4);
    app_spec_rsv(out, c, 20, 0, 32);
    app_spec_add(out, c, trl::L_en("源MAC地址"), mac_str(c.bits(24, 0, 48)), 24, 6);
    app_spec_add(out, c, trl::L_en("目的MAC地址"), mac_str(c.bits(30, 0, 48)), 30, 6);
    // 图11:每只电能表 8B = 电能表地址 6B + 规约类型 1B + 模块类型 4bit + 保留 4bit
    if (!app_spec_count(out, c, ic, cnt, 36, 8 * cnt, trl::L_en("电能表列表"))) return true;
    for (int i = 0; i < cnt; ++i) {
        const int off = 36 + 8 * i;
        const int m = app_spec_grp(out, trl::L_en("电能表[%1]").arg(i + 1));
        QVector<MsduFieldNode> mk;
        app_spec_add(mk, c, trl::L_en("电能表地址"), meter_addr_str(c.bits(off, 0, 48)), off, 6);
        // 规约类型按表3 取值名称显示(0 透明传输 1 保留 2 DL/T 645—2007 3 DL/T 698.45);模块类型 HDC2.0 无取值表,保持原值
        app_spec_add(mk, c, trl::L_en("规约类型"), app_spec_proto(c.u8(off + 6)), off + 6, 1);
        app_spec_add(mk, c, trl::L_en("模块类型 [4b]"), QString::number(c.bits(off + 7, 0, 4)), off + 7, 1);
        app_spec_rsv(mk, c, off + 7, 4, 4);
        out[m].children = mk;
    }
    app_spec_tail(out, c, app_spec_extra_name(), 36 + 8 * cnt);
    return true;
}

// ---- 0x0012 启动从节点注册(HDC2.0-4.3 表5,报文头长度应为 8)/ 0x0013 停止从节点注册(HDC2.0-4.3 表8,应为 8);仅下行 ----
static bool app_spec_reg_start_stop(QVector<MsduFieldNode>& out, AppSpecCtx& c, bool start) {
    const int h = app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    if (start) {
        // 表5:强制应答标志取值应为 0,从节点注册参数取值应为 1
        const int f = app_spec_add(out, c, trl::L_en("强制应答标志 [1b]"),
                     app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("非强制应答")}, {1, trl::L("强制应答")}}), 1, 1);
        if (c.bits(1, 4, 1) != 0) app_spec_err(out, f, app_spec_req(QStringLiteral("0")));
        const int p = app_spec_add(out, c, trl::L_en("从节点注册参数 [3b]"), QString::number(c.bits(1, 5, 3)), 1, 1);
        if (c.bits(1, 5, 3) != 1) app_spec_err(out, p, app_spec_req(QStringLiteral("1")));
    } else {
        app_spec_rsv(out, c, 1, 4, 4);
    }
    app_spec_rsv(out, c, 2, 0, 16);
    app_spec_add(out, c, trl::L_en("报文序号 [32b]"), QString::number(c.bits(4, 0, 32)), 4, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) app_spec_tail(out, c, app_spec_unparsed(), 8);
    else app_spec_extra(out, c, 8);
    return true;
}

// ---- 0x0030-0x0036 升级(HDC2.0-4.3 表17-26)----
// 报文头长度表中未写数值,按「报文头(除数据域外)」= 该表固定字段的字节数:
// 表17=20 表18=8 表19=12 表20=12 表21=12 表22=4 表23=8 表24=12 表25=8。
// 表24 题名原文误作「开始升级上行报文数据字段说明」,按图29 上下文应为「查询站点升级状态上行报文数据字段说明」
// (HDC1.0-4.3 表45 同错,见 docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md)。
static int app_spec_upg_id(QVector<MsduFieldNode>& out, const AppSpecCtx& c, int off) {
    return app_spec_add(out, c, trl::L_en("升级ID"), app_spec_hexnum(c.bits(off, 0, 32), 8), off, 4);
}
static bool app_spec_upg_start(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    int hlen = 0;
    const int h = app_spec_head_var(out, c, {8, 20}, hlen);
    if (h <= static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch);
    if (hlen == 8) {   // 表23 上行
        app_spec_rsv(out, c, 1, 4, 4);
        app_spec_rsv(out, c, 2, 0, 8);
        const int rc = c.u8(3);
        app_spec_add(out, c, trl::L_en("开始升级结果码"),
                     QStringLiteral("%1 - %2").arg(rc).arg(rc == static_cast<int>(GW_2026_UpgradeStartResult::Success) ? trl::L("处理成功") : trl::L("处理失败")), 3, 1);
        app_spec_upg_id(out, c, 4);
        app_spec_extra(out, c, 8);
        return true;
    }
    // 表17 下行:升级ID 不应为 0;升级块大小允许取值 100/200/300/400
    const int blk = (int)c.bits(10, 0, 16);
    app_spec_rsv(out, c, 1, 4, 4);
    app_spec_rsv(out, c, 2, 0, 16);
    const int iid = app_spec_upg_id(out, c, 4);
    if (c.bits(4, 0, 32) == 0) app_spec_err(out, iid, app_spec_req(trl::L("非 0")));
    app_spec_add(out, c, trl::L_en("升级时间窗"), QStringLiteral("%1 min").arg(c.bits(8, 0, 16)), 8, 2);
    const int ib = app_spec_add(out, c, trl::L_en("升级块大小"), QStringLiteral("%1 B").arg(blk), 10, 2);
    if (blk != 100 && blk != 200 && blk != 300 && blk != 400)
        app_spec_err(out, ib, app_spec_req(QStringLiteral("100/200/300/400")));
    app_spec_add(out, c, trl::L_en("升级文件大小"), QStringLiteral("%1 B").arg(c.bits(12, 0, 32)), 12, 4);
    app_spec_add(out, c, trl::L_en("文件CRC校验"), app_spec_hexnum(c.bits(16, 0, 32), 8), 16, 4);
    app_spec_extra(out, c, 20);
    return true;
}
static bool app_spec_upg_stop(QVector<MsduFieldNode>& out, AppSpecCtx& c) {   // 表18,仅下行
    const int h = app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    app_spec_rsv(out, c, 1, 4, 4);
    app_spec_rsv(out, c, 2, 0, 16);
    app_spec_upg_id(out, c, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) app_spec_tail(out, c, app_spec_unparsed(), 8);
    else app_spec_extra(out, c, 8);
    return true;
}
static bool app_spec_upg_data(QVector<MsduFieldNode>& out, AppSpecCtx& c) {   // 表19(0x0033 同 §5.8.1.6)
    const int h = app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int sz = (int)c.bits(2, 0, 16);
    app_spec_rsv(out, c, 1, 4, 4);
    const int il = app_spec_add(out, c, trl::L_en("数据块大小"), QStringLiteral("%1 B").arg(sz), 2, 2);
    app_spec_upg_id(out, c, 4);
    app_spec_add(out, c, trl::L_en("数据块编号"), QString::number(c.bits(8, 0, 32)), 8, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 12); return true; }
    app_spec_body(out, c, il, -1, 0, trl::L_en("数据块"), 12, sz);
    return true;
}
static bool app_spec_upg_status(QVector<MsduFieldNode>& out, AppSpecCtx& c, int tei_dir) {
    // 表20 下行 / 表24 上行(查询站点升级状态上行;表24 题名原文误作「开始升级上行…」):两向报文头均为 12B
    // 且无方向位,按 MSDU 原始源/目的 TEI 判定
    const int h = app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    if (tei_dir < 0) return app_spec_dir_bad(out, c, QString(), app_spec_no_dir(), 1);
    const int n = (int)c.bits(2, 0, 16);
    if (tei_dir == static_cast<int>(GW_2026_AppDirection::Downlink)) {
        app_spec_rsv(out, c, 1, 4, 4);
        app_spec_add(out, c, trl::L_en("连续查询的块数"), n == static_cast<int>(GW_2026_QueryBlockCount::AllBlocks)
                     ? QStringLiteral("%1 - %2").arg(n).arg(trl::L("查询所有的块状态")) : QString::number(n), 2, 2);
        app_spec_add(out, c, trl::L_en("起始块号"), QString::number(c.bits(4, 0, 32)), 4, 4);
        app_spec_upg_id(out, c, 8);
        if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) app_spec_tail(out, c, app_spec_unparsed(), 12);
        else app_spec_extra(out, c, 12);
        return true;
    }
    app_spec_add(out, c, trl::L_en("升级状态 [4b]"),
                 app_spec_enum((int)c.bits(1, 4, 4), {{0, trl::L("空闲态")}, {1, trl::L("接收进行态")},
                                                      {2, trl::L("接收完成态")}, {3, trl::L("升级进行态")},
                                                      {4, trl::L("试运行态")}}), 1, 1);
    const int ic = app_spec_add(out, c, trl::L_en("有效块数"), QString::number(n), 2, 2);
    app_spec_add(out, c, trl::L_en("起始块号"), QString::number(c.bits(4, 0, 32)), 4, 4);
    app_spec_upg_id(out, c, 8);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 12); return true; }
    // 表24:位图从第 0 比特起按有效块数计,字节数 = ⌈有效块数/8⌉
    const int bm = (n + 7) / 8;
    if (!app_spec_count(out, c, ic, n, 12, bm, trl::L_en("位图"))) return true;
    if (bm > 0) app_spec_addv(out, c, trl::L_en("位图"), app_spec_hex(c, 12, bm), 12, bm);
    app_spec_tail(out, c, app_spec_extra_name(), 12 + bm);
    return true;
}
static bool app_spec_upg_exec(QVector<MsduFieldNode>& out, AppSpecCtx& c) {   // 表21,仅下行
    const int h = app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    app_spec_rsv(out, c, 1, 4, 4);
    app_spec_add(out, c, trl::L_en("等待复位时间"), QStringLiteral("%1 s").arg(c.bits(2, 0, 16)), 2, 2);
    app_spec_upg_id(out, c, 4);
    const quint64 trial = c.bits(8, 0, 32);
    app_spec_add(out, c, trl::L_en("试运行时间"), trial == 0
                 ? QStringLiteral("0 s - %1").arg(trl::L("不需要试运行")) : QStringLiteral("%1 s").arg(trial), 8, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) app_spec_tail(out, c, app_spec_unparsed(), 12);
    else app_spec_extra(out, c, 12);
    return true;
}
// 表22 信息列表元素 ID 含义
static QString app_spec_info_id(int id) {
    return QStringLiteral("0x%1 - %2").arg(id, 2, 16, QChar('0')).arg(
        id == static_cast<int>(GW_2026_NodeInfoElementId::VendorId) ? trl::L("厂商编号") : id == static_cast<int>(GW_2026_NodeInfoElementId::VersionInfo) ? trl::L("版本信息") :
        id == static_cast<int>(GW_2026_NodeInfoElementId::Bootloader) ? QStringLiteral("Bootloader") : id == static_cast<int>(GW_2026_NodeInfoElementId::Crc32) ? QStringLiteral("CRC-32") :
        id == static_cast<int>(GW_2026_NodeInfoElementId::FileLength) ? trl::L("文件长度") : id == static_cast<int>(GW_2026_NodeInfoElementId::ProductType) ? trl::L("产品类型") : trl::L("保留"));
}
static bool app_spec_upg_info(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    int hlen = 0;
    const int h = app_spec_head_var(out, c, {4, 8}, hlen);
    if (h <= static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch);
    const int n = c.u8(3);
    if (hlen == 4) {   // 表22 下行:信息列表 n 个 1B 元素 ID
        app_spec_rsv(out, c, 1, 4, 12);
        const int ic = app_spec_add(out, c, trl::L_en("信息列表元素个数"), QString::number(n), 3, 1);
        if (!app_spec_count(out, c, ic, n, 4, n, trl::L_en("信息列表"))) return true;
        if (n > 0) {
            const int g = app_spec_grp(out, trl::L_en("信息列表"));
            QVector<MsduFieldNode> k;
            for (int i = 0; i < n; ++i)
                app_spec_add(k, c, trl::L_en("元素ID[%1]").arg(i + 1), app_spec_info_id(c.u8(4 + i)), 4 + i, 1);
            out[g].children = k;
        }
        app_spec_tail(out, c, app_spec_extra_name(), 4 + n);
        return true;
    }
    // 表25/26 上行:n 个(元素ID 1B + 元素数据长度 1B + 元素数据),须恰好铺满;
    // 表22 已定义长度的元素(0x00/0x01 2B、0x02 1B、0x03/0x04 4B、0x05 1B)长度不符 ⇒ 长度标红,数据按 hex
    app_spec_rsv(out, c, 1, 4, 4);
    app_spec_rsv(out, c, 2, 0, 8);
    const int ic = app_spec_add(out, c, trl::L_en("信息数据列表元素个数"), QString::number(n), 3, 1);
    app_spec_upg_id(out, c, 4);
    int off = 8;
    for (int i = 0; i < n; ++i) {
        if (off + 2 > c.n) {
            app_spec_err(out, ic, trl::L("信息元素[%1]越界：需要 %2 字节，实际 %3 字节").arg(i + 1).arg(off + 2).arg(c.n));
            app_spec_tail(out, c, app_spec_unparsed(), off);
            return true;
        }
        const int id = c.u8(off), len = c.u8(off + 1);
        const int g = app_spec_grp(out, trl::L_en("信息元素[%1]").arg(i + 1));
        QVector<MsduFieldNode> k;
        app_spec_add(k, c, trl::L_en("元素ID"), app_spec_info_id(id), off, 1);
        const int il = app_spec_add(k, c, trl::L_en("元素数据长度"), QString::number(len), off + 1, 1);
        const int d = off + 2;
        if (d + len > c.n) {
            app_spec_err(k, il, trl::L("信息元素[%1]越界：需要 %2 字节，实际 %3 字节").arg(i + 1).arg(d + len).arg(c.n));
            app_spec_tail(k, c, app_spec_unparsed(), d);
            out[g].children = k;
            return true;
        }
        const int want = (id == static_cast<int>(GW_2026_NodeInfoElementId::VendorId) || id == static_cast<int>(GW_2026_NodeInfoElementId::VersionInfo)) ? 2 : (id == static_cast<int>(GW_2026_NodeInfoElementId::Bootloader) || id == static_cast<int>(GW_2026_NodeInfoElementId::ProductType)) ? 1
                       : (id == static_cast<int>(GW_2026_NodeInfoElementId::Crc32) || id == static_cast<int>(GW_2026_NodeInfoElementId::FileLength)) ? 4 : -1;
        QString v;
        bool bad_ver = false;
        if (want >= 0 && len != want) {
            app_spec_err(k, il, trl::L("信息元素 0x%1 数据长度 %2 与 HDC2.0-4.3 表22 规定 %3 字节不符")
                                    .arg(id, 2, 16, QChar('0')).arg(len).arg(want));
            v = app_spec_hex(c, d, len);
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::VendorId)) {
            // 厂商编号 2 字节 ASCII(按传输顺序);含不可打印字节(畸形帧 NUL/控制字符/高位)时改出 hex,不把原始字节放进节点值
            const auto pr = [&](int o) { return c.u8(o) >= 0x20 && c.u8(o) <= 0x7E; };
            v = (pr(d) && pr(d + 1)) ? QString::fromLatin1(c.b.mid(d, 2)) : app_spec_hex(c, d, 2);
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::Bootloader)) {
            v = QString::number(c.u8(d));               // Bootloader 1 字节 BIN
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::Crc32)) {
            v = app_spec_hexnum(c.bits(d, 0, 32), 8);   // CRC-32
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::FileLength)) {
            v = QString::number(c.bits(d, 0, 32));      // 文件长度
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::ProductType)) {
            v = app_spec_enum(c.u8(d), {{0, trl::L("电能表")}, {1, trl::L("I型采集器")}, {2, trl::L("II型采集器")}});
        } else if (id == static_cast<int>(GW_2026_NodeInfoElementId::VersionInfo)) {
            // 版本信息 2 字节 BCD:HDC2.0-4.3 表22「硬件版本号和软件版本号各占一个字节」;
            // Ron 2026-12-15 裁定:不拆硬件/软件字节,两字节按传输顺序合成一个 hex 显示,如 01 02 ⇒「0x0102 - 硬件 & 软件版本号」;
            // 长度须为 2(上方已校验);任一字节非 BCD ⇒ 原文 hex 并标红
            const int hw = c.u8(d), sw = c.u8(d + 1);
            if (bcd2dec((quint8)hw) < 0 || bcd2dec((quint8)sw) < 0) { v = app_spec_hex(c, d, len); bad_ver = true; }
            else v = QStringLiteral("0x%1%2 - %3").arg(hw, 2, 16, QChar('0')).arg(sw, 2, 16, QChar('0')).arg(trl::L("硬件 & 软件版本号"));
        } else {
            v = app_spec_hex(c, d, len);                // 保留元素:原文
        }
        if (len > 0) {
            const int iv = app_spec_addv(k, c, trl::L_en("元素数据"), v, d, len);
            if (bad_ver) app_spec_err(k, iv, trl::L("版本信息 BCD 编码非法"));
        }
        out[g].children = k;
        off = d + len;
    }
    // 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if (off < c.n)
        app_spec_err(out, ic, trl::L("数量 %1 需 %2 字节，实际剩余 %3 字节").arg(n).arg(off - 8).arg(c.n - 8));
    app_spec_tail(out, c, app_spec_extra_name(), off);
    return true;
}

// ---- 0x0040 抄控器-CCO(HDC2.0-4.3 表39;上下行同格式,无版本号/报文头长度;报文头 3B)----
// 协议类型取值空间与表3 不同(0 = Q/GDW 10376.2),非 645/698,报文内容只出 hex。
static bool app_spec_ctrl_cco(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    if (c.n < 3) return app_spec_short(c, 3);
    const int len = (int)c.bits(1, 0, 16);
    app_spec_add(out, c, trl::L_en("协议类型"), app_spec_enum(c.u8(0), {{0, trl::L("Q/GDW 10376.2—2019 协议")}}), 0, 1);
    const int il = app_spec_add(out, c, trl::L_en("报文长度"), QString::number(len), 1, 2);
    app_spec_body(out, c, il, -1, 0, trl::L_en("报文内容"), 3, len);
    return true;
}
// ---- 0x0041 抄控器数据透传串口转发(HDC2.0-4.3 表40;上下行同格式;报文头 12B)----
// 协议类型仅定义 0 = 透明传输;报文内容按公共模块自动识别 645/698/DLMS/Modbus(用户 2026-12-13 20:02 裁定),
// 识别不出只出 hex、不标红。
static bool app_spec_ctrl_serial(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    if (c.n < 12) return app_spec_short(c, 12);
    const int len = (int)c.bits(10, 0, 16);
    const int ip = app_spec_add(out, c, trl::L_en("协议类型"), app_spec_enum(c.u8(0), {{0, trl::L("透明传输")}}), 0, 1);
    app_spec_add(out, c, trl::L_en("启动标志 [1b]"),
                 app_spec_enum((int)c.bits(1, 0, 1), {{0, trl::L("无需转发到串口")}, {1, trl::L("需要转发到串口")}}), 1, 1);
    app_spec_rsv(out, c, 1, 1, 7);
    const quint64 baud = c.bits(2, 0, 32);
    app_spec_add(out, c, trl::L_en("串口波特率"), baud == 0
                 ? QStringLiteral("0 - %1").arg(trl::L("默认波特率")) : QString::number(baud), 2, 4);
    app_spec_rsv(out, c, 6, 0, 32);
    const int il = app_spec_add(out, c, trl::L_en("报文长度"), QString::number(len), 10, 2);
    app_spec_body(out, c, il, ip, -1, trl::L_en("报文内容"), 12, len);   // 报文内容自动识别(proto = -1)
    return true;
}

// ---- 0x00A1 台区户变关系识别(HDC2.0-4.3 表28-35;报文头 12B,数据长度 = 载荷剩余)----
// 台区特征信息序列(表32-34):保留 1B + 第一/二/三出线报告数量各 1B + 2B×(数量之和)。
// 返回序列末(不含);序列不完整 ⇒ 已标红并输出未解析数据,返回 -1
// phase = 报文头采集相位(byte1 bit6-7):1/2/3 ⇒ 仅该出线有效,其余出线固定仍发但为脏数据,
// 其出线组标「非有效相线」,特征值 BCD 非法不标红(Ron 2026-12-14 裁定);0 ⇒ 三条出线都有效
static int app_spec_seq(QVector<MsduFieldNode>& out, AppSpecCtx& c, int off, int feature, int si,
                        int dlen, int need_before, int phase) {
    if (off + 4 > c.n) {
        const int i = app_spec_addv(out, c, trl::L_en("台区特征信息序列%1").arg(si), app_spec_hex(c, off, c.n - off),
                                   off, c.n - off);
        app_spec_err(out, i, trl::L("台区特征信息序列%1不足 4 字节").arg(si));
        return -1;
    }
    const int cnt = c.u8(off + 1) + c.u8(off + 2) + c.u8(off + 3);
    const int g = app_spec_grp(out, trl::L_en("台区特征信息序列%1").arg(si));
    QVector<MsduFieldNode> k;
    app_spec_rsv(k, c, off, 0, 8);
    app_spec_add(k, c, trl::L_en("第一出线报告数量"), QString::number(c.u8(off + 1)), off + 1, 1);
    app_spec_add(k, c, trl::L_en("第二出线报告数量"), QString::number(c.u8(off + 2)), off + 2, 1);
    app_spec_add(k, c, trl::L_en("第三出线报告数量"), QString::number(c.u8(off + 3)), off + 3, 1);
    if (off + 4 + 2 * cnt > c.n) {
        // 报告数量之和超出剩余:序列标红,数值部分未解析
        app_spec_err(out, g, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节")
                                 .arg(dlen).arg(need_before + 4 + 2 * cnt));
        app_spec_tail(k, c, app_spec_unparsed(), off + 4);
        out[g].children = k;
        return -1;
    }
    int p = off + 4;
    for (int line = 0; line < 3; ++line) {
        const int lc = c.u8(off + 1 + line);
        if (lc == 0) continue;
        const bool dirty = phase != static_cast<int>(GW_2026_AreaCollectPhase::Default) && phase != line + 1;
        const QString ln = trl::L_en("第%1出线").arg(line + 1);
        const int lg = app_spec_grp(k, dirty ? QStringLiteral("%1 (%2)").arg(ln, trl::L_en("非有效相线")) : ln);
        QVector<MsduFieldNode> lk;
        for (int i = 0; i < lc; ++i, p += 2) {
            QString v;
            bool bad = false;
            if (feature == static_cast<int>(GW_2026_AreaFeatureType::Voltage)) {         // 表32:BCD XXX.X(V)
                const int x = app_spec_bcd16(c, p);
                bad = x < 0;
                v = bad ? app_spec_hex(c, p, 2) : QStringLiteral("%1.%2 V").arg(x / 10).arg(x % 10);
            } else if (feature == static_cast<int>(GW_2026_AreaFeatureType::Frequency)) {  // 表33:BCD XX.XX(Hz)
                const int x = app_spec_bcd16(c, p);
                bad = x < 0;
                v = bad ? app_spec_hex(c, p, 2)
                        : QStringLiteral("%1.%2 Hz").arg(x / 100).arg(x % 100, 2, 10, QChar('0'));
            } else {                    // 表34:有符号 16bit,与 20ms 的偏差,单位 1/3125000 s
                v = QString::number((qint16)c.bits(p, 0, 16)) + trl::L(" (单位 1/3125000 s)");
            }
            const char* pre = feature == static_cast<int>(GW_2026_AreaFeatureType::Voltage) ? "V" : feature == static_cast<int>(GW_2026_AreaFeatureType::Frequency) ? "F" : "T";
            const int iv = app_spec_add(lk, c, QStringLiteral("%1%2").arg(QLatin1String(pre)).arg(i + 1), v, p, 2);
            if (bad && !dirty) app_spec_err(lk, iv, trl::L("台区特征值 BCD 编码非法"));
        }
        k[lg].children = lk;
    }
    out[g].children = k;
    return p;
}
static bool app_spec_area(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 12);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int feature = c.u8(10);
    const int ctype = c.u8(11);
    const int dlen = c.n - 12;
    app_spec_add(out, c, trl::L_en("方向位 [1b]"),
                 app_spec_enum((int)c.bits(1, 4, 1), {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    app_spec_add(out, c, trl::L_en("启动位 [1b]"),
                 app_spec_enum((int)c.bits(1, 5, 1), {{0, trl::L("来自从动站")}, {1, trl::L("来自启动站")}}), 1, 1);
    const int phase = (int)c.bits(1, 6, 2);
    app_spec_add(out, c, trl::L_en("采集相位 [2b]"),
                 app_spec_enum(phase, {{0, trl::L("默认相位")}, {1, trl::L("CCO 第一出线相位")},
                                                      {2, trl::L("CCO 第二出线相位")}, {3, trl::L("CCO 第三出线相位")}}), 1, 1);
    app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(2, 0, 16)), 2, 2);
    app_spec_add(out, c, trl::L_en("MAC地址"), mac_str(c.bits(4, 0, 48)), 4, 6);   // 表28:按传输顺序(大端)显示
    app_spec_add(out, c, trl::L_en("特征类型"),
                 app_spec_enum(feature, {{1, trl::L("工频电压特征")}, {2, trl::L("工频频率特征")},
                                         {3, trl::L("工频周期特征")}}), 10, 1);
    const int ict = app_spec_add(out, c, trl::L_en("采集类型"),
                 app_spec_enum(ctype, {{1, trl::L("台区特征采集启动")}, {2, trl::L("台区特征信息收集")},
                                       {3, trl::L("台区特征信息告知")}, {4, trl::L("台区判别结果查询")},
                                       {5, trl::L("台区判别结果信息")}}), 11, 1);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 12); return true; }
    if (ctype == static_cast<int>(GW_2026_AreaCollectType::Start) || ctype == static_cast<int>(GW_2026_AreaCollectType::ResultInfo)) {
        // 表30 = 8B / 表35 = 10B:长度不符 ⇒ 采集类型标红;不足则数据 hex,多出则按表解析 + 多余字节
        const int need = ctype == static_cast<int>(GW_2026_AreaCollectType::Start) ? 8 : 10;
        if (dlen != need)
            app_spec_err(out, ict, (ctype == static_cast<int>(GW_2026_AreaCollectType::Start)
                ? trl::L("台区特征采集启动数据长度 %1 字节，HDC2.0-4.3 表30 应为 8 字节")
                : trl::L("台区判别结果信息数据长度 %1 字节，HDC2.0-4.3 表35 应为 10 字节")).arg(dlen));
        if (dlen < need) { app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12); return true; }
        const int g = app_spec_grp(out, trl::L_en("数据(DATA)"));
        QVector<MsduFieldNode> k;
        if (ctype == static_cast<int>(GW_2026_AreaCollectType::Start)) {
            app_spec_add(k, c, trl::L_en("起始NTB"), QString::number(c.bits(12, 0, 32)), 12, 4);
            app_spec_add(k, c, trl::L_en("采集周期"), QStringLiteral("%1 s").arg(c.u8(16)), 16, 1);
            app_spec_add(k, c, trl::L_en("采集数量"), QString::number(c.u8(17)), 17, 1);
            app_spec_add(k, c, trl::L_en("采集序列号"), QString::number(c.u8(18)), 18, 1);
            app_spec_rsv(k, c, 19, 0, 8);
        } else {
            app_spec_add(k, c, QStringLiteral("TEI"), QString::number(c.bits(12, 0, 16)), 12, 2);
            app_spec_add(k, c, trl::L_en("台区判别过程结束标志"),
                         app_spec_enum(c.u8(14), {{0, trl::L("识别进行中")}, {1, trl::L("识别过程结束")}}), 14, 1);
            app_spec_add(k, c, trl::L_en("台区识别结果"),
                         app_spec_enum(c.u8(15), {{0, trl::L("识别结果未知")}, {1, trl::L("是本台区")},
                                                  {2, trl::L("不是本台区")}}), 15, 1);
            app_spec_add(k, c, trl::L_en("正确隶属CCO地址"), mac_str(c.bits(16, 0, 48)), 16, 6);
        }
        out[g].children = k;
        app_spec_tail(out, c, app_spec_extra_name(), 12 + need);
        return true;
    }
    if (ctype == static_cast<int>(GW_2026_AreaCollectType::InfoCollect) || ctype == static_cast<int>(GW_2026_AreaCollectType::ResultQuery)) {
        if (dlen != 0) {
            app_spec_err(out, ict, trl::L("采集类型 %1 数据域应为空，实际 %2 字节").arg(ctype).arg(dlen));
            app_spec_tail(out, c, app_spec_extra_name(), 12);
        }
        return true;
    }
    if (ctype == static_cast<int>(GW_2026_AreaCollectType::InfoNotify) && feature >= static_cast<int>(GW_2026_AreaFeatureType::Voltage) && feature <= static_cast<int>(GW_2026_AreaFeatureType::Period)) {   // 表31-34
        if (dlen < 8) {
            app_spec_err(out, ict, trl::L("台区特征信息告知数据长度 %1 字节，不足 HDC2.0-4.3 表31 固定部分 8 字节").arg(dlen));
            app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12);
            return true;
        }
        const int mode = (int)c.bits(12, 12, 2);
        const int g = app_spec_grp(out, trl::L_en("数据(DATA)"));
        QVector<MsduFieldNode> k;
        app_spec_add(k, c, QStringLiteral("TEI [12b]"), QString::number(c.bits(12, 0, 12)), 12, 2);
        // 表31 采集方式:16bit 字的 bit12-13(即 byte13 bit4-5);保留标 13-15 与位宽 2 矛盾,按位宽取 bit14-15
        app_spec_add(k, c, trl::L_en("采集方式 [2b]"),
                     app_spec_enum(mode, {{1, trl::L("下降沿采集")}, {2, trl::L("上升沿采集")},
                                          {3, trl::L("双沿采集")}}), 13, 1);
        app_spec_rsv(k, c, 13, 6, 2);
        app_spec_add(k, c, trl::L_en("采集序列号"), QString::number(c.u8(14)), 14, 1);
        // 表31(HDC1.0-4.3 表57)「告知总数量 = 台区特征信息序列包含的数据个数」,按 Ron 2026-12-14 裁定:
        // 采集相位 0 ⇒ 三条出线都有效,应等于该序列三条出线报告数量之和;1/2/3 ⇒ 仅该出线有效,应等于该出线报告数量。
        // 双沿采集序列1、序列2 各自与告知总数量比对(不相加);不符 ⇒ 告知总数量标红写明采集相位与应有值;
        // 序列头不足 4 字节(报告数量未知)不比对
        const int tot = c.u8(15);
        const int itot = app_spec_add(k, c, trl::L_en("告知总数量"), QString::number(tot), 15, 1);
        const auto check_tot = [&](int so, int si) {
            if (so + 4 > c.n) return;
            const int want = phase == static_cast<int>(GW_2026_AreaCollectPhase::Default) ? c.u8(so + 1) + c.u8(so + 2) + c.u8(so + 3) : c.u8(so + phase);
            if (want == tot) return;
            if (phase == static_cast<int>(GW_2026_AreaCollectPhase::Default))
                app_spec_err(k, itot, trl::L("采集相位 0（三条出线均有效）：告知总数量 %1 应等于台区特征信息序列%2三条出线报告数量之和 %3")
                                     .arg(tot).arg(si).arg(want));
            else
                app_spec_err(k, itot, trl::L("采集相位 %1（仅第%1出线有效）：告知总数量 %2 应等于台区特征信息序列%3第%1出线报告数量 %4")
                                     .arg(phase).arg(tot).arg(si).arg(want));
        };
        check_tot(20, 1);
        app_spec_add(k, c, trl::L_en("起始采集NTB1"), QString::number(c.bits(16, 0, 32)), 16, 4);
        int p = app_spec_seq(k, c, 20, feature, 1, dlen, 8, phase);
        // 表31:仅工频周期双沿采集带 起始采集NTB2 + 序列2
        if (p >= 0 && feature == static_cast<int>(GW_2026_AreaFeatureType::Period) && mode == static_cast<int>(GW_2026_AreaCollectMode::BothEdges)) {
            if (p + 4 > c.n) {
                // 起始采集NTB2 不足 4 字节或完全缺失(序列1 恰好结束于载荷末尾):一律出该节点并标红
                // (缺失时 0 字节、无高亮,同 app_spec_seq 对恰好缺失序列头的口径),序列2 随之缺失
                const int i = app_spec_add(k, c, trl::L_en("起始采集NTB2"), app_spec_hex(c, p, c.n - p), p, c.n - p);
                app_spec_err(k, i, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节")
                                       .arg(dlen).arg(p + 4 - 12));
                p = -1;
            } else {
                app_spec_add(k, c, trl::L_en("起始采集NTB2"), QString::number(c.bits(p, 0, 32)), p, 4);
                check_tot(p + 4, 2);
                p = app_spec_seq(k, c, p + 4, feature, 2, dlen, p + 4 - 12, phase);
            }
        }
        out[g].children = k;
        if (p >= 0 && p < c.n) {
            const int i = app_spec_tail(out, c, app_spec_extra_name(), p);
            app_spec_err(out, i, trl::L("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节").arg(dlen).arg(p - 12));
        }
        return true;
    }
    // 采集类型/特征类型为保留值:数据域结构未定义,原文 hex
    app_spec_tail(out, c, trl::L_en("数据(DATA)"), 12);
    return true;
}

// ---- 0x00A2 查询ID信息(HDC2.0-4.3 表37 下行 / 表38 上行,附录A 芯片ID)----
static bool app_spec_query_id(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    if (c.n < 2) return app_spec_short(c, 4);
    const int dir = (int)c.bits(1, 4, 1);
    const int idt = (int)c.bits(1, 5, 3);
    int hlen = 4;
    if (dir == static_cast<int>(GW_2026_AppDirection::Downlink)) {
        const int h = app_spec_head(out, c, 4);
        if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
        hlen = h;   // 0 = 报文头长度不符
    } else {
        // 表38 报文头(除数据域外)含不含「ID长度N」未写明:接受 4/5;ID长度N 在 byte4,实际须 ≥ 5
        if (c.n < 5) return app_spec_short(c, 5);
        int hl = 0;
        const int h = app_spec_head_var(out, c, {4, 5}, hl);
        if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
        if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) {
            // 报文头长度不在取值表(4/5,按规约取值不放宽)内 ⇒ 规则③:已能确定的字段(方向位/ID类型/报文序号,位置固定与头长无关)
           // 照常输出,其后自 byte4「未解析数据」(head_var 已出的 byte1 起未解析数据撤回)
            if (!out.isEmpty() && app_field_size::strip_size_suffix(out.last().name) == app_spec_unparsed()) out.removeLast();
            hlen = 0;
        }
    }
    app_spec_add(out, c, trl::L_en("方向位 [1b]"), app_spec_enum(dir, {{0, trl::L("下行")}, {1, trl::L("上行")}}), 1, 1);
    app_spec_add(out, c, trl::L_en("ID类型 [3b]"),
                 app_spec_enum(idt, {{0, trl::L("模块ID(同历史扩展协议兼容)")}, {1, trl::L("芯片ID")},
                                     {2, trl::L("模块ID")}}), 1, 1);
    app_spec_add(out, c, trl::L_en("报文序号 [16b]"), QString::number(c.bits(2, 0, 16)), 2, 2);
    if (dir == static_cast<int>(GW_2026_AppDirection::Downlink) || hlen == 0) {
        if (hlen == 0) app_spec_tail(out, c, app_spec_unparsed(), 4);
        else app_spec_extra(out, c, 4);
        return true;
    }
    const int n = c.u8(4);
    const int in = app_spec_add(out, c, trl::L_en("ID长度N"), QString::number(n), 4, 1);
    const int want = idt == static_cast<int>(GW_2026_QueryIdType::ChipId) ? 24 : (idt == static_cast<int>(GW_2026_QueryIdType::ModuleIdCompat) || idt == static_cast<int>(GW_2026_QueryIdType::ModuleId)) ? 11 : -1;   // 表38:芯片ID 24B,模块ID 11B
    if (want >= 0 && n != want) app_spec_err(out, in, app_spec_req(QString::number(want)));
    // ID信息 N 字节 + 设备类型 1B
    const int avail = c.n - 5;
    if (n + 1 > avail) {
        app_spec_err(out, in, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(n).arg(qMax(0, avail - 1)));
        app_spec_tail(out, c, trl::L_en("ID信息"), 5);
        return true;
    }
    if (idt == static_cast<int>(GW_2026_QueryIdType::ChipId) && n == 24) {
        // 附录A 表A.1(资料性):字节号 1 基 → 载荷偏移 5 + (字节号-1)
        const int g = app_spec_addv(out, c, trl::L_en("ID信息"), app_spec_hex(c, 5, n), 5, n);
        QVector<MsduFieldNode> k;
        app_spec_add(k, c, trl::L_en("固定值(字节1-3)"), app_spec_hex(c, 5, 3), 5, 3);
        app_spec_add(k, c, trl::L_en("固定值(字节4-6，中国电力科学研究院)"), app_spec_hex(c, 8, 3), 8, 3);
        app_spec_add(k, c, trl::L_en("设备类型"),
                     app_spec_enum(c.u8(11), {{1, trl::L("窄带载波通信单元")}, {2, trl::L("高速载波通信单元")},
                                              {3, trl::L("双模通信单元")}}), 11, 1);
        app_spec_add(k, c, trl::L_en("厂商代码"), app_spec_hex(c, 12, 2), 12, 2);
        app_spec_add(k, c, trl::L_en("芯片型号"), app_spec_hex(c, 14, 2), 14, 2);
        app_spec_add(k, c, trl::L_en("设备序列号"), app_spec_hex(c, 16, 5), 16, 5);
        app_spec_add(k, c, trl::L_en("校验码"), app_spec_hex(c, 21, 8), 21, 8);
        out[g].children = k;
    } else if (n > 0) {
        app_spec_addv(out, c, trl::L_en("ID信息"), app_spec_hex(c, 5, n), 5, n);
    }
    app_spec_add(out, c, trl::L_en("设备类型"),
                 app_spec_enum(c.u8(5 + n), {{1, trl::L("抄控器")}, {2, trl::L("终端本地通信单元")},
                                             {3, trl::L("单相电表通信单元")}, {4, trl::L("中继器")},
                                             {5, trl::L("II型采集器")}, {6, trl::L("I型采集器单元")},
                                             {7, trl::L("三相电表通信单元")}}), 5 + n, 1);
    // 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if (6 + n < c.n)
        app_spec_err(out, in, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(n).arg(c.n - 6));
    app_spec_tail(out, c, app_spec_extra_name(), 6 + n);
    return true;
}

// ---- 0x00A3 精准校时(HDC2.0-4.3 表36,仅下行;报文头 8B)----
static bool app_spec_precise_time(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 8);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    const int dlen = (int)c.bits(1, 4, 12);
    const int il = app_spec_add(out, c, trl::L_en("转发数据长度 [12b]"), QString::number(dlen), 1, 2);
    app_spec_add(out, c, trl::L_en("报文序号 [8b]"), QString::number(c.u8(3)), 3, 1);
    app_spec_add(out, c, QStringLiteral("NTB"), QString::number(c.bits(4, 0, 32)), 4, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 8); return true; }
    app_spec_body(out, c, il, -1, 0, trl::L_en("数据(DATA)"), 8, dlen);
    return true;
}

/// 本组按规约解析的业务 ID 及其报文端口号(HDC2.0-4.3 表2);不在本组返回 0
static int app_spec_port(quint16 bid) {
    switch (static_cast<GW_2026_AppBid>(bid)) {
        case GW_2026_AppBid::TERMINAL_METER_READING: case GW_2026_AppBid::ROUTER_METER_READING: case GW_2026_AppBid::TERMINAL_CONCURRENT_METER_READING: case GW_2026_AppBid::TIME_SYNC: case GW_2026_AppBid::COMM_TEST: case GW_2026_AppBid::EVENT_REPORT:
        case GW_2026_AppBid::QUERY_SLAVE_REGISTRATION: case GW_2026_AppBid::START_SLAVE_REGISTRATION: case GW_2026_AppBid::STOP_SLAVE_REGISTRATION: case GW_2026_AppBid::METER_CONTROLLER_CCO: case GW_2026_AppBid::METER_CONTROLLER_SERIAL_FORWARDING:
        case GW_2026_AppBid::TRANSFORMER_AREA_RELATION: case GW_2026_AppBid::QUERY_ID_INFO: case GW_2026_AppBid::PRECISE_TIME_SYNC:
            return static_cast<int>(GW_2026_PortNum::MANAGEMENT_METER_READING);
        case GW_2026_AppBid::START_UPGRADE: case GW_2026_AppBid::STOP_UPGRADE: case GW_2026_AppBid::TRANSFER_FILE_DATA: case GW_2026_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: case GW_2026_AppBid::QUERY_NODE_UPGRADE_STATUS: case GW_2026_AppBid::EXECUTE_UPGRADE: case GW_2026_AppBid::QUERY_NODE_INFO:
            return static_cast<int>(GW_2026_PortNum::UPGRADE);
        default:
            return 0;
    }
}
/// 仅有下行报文的业务 ID(规约写明 STA 不应答/无上行报文)
static bool app_spec_downlink_only(quint16 bid) {
    switch (static_cast<GW_2026_AppBid>(bid)) {
        case GW_2026_AppBid::TIME_SYNC: case GW_2026_AppBid::COMM_TEST: case GW_2026_AppBid::START_SLAVE_REGISTRATION: case GW_2026_AppBid::STOP_SLAVE_REGISTRATION: case GW_2026_AppBid::STOP_UPGRADE: case GW_2026_AppBid::TRANSFER_FILE_DATA:
        case GW_2026_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: case GW_2026_AppBid::EXECUTE_UPGRADE: case GW_2026_AppBid::PRECISE_TIME_SYNC:
            return true;
        default:
            return false;
    }
}

/// 端口号不符原因(HDC2.0-4.3 表2 报文端口号)
static QString app_spec_port_why(int port, int want) {
    return trl::L("报文端口号 0x%1 与 HDC2.0-4.3 表2 规定 0x%2 不符")
        .arg(port, 2, 16, QChar('0')).arg(want, 2, 16, QChar('0'));
}
/// 安全机制非明文 ⇒ 整体回退原因(HDC2.0-4.3 表2 报文 ID 高 4bit 安全机制)
static QString app_spec_sec_why(int sec_mode) {
    return trl::L("安全机制为 %1(非明文)，载荷不按明文结构解析").arg(sec_mode);
}
/// 端口号不符:APP 头 PortNum 字段标红写明原因(载荷结构由业务 ID 决定;解析成功与整体回退均标)
static void app_spec_mark_port(QVector<MsduFieldNode>& nodes, const QString& why) {
    if (why.isEmpty()) return;
    for (auto& pc : nodes)
        if (pc.name.startsWith(QStringLiteral("Port Number"))) {
            pc.severity = static_cast<quint8>(GW_2026_FieldSeverity::Error);
            pc.value += QStringLiteral(" (%1)").arg(why);
        }
}

/// 按规约解析一帧应用层载荷。tei_dir:MSDU 原始源 TEI=1 ⇒ 0(下行),原始目的 TEI=1 ⇒ 1(上行),否则 -1。
/// 返回 false = 整体回退(c.why 为原因,out 作废);c.port_err 非空 = 端口号不符(调用方标在 APP 头 PortNum 上)。
static bool app_spec_parse(QVector<MsduFieldNode>& out, AppSpecCtx& c, quint16 bid,
                           int port, int sec_mode, int tei_dir) {
    // 端口号先于安全机制判定:整体回退(非明文/载荷短于报文头)时端口号不符照样由调用方标红
    if (port != app_spec_port(bid))
        c.port_err = app_spec_port_why(port, app_spec_port(bid));
    if (sec_mode != static_cast<int>(GW_2026_SecurityMode::Plain))
        return c.fail(app_spec_sec_why(sec_mode));
    if (app_spec_downlink_only(bid) && tei_dir == static_cast<int>(GW_2026_AppDirection::Uplink))
        return app_spec_dir_bad(out, c, trl::L("上行"), trl::L("规约未定义该报文的上行格式"), 0);
    // 仅下行报文:方向无法判定(源/目的 TEI 均非 CCO)与 0x0003 并发抄表/0x0034 同口径:「传输方向」标红 + 未解析数据(复核意见四,2026-12-14)
    // 0x0033 本地广播除外:由 STA 转发(原始源 TEI 为 STA、目的为广播),源/目的均非 CCO 是正常情形
    if (app_spec_downlink_only(bid) && bid != static_cast<int>(GW_2026_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST) && tei_dir < 0)
        return app_spec_dir_bad(out, c, QString(), app_spec_no_dir(), 0);
    switch (static_cast<GW_2026_AppBid>(bid)) {
        case GW_2026_AppBid::TERMINAL_METER_READING: case GW_2026_AppBid::ROUTER_METER_READING: case GW_2026_AppBid::TERMINAL_CONCURRENT_METER_READING: return app_spec_meter_read(out, c, bid, tei_dir);
        case GW_2026_AppBid::TIME_SYNC: return app_spec_time_sync(out, c);
        case GW_2026_AppBid::COMM_TEST: return app_spec_comm_test(out, c);
        case GW_2026_AppBid::EVENT_REPORT: return app_spec_event(out, c);
        case GW_2026_AppBid::QUERY_SLAVE_REGISTRATION: return app_spec_reg_query(out, c);
        case GW_2026_AppBid::START_SLAVE_REGISTRATION: return app_spec_reg_start_stop(out, c, true);
        case GW_2026_AppBid::STOP_SLAVE_REGISTRATION: return app_spec_reg_start_stop(out, c, false);
        case GW_2026_AppBid::START_UPGRADE: return app_spec_upg_start(out, c);
        case GW_2026_AppBid::STOP_UPGRADE: return app_spec_upg_stop(out, c);
        case GW_2026_AppBid::TRANSFER_FILE_DATA: case GW_2026_AppBid::TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST: return app_spec_upg_data(out, c);
        case GW_2026_AppBid::QUERY_NODE_UPGRADE_STATUS: return app_spec_upg_status(out, c, tei_dir);
        case GW_2026_AppBid::EXECUTE_UPGRADE: return app_spec_upg_exec(out, c);
        case GW_2026_AppBid::QUERY_NODE_INFO: return app_spec_upg_info(out, c);
        case GW_2026_AppBid::METER_CONTROLLER_CCO: return app_spec_ctrl_cco(out, c);
        case GW_2026_AppBid::METER_CONTROLLER_SERIAL_FORWARDING: return app_spec_ctrl_serial(out, c);
        case GW_2026_AppBid::TRANSFORMER_AREA_RELATION: return app_spec_area(out, c);
        case GW_2026_AppBid::QUERY_ID_INFO: return app_spec_query_id(out, c);
        case GW_2026_AppBid::PRECISE_TIME_SYNC: return app_spec_precise_time(out, c);
        default: return c.fail(QString());
    }
}

// ---- 0x00E6 告警温度门限配置下行(HDC2.0-4.3 表60;报文头长度 2,载荷定长 4B)----
// 上行(§5.17.2)为表16 确认报文,由调用方先经 try_uplink_confirm 分派(方向位=1),不经此处。
// 规则同本组:实际 < 2 ⇒ 整体回退;协议版本号≠1 / 报文头长度≠2 ⇒ 该字段标红,后者使数据起点不确定 ⇒
// byte2 起「未解析数据」;实际 2-3B ⇒ 报警门限值按实际字节出 hex 并标红;实际 > 4B ⇒「多余字节」标红;
// 数据 BCD 非法 ⇒ 报警门限值显示原文 hex 并标红(同 0x0008 表14 上报温度)。
static bool app_spec_temp_threshold(QVector<MsduFieldNode>& out, AppSpecCtx& c) {
    const int h = app_spec_head(out, c, 2);
    if (h < static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) return false;
    app_spec_rsv(out, c, 1, 4, 4);
    if (h == static_cast<int>(GW_2026_AppHeadState::HeadLenMismatch)) { app_spec_tail(out, c, app_spec_unparsed(), 2); return true; }
    const QString name = trl::L_en("报警门限值 [BCD XXX.X ℃]");
    const QString len_why = trl::L("载荷长度 %1 字节，按规约应为 %2 字节").arg(c.n).arg(4);
    if (c.n < 4) {
        const int i = app_spec_addv(out, c, name, app_spec_hex(c, 2, c.n - 2), 2, c.n - 2);
        app_spec_err(out, i, len_why);
        return true;
    }
    // 小端在前:byte2 = 个位/小数位,byte3 = 百位/十位 ⇒ XXX.X
    const int t = app_spec_bcd16(c, 2);
    if (t < 0) {
        const int i = app_spec_add(out, c, name, app_spec_hex(c, 2, 2), 2, 2);
        app_spec_err(out, i, trl::L("报警门限值 BCD 编码非法"));
    } else {
        app_spec_add(out, c, name, QStringLiteral("%1.%2 ℃").arg(t / 10).arg(t % 10), 2, 2);
    }
    app_spec_extra(out, c, 4);
    return true;
}

/// 整体回退:回退原因 + 载荷原文 hex(两者同高亮整个载荷);载荷为空时只留原因
static void app_spec_fallback(QVector<MsduFieldNode>& out, const QString& why, const QByteArray& b,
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

// ================= 主解析 =================
MsduInfo GW_2026_MsduParser::parse(const QByteArray& body) {
    MsduInfo out;
    out.present = false;
    out.simple_head = false;
    if (body.size() < 8) { pa::warn("gw_2026:content_short", QStringLiteral("body %1B<8B").arg(body.size())); return out; }

    const quint8* p = reinterpret_cast<const quint8*>(body.constData());
    // 单跳帧判定:版本字段(字节0 低4位)==1 为单跳帧协议(表2/5.1.3);
    // 0 为标准帧协议,其余为保留(旧实现只判 bit0,保留奇数值会误判)
    bool simple = (p[0] & 0x0F) == static_cast<int>(GW_2026_MsduHeadVersion::SingleHop);

    if (simple) {
        out.simple_head = true;
        add_fields(out.tree, body, 0, kMsduBaseSSpec, kMsduBaseSSpecN);
        // 消息类型简头字典(表2):0 无线发现列表 1 载波发现列表
        // 2-127 保留(管理扩展) 128 应用层 129 IPv4
        translate_enum_sparse(out.tree, "MSDUType", {
            {0, QStringLiteral("Discovery List Message")},
            {1, QStringLiteral("Carrier Discovery List Message")},
            {128, QStringLiteral("Application Level Message")},
            {129, QStringLiteral("IPv4 Message")},
        });
        quint8 msdu_type = (quint8)get_bits_unchecked(p, 1, 0, 8);
        int   msdu_len   = (int)get_bits_unchecked(p, 2, 0, 11);
        if (msdu_len > body.size() - 4) msdu_len = body.size() - 4;  // 防声明长度越界
        QByteArray msdu_body = body.mid(4, msdu_len);
        const auto st = static_cast<GW_2026_MsduSType>(msdu_type);
        if (st == GW_2026_MsduSType::DISCOVERY_LIST) {
            // 消息类型0 = 无线发现列表(HDC2.0 4-2 表85),按 TLV 逐字段解析
            out.summary = trl::L("发现列表消息");
            parse_rfdl(out, msdu_body, 4, /*carrier=*/false);   // RFDL 载荷自单跳头(4B)之后
        } else if (st == GW_2026_MsduSType::CARRIER_DISCOVERY) {
            // 消息类型1 = 载波发现列表(HDC2.0 4-2 表57),结构与无线版同构,
            // 差异仅在组合类型表(HDC2.0 4-2 表63/表71 多 BRU 变体 combo10/11)
            out.summary = trl::L("载波发现列表消息");
            parse_rfdl(out, msdu_body, 4, /*carrier=*/true);
        } else {
            // 2-127 保留(用于管理消息类型扩展)、128 应用层、129 IPv4
            out.summary = trl::L("单跳 MSDU 类型 %1").arg(msdu_type);
        }
        // ---- 单跳帧尾 4B ICV(CRC32)校验(HDC2.0 §5.1.1.6/§5.2.5.2:完整性校验针对 MAC 帧、
        //      32 比特、不含帧头;每个 MAC 帧由一个完整 MSDU 生成,规约无单跳例外)----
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
                    pa::warn("gw_2026:crc_fail", QStringLiteral("MSDU CRC32 stored=0x%1 calc=0x%2").arg(stored,8,16,QChar('0')).arg(calc,8,16,QChar('0')));
                crc.rel_start = crc_off;
                crc.rel_len   = 4;
                out.tree.append(crc);
            }
        }
        out.present = true;
        return msdu_crc_gate(out);
    }

    // ---- 标准 MSDU_BASE(16B 头, MACAddrFlag=1 时 28B)----
    if (body.size() < 16) { pa::warn("gw_2026:content_short", QStringLiteral("body %1B<16B").arg(body.size())); return out; }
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
        pa::warn("gw_2026:truncated", QStringLiteral("body %1B < head_size %2").arg(body.size()).arg(head_size));
        out.present = false;
        return out;
    }
    if (msdu_len > body.size() - head_size) {
        pa::warn("gw_2026:truncated", QStringLiteral("msdu_len %1 > avail %2").arg(msdu_len).arg(body.size()-head_size));
        // 声明长度超出实际帧长:异常帧,标记但跳过深解析(避免 MMe/APP 子字段越界)
        out.present = true;
        out.summary = trl::L("MSDU 截断(长度 %1 > 可用 %2)")
                          .arg(msdu_len).arg(body.size() - head_size);
        return out;
    }
    QByteArray msdu_body = body.mid(head_size, msdu_len);
    out.present = true;

    if (static_cast<GW_2026_MsduType>(msdu_type) == GW_2026_MsduType::NET_MANAGEMENT) {
        // ---- 网络管理消息:MMe_BASE(4B) ----
        if (msdu_body.size() < 4) {
            pa::warn("gw_2026:truncated", QStringLiteral("MMe body %1B<4B").arg(msdu_body.size()));
            out.summary = trl::L("MMe (截断)");
            return out;
        }
        quint16 mm_type = (quint16)get_bits(msdu_body, 0, 0, 16);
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
        switch (static_cast<GW_2026_MMeType>(mm_type)) {
            case GW_2026_MMeType::MME_ASSOC_REQ: {
                // MMeAssocReq(关联请求),字段按 51321/表60 结构:
                // 固定区(0..23)→ 厂家自定义信息(24-41)→ 站点版本信息
                // (42-51,组)→ 复位计数/代理类型/端到端序号(52..60)→ 管理ID
                add_fields(root.children, b, 0, kAssocReqSpec, kAssocReqSpecN, head_size + 4);
                // STAMACAddr(0,0,48):关联请求源 TEI 未知(0)时,供 Source 列显示 STA-X [MAC]
                out.sta_mac = get_bits(b, 0, 0, 48);
                // 拓扑事件:关联请求(STA 正在入网;TEI 未分配,用 tei=0 承载 MAC);
                // 体不足 6B 时 MAC 读不全(越界读 0 记一条全零事件),跳过事件生成。
                if (b.size() < 6) {
                    pa::warn("gw_2026:truncated", QStringLiteral("assoc req %1B<6B").arg(b.size()));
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
                    // 厂商代码:纯 ASCII 字符串(HDC2.0-4.2 表42 站点版本信息字:厂商代码字节 6-7,
                    // 2 字节,含义只写 ASCII 码,全表无十六进制后缀定义;与 Lua 侧纯 ASCII 显示一致)
                    else if (v.name.startsWith(QStringLiteral("ManufacturerID"))) {
                        const QByteArray as = b.mid(48, 2);
                        QString a;
                        for (char c : as) a += c >= 0x20 && c < 0x7F ? c : '.';
                        v.value = a;
                    }
                }
                apply_dicts(ver.children);   // 系统启动原因字典(表42 站点版本信息字)
                add_fields(root.children, b, 0, kAssocReqTailSpec, kAssocReqTailSpecN,
                           head_size + 4);
                apply_dicts(root.children);
                // 代理类型(表41 关联请求 byte56):0=站点动态选择的代理,其它保留
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("ProxyType"))) {
                        quint8 pt = (quint8)get_bits(b, 56, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(pt).arg(
                            pt == static_cast<int>(GW_2026_ProxyType::StaDynamic) ? trl::L("站点动态选择的代理")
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
            case GW_2026_MMeType::MME_ASSOC_CNF: {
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
                    if (assoc_res != static_cast<int>(GW_2026_AssocResult::Success) && assoc_res != static_cast<int>(GW_2026_AssocResult::ReAssocSuccess)) {
                        // 关联失败:不更新拓扑(但保留字段解析)
                    } else {
                    out.topo_event.kind = TopoEventKind::AssocCnf;
                    // 链路类型(关联确认 kAssocCnfSpec byte15 bit4):0=HPLC载波/1=HRF无线,确认 STA 接入方式
                    out.topo_event.link_type = (int)get_bits(b, 15, 4, 1);
                    out.topo_event.is_rf = (get_bits(b, 15, 4, 1) != LinkTypeRf);
                    out.topo_event.is_rf_known = true;
                    if (cco_mac) out.topo_event.cco_mac = cco_mac;
                    if (sta_tei && sta_mac) out.topo_event.nodes.append({sta_tei, sta_mac});
                    // TEI→MAC 学习(HDC2.0 4-2 表44:站点 MAC@0-5 为目的终端设备 MAC,站点 TEI@14 为 CCO 分配的 TEI):
                    // 长头时 MSDU 头目的对已覆盖;短头(MACAddrFlag=0,无 MAC 字段)时仅体对可学,故成功时体对必发。
                    if (sta_tei && sta_mac) out.tei_mac_pairs.append({sta_tei, sta_mac});
                    if (sta_tei && proxy_tei) out.topo_event.routes.append({sta_tei, proxy_tei});
                    out.topo_event.desc = trl::L("关联确认: STA TEI=%1 入网 代理=%2")
                        .arg(sta_tei)
                        .arg(proxy_tei ? QString::number(proxy_tei) : QStringLiteral("-"));
                    }
                } else {
                    pa::warn("gw_2026:truncated", QStringLiteral("assoc cnf %1B<18B").arg(b.size()));
                    append_summary(out, trl::L(" (关联确认截断)"));
                }
                apply_dicts(root.children);
                annotate_unit(root.children, "STAReAssocTime", QStringLiteral("ms"));
                // 修正 AssocResult 可读文本
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("AssocResult")))
                        ch.value = assoc_result_str((quint8)get_bits(b, 12, 0, 8));
                }
                int off = 40;  // 路由表信息起点(表46;MMeHeadSize 4 + 固定 36)
                if (b.size() >= off + 8) {
                    const int rel0 = head_size + 4 + 40;
                    quint16 sta_sum  = (quint16)get_bits(b, off + 0, 0, 16);
                    quint16 pco_sum  = (quint16)get_bits(b, off + 2, 0, 16);
                    quint16 route_sz = (quint16)get_bits(b, off + 4, 0, 16);
                    quint16 rsv3     = (quint16)get_bits(b, off + 6, 0, 16);
                    // 路由信息头(表46):直连站点数/直连代理数/路由表大小/保留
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
                    // 直连站点表(表47 前半):2B/条 = TEI(12b)+链路类型(1b)+保留(3b)
                    int sta_i = 0;
                    for (; sta_i < sta_sum && off + 2 <= b.size(); ++sta_i) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        off += 2;
                        MsduFieldNode sn;
                        sn.name = QStringLiteral("STA[%1]").arg(sta_i);
                        sn.value = QStringLiteral("TEI=%1 LinkType=%2 RSV=%3")
                                       .arg(e & 0x0FFF).arg((e >> 12) & 0x01)
                                       .arg((e >> 13) & 0x07);
                        sn.rel_start = rel0 + 8 + 2 * sta_i;
                        sn.rel_len   = 2;
                        route.children.append(sn);
                    }
                    // 表46/表47:计数大于可读字节 → 截断标注(不静默停止)
                    // 口径:表46 头 8B 在 b[40..47],直连站点表从 b[48] 起
                    // (off=40 起算),need = 头+站点表绝对字节,got = b.size()
                    if (sta_i < sta_sum)
                        add_truncated_node(route.children,
                            truncated_note(48 + 2 * sta_sum, b.size()));
                    // 直连代理表(表47 后半):代理 2B(TEI12+链路1+保留3)+子站点数
                    // 2B + 子站点 2B/条(TEI12+保留4b);代理[i] 起点 = 8 + 2N + Σ(4+2Mk)
                    int child_acc = 0;   // 前序代理的子站点数累计(表47 变长条目)
                    int pco_i = 0;
                    for (; pco_i < pco_sum && off + 4 <= b.size(); ++pco_i) {
                        quint16 tei    = (quint16)get_bits(b, off + 0, 0, 12);
                        quint8  plink  = (quint8)get_bits(b, off + 1, 4, 1);
                        quint16 child  = (quint16)get_bits(b, off + 2, 0, 16);
                        MsduFieldNode pn;
                        pn.name = QStringLiteral("PCO[%1]").arg(tei);
                        pn.value = QStringLiteral("LinkType=%1 childSum=%2 RSV=%3")
                                       .arg(plink).arg(child)
                                       .arg((quint8)get_bits(b, off + 1, 5, 3));
                        pn.rel_start = rel0 + 8 + 2 * sta_sum + 4 * pco_i + 2 * child_acc;
                        pn.rel_len   = 4;
                        route.children.append(pn);
                        MsduFieldNode& pn_ref = route.children.last();
                        off += 4;
                        int child_j = 0;
                        for (; child_j < child && off + 2 <= b.size(); ++child_j) {
                            quint16 ctei = (quint16)get_bits(b, off, 0, 16);
                            off += 2;
                            MsduFieldNode cn;
                            cn.name = QStringLiteral("Child[%1]").arg(child_j);
                            cn.value = QStringLiteral("TEI=%1 RSV=%2")
                                           .arg(ctei & 0x0FFF).arg((ctei >> 12) & 0x0F);
                            cn.rel_start = pn_ref.rel_start + 4 + 2 * child_j;
                            cn.rel_len   = 2;
                            pn_ref.children.append(cn);
                        }
                        child_acc += child;
                    }
                    // 表47:代理条目计数大于可读字节 → 截断标注(不静默停止)
                    if (pco_i < pco_sum)
                        add_truncated_node(route.children,
                            truncated_note(off + 4 * (pco_sum - pco_i), b.size()));
                }
                break;
            }
            case GW_2026_MMeType::MME_ASSOC_GATHER_IND: {
                // MMeAssocGatherInd(关联汇总指示,5.3.4):固定头 16B(表48)
                // + 站点信息表(表49,每条 8B=MAC6+TEI12b+保留4b,16 起)
                add_fields(root.children, b, 0, kAssocGatherIndSpec,
                           kAssocGatherIndSpecN, head_size + 4);
                apply_dicts(root.children);
                // 结果(表48 字节0):固定 0=允许加入网络,其它无效
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("AssocResult"))) continue;
                    quint8 ar = (quint8)get_bits(b, 0, 0, 8);
                    ch.value = QStringLiteral("%1 - %2").arg(ar).arg(
                        ar == static_cast<int>(GW_2026_AssocGatherResult::Allowed) ? QStringLiteral("Allowed to join network")
                                : QStringLiteral("Invalid"));
                }
                int sta_num = (int)get_bits(b, 11, 0, 8);  // 汇总站点数(表48 字节11)
                int off = 16;                              // 站点信息起点
                // 拓扑事件:关联汇总(批量站点入网 + 代理);仅 AssocResult=0(允许加入网络)时更新拓扑
                // 体不足 16B(固定头口径)时结果字节读 0 撞上成功语义,跳过事件生成。
                const quint8 gar = (quint8)get_bits(b, 0, 0, 8);
                const quint16 gproxy_tei = (quint16)get_bits(b, 8, 0, 12);
                const bool g_ok = (gar == static_cast<int>(GW_2026_AssocGatherResult::Allowed));
                if (g_ok && b.size() < 16) {
                    pa::warn("gw_2026:truncated", QStringLiteral("assoc gather ind %1B<16B").arg(b.size()));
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
                    int gi = 0;
                    for (; gi < sta_num && off + 8 <= b.size(); ++gi) {
                        const int rel0 = head_size + 4 + off;
                        const quint64 gsta_mac = (quint64)get_bits(b, off, 0, 48);
                        const quint16 gsta_tei = (quint16)get_bits(b, off + 6, 0, 12);
                        if (g_ok) {
                            if (gsta_tei && gsta_mac) out.topo_event.nodes.append({gsta_tei, gsta_mac});
                            // TEI→MAC 学习(HDC2.0 4-2 表49:条目为站点 MAC 6B + 站点 TEI 12b):
                            // 所列站点非 MSDU 头地址,头对覆盖不到,仅 g_ok 时学。
                            if (gsta_tei && gsta_mac) out.tei_mac_pairs.append({gsta_tei, gsta_mac});
                            if (gsta_tei && gproxy_tei) out.topo_event.routes.append({gsta_tei, gproxy_tei});
                        }
                        auto& ns = group(sgi.children,
                                         QStringLiteral("NewSTA[%1]").arg(gi));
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
                    // 表49(站点信息字段):计数大于可读字节 → 截断标注(不静默停止)
                    if (gi < sta_num)
                        add_truncated_node(sgi.children,
                            truncated_note(16 + 8 * sta_num, b.size()));
                }
                break;
            }
            case GW_2026_MMeType::MME_CHANGE_PROXY_REQ:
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
                        pa::warn("gw_2026:truncated",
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
                // 代理类型(表50 代理变更请求 byte14):0=站点动态选择的代理,其他保留 / 0=station-dynamic proxy, else reserved
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("ProxyType"))) {
                        quint8 pt = (quint8)get_bits(b, 14, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(pt).arg(
                            pt == static_cast<int>(GW_2026_ProxyType::StaDynamic) ? trl::L("站点动态选择的代理") : trl::L("保留"));
                    }
                }
                break;
            case GW_2026_MMeType::MME_CHANGE_PROXY_BITMAP_CNF: {
                // MMeChangeProxyBitMapCnf:固定头到 b[20],随后 BitMap(BitMapSize 字节)
                add_fields(root.children, b, 0, kChangeProxyBitMapCnfSpec, kChangeProxyBitMapCnfSpecN, head_size + 4);
                apply_dicts(root.children);
                int bm_size = (int)get_bits(b, 2, 0, 16);
                // 表53:帧不足时按实际可读字节显示位图并加截断标注(不整段静默丢弃)
                const int bm_avail = qMax(0, qMin(bm_size, b.size() - 20));
                if (bm_size > 0 && bm_avail <= 0) {
                    // 连首字节都不足:位图段整体不可读,记截断
                    add_truncated_node(root.children,
                        truncated_note(20 + bm_size, b.size()));
                }
                if (bm_size > 0 && bm_avail > 0) {
                    auto& bmg = group(root.children, QStringLiteral("ProxyChildSTA BitMap [%1B]").arg(bm_size));
                    if (bm_avail < bm_size)
                        add_truncated_node(bmg.children,
                            truncated_note(20 + bm_size, b.size()));
                    QByteArray bm = b.mid(20, bm_avail);
                    // 拓扑事件:批量代理变更确认;仅 Result=0(成功) 且位图完整时
                    // 更新拓扑(残缺位图缺失 bit 被当 0,会误判/漏判代理关系,
                    // 与表41/表46 截断不采拓扑同口径;字段显示不受影响)
                    const quint8 bmres = (quint8)get_bits(b, 0, 0, 8);
                    const quint16 bmproxy_tei = (quint16)get_bits(b, 6, 0, 12);
                    const bool bm_ok = (bmres == static_cast<int>(GW_2026_ChangeProxyResult::Success));
                    const bool bm_complete = (bm_avail >= bm_size);
                    int bm_cnt = 0;
                    if (bm_ok && bm_complete) {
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
                                if (bm_ok && bm_complete && ctei && bmproxy_tei) {
                                    out.topo_event.routes.append({ctei, bmproxy_tei});
                                    ++bm_cnt;
                                }
                            }
                        }
                    }
                    if (bm_ok && bm_complete) {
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
            case GW_2026_MMeType::MME_HEARTBEAT_CHECK: {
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
            case GW_2026_MMeType::MME_SUCCESS_RATE_REPORT: {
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
            case GW_2026_MMeType::MME_CHANGE_PROXY_CNF: {
                // MMeChangeProxyCnf(代理变更确认):固定 20B + 子站点 2B×ChildSum
                add_fields(root.children, b, 0, kChangeProxyCnfSpec,
                           kChangeProxyCnfSpecN, head_size + 4);
                // 拓扑事件:代理变更确认(STA 换代理);仅 Result=0(成功)时更新拓扑
                // 体不足 20B(固定头口径)时结果字节读 0 撞上成功语义,跳过事件生成。
                if (b.size() < 20) {
                    pa::warn("gw_2026:truncated", QStringLiteral("change proxy cnf %1B<20B").arg(b.size()));
                    append_summary(out, trl::L(" (代理变更确认截断)"));
                } else {
                    const quint8 pres = (quint8)get_bits(b, 0, 0, 8);
                    const quint16 sta_tei = (quint16)get_bits(b, 4, 0, 12);
                    const quint16 proxy_tei = (quint16)get_bits(b, 6, 0, 12);
                    if (pres != static_cast<int>(GW_2026_ChangeProxyResult::Success)) {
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
                    // 表51:0=变更成功,其他=保留
                    ch.value = QStringLiteral("%1 - %2").arg(res).arg(
                        res == static_cast<int>(GW_2026_ChangeProxyResult::Success) ? trl::L("变更成功") : trl::L("保留"));
                }
                int child_sum = (int)get_bits(b, 16, 0, 16);
                int off = 20;   // 子站点表起点
                if (child_sum > 0 && off + 2 <= b.size()) {
                    auto& cg = group(root.children,
                                     QStringLiteral("ProxyChildSTA [%1]").arg(child_sum));
                    int ci = 0;
                    for (; ci < child_sum && off + 2 <= b.size(); ++ci) {
                        quint16 e = (quint16)get_bits(b, off, 0, 16);
                        MsduFieldNode cn;
                        cn.name = QStringLiteral("Child[%1]").arg(ci);
                        cn.value = QStringLiteral("TEI=%1").arg(e & 0x0FFF);  // 表52:子站点=TEI12b+保留4b,无链路类型
                        cn.rel_start = head_size + 4 + off;
                        cn.rel_len   = 2;
                        cg.children.append(cn);
                        off += 2;
                    }
                    // 表52:计数大于可读字节 → 截断标注(不静默停止)
                    if (ci < child_sum)
                        add_truncated_node(cg.children,
                            truncated_note(20 + 2 * child_sum, b.size()));
                }
                break;
            }
            case GW_2026_MMeType::MME_LEAVE_IND: {
                // MMeLeaveInd(离线指示):固定 16B + 离线站点 MAC 6B×N
                add_fields(root.children, b, 0, kLeaveIndSpec, kLeaveIndSpecN,
                           head_size + 4);
                annotate_unit(root.children, "LeaveDelayTime", QStringLiteral("s"));  // 表54 离线指示:延迟时间,单位秒 / seconds
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("Reason"))) continue;
                    quint16 r = (quint16)get_bits(b, 0, 0, 16);
                    static const char* rsn[] = {
                        "CCO decides STA offline",
                        "Network layers exceeded upper limit",
                        "STA not in whitelist"};
                    ch.value = (r <= static_cast<int>(GW_2026_LeaveReason::NotInWhitelist))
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
                    pa::warn("gw_2026:truncated",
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
                    pa::warn("gw_2026:truncated",
                             QStringLiteral("leave ind %1B<%2B (n=%3)").arg(b.size()).arg(need).arg(n));
                    append_summary(out, trl::L(" (离线指示截断)"));
                    add_truncated_node(root.children, note);
                    out.topo_event.desc = trl::L("离线指示: %1 个站点离线").arg(out.topo_event.leaves.size())
                                          + QStringLiteral(" (") + note + QStringLiteral(")");
                }
                break;
            }
            case GW_2026_MMeType::MME_NETWORK_CONFLICT_REPORT: {
                // MMeNetworkConflictReport(网络冲突上报):固定 8B + 邻居网络号
                // NIDSize(规范=3)×NeighbourNetWorkCount
                add_fields(root.children, b, 0, kNetworkConflictSpec,
                           kNetworkConflictSpecN, head_size + 4);
                int cnt = (int)get_bits(b, 6, 0, 8);
                // HDC2.0-4.2 表74:网络号字节宽度默认为 2;nid_sz=0 时跳过、不解析条目
                // (用户 2026-12-05 已裁定按当前处理方法)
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
            case GW_2026_MMeType::MME_RF_CHANNEL_CONFLICT_REPORT: {
                // MMeRFChannelConflictReport(无线信道冲突上报,表83/表84):CCO MAC + 邻居数;
                // 邻居网络条目 = 每邻居 2 字节(无线信道号 ch + Option 模式 opt),2i/2i+1 交错
                add_fields(root.children, b, 0, kRFChannelConflictSpec,
                           kRFChannelConflictSpecN, head_size + 4);
                int cnt = (int)get_bits(b, 6, 0, 8);
                int ch_off = 7;
                if (cnt > 0 && ch_off + 2 * cnt <= b.size()) {
                    auto& rg = group(root.children,
                                     QStringLiteral("NeighbourRFNetworkList [%1]")
                                         .arg(cnt));
                    for (int i = 0; i < cnt; ++i) {
                        quint8 ch  = (quint8)b[ch_off + 2 * i];
                        quint8 opt = (quint8)b[ch_off + 2 * i + 1];
                        MsduFieldNode nd;
                        nd.name  = QStringLiteral("Neighbour[%1]").arg(i);
                        nd.value = QStringLiteral("ch=%1 opt=%2").arg(ch).arg(opt);
                        nd.rel_start = head_size + 4 + ch_off + 2 * i;
                        nd.rel_len   = 2;
                        rg.children.append(nd);
                    }
                } else if (cnt > 0) {
                    // 声明了邻居但体不足 7 + 2*cnt 字节:补截断节点,不读越界
                    const int kNeed = ch_off + 2 * cnt;
                    const QString note = truncated_note(kNeed, b.size());
                    pa::warn("gw_2026:truncated",
                             QStringLiteral("rf channel conflict %1B<%2B")
                                 .arg(b.size()).arg(kNeed));
                    append_summary(out, trl::L(" (信道冲突截断)"));
                    add_truncated_node(root.children, note);
                }
                break;
            }
            case GW_2026_MMeType::MME_CHANNEL_ASSESS_REQ: {
                // MMeChannelAssessReq(信道评估请求,表98):固定 4B
                // 源TEI(0,12) 目的TEI(2,12) 子载波分组大小(3,0,2) 训练序列频段标识(3,2,3) 保留(3,5,3)
                add_fields(root.children, b, 0, kChannelAssessReqSpec,
                           kChannelAssessReqSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("SubCarrierGroupSize"))) {
                        // 表98:0-3 = 4/6/8/12 个子载波一组
                        static const int kGroupSize[] = {4, 6, 8, 12};
                        const quint8 g = (quint8)get_bits(b, 3, 0, 2);
                        ch.value = (g <= static_cast<int>(GW_2026_SubcarrierGroupSize::Group12))
                            ? QStringLiteral("%1 - %2").arg(g).arg(kGroupSize[g])
                            : QStringLiteral("%1 - Reserved").arg(g);
                    } else if (ch.name.startsWith(QStringLiteral("TrainSeqFreqBand"))) {
                        // 表98:训练序列频段标识(0/1/2/4/5/6 有效,3/7 保留),单位 MHz
                        static const char* bands[] = {
                            "1.953~11.96", "2.441~5.615", "0.781~2.930", "Reserved",
                            "0.781~5.615", "0.781~11.96", "6.08~11.962", "Reserved"};
                        const quint8 v = (quint8)get_bits(b, 3, 2, 3);
                        ch.value = QStringLiteral("%1 - %2 MHz").arg(v).arg(QLatin1String(bands[v]));
                    }
                }
                break;
            }
            case GW_2026_MMeType::MME_CHANNEL_ASSESS_REJECT: {
                // MMeChannelAssessReject(信道评估拒绝,表99):固定 4B
                // 源TEI(0,12) 目的TEI(2,12) 拒绝原因(3,0,8)
                add_fields(root.children, b, 0, kChannelAssessRejectSpec,
                           kChannelAssessRejectSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("RejectReason")))
                        continue;
                    // 表99 byte3 = 拒绝原因:0x0 未定义 0x1 节点正在评估 0x2 评估节点已满
                    static const char* rs[] = {"Undefined",
                                               "Node assessing",
                                               "Assess nodes full"};
                    const quint8 v = (quint8)get_bits(b, 3, 0, 8);
                    ch.value = (v <= static_cast<int>(GW_2026_ChannelAssessRejectReason::AssessNodesFull))
                        ? QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(rs[v]))
                        : QStringLiteral("%1 - Reserved").arg(v);
                }
                break;
            }
            case GW_2026_MMeType::MME_GROUP_REQ: {
                // MMeGroupReq(分组请求,表103):保留 8B + 邻居个数(8,0,8)
                // + 邻居列表信息(表104:TEI 12b + 类型 1b + 保留 3b + 载波信道质量 4b + 无线信道质量 4b = 3B/条)
                if (b.size() < 9) break;
                const int n = (int)get_bits(b, 8, 0, 8);
                {
                    MsduFieldNode r;
                    r.name  = QStringLiteral("RSV [64b]");
                    r.value = QString(b.mid(0, 8).toHex(' '));
                    r.rel_start = head_size + 4;
                    r.rel_len   = 8;
                    root.children.append(r);
                }
                MsduFieldNode nn;
                nn.name  = QStringLiteral("NeighbourNum (incl. self) [8b]");
                nn.value = QString::number(n);
                nn.rel_start = head_size + 4 + 8;
                nn.rel_len   = 1;
                root.children.append(nn);
                if (n > 0) {
                    auto& ng = group(root.children,
                                     QStringLiteral("NeighbourList [%1]").arg(n));
                    int off = 9;
                    for (int i = 0; i < n && off + 3 <= b.size(); ++i) {
                        auto& sg = group(ng.children,
                            QStringLiteral("Neighbour[%1] (3B)").arg(i));
                        const quint16 tei  = (quint16)get_bits(b, off, 0, 12);
                        const quint8  typ  = (quint8)get_bits(b, off + 1, 4, 1);
                        const quint8  rsv  = (quint8)get_bits(b, off + 1, 5, 3);
                        const quint8  qplc = (quint8)get_bits(b, off + 2, 0, 4);
                        const quint8  qrf  = (quint8)get_bits(b, off + 2, 4, 4);
                        MsduFieldNode f;
                        f.name = QStringLiteral("TEI [12b]");
                        f.value = QString::number(tei);
                        f.rel_start = head_size + 4 + off; f.rel_len = 2;
                        sg.children.append(f);
                        f.name = QStringLiteral("Type [1b]");
                        // 表104:0x0=组成员 0x1=候选组代理
                        f.value = QStringLiteral("%1 - %2").arg(typ).arg(
                            (typ == static_cast<int>(GW_2026_GroupNeighbourType::GroupMember)) ? QStringLiteral("Group Member")
                                       : QStringLiteral("Candidate Group Proxy"));
                        f.rel_start = head_size + 4 + off + 1; f.rel_len = 1;
                        sg.children.append(f);
                        f.name = QStringLiteral("RSV [3b]");
                        f.value = QString::number(rsv);
                        f.rel_start = head_size + 4 + off + 1; f.rel_len = 1;
                        sg.children.append(f);
                        f.name = QStringLiteral("PLC Channel Quality [4b]");
                        f.value = QString::number(qplc);
                        f.rel_start = head_size + 4 + off + 2; f.rel_len = 1;
                        sg.children.append(f);
                        f.name = QStringLiteral("RF Channel Quality [4b]");
                        f.value = QString::number(qrf);
                        f.rel_start = head_size + 4 + off + 2; f.rel_len = 1;
                        sg.children.append(f);
                        off += 3;
                    }
                }
                break;
            }
            case GW_2026_MMeType::MME_GROUP_CNF: {
                // MMeGroupCnf(分组确认,表105):组代理TEI(0,24) + 保留(3,0,40)
                // + 组员个数(8,0,8) + 组员信息(表106:TEI 12b + 保留 4b = 2B/条)
                if (b.size() < 9) break;
                const int n = (int)get_bits(b, 8, 0, 8);
                {
                    MsduFieldNode g;
                    g.name  = QStringLiteral("GroupProxyTEI [24b]");
                    g.value = QString::number((quint32)get_bits(b, 0, 0, 24));
                    g.rel_start = head_size + 4; g.rel_len = 3;
                    root.children.append(g);
                }
                {
                    MsduFieldNode r;
                    r.name  = QStringLiteral("RSV [40b]");
                    r.value = QString(b.mid(3, 5).toHex(' '));
                    r.rel_start = head_size + 4 + 3; r.rel_len = 5;
                    root.children.append(r);
                }
                MsduFieldNode nn;
                nn.name  = QStringLiteral("GroupMemberNum [8b]");
                nn.value = QString::number(n);
                nn.rel_start = head_size + 4 + 8; nn.rel_len = 1;
                root.children.append(nn);
                if (n > 0) {
                    auto& ng = group(root.children,
                                     QStringLiteral("GroupMemberList [%1]").arg(n));
                    int off = 9;
                    for (int i = 0; i < n && off + 2 <= b.size(); ++i) {
                        auto& sg = group(ng.children,
                            QStringLiteral("Member[%1] (2B)").arg(i));
                        const quint16 tei = (quint16)get_bits(b, off, 0, 12);
                        const quint8  rsv = (quint8)get_bits(b, off + 1, 4, 4);
                        MsduFieldNode f;
                        f.name = QStringLiteral("TEI [12b]");
                        f.value = QString::number(tei);
                        f.rel_start = head_size + 4 + off; f.rel_len = 2;
                        sg.children.append(f);
                        f.name = QStringLiteral("RSV [4b]");
                        f.value = QString::number(rsv);
                        f.rel_start = head_size + 4 + off + 1; f.rel_len = 1;
                        sg.children.append(f);
                        off += 2;
                    }
                }
                break;
            }
            case GW_2026_MMeType::MME_CHANNEL_ASSESS_PARAM_UPDATE: {
                // MMeChannelAssessParamUpdate(信道评估参数更新,表100):体 = 表100-102
                // 复用 parse_channel_eval,字段树挂 out.tree 顶层。
                parse_channel_eval(out, b, head_size + 4);
                break;
            }
            case GW_2026_MMeType::MME_DIAGNOSE: {
                // MMeDiagnose(网络诊断,表81):芯片厂商 ID(表82,0x00-0x14)+ 厂家自定义(可变长)
                add_fields(root.children, b, 0, kDiagnoseSpec, kDiagnoseSpecN,
                           head_size + 4);
                for (auto& ch : root.children) {
                    if (!ch.name.startsWith(QStringLiteral("ChipManufacID")))
                        continue;
                    quint16 v = (quint16)get_bits(b, 0, 0, 16);
                    // 表82 芯片厂商 ID:0x06 与 0x13 均为 "RS"(规约原文如此,非笔误)
                    static const char* mf[] = {
                        "Reserved", "HS", "ES", "TC", "LH", "HT", "RS", "SW", "SC",
                        "YM", "QJ", "HZ", "ZC", "SP", "PE", "NR", "SL", "MT", "SI", "RS", "XY"};
                    ch.value = (v <= static_cast<int>(GW_2026_ChipVendorId::MaxDefined))
                        ? QStringLiteral("%1 - %2").arg(v).arg(QLatin1String(mf[v]))
                        : QStringLiteral("%1 - Reserved").arg(v);
                }
                // 厂家自定义区(表81:byte2 起,可变长)——此前不可见,现以 hex 呈现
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
            case GW_2026_MMeType::MME_ZERO_CROSS_NTB_COLLECT_IND: {
                // MMeZeroCrossNTBCollectInd(过零NTB采集指示):固定 8B
                add_fields(root.children, b, 0, kZeroCrossCollectSpec,
                           kZeroCrossCollectSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("NTBCollectionMode"))) {
                        // 采集站点(表77):0=指定单站点 1=指定全网站点 其他=保留 / 0=single,1=all,else reserved
                        quint8 m = (quint8)get_bits(b, 2, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(m).arg(
                            m == static_cast<int>(GW_2026_ZeroCrossCollectMode::SingleSta) ? QStringLiteral("Appointed single STA")
                          : m == static_cast<int>(GW_2026_ZeroCrossCollectMode::AllSta) ? QStringLiteral("All STAs collect zero-cross NTB")
                                   : QStringLiteral("Reserved"));
                    } else if (ch.name.startsWith(
                                   QStringLiteral("NTBCollectionPeriod"))) {
                        // 采集周期(表78):0=二分之一电力线周期 1=一个电力线周期 其他=保留 / 0=half cycle,1=one cycle,else reserved
                        quint8 p = (quint8)get_bits(b, 3, 0, 8);
                        ch.value = QStringLiteral("%1 - %2").arg(p).arg(
                            p == static_cast<int>(GW_2026_ZeroCrossCollectPeriod::HalfCycle) ? QStringLiteral("Half power line cycle")
                          : p == static_cast<int>(GW_2026_ZeroCrossCollectPeriod::OneCycle) ? QStringLiteral("One power line cycle")
                                   : QStringLiteral("Reserved"));
                    }
                }
                break;
            }
            case GW_2026_MMeType::MME_ZERO_CROSS_NTB_REPORT: {
                // MMeZeroCrossNTBReport(过零NTB上报):固定 10B + 差分 NTB
                // (12bit 打包:偶序号 = b0|(b1&0F)<<8 吃1B;奇序号=(b0>>4)|(b1<<4)
                // 吃2B;LineA/B/C 依次各消费各自计数)
                add_fields(root.children, b, 0, kZeroCrossReportSpec,
                           kZeroCrossReportSpecN, head_size + 4);
                for (auto& ch : root.children) {
                    if (ch.name.startsWith(QStringLiteral("EdgeInfo ["))) {
                        const int edge = int(get_bits(b, 1, 4, 2));
                        const char* names[] = {"保留", "上升沿", "下降沿", "保留"};
                        ch.value = QStringLiteral("%1 - %2").arg(edge).arg(trl::L(names[edge]));
                    }
                }
                const int la = (int)get_bits(b, 3, 0, 8);
                const int lb = (int)get_bits(b, 4, 0, 8);
                const int lc = (int)get_bits(b, 5, 0, 8);
                const int total = (int)get_bits(b, 2, 0, 8);
                // 用户 2026-12-05 00:15 裁定:总数量为三相差值数量之和(la+lb+lc = total),与基准 NTB 无关;
                // 不符标异常,不丢值。
                const bool cnt_anomaly = (total > 0 && (la + lb + lc) != total);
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
                        // 表80:12bit 差分需 cur、cur+1 两字节;越界时加截断标注
                        // 并停止(不把后续条目当 0 显示,read12 的 0 会被误读为
                        // 有效差分 0)
                        if (cur + 1 >= tab.size()) {
                            // 口径与其他截断提示一致:需要/实际均按报文体(b)计,
                            // 差值表从 b[10] 开始
                            add_truncated_node(g.children,
                                truncated_note(10 + cur + 2, b.size()));
                            break;
                        }
                        MsduFieldNode d;
                        d.name  = QStringLiteral("DiffNTB[%1]").arg(i);
                        const bool even = start_even ? (i % 2 == 0) : (i % 2 == 1);
                        d.value = QString::number(read12(even));
                        g.children.append(d);
                    }
                };
                diff_group(root.children, "LineA", la, /*start_even=*/true);
                diff_group(root.children, "LineB", lb, /*start_even=*/(la % 2) == 0);
                diff_group(root.children, "LineC", lc, /*start_even=*/((la + lb) % 2) == 0);
                if (cnt_anomaly) {
                    // 口径(用户 2026-12-05 00:15 裁定):总数量只算差分,各相线差值数之和应为 total;不符则标异常(不丢值)
                    MsduFieldNode an;
                    an.name = trl::L_en("(差值数量异常)");
                    an.value = trl::L("相线1/2/3=%1/%2/%3, 总数量=%4(规约应为各相之和)")
                                   .arg(la).arg(lb).arg(lc).arg(total);
                    root.children.append(an);
                }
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
    } else if (static_cast<GW_2026_MsduType>(msdu_type) == GW_2026_MsduType::APPLICATION) {
        // ---- 应用层报文:APP_BASE(4B) ----
        // APP_BASE 不足 4B(端口号 1B + 报文 ID 2B + 控制字 1B):与 MMe 同款守卫,不出字段树,
        // 避免安全机制/回退等节点高亮指向载荷之外(get_bits 虽不越界读,但高亮元数据会越出 MSDU)
        if (msdu_body.size() < 4) {
            pa::warn("gw_2026:truncated", QStringLiteral("APP body %1B<4B").arg(msdu_body.size()));
            out.summary = trl::L("应用报文 (截断)");
            return out;
        }
        // PacketID(16b) = 高 4bit 安全机制(HDC2.0-4.3 表2/5.1.2) + 低 12bit 业务报文 ID;
        // 示例:0x2004=完整性保护·校时,0x3032=全面保护·传输文件数据。
        quint16 packet_id   = (quint16)get_bits(msdu_body, 1, 0, 16);
        quint16 business_id = packet_id & kAppBusinessIdMask;   // 低 12bit:业务报文 ID
        quint8  sec_mode    = (quint8)(packet_id >> 12);   // 高 4bit:安全机制
        out.business_id = business_id;
        auto sec_mode_name = [](quint8 m) -> QString {
            switch (static_cast<GW_2026_SecurityMode>(m)) {
            case GW_2026_SecurityMode::Plain: return trl::L("明文传输");
            case GW_2026_SecurityMode::Confidentiality: return trl::L("数据机密性保护");
            case GW_2026_SecurityMode::Integrity: return trl::L("数据完整性保护");
            case GW_2026_SecurityMode::FullProtection: return trl::L("数据全面保护");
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
            if (c.name.startsWith(QStringLiteral("Packet ID")))
                c.value += QStringLiteral(" - %1(%2)")
                               .arg(packet_id_name(business_id))
                               .arg(business_id, 3, 16, QChar('0'));
            else if (c.name.startsWith(QStringLiteral("PacketCtrWord")))
                c.value = QStringLiteral("0x%1").arg((uint)get_bits(msdu_body, 3, 0, 8), 2, 16, QChar('0'));
            else if (c.name.startsWith(QStringLiteral("Port Number"))) {
                c.value = QStringLiteral("0x%1").arg((uint)get_bits(msdu_body, 0, 0, 8), 2, 16, QChar('0'));
                QString pn = app_port_name((quint8)get_bits(msdu_body, 0, 0, 8));
                if (!pn.isEmpty())
                    c.value += QStringLiteral(" - %1").arg(pn);
            }
        }
        // 安全机制节点(高 4bit;HDC2.0-4.3 表2/5.1.2)
        {
            MsduFieldNode sec;
            sec.name = trl::L_en("安全机制 [4b]");
            sec.value = QStringLiteral("%1 - %2").arg(sec_mode).arg(sec_mode_name(sec_mode));
            // 安全机制=PacketID 高 4bit;get_bits 为 LSB-first 位序,
            // packet_id = msdu_body[1] | msdu_body[2]<<8,故高 4bit 在 msdu_body[2] 高半字节
            sec.rel_start = head_size + 2;
            sec.rel_len   = 1;
            // 紧跟 PacketID 行插入(它是 PacketID 的高 4bit),不排在 PacketCtrWord 之后
            int at = root.children.size();
            for (int i = 0; i < root.children.size(); ++i)
                if (root.children[i].name.startsWith(QStringLiteral("Packet ID"))) { at = i + 1; break; }
            root.children.insert(at, sec);
        }
        // APP 载荷 = msdu_body[4:](APP_BASE 4B 之后)
        QByteArray b = msdu_body.mid(4);
        // msdu_body 在 body 起点 head_size + APP 头 4B
        const int app_base = head_size + 4;
        bool parsed = true;   // 未实现的 ID 回落为 Payload hex 原文
        // HDC2.0-4.3 §5.2-§5.12 报文(app_spec_port 非 0):按规约解析,非法字段标红并按规则局部 hex;
        // 仅「实际 < 报文头长度」与「安全机制非明文」整体回退原文 hex + 回退原因(用户 2026-12-11 裁定);
        // 不进入下方 switch。
        const bool spec_id = app_spec_port(business_id) != 0;
        if (spec_id) {
            // 上/下行判定(无方向位的报文用):MSDU 原始源 TEI=1(CCO)⇒ 下行,原始目的 TEI=1 ⇒ 上行
            const int tei_dir = out.msdu_src_tei == kTeiCco ? 0 : (out.msdu_dst_tei == kTeiCco ? 1 : -1);
            AppSpecCtx ctx(b, app_base);
            QVector<MsduFieldNode> spec;
            if (app_spec_parse(spec, ctx, business_id, (int)get_bits(msdu_body, 0, 0, 8),
                               sec_mode, tei_dir)) {
                root.children += spec;
            } else {
                app_spec_fallback(root.children, ctx.why, b, app_base,
                                  business_id == static_cast<quint16>(GW_2026_AppBid::EVENT_REPORT));
            }
            // 端口号与 HDC2.0-4.3 表2 不符:APP 头 PortNum 字段标红写明原因(解析成功与整体回退均标,
            // 不因载荷短于报文头/非明文回退而丢失)
            app_spec_mark_port(root.children, ctx.port_err);
        }
        // HDC2.0-4.3 表2 报文 ID 0x0005/0x00E2/0x00E3/0x00E5/0x00E6/0x00E7/0x00E8(下方 switch 内联标注 /
        // 表60 分支):与 §5.2-§5.12 本组同口径(用户 2026-12-14 裁定)——端口号须为 HDC2.0-4.3 表2 规定的 0x11,
        // 不符 ⇒ APP 头 PortNum 标红写明原因;安全机制非明文 ⇒ 整体回退原文(密文不按明文结构/方向位解析),
        // 不进入 switch。端口号先于安全机制判定,整体回退时端口号不符照样标红。
        bool sec_fallback = false;
        if (!spec_id) {
            switch (static_cast<GW_2026_AppBid>(business_id)) {
            case GW_2026_AppBid::UNIDIRECTIONAL_SERVICE: case GW_2026_AppBid::MINUTE_COLLECT_TASK_CONFIG: case GW_2026_AppBid::MINUTE_COLLECT_TASK_READ: case GW_2026_AppBid::MULTI_USER_AGGREGATE_FRAME: case GW_2026_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: case GW_2026_AppBid::COLLECT_TASK_AGGREGATE_RW: case GW_2026_AppBid::DATA_ITEM_AGGREGATE_READ: {
                const int port = (int)get_bits(msdu_body, 0, 0, 8);
                if (port != static_cast<int>(GW_2026_PortNum::MANAGEMENT_METER_READING)) app_spec_mark_port(root.children, app_spec_port_why(port, static_cast<int>(GW_2026_PortNum::MANAGEMENT_METER_READING)));
                if (sec_mode != static_cast<int>(GW_2026_SecurityMode::Plain)) {
                    app_spec_fallback(root.children, app_spec_sec_why(sec_mode), b, app_base, false);
                    sec_fallback = true;
                }
                break;
            }
            default: break;
            }
        }
        // spec_id 已整体处理,其余 ID 走原有分支
        const int rsv_from = root.children.size();   // 本报文载荷节点起点(占位 RSV 编号范围)
        if (!spec_id && !sec_fallback) switch (static_cast<GW_2026_AppBid>(business_id)) {
            case GW_2026_AppBid::UNIDIRECTIONAL_SERVICE: {
                // 单向业务下发(HDC2.0-4.3 表57):规约类型(2,0,4) + 转发数据长度(2,4,4)+(3,0,8)=12b
                // + 报文序号(4,0,16);载荷(转发数据)自 byte6 起。
                // 上行(§5.15.2)为表16 确认报文:byte1 bit4 方向位=1 时按表16 解析(下行该位为保留=0)
                if (try_uplink_confirm(root.children, b, app_base)) break;
                if (b.size() < 6) { add_truncated_node(root.children, truncated_note(6, b.size())); parsed = false; break; }
                const int hlen = add_app_head_fields(root.children, b, app_base);
                // HDC2.0-4.3 表57 未直接给报文头长度数值;固定布局为头 2B + 规约类型与长度 2B
                // + 报文序号 2B,转发数据自 byte6 起,故报文头长度(除数据长度外)期望为 6
                add_hdr_len_anomaly(root.children, hlen, 6);
                // 表57: byte1 bits4-7 保留
                {
                    MsduFieldNode r;
                    r.name = app_ia_rsv(4);
                    r.value = QString::number(get_bits(b, 1, 4, 4));
                    r.rel_start = app_base + 1; r.rel_len = 1;
                    root.children.append(r);
                }
                quint8 proto = (quint8)get_bits(b, 2, 0, 4);
                // get_bits 为 LSB-first:byte2 bit4-7 为低 4bit,byte3 为高 8bit
                const quint16 dlen = (quint16)get_bits(b, 2, 4, 12);
                MsduFieldNode f;
                f.name = trl::L_en("转发数据的规约类型 [4b]");
                f.value = QStringLiteral("%1 - %2").arg(proto).arg(
                    proto == static_cast<int>(GW_2026_AppMeterProtocol::Transparent) ? trl::L("透明传输") :
                    proto == static_cast<int>(GW_2026_AppMeterProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                    proto == static_cast<int>(GW_2026_AppMeterProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                f.rel_start = app_base + 2; f.rel_len = 1;
                root.children.append(f);
                f.name = trl::L_en("转发数据长度 [12b]");
                f.value = QString::number(dlen);
                f.rel_start = app_base + 2; f.rel_len = 2;
                root.children.append(f);
                f.name = trl::L_en("报文序号 [16b]");
                f.value = QString::number(get_bits(b, 4, 0, 16));
                f.rel_start = app_base + 4; f.rel_len = 2;
                root.children.append(f);
                f.name = trl::L_en("转发数据");
                const int dlen_avail = qMin<int>(dlen, b.size() - 6);
                f.value = QString(b.mid(6, dlen_avail).toHex(' '));
                f.rel_start = app_base + 6; f.rel_len = dlen_avail;
                f.name = app_field_size::annotate(f.name, false, f.rel_len, f.rel_len, true);   // 变长字节串「[NB]」
                root.children.append(f);
                if (dlen > dlen_avail) {
                    add_truncated_node(root.children, truncated_note(6 + dlen, b.size()));
                } else if (dlen < b.size() - 6) {
                    // 声明长度小于余量:多余尾字节未消费,标注(不静默丢弃)
                    annotate_field(root.children, trl::L_en("转发数据长度 [12b]"),
                                   trl::L(" (异常,实际余量 %1)").arg(b.size() - 6));
                }
                break;
            }
            case GW_2026_AppBid::CONFIRM_DENY: {
                // 确认/否认(HDC2.0-4.3 表16):方向位(1,4,1) 确认位(1,5,1) 保留(1,6,2) + 报文序号(2,0,16)
                if (b.size() < 4) { add_truncated_node(root.children, truncated_note(4, b.size())); break; }
                const int hlen = add_app_head_fields(root.children, b, app_base);
                // HDC2.0-4.3 表16 未直接给报文头长度数值;固定部分为头 2B + 报文序号 2B,
                // 报文头长度定义为除数据长度外的报文头长度,故期望为 4
                add_hdr_len_anomaly(root.children, hlen, 4);
                add_confirm_body(root.children, b, app_base);
                break;
            }
            case GW_2026_AppBid::MINUTE_COLLECT_TASK_CONFIG: {
                // 分钟采集任务配置(HDC2.0-4.3 表41-43):下行=报文头长度16,上行=15(无方向位);
                // 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3
                if (b.size() < 2) { parsed = false; break; }
                const int hdr_len = add_app_head_fields(root.children, b, app_base);
                // HDC2.0-4.3 表41 下行报文头长度应为 16,表43 上行应为 15;
                // 既非 16 又非 15 时在报文头长度值后内联异常再置解析失败(与 0x00E7 兜底分支同口径)
                if (hdr_len != 16 && hdr_len != 15) {
                    annotate_field(root.children, trl::L_en("报文头长度 [6b]"),
                                   trl::L(" (异常,规约应为 %1)").arg(QStringLiteral("16/15")));
                    parsed = false;
                    break;
                }
                // 表41/43: byte1 bits4-7 保留(移到头长守卫之后:头长不符时不渲染)
                {
                    MsduFieldNode r;
                    r.name = app_ia_rsv(4);
                    r.value = QString::number(get_bits(b, 1, 4, 4));
                    r.rel_start = app_base + 1; r.rel_len = 1;
                    root.children.append(r);
                }
                if (hdr_len == 16) {
                    // HDC2.0-4.3 表41/42 下行:报文序号(2-5) + 任务配置信息(6+):目的MAC/任务号/
                    // byte13(启动删除+协议类型+表类型+保留)/采集周期/数据项个数n/n×(标识4B+回复长度1B)
                    if (b.size() < 16) { add_truncated_node(root.children, truncated_note(16, b.size())); break; }
                    {
                        MsduFieldNode f;
                        f.name = trl::L_en("报文序号 [32b]");
                        f.value = QString::number(get_bits(b, 2, 0, 32));
                        f.rel_start = app_base + 2; f.rel_len = 4;
                        root.children.append(f);
                    }
                    auto& cfg = group(root.children, trl::L_en("任务配置信息"));
                    {
                        MsduFieldNode f;
                        f.name = trl::L_en("目的MAC地址");
                        f.value = mac_str(get_bits(b, 6, 0, 48));
                        f.rel_start = app_base + 6; f.rel_len = 6;
                        cfg.children.append(f);
                        f.name = trl::L_en("任务号");
                        const int task = (quint8)b[12];
                        f.value = QStringLiteral("%1 - %2").arg(task).arg(
                            task == static_cast<int>(GW_2026_TaskId::All) ? trl::L("全部任务") :
                            task <= static_cast<int>(GW_2026_TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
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
                            ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                            ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                        f.rel_start = app_base + 13; f.rel_len = 1;
                        cfg.children.append(f);
                        const int mtype = (b13 >> 4) & 0x3;
                        f.name = trl::L_en("表类型 [2b]");
                        f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                            mtype == static_cast<int>(GW_2026_MeterType::SinglePhase) ? trl::L("单相表") :
                            mtype == static_cast<int>(GW_2026_MeterType::ThreePhase) ? trl::L("三相表") :
                            mtype == static_cast<int>(GW_2026_MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
                        f.rel_start = app_base + 13; f.rel_len = 1;
                        cfg.children.append(f);
                        f.name = app_ia_rsv(2);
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
                            annotate_field(cfg.children, trl::L_en("数据项个数n"),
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
                    if (b.size() < 15) { add_truncated_node(root.children, truncated_note(15, b.size())); break; }
                    {
                        MsduFieldNode f;
                        f.name = trl::L_en("报文序号 [32b]");
                        f.value = QString::number(get_bits(b, 2, 0, 32));
                        f.rel_start = app_base + 2; f.rel_len = 4;
                        root.children.append(f);
                        f.name = trl::L_en("源MAC地址");
                        f.value = mac_str(get_bits(b, 6, 0, 48));
                        f.rel_start = app_base + 6; f.rel_len = 6;
                        root.children.append(f);
                        f.name = trl::L_en("任务号");
                        const int task = (quint8)b[12];
                        f.value = QStringLiteral("%1 - %2").arg(task).arg(
                            task == static_cast<int>(GW_2026_TaskId::All) ? trl::L("全部任务") :
                            task <= static_cast<int>(GW_2026_TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
                        f.rel_start = app_base + 12; f.rel_len = 1;
                        root.children.append(f);
                        const quint8 b13 = (quint8)b[13];
                        f.name = trl::L_en("启动/删除标志 [1b]");
                        f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                            (b13 & 0x1) ? trl::L("启用") : trl::L("删除"));
                        f.rel_start = app_base + 13; f.rel_len = 1;
                        root.children.append(f);
                        f.name = trl::L_en("结果 [1b]");
                        f.value = QStringLiteral("%1 - %2").arg((b13 >> 1) & 0x1).arg(
                            ((b13 >> 1) & 0x1) ? trl::L("设置失败") : trl::L("设置成功"));
                        f.rel_start = app_base + 13; f.rel_len = 1;
                        root.children.append(f);
                        f.name = app_ia_rsv(6);
                        f.value = QString::number((b13 >> 2) & 0x3F);
                        f.rel_start = app_base + 13; f.rel_len = 1;
                        root.children.append(f);
                        f.name = trl::L_en("采集周期");
                        f.value = QStringLiteral("%1 min").arg((quint8)b[14]);
                        f.rel_start = app_base + 14; f.rel_len = 1;
                        root.children.append(f);
                    }
                }
                break;
            }
            case GW_2026_AppBid::MINUTE_COLLECT_TASK_READ: {
                // 分钟采集任务数据读取(HDC2.0-4.3 表44/45):byte1 bit4 方向位(0下行/1上行)
                if (b.size() < 2) { parsed = false; break; }
                const int e3_hlen = add_app_head_fields(root.children, b, app_base);
                const bool down = get_bits(b, 1, 4, 1) == static_cast<int>(GW_2026_AppDirection::Downlink);
                add_hdr_len_anomaly(root.children, e3_hlen, down ? 20 : 23);
                add_dir_bit_node(root.children, b, app_base);
                // 表44/45: byte1 bits5-7 保留(上下行同位),紧跟方向位,截断时也显示
                {
                    MsduFieldNode r;
                    r.name = app_ia_rsv(3);
                    r.value = QString::number((int)get_bits(b, 1, 5, 3));
                    r.rel_start = app_base + 1; r.rel_len = 1;
                    root.children.append(r);
                }
                if (down) {
                    // HDC2.0-4.3 表44 下行:报文序号(2-5) + byte6(协议类型+电表类型+保留) +
                    // 目的MAC(7-12) + 任务号(13) + 冻结时刻(14-19)
                    if (b.size() < 20) { add_truncated_node(root.children, truncated_note(20, b.size())); break; }
                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [32b]");
                    f.value = QString::number(get_bits(b, 2, 0, 32));
                    f.rel_start = app_base + 2; f.rel_len = 4;
                    root.children.append(f);
                    const quint8 b6 = (quint8)b[6];
                    const int ptype = b6 & 0x7;
                    f.name = trl::L_en("协议类型 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                        ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                        ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    const int mtype = (b6 >> 3) & 0x3;
                    f.name = trl::L_en("电表类型 [2b]");
                    f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                        mtype == static_cast<int>(GW_2026_MeterType::SinglePhase) ? trl::L("单相") :
                        mtype == static_cast<int>(GW_2026_MeterType::ThreePhase) ? trl::L("三相") :
                        mtype == static_cast<int>(GW_2026_MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    f.name = app_ia_rsv(3);
                    f.value = QString::number((b6 >> 5) & 0x7);
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("目的MAC地址");
                    f.value = mac_str(get_bits(b, 7, 0, 48));
                    f.rel_start = app_base + 7; f.rel_len = 6;
                    root.children.append(f);
                    f.name = trl::L_en("任务号");
                    f.value = QString::number((quint8)b[13]);
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时刻 [BCD]");
                    f.value = bcd_timestamp(b.mid(14, 6));
                    f.rel_start = app_base + 14; f.rel_len = 6;
                    root.children.append(f);
                } else {
                    // HDC2.0-4.3 表45 上行:报文序号(2-5) + byte6(协议类型+电表类型+响应结果) +
                    // 源MAC(7-12) + 任务号(13) + 冻结时刻(14-19) + 报文条数(20) + 数据长度(21-22) + 数据内容
                    if (b.size() < 23) { add_truncated_node(root.children, truncated_note(23, b.size())); break; }

                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [32b]");
                    f.value = QString::number(get_bits(b, 2, 0, 32));
                    f.rel_start = app_base + 2; f.rel_len = 4;
                    root.children.append(f);
                    const quint8 b6 = (quint8)b[6];
                    const int ptype = b6 & 0x7;
                    f.name = trl::L_en("协议类型 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                        ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                        ptype == static_cast<int>(GW_2026_MinuteProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    const int mtype = (b6 >> 3) & 0x3;
                    f.name = trl::L_en("电表类型 [2b]");
                    f.value = QStringLiteral("%1 - %2").arg(mtype).arg(
                        mtype == static_cast<int>(GW_2026_MeterType::SinglePhase) ? trl::L("单相") :
                        mtype == static_cast<int>(GW_2026_MeterType::ThreePhase) ? trl::L("三相") :
                        mtype == static_cast<int>(GW_2026_MeterType::Other) ? trl::L("其他表计") : trl::L("保留"));
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    const int rslt = (b6 >> 5) & 0x7;
                    f.name = trl::L_en("响应结果 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(rslt).arg(
                        rslt == static_cast<int>(GW_2026_CollectResult::Success) ? trl::L("响应成功") :
                        rslt == static_cast<int>(GW_2026_CollectResult::TaskNotFound) ? trl::L("任务不存在") :
                        rslt == static_cast<int>(GW_2026_CollectResult::NoFrozenData) ? trl::L("无冻结数据") :
                        rslt == static_cast<int>(GW_2026_CollectResult::OtherReason) ? trl::L("其他原因") : trl::L("保留"));
                    f.rel_start = app_base + 6; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("源MAC地址");
                    f.value = mac_str(get_bits(b, 7, 0, 48));
                    f.rel_start = app_base + 7; f.rel_len = 6;
                    root.children.append(f);
                    f.name = trl::L_en("任务号");
                    f.value = QString::number((quint8)b[13]);
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时刻 [BCD]");
                    f.value = bcd_timestamp(b.mid(14, 6));
                    f.rel_start = app_base + 14; f.rel_len = 6;
                    root.children.append(f);
                    f.name = trl::L_en("报文条数");
                    f.value = QString::number((quint8)b[20]);
                    f.rel_start = app_base + 20; f.rel_len = 1;
                    root.children.append(f);
                    const int e3_dlen = (int)(quint16)get_bits(b, 21, 0, 16);
                    f.name = trl::L_en("数据长度 [16b]");
                    f.value = QString::number(e3_dlen);
                    f.rel_start = app_base + 21; f.rel_len = 2;
                    root.children.append(f);
                    // 数据内容按数据长度(21-22)定界
                    const int e3_avail = qMin(e3_dlen, (int)b.size() - 23);
                    f.name = trl::L_en("数据内容");
                    f.value = QString(b.mid(23, e3_avail).toHex(' '));
                    f.rel_start = app_base + 23; f.rel_len = e3_avail;
                    f.name = app_field_size::annotate(f.name, false, f.rel_len, f.rel_len, true);   // 变长字节串「[NB]」
                    root.children.append(f);
                    if (e3_dlen > e3_avail) {
                        add_truncated_node(root.children, truncated_note(23 + e3_dlen, b.size()));
                    } else if (e3_dlen < (int)b.size() - 23) {
                        annotate_field(root.children, trl::L_en("数据长度 [16b]"),
                                       trl::L(" (异常,实际余量 %1)").arg(b.size() - 23));
                    }
                }
                break;
            }
            case GW_2026_AppBid::MULTI_USER_AGGREGATE_FRAME: {
                // 多用户应用聚合帧(HDC2.0-4.3 表58/59):保留(2) + 聚合帧数量(3) + DATA域
                // n×(目的地址6B + 长度L 2B + DATA L B)
                if (b.size() < 4) { parsed = false; break; }
                const int e5_hlen = add_app_head_fields(root.children, b, app_base);
                add_hdr_len_anomaly(root.children, e5_hlen, 4);
                MsduFieldNode f;
                f.name = app_ia_rsv(4);
                f.value = QString::number((int)get_bits(b, 1, 4, 4));
                f.rel_start = app_base + 1; f.rel_len = 1;
                root.children.append(f);
                f.name = app_ia_rsv(8);
                f.value = QString::number((quint8)b[2]);
                f.rel_start = app_base + 2; f.rel_len = 1;
                root.children.append(f);
                const int n = (quint8)b[3];
                f.name = trl::L_en("聚合帧数量");
                f.value = QString::number(n);
                f.rel_start = app_base + 3; f.rel_len = 1;
                root.children.append(f);
                int off = 4;
                int i = 0;
                for (; i < n && off + 8 <= b.size(); ++i) {
                    auto& ag = group(root.children, trl::L_en("聚合帧[%1]").arg(i + 1));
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
                    add_truncated_node(root.children, truncated_note(off + 8, b.size()));
                break;
            }
            case GW_2026_AppBid::TEMP_ALARM_THRESHOLD_CONFIG: {
                // 告警温度门限配置(HDC2.0-4.3 §5.17)。端口号 0x11 / 安全机制非明文整体回退已在 switch 之前
                // 与 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8 一并判定(与 §5.2-§5.12 本组同口径)
                // 上行(§5.17.2)为表16 确认报文:byte1 bit4 方向位=1 时按表16 解析(下行该位为保留=0)
                if (try_uplink_confirm(root.children, b, app_base)) break;
                // 下行按表60,口径同 §5.2-§5.12 按规约解析的报文(app_spec_temp_threshold):
                // 非法字段标红 + 局部 hex,仅实际 < 报文头长度整体回退
                AppSpecCtx ctx(b, app_base);
                QVector<MsduFieldNode> e6;
                if (app_spec_temp_threshold(e6, ctx)) root.children += e6;
                else app_spec_fallback(root.children, ctx.why, b, app_base, false);
                break;
            }
            case GW_2026_AppBid::COLLECT_TASK_AGGREGATE_RW: {
                // 采集任务数据汇聚读取/设置(HDC2.0-4.3 表46-52)。
                // 设置下行(HDC2.0-4.3 表46/47):报文头长度 6;设置上行(HDC2.0-4.3 表48):报文头长度 15;
                // 读取下行(HDC2.0-4.3 表49/50):报文头长度 4 + 方向位(1,4)=0;
                // 读取上行(HDC2.0-4.3 表51/52):报文头长度 14 + 方向位(1,4)=1 + 数据压缩标志(1,5-7)。
                // 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3。
                if (b.size() < 2) { parsed = false; break; }
                const int hdr_len = add_app_head_fields(root.children, b, app_base);
                const bool dir_bit = get_bits(b, 1, 4, 1) != static_cast<int>(GW_2026_AppDirection::Downlink);
                const bool set_down = hdr_len == 6;
                const bool read_down = hdr_len == 4 && !dir_bit;
                if (set_down) {
                    // HDC2.0-4.3 表46/47 设置下行:报文序号(2-5) + 电表MAC(6-11) + 任务号(12) +
                    // byte13(添加删除+协议类型+设备类型+任务类型+保留) + 采集周期(14) + 数据项(15+)
                    if (b.size() < 16) { add_truncated_node(root.children, truncated_note(16, b.size())); break; }
                    // 表46: byte1 bits4-7 保留
                    {
                        MsduFieldNode r;
                        r.name = app_ia_rsv(4);
                        r.value = QString::number(get_bits(b, 1, 4, 4));
                        r.rel_start = app_base + 1; r.rel_len = 1;
                        root.children.append(r);
                    }

                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [32b]");
                    f.value = QString::number(get_bits(b, 2, 0, 32));
                    f.rel_start = app_base + 2; f.rel_len = 4;
                    root.children.append(f);
                    // HDC2.0-4.3 5.14(表46-56)的「电表MAC地址」「抄读表MAC地址」按电表地址语义小端反序显示,
                    // 与 5.13(表41-45)源/目的 MAC 的帧序口径不同:规范未写明本组字节序,暂按电表地址处理;
                    // 本组其余 MAC 字段同此口径。
                    f.name = trl::L_en("电表MAC地址");
                    f.value = meter_addr_str(get_bits(b, 6, 0, 48));
                    f.rel_start = app_base + 6; f.rel_len = 6;
                    root.children.append(f);
                    f.name = trl::L_en("任务号");
                    const int task = (quint8)b[12];
                    f.value = QStringLiteral("%1 - %2").arg(task).arg(
                        task == static_cast<int>(GW_2026_TaskId::All) ? trl::L("全部任务") :
                        task <= static_cast<int>(GW_2026_TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
                    f.rel_start = app_base + 12; f.rel_len = 1;
                    root.children.append(f);
                    const quint8 b13 = (quint8)b[13];
                    f.name = trl::L_en("添加/删除标志 [1b]");
                    f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                        (b13 & 0x1) ? trl::L("添加") : trl::L("删除"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    const int ptype = (b13 >> 1) & 0x7;
                    f.name = trl::L_en("协议类型 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                        ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                        ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    const int dtype = (b13 >> 4) & 0x3;
                    f.name = trl::L_en("设备类型 [2b]");
                    f.value = QStringLiteral("%1 - %2").arg(dtype).arg(
                        dtype == static_cast<int>(GW_2026_DeviceType::Meter) ? trl::L("电表") :
                        dtype == static_cast<int>(GW_2026_DeviceType::Module) ? trl::L("模块") : trl::L("保留"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("任务类型 [1b]");
                    f.value = QStringLiteral("%1 - %2").arg((b13 >> 6) & 0x1).arg(
                        ((b13 >> 6) & 0x1) ? trl::L("主动上报") : trl::L("被动抄读"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = app_ia_rsv(1);
                    f.value = QString::number((b13 >> 7) & 0x1);
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    // 表47: 任务类型=主动上报时该字段为采集周期(单位 15 秒);被动采集时无实际意义
                    f.name = trl::L_en("采集周期");
                    f.value = QStringLiteral("%1 ×15s").arg((quint8)b[14]);
                    if (((b13 >> 6) & 0x1) == 0) f.value += trl::L(" (被动采集,无实际意义)");
                    f.rel_start = app_base + 14; f.rel_len = 1;
                    root.children.append(f);
                    const int n = (quint8)b[15];
                    f.name = trl::L_en("数据项个数n");
                    f.value = QString::number(n);
                    f.rel_start = app_base + 15; f.rel_len = 1;
                    root.children.append(f);
                    int off = 16;
                    int i = 0;
                    for (; i < n && off + 5 <= b.size(); ++i) {
                        auto& ig = group(root.children, trl::L_en("数据项[%1]").arg(i + 1));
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
                        add_truncated_node(root.children,
                            truncated_note(off + 5 * (n - i), b.size()));
                } else if (read_down) {
                    // HDC2.0-4.3 表49/50 读取下行:报文序号(2-3,16b) + 冻结时标(4-9) + 抄读表个数(10) +
                    // 每表:MAC 6B + 任务个数 1B + 任务号列表
                    if (b.size() < 11) { add_truncated_node(root.children, truncated_note(11, b.size())); break; }
                    add_dir_bit_node(root.children, b, app_base);
                    // 表49: byte1 bit4 方向位(0=下行), bits5-7 保留
                    {
                        MsduFieldNode r;
                        r.name = app_ia_rsv(3);
                        r.value = QString::number(get_bits(b, 1, 5, 3));
                        r.rel_start = app_base + 1; r.rel_len = 1;
                        root.children.append(r);
                    }

                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [16b]");
                    f.value = QString::number(get_bits(b, 2, 0, 16));
                    f.rel_start = app_base + 2; f.rel_len = 2;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时标 [BCD]");
                    f.value = bcd_timestamp(b.mid(4, 6));
                    f.rel_start = app_base + 4; f.rel_len = 6;
                    root.children.append(f);
                    const int n = (quint8)b[10];
                    f.name = trl::L_en("抄读表个数");
                    f.value = QString::number(n);
                    f.rel_start = app_base + 10; f.rel_len = 1;
                    root.children.append(f);
                    int off = 11;
                    int i = 0;
                    bool inner_trunc = false;
                    for (; i < n && off + 7 <= b.size(); ++i) {
                        auto& mg = group(root.children, trl::L_en("抄读表[%1]").arg(i + 1));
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
                        add_truncated_node(root.children, truncated_note(off + 7, b.size()));
                } else if (hdr_len == 15) {
                    // HDC2.0-4.3 表48 设置上行:报文序号(2-5) + 电表MAC(6-11) + 任务号(12) +
                    // byte13(添加删除+结果+保留) + 采集周期(14)
                    if (b.size() < 15) { add_truncated_node(root.children, truncated_note(15, b.size())); break; }
                    // 表48: byte1 bits4-7 保留
                    {
                        MsduFieldNode r;
                        r.name = app_ia_rsv(4);
                        r.value = QString::number(get_bits(b, 1, 4, 4));
                        r.rel_start = app_base + 1; r.rel_len = 1;
                        root.children.append(r);
                    }

                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [32b]");
                    f.value = QString::number(get_bits(b, 2, 0, 32));
                    f.rel_start = app_base + 2; f.rel_len = 4;
                    root.children.append(f);
                    // 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
                    f.name = trl::L_en("电表MAC地址");
                    f.value = meter_addr_str(get_bits(b, 6, 0, 48));
                    f.rel_start = app_base + 6; f.rel_len = 6;
                    root.children.append(f);
                    f.name = trl::L_en("任务号");
                    const int task = (quint8)b[12];
                    f.value = QStringLiteral("%1 - %2").arg(task).arg(
                        task == static_cast<int>(GW_2026_TaskId::All) ? trl::L("全部任务") :
                        task <= static_cast<int>(GW_2026_TaskId::MaxValid)   ? trl::L("有效") : trl::L("保留"));
                    f.rel_start = app_base + 12; f.rel_len = 1;
                    root.children.append(f);
                    const quint8 b13 = (quint8)b[13];
                    f.name = trl::L_en("添加/删除标志 [1b]");
                    f.value = QStringLiteral("%1 - %2").arg(b13 & 0x1).arg(
                        (b13 & 0x1) ? trl::L("添加") : trl::L("删除"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("结果 [1b]");
                    f.value = QStringLiteral("%1 - %2").arg((b13 >> 1) & 0x1).arg(
                        ((b13 >> 1) & 0x1) ? trl::L("设置失败") : trl::L("设置成功"));
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = app_ia_rsv(6);
                    f.value = QString::number((b13 >> 2) & 0x3F);
                    f.rel_start = app_base + 13; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("采集周期");   // 表48: 单位 15 秒(无条件)
                    f.value = QStringLiteral("%1 ×15s").arg((quint8)b[14]);
                    f.rel_start = app_base + 14; f.rel_len = 1;
                    root.children.append(f);
                } else if (dir_bit && hdr_len == 14) {
                    // HDC2.0-4.3 表51/52 读取上行:byte1(方向位+数据压缩标志) + 报文序号(2-3) +
                    // 冻结时标(4-9) + CRC16(10-11) + 响应数据整体长度(12-13) + 电表响应数据(14+)
                    if (b.size() < 14) { add_truncated_node(root.children, truncated_note(14, b.size())); break; }
                    add_dir_bit_node(root.children, b, app_base);
                    const int comp = (int)get_bits(b, 1, 5, 3);
                    MsduFieldNode f;
                    f.name = trl::L_en("数据压缩标志 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(comp).arg(
                        comp == static_cast<int>(GW_2026_CompressMode::Disabled) ? trl::L("不启用") :
                        comp == static_cast<int>(GW_2026_CompressMode::Lz4) ? trl::L("LZ4算法") :
                        comp == static_cast<int>(GW_2026_CompressMode::Lzma) ? trl::L("LZMA") : trl::L("保留"));
                    f.rel_start = app_base + 1; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("报文序号 [16b]");
                    f.value = QString::number(get_bits(b, 2, 0, 16));
                    f.rel_start = app_base + 2; f.rel_len = 2;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时标 [BCD]");
                    f.value = bcd_timestamp(b.mid(4, 6));
                    f.rel_start = app_base + 4; f.rel_len = 6;
                    root.children.append(f);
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
                        root.children.append(f);
                    }
                    const int resp_len = (int)(quint16)((quint8)b[12] | ((quint16)(quint8)b[13] << 8));
                    f.name = trl::L_en("响应数据整体长度 [16b]");
                    f.value = QString::number(resp_len);
                    f.rel_start = app_base + 12; f.rel_len = 2;
                    root.children.append(f);
                    if (resp_len != b.size() - 14) {
                        // 声明长度与实际电表响应数据区长度不符(防御性标注,不截断解析)
                        annotate_field(root.children, trl::L_en("响应数据整体长度 [16b]"),
                                       trl::L(" (异常,实际 %1)").arg(b.size() - 14));
                    }
                    if (comp == static_cast<int>(GW_2026_CompressMode::Disabled) && b.size() > 14) {
                        // 未压缩:按HDC2.0-4.3 表52 只解析首个电表的首个任务与首个数据项;
                        // 表52 未给任务内数据项个数,帧内无法唯一确定任务内数据项结束位置,
                        // 也不足以确定后续电表边界,故不猜测边界:其余字节一律以任务[*]/
                        // 数据项[*]占位展示(用户 2026-12-05 裁定,按简单彻底的方案)。
                        int off = 14;
                        if (off + 8 <= b.size()) {
                            auto& mg = group(root.children, trl::L_en("电表[%1]响应").arg(1));
                            const quint8 b0 = (quint8)b[off];
                            MsduFieldNode f2;
                            const int ptype = b0 & 0xF;
                            f2.name = trl::L_en("协议类型 [4b]");
                            f2.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                                ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                                ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                            f2.rel_start = app_base + off; f2.rel_len = 1;
                            mg.children.append(f2);
                            f2.name = trl::L_en("设备类型 [1b]");
                            f2.value = QStringLiteral("%1 - %2").arg((b0 >> 4) & 0x1).arg(
                                ((b0 >> 4) & 0x1) ? trl::L("模块") : trl::L("电表"));
                            f2.rel_start = app_base + off; f2.rel_len = 1;
                            mg.children.append(f2);
                            f2.name = app_ia_rsv(3);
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
                                        rslt == static_cast<int>(GW_2026_CollectResult::Success) ? trl::L("响应成功") :
                                        rslt == static_cast<int>(GW_2026_CollectResult::TaskNotFound) ? trl::L("任务不存在") :
                                        rslt == static_cast<int>(GW_2026_CollectResult::NoFrozenData) ? trl::L("无冻结数据") : trl::L("保留"));
                                    f3.rel_start = app_base + off + 1; f3.rel_len = 1;
                                    tg.children.append(f3);
                                    off += 2;
                                    // 只解析首个数据项:长度由帧内声明,读前先做边界检查,
                                    // 声明长度超出剩余字节时不得越界读,只附截断说明并消费余下字节。
                                    // 结果非 0(任务不存在/无冻结数据)时任务后无数据项。
                                    if (rslt == static_cast<int>(GW_2026_CollectResult::Success)) {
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
                                auto& pg = group(root.children, trl::L_en("电表[*]响应"));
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
                            add_truncated_node(root.children,
                                truncated_note(off + 8, b.size()));   // 剩余字节不足一条电表响应(8B)
                    } else if (comp != static_cast<int>(GW_2026_CompressMode::Disabled) && b.size() > 14) {
                        // 压缩载荷:仅标注算法,不做解压(无 LZ4/LZMA 依赖)
                        MsduFieldNode f2;
                        f2.name = trl::L_en("电表响应数据(压缩)");
                        f2.value = QStringLiteral("%1 - %2")
                                       .arg(QString(b.mid(14).toHex(' ')))
                                       .arg(comp == static_cast<int>(GW_2026_CompressMode::Lz4) ? trl::L("LZ4算法") : trl::L("LZMA"));
                        f2.rel_start = app_base + 14; f2.rel_len = b.size() - 14;
                        f2.name = app_field_size::annotate(f2.name, false, f2.rel_len, f2.rel_len, true);   // 变长字节串「[NB]」
                        root.children.append(f2);
                    }
                } else {
                    // 不是 6/15/4/14 之一:报文头长度与任何分支不符
                    annotate_field(root.children, trl::L_en("报文头长度 [6b]"),
                                   trl::L(" (异常,规约应为 %1)").arg(QStringLiteral("6/15/4/14")));
                    parsed = false;
                }
                break;
            }
            case GW_2026_AppBid::DATA_ITEM_AGGREGATE_READ: {
                // 数据项抄读汇聚(HDC2.0-4.3 表53-56)。下行(HDC2.0-4.3 表53/54):报文序号(2-3) + 冻结时标(4-9) +
                // 抄读表个数(10) + 每表:MAC 6B + 数据项个数 1B + n×数据项标识 1B;
                // 上行(HDC2.0-4.3 表55/56):同 0x00E7 读取上行结构(方向位+压缩标志+序号+时标+CRC16+长度+响应)。
                // HDC2.0-4.3 表55 报文头长度标注 12 与字段布局 14 字节不一致;按字段布局取 14(与同布局的表51 一致)。
                // 上下行以方向位(1,4)区分,不依赖报文头长度。
                if (b.size() < 2) { parsed = false; break; }
                const int e8_hlen = add_app_head_fields(root.children, b, app_base);
                const bool dir_bit = get_bits(b, 1, 4, 1) != static_cast<int>(GW_2026_AppDirection::Downlink);
                // 表53(下行)头长 4;表55(上行)按字段布局 byte0-13 共 14(按字段布局计数);
                // 按字段顺序解析(不依赖头长),此处仅记录异常
                add_hdr_len_anomaly(root.children, e8_hlen, dir_bit ? 14 : 4);
                add_dir_bit_node(root.children, b, app_base);
                if (!dir_bit) {
                    // HDC2.0-4.3 表53/54 下行
                    if (b.size() < 11) { add_truncated_node(root.children, truncated_note(11, b.size())); break; }
                    // 表53: byte1 bit4 方向位(0=下行), bits5-7 保留
                    {
                        MsduFieldNode r;
                        r.name = app_ia_rsv(3);
                        r.value = QString::number(get_bits(b, 1, 5, 3));
                        r.rel_start = app_base + 1; r.rel_len = 1;
                        root.children.append(r);
                    }

                    MsduFieldNode f;
                    f.name = trl::L_en("报文序号 [16b]");
                    f.value = QString::number(get_bits(b, 2, 0, 16));
                    f.rel_start = app_base + 2; f.rel_len = 2;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时标 [BCD]");
                    f.value = bcd_timestamp(b.mid(4, 6));
                    f.rel_start = app_base + 4; f.rel_len = 6;
                    root.children.append(f);
                    const int n = (quint8)b[10];
                    f.name = trl::L_en("抄读表个数");
                    f.value = QString::number(n);
                    f.rel_start = app_base + 10; f.rel_len = 1;
                    root.children.append(f);
                    int off = 11;
                    int i = 0;
                    bool inner_trunc = false;
                    for (; i < n && off + 7 <= b.size(); ++i) {
                        auto& mg = group(root.children, trl::L_en("抄读表[%1]").arg(i + 1));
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
                        add_truncated_node(root.children, truncated_note(off + 7, b.size()));
                } else if (dir_bit) {
                    // HDC2.0-4.3 表55/56 上行:byte1(方向位+数据压缩标志) + 报文序号(2-3) +
                    // 冻结时标(4-9) + CRC16(10-11) + 响应数据整体长度(12-13) + 电表响应(14+)
                    if (b.size() < 14) { add_truncated_node(root.children, truncated_note(14, b.size())); break; }
                    const int comp = (int)get_bits(b, 1, 5, 3);
                    MsduFieldNode f;
                    f.name = trl::L_en("数据压缩标志 [3b]");
                    f.value = QStringLiteral("%1 - %2").arg(comp).arg(
                        comp == static_cast<int>(GW_2026_CompressMode::Disabled) ? trl::L("不启用") :
                        comp == static_cast<int>(GW_2026_CompressMode::Lz4) ? trl::L("LZ4算法") :
                        comp == static_cast<int>(GW_2026_CompressMode::Lzma) ? trl::L("LZMA") : trl::L("保留"));
                    f.rel_start = app_base + 1; f.rel_len = 1;
                    root.children.append(f);
                    f.name = trl::L_en("报文序号 [16b]");
                    f.value = QString::number(get_bits(b, 2, 0, 16));
                    f.rel_start = app_base + 2; f.rel_len = 2;
                    root.children.append(f);
                    f.name = trl::L_en("冻结时标 [BCD]");
                    f.value = bcd_timestamp(b.mid(4, 6));
                    f.rel_start = app_base + 4; f.rel_len = 6;
                    root.children.append(f);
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
                        root.children.append(f);
                    }
                    const int resp_len = (int)(quint16)((quint8)b[12] | ((quint16)(quint8)b[13] << 8));
                    f.name = trl::L_en("响应数据整体长度 [16b]");
                    f.value = QString::number(resp_len);
                    f.rel_start = app_base + 12; f.rel_len = 2;
                    root.children.append(f);
                    if (resp_len != b.size() - 14) {
                        // 声明长度与实际电表响应数据区长度不符(防御性标注,不截断解析)
                        annotate_field(root.children, trl::L_en("响应数据整体长度 [16b]"),
                                       trl::L(" (异常,实际 %1)").arg(b.size() - 14));
                    }
                    if (comp == static_cast<int>(GW_2026_CompressMode::Disabled) && b.size() > 14) {
                        // HDC2.0-4.3 表56 未压缩:电表N响应 = byte0(协议/设备类型) + MAC(1-6) + 数据项个数(7)
                        // + n×(长度1B + 数据)
                        int off = 14;
                        int mi = 0;
                        while (off + 8 <= b.size()) {
                            auto& mg = group(root.children, trl::L_en("电表[%1]响应").arg(mi + 1));
                            const quint8 b0 = (quint8)b[off];
                            MsduFieldNode f2;
                            const int ptype = b0 & 0xF;
                            f2.name = trl::L_en("协议类型 [4b]");
                            f2.value = QStringLiteral("%1 - %2").arg(ptype).arg(
                                ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt645_2007) ? trl::L("DL/T 645—2007") :
                                ptype == static_cast<int>(GW_2026_AggregateProtocol::Dlt698_45) ? trl::L("DL/T 698.45") : trl::L("保留"));
                            f2.rel_start = app_base + off; f2.rel_len = 1;
                            mg.children.append(f2);
                            f2.name = trl::L_en("设备类型 [1b]");
                            f2.value = QStringLiteral("%1 - %2").arg((b0 >> 4) & 0x1).arg(
                                ((b0 >> 4) & 0x1) ? trl::L("模块") : trl::L("电表"));
                            f2.rel_start = app_base + off; f2.rel_len = 1;
                            mg.children.append(f2);
                            f2.name = app_ia_rsv(3);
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
                            add_truncated_node(root.children,
                                truncated_note(off + 8, b.size()));   // 剩余字节不足一条电表响应(8B)
                    } else if (comp != static_cast<int>(GW_2026_CompressMode::Disabled) && b.size() > 14) {
                        MsduFieldNode f2;
                        f2.name = trl::L_en("电表响应数据(压缩)");
                        f2.value = QStringLiteral("%1 - %2")
                                       .arg(QString(b.mid(14).toHex(' ')))
                                       .arg(comp == static_cast<int>(GW_2026_CompressMode::Lz4) ? trl::L("LZ4算法") : trl::L("LZMA"));
                        f2.rel_start = app_base + 14; f2.rel_len = b.size() - 14;
                        f2.name = app_field_size::annotate(f2.name, false, f2.rel_len, f2.rel_len, true);   // 变长字节串「[NB]」
                        root.children.append(f2);
                    }
                }
                break;
            }
            default:
                parsed = false;
                break;
        }
        // 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8(原内联标注分支,Lua decode_ia 同口径):建完后统一补
        // 比特位/字节数标注;未按格式解析时补的「Payload」原文构造处标「[NB]」
        if (!spec_id && !sec_fallback) {
            switch (static_cast<GW_2026_AppBid>(business_id)) {
            case GW_2026_AppBid::UNIDIRECTIONAL_SERVICE: case GW_2026_AppBid::MINUTE_COLLECT_TASK_CONFIG: case GW_2026_AppBid::MINUTE_COLLECT_TASK_READ: case GW_2026_AppBid::MULTI_USER_AGGREGATE_FRAME: case GW_2026_AppBid::COLLECT_TASK_AGGREGATE_RW: case GW_2026_AppBid::DATA_ITEM_AGGREGATE_READ:
                app_field_size::annotate_tree(root.children, rsv_from);
                break;
            default: break;
            }
        }
        if (!parsed) {
            // 未实现/未识别 ID:APP 载荷统一 hex 原文(0x0008 事件上报保留专属名)
            MsduFieldNode raw;
            raw.name = (business_id == static_cast<quint16>(GW_2026_AppBid::EVENT_REPORT))
                ? QStringLiteral("EventPacket Payload")
                : QStringLiteral("Payload");
            raw.value = QString(b.toHex(' '));
            if (!b.isEmpty()) {   // 0 字节载荷不设高亮
                raw.rel_start = head_size + 4;   // msdu_body 在 body 起点 head_size + APP 头 4B
                raw.rel_len   = int(b.size());
            }
            app_field_size::annotate_raw(raw);   // 「Payload [NB]」/「EventPacket Payload [NB]」(0 字节不标)
            root.children.append(raw);
        }
        app_ia_rsv_number(root.children, rsv_from);
    } else if (static_cast<GW_2026_MsduType>(msdu_type) == GW_2026_MsduType::IP) {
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
                pa::warn("gw_2026:crc_fail", QStringLiteral("MSDU CRC32 stored=0x%1 calc=0x%2").arg(stored,8,16,QChar('0')).arg(calc,8,16,QChar('0')));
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

// ===== 版本回退(只在 GW_2026 会话的 HDC 1.0 委托帧上调用) =====
// HDC1.0-4.2 表59 管理消息类型止于 0x0000-0x000C/0x004F/0x0050-0x0055/0x0080,其余保留;
// HDC2.0-4.2 表40 新增 0x0011 信道评估请求 / 0x0012 信道评估拒绝 / 0x0013 分组请求 /
// 0x0014 分组确认 / 0x0015 信道评估参数更新,即「1.0 保留、2.0 定义」的 MMe。
// 反向(1.0 有、2.0 保留:0x0008 发现列表、0x0050-0x0055 路由/链路确认)不在此列。
bool GW_2026_MsduParser::is_hdc2_only_mme(quint16 mm_type) {
    switch (static_cast<GW_2026_MMeType>(mm_type)) {
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_REQ:
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_REJECT:
        case GW_2026_MMeType::MME_GROUP_REQ:
        case GW_2026_MMeType::MME_GROUP_CNF:
        case GW_2026_MMeType::MME_CHANNEL_ASSESS_PARAM_UPDATE:
            return true;
        default:
            return false;
    }
}

// 用户需求(2026-12-21):GW_2026 会话收到版本号=0(HDC 1.0)的帧,MMe 类型在 1.0 为保留值时
// 改按 HDC 2.0 定义尝试解析;2.0 也未定义保持现状。MSDU_BASE 两版字节坐标一致(HDC1.0-4.2 表4 / HDC2.0-4.2 表3,
// 仅保留位改名),MMe_BASE 同为 4B(MMType 16b LE + RSV 16b),故同一体流交给本解析器得到 2.0 的
// MMe 子树:用它替换 GW_2022 产出的「MMe: Unknown」分组及其后至 MSDU CRC32 前的节点
// (0x0015 的信道评估参数子树挂在顶层,一并替换),MSDU 头字段保留 1.0 口径。
// 命中的 MMe 分组标警告色(severity 2),值后附说明;MMType 子节点不重复警告色与说明(同信标
// ItemHead 口径);摘要中的 1.0 未知名换成 2.0 名。
// MSDU CRC32 FAIL(树已降级为证据节点)或任一侧无 MMe 分组时不动。
void GW_2026_MsduParser::apply_hdc1_fallback(MsduInfo& legacy, const QByteArray& body) {
    if (!legacy.present || body.isEmpty()) return;
    if (msdu_crc_state(legacy) == MsduCrcState::Fail) return;
    const MsduInfo v2 = parse(body);
    if (!v2.present || !is_hdc2_only_mme(v2.mme_type)) return;
    if ((legacy.mme_type & 0xFFu) != (v2.mme_type & 0xFFu)) return;   // 1.0 按 8bit 取类型
    if (msdu_crc_state(v2) == MsduCrcState::Fail) return;

    const auto find_mme = [](const QVector<MsduFieldNode>& t) {
        for (int i = 0; i < t.size(); ++i)
            if (t[i].name.startsWith(QLatin1String("MMe: "))) return i;
        return -1;
    };
    const auto find_end = [](const QVector<MsduFieldNode>& t, int from) {
        for (int i = from; i < t.size(); ++i)
            if (t[i].name == QLatin1String("MSDU CRC32")) return i;
        return int(t.size());
    };
    const int a0 = find_mme(legacy.tree);
    const int b0 = find_mme(v2.tree);
    if (a0 < 0 || b0 < 0) return;
    const int a1 = find_end(legacy.tree, a0);
    const int b1 = find_end(v2.tree, b0);

    const QString note = trl::L("（版本号为 HDC 1.0，此消息为 HDC 2.0 协议定义，按 HDC 2.0 解析）");
    QVector<MsduFieldNode> seg = v2.tree.mid(b0, b1 - b0);
    MsduFieldNode& grp = seg.first();
    grp.value    = note;
    grp.severity = static_cast<quint8>(GW_2026_FieldSeverity::Warning);
    legacy.tree.remove(a0, a1 - a0);
    for (int i = 0; i < seg.size(); ++i) legacy.tree.insert(a0 + i, seg[i]);

    // 摘要:1.0 未知名「Unknown(0xNN)」(gw_2022 mme_type_name 缺省)→ 2.0 名,保留其后的截断等后缀
    const QString unk = QStringLiteral("Unknown(0x%1)").arg(legacy.mme_type & 0xFFu, 2, 16, QChar('0'));
    if (legacy.summary.startsWith(unk))
        legacy.summary = v2.summary + legacy.summary.mid(unk.size());
    else if (legacy.summary.isEmpty())
        legacy.summary = v2.summary;
    legacy.mme_type = v2.mme_type;
}

// ===== i18n:文件级 中→英 显示词典(仅显示翻译;未命中回退中文) =====
namespace {

struct I18nReg {
    I18nReg() {
        // 版本回退说明(HDC 1.0 帧的 HDC 2.0 独有 MMe,apply_hdc1_fallback)
        trl::register_en("（版本号为 HDC 1.0，此消息为 HDC 2.0 协议定义，按 HDC 2.0 解析）",
                         "(HDC 1.0 Version: Message Defined in HDC 2.0, Decoded as HDC 2.0)");
        trl::register_en("上升沿", "Rising edge");
        trl::register_en("下降沿", "Falling edge");
        trl::register_en("(差值数量异常)", "(Diff Count Anomaly)");
        trl::register_en("相线1/2/3=%1/%2/%3, 总数量=%4(规约应为各相之和)",
                         "Line 1/2/3=%1/%2/%3, Total=%4 (spec: sum of lines)");
        trl::register_en("协议版本号 [6b]", "Protocol Version [6b]");
        trl::register_en("报文头长度 [6b]", "Header Length [6b]");
        trl::register_en(" (异常,规约应为 %1)", " (invalid, spec %1)");
        trl::register_en(" (异常,实际余量 %1)", " (invalid, actual remaining %1)");
        trl::register_en(" (异常,实际 %1)", " (invalid, actual %1)");
        trl::register_en(" (异常,规约最大 %1)", " (invalid, spec max %1)");
        trl::register_en(" (被动采集,无实际意义)", " (passive collection, not meaningful)");
        trl::register_en("网络诊断", "MMeDiagnose");
        trl::register_en("在位图(第%1字节)", "In Bitmap (Byte %1)");
        trl::register_en("Segment[%1]", "Segment[%1]");
        trl::register_en("Group[%1]", "Group[%1]");
        trl::register_en("不使用", "Unused");
        // 表41 设备类型 byte17:1=抄控器 2=融合终端本地通信单元 3-7 同表
        trl::register_en("抄控器", "Collector");
        trl::register_en("融合终端本地通信单元", "Fusion Terminal Local Comm Unit");
        trl::register_en("电表通信单元", "Meter Comm Unit");
        trl::register_en("中继器", "Repeater");
        trl::register_en("II型采集器", "Type II Data Collector");
        trl::register_en("I型采集器", "Type I Data Collector");
        trl::register_en("三相电表通信单元", "3-Phase Meter Comm Unit");
        // 表51 结果 byte0:0=变更成功,其他=保留
        trl::register_en("变更成功", "Change Succeeded");
        trl::register_en("保留", "Reserved");
        trl::register_en("BPSK", "BPSK");
        trl::register_en("QPSK", "QPSK");
        trl::register_en("16QAM", "16QAM");
        trl::register_en("Neighbor[%1] (位图 byte %2 bit %3)", "Neighbor[%1] (bitmap byte %2 bit %3)");
        trl::register_en("保留(0x08)", "Reserved(0x08)");
        trl::register_en("关联确认", "MMeAssocCnf");
        trl::register_en("关联汇总指示", "MMeAssocGatherInd");
        trl::register_en("关联请求", "MMeAssocReq");
        trl::register_en("信道评估请求", "MMeChannelAssessReq");
        trl::register_en("信道评估拒绝", "MMeChannelAssessReject");
        trl::register_en("信道评估参数更新", "MMeChannelAssessParamUpdate");
        trl::register_en("载荷调制参数 [5b]", "Payload Mod Param [5b]");
        trl::register_en("代理变更确认位图版", "MMeChangeProxyBitMapCnf");
        trl::register_en("代理变更确认", "MMeChangeProxyCnf");
        trl::register_en("代理变更请求", "MMeChangeProxyReq");
        trl::register_en("分组确认", "MMeGroupCnf");
        trl::register_en("分组请求", "MMeGroupReq");
        trl::register_en("心跳检测", "MMeHeartBeatCheck");
        trl::register_en("离线指示", "MMeLeaveInd");
        trl::register_en("网络冲突上报", "MMeNetworkConflictReport");
        trl::register_en("无线信道冲突上报", "MMeRFChannelConflictReport");
        trl::register_en("通信成功率上报", "MMeSuccessRateReport");
        trl::register_en("过零NTB采集指示", "MMeZeroCrossNTBCollectInd");
        trl::register_en("过零NTB上报", "MMeZeroCrossNTBReport");
        trl::register_en(" (RFDL 截断)", " (RFDL truncated)");
        trl::register_en(" (站点属性截断)", " (Station Attribute truncated)");
        trl::register_en(" (关联确认截断)", " (Assoc confirm truncated)");
        trl::register_en(" (关联请求截断)", " (Assoc Request truncated)");
        trl::register_en(" (代理变更确认截断)", " (Change Proxy Confirm truncated)");
        trl::register_en(" (关联汇总截断)", " (Assoc Gather truncated)");
        trl::register_en(" (信道冲突截断)", " (Channel Conflict truncated)");
        trl::register_en("发现列表消息", "Discovery List Message");
        trl::register_en("无线发现列表: STA %1", "RF Discovery List: STA %1");
        trl::register_en("载波发现列表: STA %1", "Carrier Discovery List: STA %1");
        trl::register_en("载波发现列表消息", "Carrier Discovery List Message");
        trl::register_en("信道评估参数更新", "MMeChannelAssessParamUpdate");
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
        // ===== 应用层字段树(HDC2.0-4.3 表2/16/41~60)显示词典 =====
        // 安全机制取值(HDC2.0-4.3 §5.1.2/表2)
        trl::register_en("明文传输", "Plaintext Transmission");
        trl::register_en("数据机密性保护", "Data Confidentiality Protection");
        trl::register_en("数据完整性保护", "Data Integrity Protection");
        trl::register_en("数据全面保护", "Full Data Protection");
        trl::register_en("安全机制 [4b]", "Security Mechanism [4b]");
        // 业务报文 ID 名称(HDC2.0-4.3 表2)
        trl::register_en("单向业务报文", "Unidirectional Service Message");
        trl::register_en("分钟采集任务配置", "Minute Collection Task Config");
        trl::register_en("分钟采集任务数据读取", "Minute Collection Task Data Read");
        trl::register_en("多用户应用聚合帧", "Multi-User Aggregate Frame");
        trl::register_en("告警温度门限配置", "Alarm Temperature Threshold Config");
        trl::register_en("采集任务数据汇聚读取/设置", "Collection Task Data Aggregation Read/Set");
        trl::register_en("数据项抄读汇聚", "Data Item Reading Aggregation");
        // HDC2.0-4.3 表41-56 采集任务配置/读取(0x00E2/0x00E3/0x00E7/0x00E8:任务号/任务类型/抄读表个数等)
        trl::register_en("任务号", "Task Number");
        trl::register_en("任务号%1", "Task Number %1");
        trl::register_en("任务类型 [1b]", "Task Type [1b]");
        trl::register_en("任务配置信息", "Task Config Info");
        trl::register_en("任务个数", "Task Count");
        trl::register_en("全部任务", "All Tasks");
        trl::register_en("抄读表[%1]", "Read Meter [%1]");
        trl::register_en("抄读表个数", "Read Meter Count");
        trl::register_en("采集周期", "Collection Period");
        trl::register_en("启动/删除标志 [1b]", "Start/Delete Flag [1b]");
        trl::register_en("添加/删除标志 [1b]", "Add/Delete Flag [1b]");
        trl::register_en("任务[%1]响应", "Task [%1] Response");
        trl::register_en("任务[*]响应", "Task [*] Response");
        trl::register_en("电表[*]响应", "Meter [*] Response");
        trl::register_en("电表[*]数据", "Meter [*] Data");
        trl::register_en("电表[%1]响应", "Meter [%1] Response");
        trl::register_en("聚合帧[%1]", "Aggregate Frame [%1]");
        trl::register_en("数据项[%1]", "Data Item [%1]");
        trl::register_en("数据项%1长度", "Data Item %1 Length");
        trl::register_en("数据项%1数据", "Data Item %1 Data");
        trl::register_en("数据项[*]数据", "Data Item [*] Data");
        trl::register_en("数据项标识%1", "Data Item ID %1");
        trl::register_en("响应结果", "Response Result");
        trl::register_en("响应成功", "Response OK");
        trl::register_en("任务不存在", "Task Not Found");
        trl::register_en("其他原因", "Other Reason");
        // HDC2.0-4.3 表43-45 电表类型与相线(0x00E2/0x00E3)
        trl::register_en("电表类型 [2b]", "Meter Type [2b]");
        trl::register_en("单相表", "Single-Phase Meter");
        trl::register_en("三相表", "Three-Phase Meter");
        trl::register_en("单相", "Single Phase");
        trl::register_en("三相", "Three Phase");
        trl::register_en("其他表计", "Other Meter");
        // HDC2.0-4.3 表43-45/50/51/54/55 冻结时刻/冻结时标(0x00E2/0x00E3/0x00E7/0x00E8)
        trl::register_en("冻结时标 [BCD]", "Freeze Timestamp [BCD]");
        trl::register_en("冻结时刻 [BCD]", "Freeze Time [BCD]");
        trl::register_en("无冻结数据", "No Freeze Data");
        // HDC2.0-4.3 表60 告警温度门限配置(0x00E6)
        trl::register_en("报警门限值 [BCD XXX.X ℃]", "Alarm Threshold [BCD XXX.X ℃]");
        trl::register_en("报警门限值 BCD 编码非法", "Invalid BCD in Alarm Threshold");
        // HDC2.0-4.3 表58 多用户应用聚合帧(0x00E5);报文序号为表16/表46-57 等共用
        trl::register_en("聚合帧数量", "Aggregate Frame Count");
        trl::register_en("报文序号 [16b]", "Message Sequence [16b]");
        trl::register_en("报文序号 [32b]", "Message Sequence [32b]");
        // HDC2.0-4.3 表41-56 设备类型/方向位;表16 确认报文(0x0020,及 0x0005/0x00E6 上行)
        trl::register_en("模块", "Module");
        trl::register_en("上行", "Uplink");
        trl::register_en("下行", "Downlink");
        trl::register_en("有效", "Valid");
        trl::register_en("不启用", "Not Enabled");
        trl::register_en("方向位 [1b]", "Direction Bit [1b]");
        trl::register_en("确认位 [1b]", "Confirm Bit [1b]");
        trl::register_en("上行报文格式", "Uplink Format");
        trl::register_en("确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)");
        // HDC2.0-4.3 表46-56 采集任务数据汇聚/数据项抄读汇聚(0x00E7/0x00E8)
        trl::register_en("数据项个数", "Data Item Count");
        trl::register_en("数据项个数n", "Data Item Count n");
        trl::register_en("数据项标识", "Data Item ID");
        trl::register_en("数据项回复长度", "Data Item Reply Length");
        trl::register_en("数据项1长度", "Data Item 1 Length");
        trl::register_en("数据项1数据", "Data Item 1 Data");
        trl::register_en("数据内容", "Data Content");
        // HDC2.0-4.3 表47/48/52 结果、表47 被动抄读/主动上报(0x00E7);表58 保留字节(0x00E5)
        trl::register_en("结果 [1b]", "Result [1b]");
        trl::register_en("被动抄读", "Passive Reading");
        trl::register_en("主动上报", "Active Report");
        // HDC2.0-4.3 表44/45 报文条数(0x00E3);表59 长度L/目的地址(0x00E5);各表 MAC 地址
        trl::register_en("报文条数", "Message Count");
        trl::register_en("长度L [16b]", "Length L [16b]");
        trl::register_en("源MAC地址", "Source MAC Address");
        trl::register_en("目的MAC地址", "Destination MAC Address");
        trl::register_en("电表MAC地址", "Meter MAC Address");
        trl::register_en("MAC地址", "MAC Address");
        trl::register_en("目的地址", "Destination Address");
        // HDC2.0-4.3 表43/48 设置结果、表47/48 添加/删除标志(0x00E2/0x00E7)
        trl::register_en("设置成功", "Set OK");
        trl::register_en("设置失败", "Set Failed");
        trl::register_en("删除", "Delete");
        trl::register_en("添加", "Add");
        // HDC2.0-4.3 表16 确认位 / 表42/43 启动/删除标志分支
        trl::register_en("确认", "ACK");
        trl::register_en("否认", "NACK");
        trl::register_en("启用", "Enabled");
        trl::register_en("电表响应数据(压缩)", "Meter Response Data (Compressed)");
        trl::register_en("响应数据整体长度 [16b]", "Response Data Total Length [16b]");
        trl::register_en("数据长度 [16b]", "Data Length [16b]");
        trl::register_en("响应结果 [3b]", "Response Result [3b]");
        // 转发数据(HDC2.0-4.3 表3/4/15/57)与协议类型(表41-56)
        trl::register_en("转发数据", "Forward Data");
        trl::register_en("转发数据长度 [12b]", "Forward Data Length [12b]");
        trl::register_en("协议类型 [4b]", "Protocol Type [4b]");
        trl::register_en("协议类型 [3b]", "Protocol Type [3b]");
        trl::register_en("转发数据的规约类型 [4b]", "Forward Data Protocol Type [4b]");
        trl::register_en("透明传输", "Transparent Transmission");
        // HDC2.0-4.3 表3/4/15/42-57 规约类型/协议类型中的 DL/T 规约
        trl::register_en("DL/T 645—2007", "DL/T 645—2007");
        trl::register_en("DL/T 698.45", "DL/T 698.45");
        // HDC2.0-4.3 表47/52/56 设备类型等通用字段
        trl::register_en("设备类型 [1b]", "Device Type [1b]");
        trl::register_en("设备类型 [2b]", "Device Type [2b]");
        trl::register_en("表类型 [2b]", "Meter Type [2b]");
        trl::register_en("电表", "Meter");
        // 压缩/CRC16 标注(0x00E7/0x00E8 上行)
        trl::register_en("数据压缩标志 [3b]", "Data Compression Flag [3b]");
        trl::register_en("LZ4算法", "LZ4 Algorithm");
        trl::register_en("LZMA", "LZMA");
        trl::register_en("CRC16校验 [MODBUS]", "CRC16 Check [MODBUS]");
        trl::register_en("DATA", "DATA");
        // ---- HDC2.0-4.3 §5.2-§5.12 按规约解析的应用层报文(app_spec_*) ----
        trl::register_en("载荷长度 %1 字节，按规约应为 %2 字节", "Payload Is %1 Bytes, Spec Requires %2 Bytes");
        trl::register_en("数据长度字段为 %1，实际剩余 %2 字节", "Data Length Field Is %1, but %2 Bytes Remain");
        trl::register_en("无法判定上下行(源/目的 TEI 均非 CCO)", "Cannot Determine Direction (Neither Source Nor Destination TEI Is CCO)");
        trl::register_en("未应答重试标志 [1b]", "No-Response Retry Flag [1b]");
        trl::register_en("不重试", "No Retry");
        trl::register_en("重试", "Retry");
        trl::register_en("否认重试标志 [1b]", "Deny Retry Flag [1b]");
        trl::register_en("最大重试次数 [2b]", "Max Retry Count [2b]");
        trl::register_en("应答状态 [4b]", "Response Status [4b]");
        trl::register_en("设备超时时间", "Device Timeout");
        trl::register_en(" (STA 单位 100ms，采集器单位 200ms)", " (STA unit 100ms, collector unit 200ms)");
        trl::register_en("报文间间隔 [10ms]", "Inter-Message Interval [10ms]");
        trl::register_en("报文应答状态 [16b]", "Message Response Status [16b]");
        trl::register_en("数据长度 [12b]", "Data Length [12b]");
        trl::register_en("数据(DATA)", "Data (DATA)");
        trl::register_en("事件数据长度 %1 字节，不足 HDC2.0-4.3 表12 固定部分 3 字节", "Event Data Is %1 Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 12 (3 Bytes)");
        trl::register_en("事件数据长度 %1 字节，不足 HDC2.0-4.3 表13 固定部分 3 字节", "Event Data Is %1 Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 13 (3 Bytes)");
        trl::register_en("电表个数 %1 与数据长度 %2 不符(HDC2.0-4.3 表13 应为 3+7×个数)", "Meter Count %1 Does Not Match Data Length %2 (HDC2.0-4.3 Table 13: 3+7×Count)");
        trl::register_en("温度越限事件数据长度 %1 字节，HDC2.0-4.3 表14 应为 9 字节", "Over-Temperature Event Data Is %1 Bytes, HDC2.0-4.3 Table 14 Requires 9 Bytes");
        trl::register_en("硬件 & 软件版本号", "Hardware & Software Version");
        trl::register_en("版本信息 BCD 编码非法", "Invalid BCD in Version Info");
        trl::register_en("上报温度 BCD 编码非法", "Invalid BCD in Reported Temperature");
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
        trl::register_en("事件数据", "Event Data");
        trl::register_en("STA上报事件类型", "STA Event Type");
        trl::register_en("停电事件(位图)", "Power-Off Event (Bitmap)");
        trl::register_en("上电事件(位图)", "Power-On Event (Bitmap)");
        trl::register_en("停电事件(地址)", "Power-Off Event (Address)");
        trl::register_en("上电事件(地址)", "Power-On Event (Address)");
        trl::register_en("温度越限事件", "Over-Temperature Event");
        trl::register_en("发生事件站点起始TEI", "Event Start TEI");
        trl::register_en("发生事件的节点位图", "Event Node Bitmap");
        trl::register_en("发生事件的电表个数", "Event Meter Count");
        trl::register_en("电表[%1]", "Meter[%1]");
        trl::register_en("电表地址", "Meter Address");
        trl::register_en("带电状态", "Power State");
        trl::register_en("停电", "Power Off");
        trl::register_en("未停电", "Powered");
        trl::register_en("发生事件站点地址", "Event Station Address");
        trl::register_en("上报温度", "Reported Temperature");
        trl::register_en("强制应答标志 [1b]", "Forced Response Flag [1b]");
        trl::register_en("STA 正在搜表不应答，搜表完成应答", "No Reply While STA Searching Meters, Reply When Done");
        trl::register_en("强制应答", "Forced Response");
        trl::register_en("从节点注册参数 [3b]", "Slave Registration Parameter [3b]");
        trl::register_en("状态字段 [1b]", "Status Field [1b]");
        trl::register_en("STA 搜表完成", "STA Meter Search Done");
        trl::register_en("STA 正在搜表", "STA Searching Meters");
        trl::register_en("电能表数量", "Meter Count");
        trl::register_en("产品类型", "Product Type");
        trl::register_en("电能表", "Electricity Meter");
        trl::register_en("设备地址", "Device Address");
        trl::register_en("设备ID", "Device ID");
        trl::register_en("电能表[%1]", "Meter[%1]");
        trl::register_en("规约类型", "Protocol Type");
        trl::register_en("模块类型 [4b]", "Module Type [4b]");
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
        trl::register_en("信息元素[%1]越界：需要 %2 字节，实际 %3 字节", "Info Element[%1] Out of Range: Needs %2 Bytes, Got %3");
        trl::register_en("信息元素 0x%1 数据长度 %2 与 HDC2.0-4.3 表22 规定 %3 字节不符", "Info Element 0x%1 Data Length %2 Does Not Match HDC2.0-4.3 Table 22 (%3 Bytes)");
        trl::register_en("信息数据列表元素个数", "Info Data List Element Count");
        trl::register_en("信息元素[%1]", "Info Element[%1]");
        trl::register_en("元素ID", "Element ID");
        trl::register_en("元素数据长度", "Element Data Length");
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
        trl::register_en("台区特征值 BCD 编码非法", "Invalid BCD in Area Feature Value");
        trl::register_en("第一出线报告数量", "Line 1 Report Count");
        trl::register_en("第二出线报告数量", "Line 2 Report Count");
        trl::register_en("第三出线报告数量", "Line 3 Report Count");
        trl::register_en("第%1出线", "Line %1");
        trl::register_en(" (单位 1/3125000 s)", " (unit 1/3125000 s)");
        trl::register_en("台区特征采集启动数据长度 %1 字节，HDC2.0-4.3 表30 应为 8 字节", "Feature Collection Start Data Is %1 Bytes, HDC2.0-4.3 Table 30 Requires 8 Bytes");
        trl::register_en("采集类型 %1 数据域应为空，实际 %2 字节", "Collection Type %1 Requires Empty Data, Got %2 Bytes");
        trl::register_en("台区判别结果信息数据长度 %1 字节，HDC2.0-4.3 表35 应为 10 字节", "Area Identification Result Data Is %1 Bytes, HDC2.0-4.3 Table 35 Requires 10 Bytes");
        trl::register_en("台区特征信息告知数据长度 %1 字节，不足 HDC2.0-4.3 表31 固定部分 8 字节", "Feature Notification Data Is %1 Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 31 (8 Bytes)");
        trl::register_en("台区特征信息序列%1不足 4 字节", "Feature Sequence %1 Shorter than 4 Bytes");
        trl::register_en("采集相位 0（三条出线均有效）：告知总数量 %1 应等于台区特征信息序列%2三条出线报告数量之和 %3", "Collection Phase 0 (All Three Lines Valid): Notified Total Count %1 Should Equal Feature Sequence %2 Line Report Count Sum %3");
        trl::register_en("采集相位 %1（仅第%1出线有效）：告知总数量 %2 应等于台区特征信息序列%3第%1出线报告数量 %4", "Collection Phase %1 (Only Line %1 Valid): Notified Total Count %2 Should Equal Feature Sequence %3 Line %1 Report Count %4");
        trl::register_en("非有效相线", "Not the Valid Phase Line");
        trl::register_en("台区特征信息告知数据长度 %1 字节，按序列计应为 %2 字节", "Feature Notification Data Is %1 Bytes, Sequences Require %2 Bytes");
        trl::register_en("采集相位 [2b]", "Collection Phase [2b]");
        trl::register_en("默认相位", "Default Phase");
        trl::register_en("CCO 第一出线相位", "CCO Line 1 Phase");
        trl::register_en("CCO 第二出线相位", "CCO Line 2 Phase");
        trl::register_en("CCO 第三出线相位", "CCO Line 3 Phase");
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
        trl::register_en("采集方式 [2b]", "Collection Mode [2b]");
        trl::register_en("下降沿采集", "Falling Edge");
        trl::register_en("上升沿采集", "Rising Edge");
        trl::register_en("双沿采集", "Both Edges");
        trl::register_en("告知总数量", "Notified Total Count");
        trl::register_en("起始采集NTB1", "Start Collection NTB1");
        trl::register_en("起始采集NTB2", "Start Collection NTB2");
        trl::register_en("ID长度N", "ID Length N");
        trl::register_en("ID类型 [3b]", "ID Type [3b]");
        trl::register_en("模块ID(同历史扩展协议兼容)", "Module ID (Legacy Extension Compatible)");
        trl::register_en("芯片ID", "Chip ID");
        trl::register_en("模块ID", "Module ID");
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
        trl::register_en("终端本地通信单元", "Terminal Local Communication Unit");
        trl::register_en("单相电表通信单元", "Single-Phase Meter Communication Unit");
        trl::register_en("I型采集器单元", "Type I Collector Unit");
        trl::register_en("报文序号 [8b]", "Message Sequence [8b]");
        trl::register_en("安全机制为 %1(非明文)，载荷不按明文结构解析", "Security Mechanism %1 (Not Plaintext), Payload Not Parsed as Plaintext");
        trl::register_en("报文端口号 0x%1 与 HDC2.0-4.3 表2 规定 0x%2 不符", "Port Number 0x%1 Does Not Match HDC2.0-4.3 Table 2 (0x%2)");
        trl::register_en("规约未定义该报文的上行格式", "Spec Defines No Uplink Format for This Message");
        trl::register_en("载荷长度 %1 字节，不足报文头长度 %2 字节", "Payload Is %1 Bytes, Shorter than the Header Length of %2 Bytes");
        trl::register_en("规约应为 %1", "Spec Requires %1");
        trl::register_en("未解析数据", "Unparsed Data");
        trl::register_en("多余字节", "Extra Bytes");
        trl::register_en("传输方向", "Transfer Direction");
        trl::register_en("数量 %1 需 %2 字节，实际剩余 %3 字节", "Count %1 Needs %2 Bytes, but %3 Bytes Remain");
        trl::register_en("电能表列表", "Meter List");
        trl::register_en("台区特征信息序列%1", "Feature Sequence %1");
        trl::register_en("前导 FE×%1", "Preamble FE×%1");
        trl::register_en("起始符", "Start Byte");
        trl::register_en("地址域 A0-A5", "Address A0-A5");
        trl::register_en("控制码 C", "Control Code C");
        trl::register_en("数据长度 L", "Data Length L");
        trl::register_en("数据域(+33H)", "Data Field (+33H)");
        trl::register_en("校验码 CS", "Checksum CS");
        trl::register_en("结束符", "End Byte");
        trl::register_en("校验结果", "Check Result");
        trl::register_en("校验正确", "Check Passed");
        trl::register_en("CS 计算值 %1，帧中 %2", "CS Calculated %1, Frame Has %2");
        meter_frame::register_i18n();   // 公共模块 Modbus / DLMS / 自动识别文案(common/meter_frame_tree.h)
        trl::register_en("帧不完整：需要 %1 字节，实际 %2 字节", "Incomplete Frame: Needs %1 Bytes, Got %2");
        trl::register_en("帧后多出 %1 字节", "%1 Extra Bytes After Frame");
        trl::register_en("第%1帧", "Frame %1");
        trl::register_en("声明 %1，实际帧结构为 %2", "Declared %1, Actual Frame Structure Is %2");
        trl::register_en("声明 %1，实际帧结构无法识别", "Declared %1, Frame Structure Not Recognized");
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
        trl::register_en("(回退为原文)", "(Raw Fallback)");
    }
};
const I18nReg g_i18n_reg_msdu;

}  // namespace
