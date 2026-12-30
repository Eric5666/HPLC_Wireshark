/// @file beaconparser.cpp
/// @brief BEACON 帧载荷区解析器实现(独立帧解析模块,beaconparser.pri)
/// @details 输入 MPDU(payload_for_log,自 FrameType 起含 16B FC),按 HDC 2.0 4-2
///          表21/表37 解析载荷区:固定头 + 信标管理信息(条目)/PB Padding/
///          载荷 CRC32/PB CRC24。字段树复用 MsduFieldNode(见 bplcframe.h),
///          公共字段工具见 fieldspec.h。
#include "gw_2026_beacon_parser.h"
#include "gw_2026_pb_table.h"
#include "gw_2026_msdu_parser.h"
#include "common/fieldspec.h"
#include "crc.h"
#include "i18n.h"
#include <QtEndian>
#include <cstdint>
#include <functional>

// ================= BEACON 载荷区(MPDU_BEACON_LOAD) =================
// gbBeaconMPDU = payload[16 : 16+PBSize-3](PBSize 由 FC 内 TMI 决定,回放 TMI=4→136B)。
// 载荷固定头字段相对 gb 起点。解析输出与 Python log 对照:
//   BeaconType/NetWorkingFlag/SimpleBeaconFlag/RSV0/AssociationFlag/RSV1
//   NetSN/CCO_MAC/BeaconPeriodCount/NetRfChannel/NetRfOption + ItemNum + 各条目
// PB 物理块检查序列 CRC24:公共 crc24_lsb(fieldspec.h,poly=0xC60001、
// init=0、LSB 先行);校验目标 = 帧载荷 + 帧载荷校验序列(块内前 len-3B)

// 信标类型名称(表21:0 发现信标/1 代理信标/2 中央信标/其它保留)
static QString beacon_type_name(quint8 t) {
    switch (static_cast<GW_2026_BeaconType>(t)) {
        case GW_2026_BeaconType::DISCOVERY: return trl::L("发现信标");
        case GW_2026_BeaconType::PROXY:     return trl::L("代理信标");
        case GW_2026_BeaconType::CENTRAL:   return trl::L("中央信标");
        default: return trl::L("保留");
    }
}

// 条目头英文全称(V6 表23)
static QString beacon_item_head_name(quint8 h) {
    switch (static_cast<GW_2026_BeaconItemType>(h)) {
        case GW_2026_BeaconItemType::STA_CAPABILITY:       return QStringLiteral("STA Capability Item");
        case GW_2026_BeaconItemType::ROUTE_PARAMETER:      return QStringLiteral("Route Parameter Item");
        case GW_2026_BeaconItemType::BAND_CHANGE:          return QStringLiteral("Band Change Item");
        case GW_2026_BeaconItemType::RF_CHANNEL_CHANGE:    return QStringLiteral("RF Channel Change Item");
        case GW_2026_BeaconItemType::LITE_STA_INFO_SLOT:   return QStringLiteral("Lite STA Info & Slot Item");
        case GW_2026_BeaconItemType::PERPETUAL_CALENDAR:   return QStringLiteral("Perpetual Calendar Item");
        case GW_2026_BeaconItemType::BEACON_SWITCH:        return QStringLiteral("Beacon Mechanism Switch Item");
        case GW_2026_BeaconItemType::MULTI_NETWORK:        return QStringLiteral("Multi-network Parameters Item");
        case GW_2026_BeaconItemType::TIME_SLOT_ALLOCATION: return QStringLiteral("Time Slot Allocation Item");
        case GW_2026_BeaconItemType::PROXY_ROLE:           return QStringLiteral("Proxy Role Item");
        case GW_2026_BeaconItemType::DISCOVER_LIST:        return QStringLiteral("Discover List Item");
        default:   return QStringLiteral("Reserved");  // 0x03/0x09-0xBF / 0xC3-0xFF
    }
}

// 条目头中文含义(V6 表23 定义说明)
static QString beacon_item_head_desc(quint8 h) {
    switch (static_cast<GW_2026_BeaconItemType>(h)) {
        case GW_2026_BeaconItemType::STA_CAPABILITY:       return trl::L("站点能力条目(标准信标必选)");
        case GW_2026_BeaconItemType::ROUTE_PARAMETER:      return trl::L("路由参数条目(标准信标必选)");
        case GW_2026_BeaconItemType::BAND_CHANGE:          return trl::L("频段变更条目(可选)");
        case GW_2026_BeaconItemType::RF_CHANNEL_CHANGE:    return trl::L("无线信道变更条目(可选)");
        case GW_2026_BeaconItemType::LITE_STA_INFO_SLOT:   return trl::L("精简信标站点信息及时隙条目(精简信标必选)");
        case GW_2026_BeaconItemType::PERPETUAL_CALENDAR:   return trl::L("万年历条目(可选)");
        case GW_2026_BeaconItemType::BEACON_SWITCH:        return trl::L("信标机制切换条目(可选)");
        case GW_2026_BeaconItemType::MULTI_NETWORK:        return trl::L("台区多网络参数告知条目(可选)");
        case GW_2026_BeaconItemType::TIME_SLOT_ALLOCATION: return trl::L("时隙分配条目(TSA,标准信标必选)");
        case GW_2026_BeaconItemType::PROXY_ROLE:           return trl::L("代理角色条目(可选)");
        case GW_2026_BeaconItemType::DISCOVER_LIST:        return trl::L("发现列表条目(可选)");
        default:   return trl::L("保留");
    }
}

// 相线名称(表24/29/30:0 全相线 1 A相 2 B相 3 C相)
static QString line_name(quint8 l) {
    switch (static_cast<GW_2026_PhaseLine>(l)) {
        case GW_2026_PhaseLine::ALL_LINES: return trl::L("全相线");
        case GW_2026_PhaseLine::LINE_A:    return trl::L("A相线");
        case GW_2026_PhaseLine::LINE_B:    return trl::L("B相线");
        case GW_2026_PhaseLine::LINE_C:    return trl::L("C相线");
        default: return trl::L("保留");
    }
}

// 无线信标标志(表28):高速载波信标与无线信标的发送组合方式
static QString rf_wireless_desc(quint8 rf) {
    switch (static_cast<GW_2026_BeaconSendMode>(rf)) {
        case GW_2026_BeaconSendMode::CARRIER_ONLY:             return trl::L("仅发送高速载波信标");
        case GW_2026_BeaconSendMode::RF_STANDARD_ONLY:         return trl::L("仅发送无线标准信标");
        case GW_2026_BeaconSendMode::CARRIER_THEN_RF_STANDARD: return trl::L("载波信标后发无线标准信标");
        case GW_2026_BeaconSendMode::CARRIER_THEN_RF_LITE:     return trl::L("载波信标后发无线精简信标");
        case GW_2026_BeaconSendMode::CARRIER_CSMA_RF_LITE:     return trl::L("载波信标+CSMA时隙发无线精简信标");
        case GW_2026_BeaconSendMode::CARRIER_SAME_SLOT_RF_STANDARD: return trl::L("发送高速载波信标并在该时隙发送无线标准信标");
        case GW_2026_BeaconSendMode::CARRIER_SAME_SLOT_RF_LITE:     return trl::L("发送高速载波信标并在该时隙发送无线精简信标");
        default: return trl::L("保留");
    }
}

// 槽信息叶子节点(字段级展示辅助)
static void slot_leaf(QVector<MsduFieldNode>& out, const QString& name,
                      const QString& value, int rel_abs, int rel_len) {
    MsduFieldNode n;
    n.name      = name;
    n.value     = value;
    n.rel_start = rel_abs;
    n.rel_len   = rel_len;
    out.append(n);
}

// 载波信标 PB 大小按 V6 表5 载荷传输模式(分集拷贝模式)查表(gw_2026_diversity_pb_size,
// 见 gw_2026_pb_table.h);无线信标按表17 载荷 PB 大小码查(gw_2026_rf_pb_size)。

// 载荷固定头(相对 gb)。依据 V6 表21 标准信标数据载荷字段:
//   字节0:类型3b+组网1b+精简1b+保留1b+开始关联1b+保留1b
//   字节1 组网序列号;2-7 CCO MAC;8-11 信标周期计数;12 本网络无线信道编号
//   13 Option2b+信标机制状态1b+发现信标使能1b+发现列表TF使能1b+保留3b;
//   14 保留(8b);15 统计序号(8b);16+ 信标管理信息
static const FieldSpec kBeaconLoadSpec[] = {
    {"BeaconType",        0, 0, 3,  Fmt::DEC},
    {"NetWorkingFlag",    0, 3, 1,  Fmt::DEC},
    {"SimpleBeaconFlag",  0, 4, 1,  Fmt::DEC},
    {"RSV_B0b5",          0, 5, 1,  Fmt::DEC},
    {"AssociationFlag",   0, 6, 1,  Fmt::DEC},
    {"RSV_B0b7",          0, 7, 1,  Fmt::DEC},
    {"NetSN",             1, 0, 8,  Fmt::DEC},
    {"CCO_MACAddr",       2, 0, 48, Fmt::MAC},
    {"BeaconPeriodCount", 8, 0, 32, Fmt::DEC},
    {"NetRfChannel",     12, 0, 8,  Fmt::DEC},
    {"NetRfOption",      13, 0, 2,  Fmt::DEC},
    {"BeaconMechState",  13, 2, 1,  Fmt::DEC},   ///< 信标机制状态(表21):0=固定信标 1=竞争信标
    {"DiscoverBeaconEn", 13, 3, 1,  Fmt::DEC},   ///< 发现信标发送使能(表21):0=未使能 1=使能
    {"DiscoverListTFEn", 13, 4, 1,  Fmt::DEC},
    {"RSV_B13",          13, 5, 3,  Fmt::DEC},
    {"RSV_B14",          14, 0, 8,  Fmt::DEC},
    {"StatSeqNum",       15, 0, 8,  Fmt::DEC},   ///< 表21:统计序号(与发现列表统一计数,0=不参与统计)
};
static const int kBeaconLoadSpecN = int(sizeof(kBeaconLoadSpec) / sizeof(kBeaconLoadSpec[0]));

// 精简信标帧固定头(表37):0..11 与标准一致,无信道编号/13-19 保留,
// 字节12 起即信标管理信息
static const FieldSpec kBeaconLiteHeadSpec[] = {
    {"BeaconType",        0, 0, 3,  Fmt::DEC},
    {"NetWorkingFlag",    0, 3, 1,  Fmt::DEC},
    {"SimpleBeaconFlag",  0, 4, 1,  Fmt::DEC},
    {"RSV_B0b5",          0, 5, 1,  Fmt::DEC},
    {"AssociationFlag",   0, 6, 1,  Fmt::DEC},
    {"RSV_B0b7",          0, 7, 1,  Fmt::DEC},
    {"NetSN",             1, 0, 8,  Fmt::DEC},
    {"CCO_MACAddr",       2, 0, 48, Fmt::MAC},
    {"BeaconPeriodCount", 8, 0, 32, Fmt::DEC},
};
static const int kBeaconLiteHeadSpecN =
    int(sizeof(kBeaconLiteHeadSpec) / sizeof(kBeaconLiteHeadSpec[0]));

// STA Cap 条目(相对条目数据)。V6 表24 站点能力条目:TEI/代理TEI/
// 路径最低通信成功率/发送信标站点MAC/角色/层级数/代理站点通信成功率/相线/
// 链路上RF跳数/保留(12,6,2)/代理BRU SNR信息(13-16,32b)
static const FieldSpec kStaCapSpec[] = {
    {"TEI",                  0, 0, 12, Fmt::DEC},
    {"PCOTEI",               1, 4, 12, Fmt::DEC},
    {"LinkMinCommSuccessRate", 3, 0, 8,  Fmt::DEC},
    {"SourceMAC",            4, 0, 48, Fmt::MAC},
    {"Role",                10, 0, 4,  Fmt::DEC},
    {"NetLevel",            10, 4, 4,  Fmt::DEC},
    {"PCOCommSuccessRate",  11, 0, 8,  Fmt::DEC},   ///< 表24:代理站点通信成功率(旧"代理站点信道质量")
    {"STALine",             12, 0, 2,  Fmt::DEC},
    {"LinkRFHopNum",        12, 2, 4,  Fmt::DEC},
    {"RSV2",                12, 6, 2,  Fmt::DEC},
    {"PCOBRUSNR",           13, 0, 32, Fmt::HEX8},  ///< 表24:代理BRU0-7 SNR值(表59,8×4bit)
};
static const int kStaCapSpecN = int(sizeof(kStaCapSpec) / sizeof(kStaCapSpec[0]));

// Route Param 条目(相对条目数据)。V6 表25 路由参数通知条目:16+16+8+8+8+8
static const FieldSpec kRouteParamSpec[] = {
    {"RoutePeriod",             0, 0, 16, Fmt::DEC},  // s
    {"NextRouteEstimationTime", 2, 0, 16, Fmt::DEC},  // s
    {"DiscoveryListPeriod",     4, 0, 8,  Fmt::DEC},  // s
    {"RcvRateAgePeriodNum",     5, 0, 8,  Fmt::DEC},  // x 发现列表周期
    {"RfDiscoveryListPeriod",   6, 0, 8,  Fmt::DEC},  // s
    {"RfRateAgePeriodNum",      7, 0, 8,  Fmt::DEC},  // x 无线发现列表周期
};
static const int kRouteParamSpecN = int(sizeof(kRouteParamSpec) / sizeof(kRouteParamSpec[0]));

// 频段通知条目 0x02(表26):目标频段(0,8)+频段切换剩余时间(1,32,ms)
static const FieldSpec kBandChangeSpec[] = {
    {"TargetBand",        0, 0, 8,  Fmt::DEC},
    {"SwitchRemainTime",  1, 0, 32, Fmt::DEC},
};
static const int kBandChangeSpecN = int(sizeof(kBandChangeSpec) / sizeof(kBandChangeSpec[0]));

// 无线信道变更条目 0x04(表31):目标无线 Option 模式(0,0,2)+保留(0,2,6)+
// 目标信道(1,0,8)+信道切换剩余时间(2,0,32,ms)
static const FieldSpec kRfChChangeSpec[] = {
    {"TargetRfOption",     0, 0, 2,  Fmt::DEC},
    {"RSV",                0, 2, 6,  Fmt::DEC},
    {"TargetChannel",      1, 0, 8,  Fmt::DEC},
    {"ChSwitchRemainTime", 2, 0, 32, Fmt::DEC},
};
static const int kRfChChangeSpecN = int(sizeof(kRfChChangeSpec) / sizeof(kRfChChangeSpec[0]));

// 精简信标站点信息及时隙条目 0x05(表38,内容 17B)
static const FieldSpec kLiteStaSpec[] = {
    {"TEI",             0, 0, 12, Fmt::DEC},
    {"PCOTEI",          1, 4, 12, Fmt::DEC},
    {"Role",            3, 0, 4,  Fmt::DEC},
    {"NetLevel",        3, 4, 4,  Fmt::DEC},
    {"SourceMAC",       4, 0, 48, Fmt::MAC},
    {"LinkRFHopNum",   10, 0, 4,  Fmt::DEC},
    {"RSV",            10, 4, 4,  Fmt::DEC},
    {"CSMASlotStart",  11, 0, 32, Fmt::DEC},
    {"CSMASlotLen",    15, 0, 16, Fmt::DEC},
};
static const int kLiteStaSpecN = int(sizeof(kLiteStaSpec) / sizeof(kLiteStaSpec[0]));

// 万年历条目 0x06(表32):万年历时钟(0,32,自 2000-01-01 的秒数)+ 对应 NTB(4,32)
static const FieldSpec kPerpetualCalendarSpec[] = {
    {"CalendarSeconds",  0, 0, 32, Fmt::DEC},
    {"CalendarNTB",      4, 0, 32, Fmt::DEC},
};
static const int kPerpetualCalendarSpecN =
    int(sizeof(kPerpetualCalendarSpec) / sizeof(kPerpetualCalendarSpec[0]));

// 信标机制切换条目 0x07(表33):切换目标机制ID(0,8)+切换NTB时刻(1,32)
static const FieldSpec kBeaconSwitchSpec[] = {
    {"TargetMechanismID", 0, 0, 8,  Fmt::DEC},
    {"SwitchNTB",         1, 0, 32, Fmt::DEC},
};
static const int kBeaconSwitchSpecN =
    int(sizeof(kBeaconSwitchSpec) / sizeof(kBeaconSwitchSpec[0]));

// 代理角色条目 0xC1(表34):网络内代理站点总数量(0,8)+ 代理节点 TEI 12b 打包序列
// (N 为奇数时末条目高 4bit 为保留);条目内逐 TEI 展示由 case 分支完成

// TSA/时隙分配条目头(相对条目数据)。V6 表27:固定头 17B + 槽信息
// 变更:绑定CSMA相线个数 8bit(旧 byte6)→2bit(byte1 bit6-7);TDMA时隙长度/链路标识符
// (旧 byte8/9)整体删除 ⇒ 信标周期起始网络基准时/长度/RF信标时隙长度整体 -3B(10→7/14→11/18→15)
static const FieldSpec kTsaHeadSpec[] = {
    {"NonCCOBeaconNum",        0, 0, 8,  Fmt::DEC},   // 表27: byte0
    {"CCOBeaconNum",           1, 0, 4,  Fmt::DEC},   // 表27: byte1 bit0-3
    {"CSMALineSupportNum",     1, 4, 2,  Fmt::DEC},   // 表27: byte1 bit4-5 (1-3)
    {"BindingCSMALineNum",     1, 6, 2,  Fmt::DEC},   // 表27: byte1 bit6-7 (0-3)
    {"RSV1",                   2, 0, 8,  Fmt::DEC},   // 表27: byte2 保留
    {"PCOBeaconNum",           3, 0, 8,  Fmt::DEC},   // 表27: byte3
    {"BeaconSlotLen",          4, 0, 8,  Fmt::DEC},   // 表27: byte4,单位 1ms
    {"CSMASlotSplitLen",       5, 0, 8,  Fmt::DEC},   // 表27: byte5,单位 10ms
    {"BindingCSMALinkID",      6, 0, 8,  Fmt::DEC},   // 表27: byte6 LID
    {"BeaconPeriodStartNTB",   7, 0, 32, Fmt::HEX8},  // 表27: byte7-10 NTB
    {"BeaconPeriod",          11, 0, 32, Fmt::DEC},   // 表27: byte11-14,单位 1ms
    {"RfBeaconSlotLen",       15, 0, 10, Fmt::DEC},   // 表27: byte15-16,单位 1ms
    {"RSV2",                  16, 2, 6,  Fmt::DEC},   // 表27: byte16 bit2-7 保留
};
static const int kTsaHeadSpecN = int(sizeof(kTsaHeadSpec) / sizeof(kTsaHeadSpec[0]));

// 条目内容按 HDC2.0-4.2 表23 条目头分派解析(STA Cap HDC2.0-4.2 表24 / Route HDC2.0-4.2 表25 /
// 频段 HDC2.0-4.2 表26 / 多网络 HDC2.0-4.2 表36 / 无线信道 HDC2.0-4.2 表31 / 精简 HDC2.0-4.2 表38 /
// 万年历 HDC2.0-4.2 表32 / 机制切换 HDC2.0-4.2 表33 / 代理角色 HDC2.0-4.2 表34 / TSA HDC2.0-4.2 表27-30;其余 hex)。
// 提为文件级函数:parse_beacon 与版本回退(apply_hdc1_fallback,HDC 1.0 帧的 2.0 独有条目)共用同一份解析,
// 回退路径字段树与原生 HDC 2.0 帧逐节点一致。grp 为条目分组(头/长度行已追加),out 收 TEI→MAC 学习对。
static void decode_item_body(quint8 head, const QByteArray& it, int abs0,
                             MsduFieldNode& grp, MsduInfo& out, bool discovery) {
    switch (static_cast<GW_2026_BeaconItemType>(head)) {
        case GW_2026_BeaconItemType::STA_CAPABILITY: {  // STA Cap(13B)
            add_fields(grp.children, it, 0, kStaCapSpec, kStaCapSpecN, abs0);
            // 学习 TEI→SourceMAC(发送信标站点)
            {
                const quint16 tei = (quint16)get_bits(it, 0, 0, 12);
                const quint64 mac = get_bits(it, 4, 0, 48);
                if (tei != 0 && mac)
                    out.tei_mac_pairs.append({tei, mac});
            }
            annotate_unit(grp.children, "LinkMinCommSuccessRate", QStringLiteral("%"));
            annotate_unit(grp.children, "PCOCommSuccessRate", QStringLiteral("%"));
            // PCOBRUSNR(HDC2.0-4.2 表24,13-16,32b):8×4bit BRU SNR 档位渲染(HDC2.0-4.2 表59)
            for (auto& ch : grp.children) {
                if (ch.name.startsWith(QStringLiteral("PCOBRUSNR"))) {
                    const quint64 v = get_bits(it, 13, 0, 32);
                    QStringList dbs;
                    for (int b = 0; b < 8; ++b) {
                        const quint8 s = quint8((v >> (4 * b)) & 0xF);
                        // 与 msdu_parser 的 bru_snr_desc 同口径:0=无效,1-15 区间 (-13+3v,-10+3v] dB
                        dbs << ((s == static_cast<int>(GW_2026_BruSnrCode::Invalid)) ? QStringLiteral("0 - Invalid")
                                         : QStringLiteral("%1 (%2~%3dB]")
                                               .arg(s).arg(-13 + 3 * s).arg(-10 + 3 * s));
                    }
                    ch.value = QStringLiteral("0x%1 (dB: %2)")
                                   .arg(v, 8, 16, QChar('0')).arg(dbs.join(QLatin1String(",")));
                }
            }
            for (auto& ch : grp.children) {
                if (ch.name.startsWith(QStringLiteral("Role"))) {
                    quint8 r = (quint8)get_bits(it, 10, 0, 4);
                    static const char* nm[] = {"Unknown","STA","PCO",nullptr,"CCO"};
                    ch.value = QStringLiteral("%1 - %2").arg(r)
                        .arg((r <= static_cast<int>(GW_2026_StaRole::Cco) && nm[r]) ? QLatin1String(nm[r])
                                               : QStringLiteral("?"));
                }
                if (ch.name.startsWith(QStringLiteral("STALine"))) {
                    quint8 l = (quint8)get_bits(it, 12, 0, 2);
                    ch.value = QStringLiteral("%1 - %2").arg(l)
                        .arg(line_name(l));
                }
            }
            break;
        }
        case GW_2026_BeaconItemType::ROUTE_PARAMETER: {  // Route Param(HDC2.0-4.2 表25,8B)
            add_fields(grp.children, it, 0, kRouteParamSpec, kRouteParamSpecN, abs0);
            // 周期/时间单位(与 Python log "RoutePeriod: 80s" 一致)
            annotate_unit(grp.children, "RoutePeriod", QStringLiteral("s"));
            annotate_unit(grp.children, "NextRouteEstimationTime", QStringLiteral("s"));
            annotate_unit(grp.children, "DiscoveryListPeriod", QStringLiteral("s"));
            annotate_unit(grp.children, "RfDiscoveryListPeriod", QStringLiteral("s"));
            // 老化周期个数单位 = 对应发现列表周期
            for (auto& ch : grp.children) {
                if (ch.name.startsWith(QStringLiteral("RcvRateAgePeriodNum")))
                    ch.value += QLatin1Char(' ') + trl::L("(x 发现列表周期)");
                else if (ch.name.startsWith(QStringLiteral("RfRateAgePeriodNum")))
                    ch.value += QLatin1Char(' ') + trl::L("(x 无线发现列表周期)");
            }
            break;
        }
        case GW_2026_BeaconItemType::BAND_CHANGE: {  // 频段通知条目(HDC2.0-4.2 表26)
            add_fields(grp.children, it, 0, kBandChangeSpec, kBandChangeSpecN, abs0);
            annotate_unit(grp.children, "SwitchRemainTime", QStringLiteral("ms"));
            // 目标频段:0x00=频段0 / 0x01=频段1 / 其它保留(见物理层规范)
            for (auto& ch : grp.children) {
                if (ch.name.startsWith(QStringLiteral("TargetBand"))) {
                    const quint8 b = (quint8)get_bits(it, 0, 0, 8);
                    ch.value = QStringLiteral("%1 - %2").arg(b).arg(
                        (b <= static_cast<int>(GW_2026_TargetBand::Band1)) ? QStringLiteral("Band %1").arg(b)
                                 : trl::L("保留值"));
                }
            }
            break;
        }
        case GW_2026_BeaconItemType::MULTI_NETWORK: {  // HDC2.0-4.2 表36:1B头+每网络10B
            static const FieldSpec head_spec[] = {
                {"SpreadEnable", 0, 0, 1, Fmt::DEC},
                {"RSV0", 0, 1, 3, Fmt::DEC},   // HDC2.0-4.2 表36 byte0 bit1-3 保留
                {"NetworkCount", 0, 4, 4, Fmt::DEC},
            };
            static const FieldSpec network_spec[] = {
                {"NetworkID", 0, 0, 16, Fmt::HEX4},
                {"CCO_MACAddr", 2, 0, 48, Fmt::MAC},
                {"OperatingBand", 8, 0, 8, Fmt::DEC},
                {"AlternateBand", 9, 0, 8, Fmt::DEC},
            };
            add_fields(grp.children, it, 0, head_spec, 3, abs0);
            const int count = int(get_bits(it, 0, 4, 4));
            for (int i = 0; i < count; ++i) {
                const int base = 1 + i * 10;
                if (base + 10 > it.size()) {
                    slot_leaf(grp.children, QStringLiteral("Truncated"),
                              QStringLiteral("Network[%1]: need 10B, have %2B")
                                  .arg(i).arg(qMax(0, int(it.size()) - base)),
                              abs0 + qMin(base, int(it.size())),
                              qMax(0, int(it.size()) - base));
                    break;
                }
                auto& net = group(grp.children, QStringLiteral("Network[%1]").arg(i));
                net.rel_start = abs0 + base;
                net.rel_len = 10;
                add_fields(net.children, it, base, network_spec, 4, abs0);
            }
            break;
        }
        case GW_2026_BeaconItemType::RF_CHANNEL_CHANGE: {  // 无线信道变更条目(HDC2.0-4.2 表31)
            add_fields(grp.children, it, 0, kRfChChangeSpec, kRfChChangeSpecN, abs0);
            annotate_unit(grp.children, "ChSwitchRemainTime", QStringLiteral("ms"));
            break;
        }
        case GW_2026_BeaconItemType::LITE_STA_INFO_SLOT: {  // 精简信标站点信息及时隙条目(HDC2.0-4.2 表38)
            add_fields(grp.children, it, 0, kLiteStaSpec, kLiteStaSpecN, abs0);
            // 学习 TEI→SourceMAC
            {
                const quint16 tei = (quint16)get_bits(it, 0, 0, 12);
                const quint64 mac = get_bits(it, 4, 0, 48);
                if (tei != 0 && mac)
                    out.tei_mac_pairs.append({tei, mac});
            }
            for (auto& ch : grp.children) {
                if (ch.name.startsWith(QStringLiteral("Role"))) {
                    quint8 r = (quint8)get_bits(it, 3, 0, 4);
                    static const char* nm[] = {"Unknown","STA","PCO",nullptr,"CCO"};
                    ch.value = QStringLiteral("%1 - %2").arg(r)
                        .arg((r <= static_cast<int>(GW_2026_StaRole::Cco) && nm[r]) ? QLatin1String(nm[r])
                                               : QStringLiteral("?"));
                }
            }
            break;
        }
        case GW_2026_BeaconItemType::PERPETUAL_CALENDAR: {  // 万年历条目(HDC2.0-4.2 表32,8B)
            add_fields(grp.children, it, 0, kPerpetualCalendarSpec,
                       kPerpetualCalendarSpecN, abs0);
            annotate_unit(grp.children, "CalendarSeconds", QStringLiteral("s"));
            break;
        }
        case GW_2026_BeaconItemType::BEACON_SWITCH: {  // 信标机制切换条目(HDC2.0-4.2 表33,5B)
            add_fields(grp.children, it, 0, kBeaconSwitchSpec,
                       kBeaconSwitchSpecN, abs0);
            for (auto& ch : grp.children) {
                if (!ch.name.startsWith(QStringLiteral("TargetMechanismID")))
                    continue;
                const quint8 v = (quint8)get_bits(it, 0, 0, 8);
                // HDC2.0-4.2 表33:0=固定信标机制 1=竞争信标机制,其他保留
                ch.value = (v <= static_cast<int>(GW_2026_BeaconMechanism::Contention))
                    ? QStringLiteral("%1 - %2").arg(v).arg(
                          (v == static_cast<int>(GW_2026_BeaconMechanism::Fixed)) ? trl::L("固定信标机制") : trl::L("竞争信标机制"))
                    : QStringLiteral("%1 - Reserved").arg(v);
            }
            break;
        }
        case GW_2026_BeaconItemType::PROXY_ROLE: {  // 代理角色条目(HDC2.0-4.2 表34):数量 1B + TEI 12b 打包序列
            if (it.isEmpty()) break;
            const int n = (quint8)it[0];
            MsduFieldNode nn;
            nn.name  = QStringLiteral("ProxySTANum [8b]");
            nn.value = QString::number(n);
            nn.rel_start = abs0;
            nn.rel_len   = 1;
            grp.children.append(nn);
            if (n > 0) {
                auto& pg = group(grp.children,
                                 QStringLiteral("ProxyTEIList [%1]").arg(n));
                // TEI 12b 连续打包:节点1 TEI = byte1 bit0-7 + byte2 bit0-3,
                // 节点2 TEI = byte2 bit4-7 + byte3 bit0-7,依次 12bit 连续;
                // N 为奇数时末尾 4bit 保留(HDC2.0-4.2 表34)
                for (int i = 0; i < n; ++i) {
                    const int bit_off = 8 + i * 12;   // 首字节为数量,TEI 自 bit8 起
                    const int byte_off = bit_off / 8;
                    if ((bit_off + 12 + 7) / 8 > it.size()) break;  // 越界判断
                    const quint16 tei = (quint16)get_bits(it, byte_off,
                                                          bit_off % 8, 12);
                    MsduFieldNode f;
                    f.name  = QStringLiteral("ProxyTEI[%1] [12b]").arg(i + 1);
                    f.value = QString::number(tei);
                    f.rel_start = abs0 + byte_off;
                    f.rel_len   = 2;
                    pg.children.append(f);
                }
            }
            break;
        }
        case GW_2026_BeaconItemType::TIME_SLOT_ALLOCATION: {  // TSA/时隙分配条目:头 17B(HDC2.0-4.2 表27) + 槽信息
            slot_plan::assign_tsa(out.slot_plan, slot_plan::parse_tsa_gw2026(it, discovery));  // 示波器时隙分割线(保留已取的 CCO MAC)
            add_fields(grp.children, it, 0, kTsaHeadSpec, kTsaHeadSpecN, abs0);
            // TSA 时长字段单位 ms(与 Python log "BeaconSlotLen: 30ms" 一致)
            annotate_unit(grp.children, "BeaconSlotLen", QStringLiteral("ms"));
            annotate_unit(grp.children, "CSMASlotSplitLen", QStringLiteral("10ms"));
            annotate_unit(grp.children, "BeaconPeriod [", QStringLiteral("ms"));
            annotate_unit(grp.children, "RfBeaconSlotLen", QStringLiteral("ms"));
            int noncco = (int)get_bits(it, 0, 0, 8);
            int csma   = (int)get_bits(it, 1, 4, 2);
            int bind   = (int)get_bits(it, 1, 6, 2);  // HDC2.0-4.2 表27:绑定CSMA相线个数(byte1 bit6-7,2bit)
            int o = 17;
            // 发现信标省略非中央信标信息(总数仍填总数):CSMA 紧接固定头,与时隙规划同一判定
            const int noncco_nb = slot_plan::noncco_info_bytes(
                int(it.size()), 17, noncco, 3 * (csma + bind), discovery);
            if (noncco > 0 && noncco_nb == 0)
                slot_leaf(grp.children, QStringLiteral("NonCCOBeaconInfo [%1]").arg(noncco),
                          trl::L("发现信标省略(不影响时隙计算)"), abs0 + o, 0);
            // 三段槽信息独立分组,槽内字段按 HDC2.0-4.2 表28/HDC2.0-4.2 表29/HDC2.0-4.2 表30 逐行展开
            if (noncco > 0 && noncco_nb > 0) {  // 非中央信标信息(2B/条):代理/发现站点时隙
                auto& ng = group(grp.children,
                    QStringLiteral("NonCCOBeaconInfo [%1]").arg(noncco));
                for (int i = 0; i < noncco && o + 2 <= it.size(); ++i) {
                    auto& sg = group(ng.children,
                        QStringLiteral("NonCCO[%1] (2B)").arg(i), QString());
                    quint16 tei = (quint16)get_bits(it, o, 0, 12);
                    quint8 bt  = (quint8)get_bits(it, o + 1, 4, 1);
                    quint8 rf  = (quint8)get_bits(it, o + 1, 5, 3);
                    slot_leaf(sg.children, QStringLiteral("TEI [12b]"),
                              QString::number(tei), abs0 + o, 2);
                    slot_leaf(sg.children, QStringLiteral("Beacon Type [1b]"),
                              QStringLiteral("%1 - %2").arg(bt).arg(
                                  bt == static_cast<quint8>(GW_2026_BeaconType::DISCOVERY)
                                      ? trl::L("发现信标")
                                      : (bt == static_cast<quint8>(GW_2026_BeaconType::PROXY)
                                             ? trl::L("代理信标")
                                             : trl::L("保留"))),
                              abs0 + o + 1, 1);
                    slot_leaf(sg.children, QStringLiteral("RF Beacon Flag [3b]"),
                              QStringLiteral("%1 - %2").arg(rf).arg(rf_wireless_desc(rf)),
                              abs0 + o + 1, 1);
                    o += 2;
                }
            }
            if (csma > 0) {  // CSMA 时隙信息(HDC2.0-4.2 表29,3B/条)
                auto& cg = group(grp.children,
                    QStringLiteral("CSMASlotInfo [%1]").arg(csma));
                for (int i = 0; i < csma && o + 3 <= it.size(); ++i) {
                    auto& sg = group(cg.children,
                        QStringLiteral("CSMA[%1] (3B)").arg(i), QString());
                    quint16 len = (quint16)get_bits(it, o, 0, 16);
                    quint8  ln  = (quint8)get_bits(it, o + 2, 0, 2);
                    quint8  rsv = (quint8)get_bits(it, o + 2, 2, 6);
                    slot_leaf(sg.children, QStringLiteral("CSMA Slot Len [16b]"),
                              QStringLiteral("%1 ms").arg(len), abs0 + o, 2);
                    slot_leaf(sg.children, QStringLiteral("CSMA Slot Line [2b]"),
                              QStringLiteral("%1 - %2").arg(ln).arg(line_name(ln)),
                              abs0 + o + 2, 1);
                    slot_leaf(sg.children, QStringLiteral("RSV [6b]"),
                              QString::number(rsv), abs0 + o + 2, 1);
                    o += 3;
                }
            }
            if (bind > 0) {  // 绑定 CSMA 时隙信息(HDC2.0-4.2 表30,3B/条)
                auto& bg = group(grp.children,
                    QStringLiteral("BindingCSMASlotInfo [%1]").arg(bind));
                for (int i = 0; i < bind && o + 3 <= it.size(); ++i) {
                    auto& sg = group(bg.children,
                        QStringLiteral("Binding[%1] (3B)").arg(i), QString());
                    quint16 len = (quint16)get_bits(it, o, 0, 16);
                    quint8  ln  = (quint8)get_bits(it, o + 2, 0, 2);
                    quint8  rsv = (quint8)get_bits(it, o + 2, 2, 6);
                    slot_leaf(sg.children, QStringLiteral("Binding Slot Len [16b]"),
                              QStringLiteral("%1 ms").arg(len), abs0 + o, 2);
                    slot_leaf(sg.children, QStringLiteral("Binding Slot Line [2b]"),
                              QStringLiteral("%1 - %2").arg(ln).arg(line_name(ln)),
                              abs0 + o + 2, 1);
                    slot_leaf(sg.children, QStringLiteral("RSV [6b]"),
                              QString::number(rsv), abs0 + o + 2, 1);
                    o += 3;
                }
            }
            break;
        }
        default: {
            MsduFieldNode raw;
            raw.name  = QStringLiteral("Payload");
            raw.value = QString(it.toHex(' '));
            raw.rel_start = abs0;
            raw.rel_len   = it.size();
            grp.children.append(raw);
            break;
        }
    }
}

MsduInfo GW_2026_BeaconParser::parse_beacon(const QByteArray& payload, bool is_rf) {
    MsduInfo out;
    out.present = false;
    if (payload.size() < 40) return out;  // 16 FC + 载荷头(预检;真正门在 16+pbsize 与 gb>=24)
    const quint8* p = reinterpret_cast<const quint8*>(payload.constData());
    int pbsize;
    if (is_rf) {
        // 无线信标:(10,0,4) 为载荷 PB 大小码(表17),0-5=16/40/72/136/264/520;
        // 信标载荷仅支持 40/72/136/264/520(码 1-5),码 0(16B)装不下精简头+CRC32,
        // 由后 gb<24 门拒收;(9,4,4) 为 MCS,不是 TMI,不可查载波表
        const quint8 code = (quint8)get_bits_unchecked(p, 10, 0, 4);
        pbsize = gw_2026_rf_pb_size(code);
    } else {
        const quint8 tmi = (quint8)get_bits_unchecked(p, 9, 4, 4);   // BEACON TMI 在 FC b9 高 4bit(表5,4bit,0-15)
        // 载波信标载荷 PB 大小按分集拷贝模式查表(V6 表13),非 TMI→PB 表(表10);
        // TMI 为 4bit 天然 0-15,不越 diversity 表(0-28)边界
        pbsize = gw_2026_diversity_pb_size(tmi);
    }
    if (pbsize <= 0 || payload.size() < 16 + pbsize) return out;

    // gbBeaconMPDU = payload[16 : 16+PBSize-3](含载荷头 + 管理区 + 4B CRC32)
    QByteArray gb = payload.mid(16, pbsize - 3);
    if (gb.size() < 24) return out;
    out.present = true;

    // CRC32 校验(存储于 gb 尾 4B,LE;cal_crc32 计算前 len-4 字节)
    bool crc_ok = false;
    if (gb.size() >= 4) {
        quint32 stored = (quint8)gb[gb.size() - 4]
                       | ((quint32)(quint8)gb[gb.size() - 3] << 8)
                       | ((quint32)(quint8)gb[gb.size() - 2] << 16)
                       | ((quint32)(quint8)gb[gb.size() - 1] << 24);
        quint32 calc = crc32_le(
            reinterpret_cast<const quint8*>(gb.constData()), gb.size());
        crc_ok = (stored == calc);
    }
    out.summary = trl::L("信标载荷 CRC32:%1")
                      .arg(crc_ok ? trl::L("成功") : trl::L("失败"));

    auto& root = group(out.tree, QStringLiteral("Beacon Load [%1B]").arg(gb.size()), QString(), "Beacon Load");

    // 精简信标标志(字节0 bit4):标准信标管理区在字节16 起(表21);精简信标
    // (表37)无字节12 信道编号与 13-15 保留,管理区在字节12 起
    const bool lite = ((quint8)gb[0] & 0x10) != 0;

    // 固定头:标准 0..15 / 精简 0..11
    if (lite)
        add_fields(root.children, gb, 0, kBeaconLiteHeadSpec, kBeaconLiteHeadSpecN);
    else
        add_fields(root.children, gb, 0, kBeaconLoadSpec, kBeaconLoadSpecN);

    quint8 beacon_type = (quint8)get_bits(gb, 0, 0, 3);
    for (auto& ch : root.children) {
        if (ch.name.startsWith(QStringLiteral("BeaconType"))) {
            ch.value = QStringLiteral("%1 - %2").arg(
                ch.value, beacon_type_name(beacon_type));
        }
    }
    // 标志位含义注释(表21 标准信标数据载荷 byte0 / 表37 精简信标)
    for (auto& ch : root.children) {
        if (ch.name.startsWith(QStringLiteral("NetWorkingFlag"))) {
            const quint8 v = (quint8)get_bits(gb, 0, 3, 1);
            ch.value = QStringLiteral("%1 - %2").arg(v).arg(
                v ? trl::L("组网完成") : trl::L("组网未完成"));
        } else if (ch.name.startsWith(QStringLiteral("SimpleBeaconFlag"))) {
            const quint8 v = (quint8)get_bits(gb, 0, 4, 1);
            ch.value = QStringLiteral("%1 - %2").arg(v).arg(
                v ? trl::L("精简信标帧") : trl::L("标准信标帧"));
        } else if (ch.name.startsWith(QStringLiteral("AssociationFlag"))) {
            const quint8 v = (quint8)get_bits(gb, 0, 6, 1);
            ch.value = QStringLiteral("%1 - %2").arg(v).arg(
                v ? trl::L("允许站点发起关联请求")
                  : trl::L("不允许站点发起关联请求"));
        }
    }

    // 管理区 = gb[mgmt_off : -4]:首字节 ItemNum,随后 head(1B)+len(1B)+内容。
    // 依 HDC2.0-4.2 表22 信标管理信息格式,集中展示为一个分组
    const int item_num_off = lite ? 12 : 16;
    if (gb.size() <= item_num_off + 1) return out;
    quint8 item_num = (quint8)gb[item_num_off];
    auto& mgmt = group(root.children, QStringLiteral("Beacon Mgmt Info"));

    MsduFieldNode in;
    in.name  = QStringLiteral("ItemNum [8b]");
    in.value = QString::number(item_num);
    in.rel_start = item_num_off;
    in.rel_len   = 1;
    mgmt.children.append(in);

    int pos = item_num_off + 1;
    for (int n = 0; n < item_num && pos < gb.size() - 4; ++n) {
        const int head_abs = pos;         // 条目头在 gb 中的绝对偏移(供高亮)
        quint8 head = (quint8)gb[pos++];
        if (pos >= gb.size() - 4) break;
        int item_len, len_bytes = 1;
        quint32 len_raw;
        if (head >= static_cast<quint8>(GW_2026_BeaconItemType::TIME_SLOT_ALLOCATION)) {  // 0xC0-0xFF:长度 2B LE(len-3=内容长);0xC1-0xFF 保留条目同为 2B(表23)
            if (pos + 1 >= gb.size() - 4) break;
            len_raw = (quint8)gb[pos] | ((quint8)gb[pos + 1] << 8);
            pos += 2;
            len_bytes = 2;
            item_len  = int(len_raw) - 3;
        } else {
            len_raw = (quint8)gb[pos++];
            item_len  = int(len_raw) - 2;
        }
        if (item_len <= 0 || pos + item_len > gb.size() - 4) break;
        QByteArray it = gb.mid(pos, item_len);
        int abs0 = pos;  // 条目数据在 gb 中的绝对偏移(供高亮)
        pos += item_len;

        // 条目头/条目长度显式成行(HDC2.0-4.2 表23 信标条目头):长度字段大小 0xC0-0xFF 为 2B,0x00-0xBF 为 1B
        MsduFieldNode hd;
        hd.name      = QStringLiteral("ItemHead [8b]");
        hd.value     = QStringLiteral("0x%1 - %2 - %3")
                           .arg(head, 2, 16, QChar('0'))
                           .arg(beacon_item_head_name(head))
                           .arg(beacon_item_head_desc(head));
        hd.rel_start = head_abs;
        hd.rel_len   = 1;
        MsduFieldNode ln;
        ln.name      = (len_bytes == 2) ? QStringLiteral("ItemLen [16b]")
                                        : QStringLiteral("ItemLen [8b]");
        ln.value     = trl::L("%1 (内容 %2B)").arg(len_raw).arg(item_len);
        ln.rel_start = head_abs + 1;
        ln.rel_len   = len_bytes;

        auto& grp = group(mgmt.children,
                          trl::L_en("Item[%1] %2 (内容 %3B)")
                              .arg(n).arg(beacon_item_head_name(head)).arg(item_len));
        grp.children.append(hd);
        grp.children.append(ln);
        decode_item_body(head, it, abs0, grp, out,
                         beacon_type == quint8(GW_2026_BeaconType::DISCOVERY));
    }
    // 管理条目之后的填充区(条目消费终点 pos 到 CRC32 前):正常为全 0x00,
    // 与 Python 原版 "tails in Beacon Mgr Info is not 0" 校验语义一致;
    // 非零时把前 8B 展示出来便于发现未识别条目/异常(部分帧该区含 0xC2 段)。
    if (pos < gb.size() - 4) {
        const int pad_len = gb.size() - 4 - pos;
        bool all_zero = true;
        for (int k = pos; k < gb.size() - 4 && all_zero; ++k)
            all_zero = (gb[k] == 0);
        MsduFieldNode pad;
        pad.name = QStringLiteral("PB Padding");
        pad.value = all_zero
            ? QStringLiteral("%1 B (0x00 fill)").arg(pad_len)
            : trl::L("%1 B (含非 0x00: %2 ...)")
                  .arg(pad_len)
                  .arg(QString(gb.mid(pos, qMin(pad_len, 8)).toHex(' ')));
        pad.rel_start = pos;
        pad.rel_len   = pad_len;
        root.children.append(pad);
    }

    // 载荷 CRC32 位于数据区末尾 4B,字段展示顺序与字节流一致(最后出现);
    // 高亮整段 4B,与 msduparser MSDU CRC32 行风格一致。
    MsduFieldNode crc;
    crc.name      = QStringLiteral("BeaconCRC32 [32b]");
    crc.value     = crc_ok ? QStringLiteral("OK") : QStringLiteral("FAIL");
    crc.rel_start = gb.size() - 4;
    crc.rel_len   = 4;
    root.children.append(crc);

    // PB 物理块检查序列(24-bit):紧随载荷 CRC32 之后的块尾 3B。
    // 校验目标 = 帧载荷 + 帧载荷校验序列 = 块内前 pbsize-3 B(poly 0xC60001)。
    // 位置相对 gb 起点(载荷区在帧偏移 16)为 pbsize-3,共 3B。
    if (payload.size() >= 16 + pbsize) {
        const quint8* blk = p + 16;   // p = payload 数据指针(函数入口已取)
        quint32 stored = (quint32)blk[pbsize - 3]
                       | ((quint32)blk[pbsize - 2] << 8)
                       | ((quint32)blk[pbsize - 1] << 16);
// crc24_lsb 内部遍历 len-3 字节;此处传 pb_size(全长)即校验块头+块体+尾保留,
// 末 3B 为本 CRC 自身(crc.h 约定,勿传 pb_size-3 否则少算 3B)
        const bool ok24 = (stored == crc24_lsb(blk, pbsize));
        MsduFieldNode pbc;
        pbc.name  = QStringLiteral("PB CRC24");
        pbc.value = QStringLiteral("0x%1 %2")
                        .arg(stored, 6, 16, QChar('0'))
                        .arg(ok24 ? "OK" : "FAIL");
        pbc.rel_start = pbsize - 3;   // 相对 gb/载荷区起点(=帧偏移 16)
        pbc.rel_len   = 3;
        root.children.append(pbc);
    }
    return out;
}


// ===== 版本回退(只在 GW_2026 会话的 HDC 1.0 委托帧上调用) =====
// HDC1.0-4.2 表46 条目头 0x06-0xBF / 0xC1-0xFF 为保留;其中 HDC2.0-4.2 表23 已定义的
// 0x06 万年历 / 0x07 信标机制切换 / 0x08 台区多网络参数告知 / 0xC1 代理角色 / 0xC2 发现列表
// 即「1.0 保留、2.0 定义」的条目。反向(1.0 有、2.0 保留,如 0x03 无线路由参数)不在此列。
bool GW_2026_BeaconParser::is_hdc2_only_item(quint8 head) {
    switch (static_cast<GW_2026_BeaconItemType>(head)) {
        case GW_2026_BeaconItemType::PERPETUAL_CALENDAR:
        case GW_2026_BeaconItemType::BEACON_SWITCH:
        case GW_2026_BeaconItemType::MULTI_NETWORK:
        case GW_2026_BeaconItemType::PROXY_ROLE:
        case GW_2026_BeaconItemType::DISCOVER_LIST:
            return true;
        default:
            return false;
    }
}

// 用户需求(2026-12-21):GW_2026 会话收到版本号=0(HDC 1.0)的信标,条目在 1.0 为保留值时
// 改按 HDC 2.0 定义尝试解析;2.0 也未定义(双保留)保持现状(hex)。命中的条目分组
// 标警告色(severity 2,橙色,不进整行标红判据),值后附说明「版本号为 HDC 1.0,此条目为
// HDC 2.0 协议定义,按 HDC 2.0 解析」;ItemHead 子节点不重复警告色与说明。
// 条目边界按 HDC 1.0 布局重扫(HDC1.0-4.2 表38 标准信标管理区自字节 20 / HDC1.0-4.2 表56 精简信标自字节 12,
// 长度字段 0x00-0xBF 1B、0xC0-0xFF 2B LE,HDC1.0-4.2 表46,与 GW_2022_BeaconParser 同一扫描规则),
// 以条目头 rel_start 对位 GW_2022 已建的条目分组并整组替换;载荷区终点取 BeaconCRC32 节点
// (gb 尾 4B)位置,不重复 PB 大小查表。
void GW_2026_BeaconParser::apply_hdc1_fallback(MsduInfo& beacon, const QByteArray& payload) {
    if (!beacon.present || beacon.tree.isEmpty() || payload.size() < 17) return;
    MsduFieldNode& root = beacon.tree.first();
    MsduFieldNode* mgmt = nullptr;
    int gb_size = -1;
    bool bpcs_ok = false;
    for (auto& ch : root.children) {
        if (ch.name == QLatin1String("Beacon Mgmt Info")) mgmt = &ch;
        else if (ch.name.startsWith(QLatin1String("BeaconCRC32")) && ch.rel_start >= 0) {
            gb_size = ch.rel_start + 4;
            bpcs_ok = (ch.value == QLatin1String("OK"));
        }
    }
    // 信标载荷 CRC32(BPCS,HDC1.0-4.2 表38 帧载荷尾 4B)FAIL:载荷字节不可信,不按 HDC 2.0 重解释
    // (与 MSDU 回退 msdu_crc_state==Fail 不动同口径),保持 GW_2022 原样(条目仍为 1.0 保留 + hex)
    if (!bpcs_ok) return;
    if (!mgmt || gb_size <= 0 || payload.size() < 16 + gb_size) return;
    const QByteArray gb = payload.mid(16, gb_size);
    const bool lite = ((quint8)gb[0] & 0x10) != 0;
    const int item_num_off = lite ? 12 : 20;
    if (gb.size() <= item_num_off + 1) return;
    const int item_num = (quint8)gb[item_num_off];
    int pos = item_num_off + 1;
    for (int n = 0; n < item_num && pos < gb.size() - 4; ++n) {
        const int head_abs = pos;
        const quint8 head = (quint8)gb[pos++];
        if (pos >= gb.size() - 4) break;
        int item_len, len_bytes = 1;
        quint32 len_raw;
        if (head >= static_cast<quint8>(GW_2026_BeaconItemType::TIME_SLOT_ALLOCATION)) {
            if (pos + 1 >= gb.size() - 4) break;
            len_raw = (quint8)gb[pos] | ((quint8)gb[pos + 1] << 8);
            pos += 2;
            len_bytes = 2;
            item_len  = int(len_raw) - 3;
        } else {
            len_raw = (quint8)gb[pos++];
            item_len  = int(len_raw) - 2;
        }
        if (item_len <= 0 || pos + item_len > gb.size() - 4) break;
        const QByteArray it = gb.mid(pos, item_len);
        const int abs0 = pos;
        pos += item_len;
        if (!is_hdc2_only_item(head)) continue;

        // 对位 GW_2022 已建的条目分组(首子节点 ItemHead 的 rel_start == 条目头偏移)
        MsduFieldNode* old = nullptr;
        for (auto& g : mgmt->children) {
            if (!g.children.isEmpty() && g.children.first().rel_start == head_abs
                && g.children.first().name.startsWith(QLatin1String("ItemHead"))) {
                old = &g;
                break;
            }
        }
        if (!old) continue;

        const QString note = trl::L("（版本号为 HDC 1.0，此条目为 HDC 2.0 协议定义，按 HDC 2.0 解析）");
        MsduFieldNode grp;
        grp.name  = trl::L_en("Item[%1] %2 (内容 %3B)")
                        .arg(n).arg(beacon_item_head_name(head)).arg(item_len);
        grp.tmpl  = old->tmpl;
        grp.value = note;
        grp.severity = static_cast<quint8>(GW_2026_FieldSeverity::Warning);
        MsduFieldNode hd;
        hd.name      = QStringLiteral("ItemHead [8b]");
        hd.value     = QStringLiteral("0x%1 - %2 - %3")
                           .arg(head, 2, 16, QChar('0'))
                           .arg(beacon_item_head_name(head))
                           .arg(beacon_item_head_desc(head));
        hd.rel_start = head_abs;
        hd.rel_len   = 1;
        MsduFieldNode ln;
        ln.name      = (len_bytes == 2) ? QStringLiteral("ItemLen [16b]")
                                        : QStringLiteral("ItemLen [8b]");
        ln.value     = trl::L("%1 (内容 %2B)").arg(len_raw).arg(item_len);
        ln.rel_start = head_abs + 1;
        ln.rel_len   = len_bytes;
        grp.children.append(hd);
        grp.children.append(ln);
        MsduInfo learn;   // 2.0 独有条目无 TEI→MAC 学习;仍按同一签名收集并并入(防御)
        decode_item_body(head, it, abs0, grp, learn,
                         quint8(get_bits(gb, 0, 0, 3)) == quint8(GW_2026_BeaconType::DISCOVERY));
        for (const auto& p : learn.tei_mac_pairs) beacon.tei_mac_pairs.append(p);
        *old = grp;
    }
}

// ===== i18n:文件级 中→英 显示词典(仅显示翻译;未命中回退中文) =====
namespace {
struct I18nReg {
    I18nReg() {
        // 信标帧标志位/条目注释(HDC 2.0 4-2 表21/表37)
        trl::register_en("信标载荷 CRC32:%1", "BEACON Load CRC32:%1");
        trl::register_en("成功", "OK");
        trl::register_en("失败", "FAIL");
        trl::register_en("组网完成", "Network established");
        trl::register_en("组网未完成", "Network not established");
        trl::register_en("精简信标帧", "Lite Beacon Frame");
        trl::register_en("标准信标帧", "Standard beacon frame");
        trl::register_en("允许站点发起关联请求", "Association request allowed");
        trl::register_en("不允许站点发起关联请求", "Association request not allowed");
        trl::register_en("保留值", "Reserved value");
        trl::register_en("台区多网络参数告知条目(可选)", "Multi-network Parameters Item (optional)");
        trl::register_en("(x 发现列表周期)", " (x discovery-list period)");
        trl::register_en("(x 无线发现列表周期)", " (x RF discovery-list period)");
        // 条目头含义(V6 表23)
        trl::register_en("站点能力条目(标准信标必选)", "STA Capability Item (mandatory, standard beacon)");
        trl::register_en("路由参数条目(标准信标必选)", "Route Parameter Item (mandatory, standard beacon)");
        trl::register_en("频段变更条目(可选)", "Band Change Item (optional)");
        trl::register_en("无线信道变更条目(可选)", "RF Channel Change Item (optional)");
        trl::register_en("精简信标站点信息及时隙条目(精简信标必选)", "Lite STA Info & Slot Item (mandatory, lite beacon)");
        trl::register_en("万年历条目(可选)", "Perpetual Calendar Item (optional)");
        trl::register_en("信标机制切换条目(可选)", "Beacon Mechanism Switch Item (optional)");
        trl::register_en("时隙分配条目(TSA,标准信标必选)", "Time Slot Allocation Item (mandatory, standard beacon)");
        trl::register_en("代理角色条目(可选)", "Proxy Role Item (optional)");
        trl::register_en("发现列表条目(可选)", "Discover List Item (optional)");
        trl::register_en("保留", "Reserved");
        // 信标机制切换条目(表33)
        trl::register_en("固定信标机制", "Fixed beacon mechanism");
        trl::register_en("竞争信标机制", "Contention beacon mechanism");
        trl::register_en("发现信标", "Discovery Beacon");
        trl::register_en("发现信标省略(不影响时隙计算)", "Omitted in discovery beacon (slot calculation unaffected)");
        trl::register_en("代理信标", "Proxy Beacon");
        trl::register_en("中央信标", "Central Beacon");
        // 相线/无线信标标志(表24/29/30 相线;无线信标发送类型见表28)
        trl::register_en("全相线", "All lines");
        trl::register_en("A相线", "Line A");
        trl::register_en("B相线", "Line B");
        trl::register_en("C相线", "Line C");
        trl::register_en("仅发送高速载波信标", "Carrier beacon only");
        trl::register_en("仅发送无线标准信标", "RF standard beacon only");
        trl::register_en("载波信标后发无线标准信标", "Carrier then RF standard beacon");
        trl::register_en("载波信标后发无线精简信标", "Carrier then RF lite beacon");
        trl::register_en("载波信标+CSMA时隙发无线精简信标", "Carrier + RF lite beacon in CSMA slot");
        trl::register_en("发送高速载波信标并在该时隙发送无线标准信标", "Carrier beacon and RF standard beacon in same slot");
        trl::register_en("发送高速载波信标并在该时隙发送无线精简信标", "Carrier beacon and RF lite beacon in same slot");
        // 带占位符文案(与 trl::L 原文 key 一致,调用方再 .arg)
        trl::register_en("%1 (内容 %2B)", "%1 (%2B content)");
        trl::register_en("Item[%1] %2 (内容 %3B)", "Item[%1] %2 (%3B content)");
        // 版本回退说明(HDC 1.0 帧的 HDC 2.0 独有条目,apply_hdc1_fallback)
        trl::register_en("（版本号为 HDC 1.0，此条目为 HDC 2.0 协议定义，按 HDC 2.0 解析）",
                         "(HDC 1.0 Version: Item Defined in HDC 2.0, Decoded as HDC 2.0)");
        trl::register_en("%1 B (含非 0x00: %2 ...)", "%1 B (non-zero bytes: %2 ...)");
    }
};
const I18nReg g_i18n_reg_beacon;

}  // namespace
