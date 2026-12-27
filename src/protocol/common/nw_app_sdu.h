/// @file nw_app_sdu.h
/// @brief 南网应用层业务报文域:帧长校验、业务扩展域定位、透传类业务数据单元与内嵌电表帧
///        (NW_2021 / NW_2026 共用,两解析器 parse_app 在业务报文头之后调用 parse_region)
/// @details 规约:南网 SPLC 第5部分 6.3.5(帧长 = 业务报文域 + 业务扩展域)、表12/13/14/16/22/23/24/25/26/90/91。
///          · 帧长(业务报文头 PacketLen):大于实际载荷,或为 0 而其后有载荷 ⇒ 非法(severity 3)。
///          · 业务扩展域(扩展域标识置位):域首 1B 长度 = 域内其余字节数(厂家编码 2B + 扩展数据,值 >= 2)。
///            透传类业务按「头长 + 声明内容长度」精确得到业务报文域终点,扩展域须恰好占满其余字节;
///            其他业务按尾部候选匹配,唯一候选才切分。定位失败 ⇒ 「Ext Domain」节点 severity 3;
///            候选不唯一 ⇒ 不切分、severity 2 提示。
///          · 透传类业务数据单元:声明长度(转发数据/报文/报文列表对象)作内容边界,超出部分为 TrailingBytes;
///            声明大于可用、声明为 0 而其后有字节、列表报文长度为 0、头不足 ⇒ 长度节点非法(severity 3)。
///          · 内嵌电表帧见 nw_meter_frame.h:透传电表入口(数据透传至设备、并发抄读、透传至模块且业务代码
///            0x00)强制校验;其他业务只收无任何失败字段的自动识别结果。
///          整行标红判据见 msdu_crc_state.h app_check_failed_scan。
///          Lua 侧同口径:wireshark_support_plugins/hplc_nw_app.lua。
/// @note 头文件常驻 inline,无 .cpp。
#ifndef BPLC_NW_APP_SDU_H
#define BPLC_NW_APP_SDU_H

#include "bplcframe.h"
#include "fieldspec.h"
#include "i18n.h"
#include "msdu_crc_state.h"
#include "nw_app_bid.h"
#include "nw_meter_frame.h"
#include <QByteArray>
#include <QString>
#include <QVector>

namespace nw_app_sdu {

/// FCH 标准版本号(SPLC 第4部分 表17:2=SPLC;双模第2部分 表118:1=BPLC;其余/未知按 BPLC 布局)
enum class StdVersion : int { Unknown = -1, Bplc = 1, Splc = 2 };

/// 南网应用版本号(SPLC 第5部分 6.3:本版本固定为 1)
enum class AppVersion : quint8 { Current = 1 };

/// 透传至模块业务代码(SPLC 第5部分 表15)
enum class BizCode : quint8 {
    Transparent645 = 0x00,  ///< 透传 645 报文
    PreciseTimeSync = 0x01,  ///< 精准对时
    LoadCurveCollectStore = 0x02,  ///< 负荷曲线采集与存储
    ModuleMonitor = 0x12,  ///< 模块监测
};

/// 应用层控制域布局按帧的 FCH 标准版本号分派:
///   · 标准版本号 = 2(SPLC,SPLC 第4部分 表17)⇒ SPLC 第5部分 表3:D7~D4 保留 [4b] + D11~D8 任务优先级 [4b];
///   · 标准版本号 = 1(BPLC,双模第2部分 表118)⇒ 双模第2部分 表274:D11~D4 保留 [8b];
///   · 其他/未知(0、3~15、未传入)⇒ 按 BPLC 布局展示 D11~D4 保留 [8b]。
/// 由 NW_202x_MsduParser::parse(body, std_version) 在解析期间设置(线程内作用域),parse_app 读取。
inline int& std_version_ctx() {
    thread_local int v = -1;
    return v;
}
struct StdVersionScope {
    int prev;
    explicit StdVersionScope(int v) : prev(std_version_ctx()) { std_version_ctx() = v; }
    ~StdVersionScope() { std_version_ctx() = prev; }
    StdVersionScope(const StdVersionScope&) = delete;
    StdVersionScope& operator=(const StdVersionScope&) = delete;
};
/// 当前帧控制域是否按 SPLC 第5部分 表3(D11~D8 任务优先级)解
inline bool ctrl_is_splc() { return StdVersion(std_version_ctx()) == StdVersion::Splc; }

/// 追加叶节点并填相对 msdu_body 的 rel 区间(高亮联动用;abs_off < 0 = 无字节映射)
inline MsduFieldNode& leaf(QVector<MsduFieldNode>& out, const QString& name, const QString& value,
                           int abs_off, int len, FieldSeverity severity = FieldSeverity::None) {
    MsduFieldNode n;
    n.name = name;
    n.value = value;
    n.rel_start = abs_off;
    n.rel_len = abs_off < 0 ? 0 : len;
    n.severity = quint8(severity);
    out.append(n);
    return out.last();
}

/// 载荷字节 hex 文本(空格分隔大写;越界返回空)
inline QString hex(const QByteArray& d, int off, int len) {
    if (len <= 0 || off < 0 || off + len > d.size()) return QString();
    return QString::fromLatin1(d.mid(off, len).toHex(' ').toUpper());
}

// ── 透传类业务数据单元字段表 ──
// 地址序:应用层地址按小端(低字节在前)传输,源/目的地址一律 Fmt::METER_ADDR 反序显示,
// 包括主节点地址与站点间通信(表25/26)的 STA MAC;链路层 MAC(MAC 帧头、MME)按网络字节序
// (大端)传输,仍帧序显示。各表源/目的含义:透传至设备/至模块/并发抄读为「主节点 + 实际电表」
// (表12/13、表14/16、表22/24),站点间通信为源/目的 STA(表25/26)。
// SPLC 第5部分 表12 下行:源地址(主节点)+目的地址(实际电表)+设备超时时间+保留+转发数据长度
static const FieldSpec kFwdDnSpec[] = {
    { "Source Address",    0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address",    6, 0, 48, Fmt::METER_ADDR },
    { "Device Timeout (x100ms)", 12, 0, 8, Fmt::DEC },
    { "RSV0",       13, 0, 8, Fmt::HEX4 },
    { "Forward Data Length",     14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表13 上行:源地址(电表)+目的地址(主节点)+保留(2B)+转发数据长度
static const FieldSpec kFwdUpSpec[] = {
    { "Source Address", 0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address", 6, 0, 48, Fmt::METER_ADDR },
    { "RSV0",    12, 0, 16, Fmt::HEX4 },
    { "Forward Data Length",  14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表25 站点间通信下行:源/目的均为 STA MAC 地址 + 设备超时时间+保留+转发数据长度
static const FieldSpec kStationDnSpec[] = {
    { "Source Address",    0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address",    6, 0, 48, Fmt::METER_ADDR },
    { "Device Timeout (x100ms)", 12, 0, 8, Fmt::DEC },
    { "RSV0",       13, 0, 8, Fmt::HEX4 },
    { "Forward Data Length",     14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表26 站点间通信上行:源/目的均为 STA MAC 地址 + 保留(2B)+转发数据长度
static const FieldSpec kStationUpSpec[] = {
    { "Source Address", 0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address", 6, 0, 48, Fmt::METER_ADDR },
    { "RSV0",    12, 0, 16, Fmt::HEX4 },
    { "Forward Data Length",  14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表14 透传至模块下行:源地址(主节点)+目的地址(实际电表)+保留+业务代码+转发数据长度
static const FieldSpec kFwdModDnSpec[] = {
    { "Source Address", 0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address", 6, 0, 48, Fmt::METER_ADDR },
    { "RSV0",    12, 0, 8,  Fmt::HEX4 },
    { "Business Code (Table 15)", 13, 0, 8,  Fmt::HEX4 },
    { "Forward Data Length",     14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表16 透传至模块上行:源地址(电表)+目的地址(主节点)+保留+业务代码+转发数据长度
static const FieldSpec kFwdModUpSpec[] = {
    { "Source Address", 0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address", 6, 0, 48, Fmt::METER_ADDR },
    { "RSV0",    12, 0, 8,  Fmt::HEX4 },
    { "Business Code (Table 15)", 13, 0, 8,  Fmt::HEX4 },
    { "Forward Data Length",     14, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表22 并发抄读下行:源地址(主节点)+目的地址(实际电表)+配置字 D4 未应答重试 / D5 否认重试 / D6~D7 最大重试次数 / D0~D3 保留
static const FieldSpec kParaDnSpec[] = {
    { "Source Address",    0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address",    6, 0, 48, Fmt::METER_ADDR },
    { "Config Word",    12, 0, 8,  Fmt::HEX4 },
    { "Message Interval (x10ms)",   13, 0, 8,  Fmt::DEC },
    { "Device Timeout (x100ms)", 14, 0, 8,  Fmt::DEC },
    { "RSV1",       15, 0, 8,  Fmt::HEX4 },
    { "Message List Length",    16, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表24 并发抄读上行:源地址(实际电表)+目的地址(主节点)+应答状态 D7~D4 / D0~D3 保留(9.3.2.4:0=正常应答)
static const FieldSpec kParaUpSpec[] = {
    { "Source Address",   0, 0, 48, Fmt::METER_ADDR },
    { "Destination Address",   6, 0, 48, Fmt::METER_ADDR },
    { "Response State", 12, 0, 8,  Fmt::DEC },
    { "RSV1",      13, 0, 16, Fmt::HEX4 },
    { "Message List Length",   15, 0, 16, Fmt::DEC },
};
// 配置字子字段相对配置字字节起点;字段值按 SPLC 第5部分 表22 9.3.1.4 展示。
static const FieldSpec kParaCfgWordBitsSpec[] = {
    { "No-Reply Retry Flag D4", 0, 4, 1, Fmt::DEC },
    { "Denial Retry Flag D5",    0, 5, 1, Fmt::DEC },
    { "Maximum Retry Count D6-D7", 0, 6, 2, Fmt::DEC },
    { "RSV0 D0-D3",          0, 0, 4, Fmt::HEX4 },
};
static const int kParaCfgWordBitsSpecN = int(sizeof(kParaCfgWordBitsSpec)/sizeof(kParaCfgWordBitsSpec[0]));
// 应答状态按 SPLC 第5部分 表24 展示为 4-bit 状态码;低 4-bit 保留独立展示。
static const FieldSpec kParaRespStateBitsSpec[] = {
    { "Response State Code D7-D4", 0, 4, 4, Fmt::DEC },
    { "RSV0 D0-D3",          0, 0, 4, Fmt::HEX4 },
};
static const int kParaRespStateBitsSpecN = int(sizeof(kParaRespStateBitsSpec)/sizeof(kParaRespStateBitsSpec[0]));
// SPLC 第5部分 表90 抄控器-CCO 协议:协议类型+序号+报文长度
static const FieldSpec kReader90Spec[] = {
    { "Protocol Type", 0, 0, 8,  Fmt::HEX4 },
    { "Sequence",       1, 0, 8,  Fmt::DEC },
    { "Message Length",    2, 0, 16, Fmt::DEC },
};
// SPLC 第5部分 表91 数据透传串口转发:协议类型+启动标志+波特率+序号+保留(3B)+报文长度
static const FieldSpec kReader91Spec[] = {
    { "Protocol Type", 0, 0, 8,  Fmt::HEX4 },
    { "Start Flag", 1, 0, 1,  Fmt::DEC },
    { "RSV0",      1, 1, 7,  Fmt::HEX4 },
    { "UART Baud Rate",      2, 0, 32, Fmt::DEC },
    { "Sequence",       6, 0, 8,  Fmt::DEC },
    { "RSV1",      7, 0, 24, Fmt::HEX4 },
    { "Message Length",    10, 0, 16, Fmt::DEC },
};

/// 业务代码(SPLC 第5部分 表15:0x00 透传 645 报文 0x01 精准对时 0x02 负荷曲线采集与存储 0x12 模块监测)
inline QString biz_code_name(quint8 code) {
    switch (BizCode(code)) {
    case BizCode::Transparent645: return trl::L("透传 645 报文");
    case BizCode::PreciseTimeSync: return trl::L("精准对时");
    case BizCode::LoadCurveCollectStore: return trl::L("负荷曲线采集与存储");
    case BizCode::ModuleMonitor: return trl::L("模块监测");
    default:   return trl::L("保留");
    }
}

/// 透传家族(SPLC 第5部分 表9):0x11 数据透传至设备 / 并发抄读,0x13 透传至模块 / 站点间通信,0x11 抄控器协议
inline bool is_transparent(quint8 port, int pt, quint8 bid) {
    return (NwAppPacketType(pt) == NwAppPacketType::DataForward
            && ((NwAppPort(port) == NwAppPort::Business
                 && (bid == quint8(NwDataForwardBid::ToDevice) || bid == quint8(NwDataForwardBid::ConcurrentMeterReading)))
                || (NwAppPort(port) == NwAppPort::Mgmt
                    && (bid == quint8(NwDataForwardBid::ToModule) || bid == quint8(NwDataForwardBid::InterStationComm)))))
        || (NwAppPacketType(pt) == NwAppPacketType::ReaderFrame && NwAppPort(port) == NwAppPort::Business
            && (bid == quint8(NwReaderFrameBid::CcoProtocol) || bid == quint8(NwReaderFrameBid::SerialForward)));
}

/// 透传类业务数据单元头布局:字段表、头长(含末尾 2B 声明长度)、长度节点名
struct Layout {
    const FieldSpec* spec;
    int n;
    int hdr;
    const char* len_name;
};
template <size_t N>
inline Layout mk(const FieldSpec (&s)[N], int hdr, const char* len_name) {
    return Layout{ s, int(N), hdr, len_name };
}
inline Layout layout(int pt, quint8 bid, quint8 dir) {
    const bool up = NwTransDirection(dir) != NwTransDirection::Downlink;
    if (NwAppPacketType(pt) == NwAppPacketType::DataForward && bid == quint8(NwDataForwardBid::ConcurrentMeterReading))
        return up ? mk(kParaUpSpec, 17, "Message List Length") : mk(kParaDnSpec, 18, "Message List Length");
    if (NwAppPacketType(pt) == NwAppPacketType::ReaderFrame && bid == quint8(NwReaderFrameBid::CcoProtocol))
        return mk(kReader90Spec, 4, "Message Length");
    if (NwAppPacketType(pt) == NwAppPacketType::ReaderFrame && bid == quint8(NwReaderFrameBid::SerialForward))
        return mk(kReader91Spec, 12, "Message Length");
    if (bid == quint8(NwDataForwardBid::ToModule))
        return up ? mk(kFwdModUpSpec, 16, "Forward Data Length") : mk(kFwdModDnSpec, 16, "Forward Data Length");
    if (bid == quint8(NwDataForwardBid::InterStationComm))
        return up ? mk(kStationUpSpec, 16, "Forward Data Length") : mk(kStationDnSpec, 16, "Forward Data Length");
    return up ? mk(kFwdUpSpec, 16, "Forward Data Length") : mk(kFwdDnSpec, 16, "Forward Data Length");
}

inline int le16(const QByteArray& d, int off) {
    return int(quint8(d[off])) | (int(quint8(d[off + 1])) << 8);
}

/// 应用层报文不足 12 B(通道控制信息 4B + 业务报文头 8B):挂一个标红节点,原文 hex 一并给出
inline void short_header(QVector<MsduFieldNode>& tree, const QByteArray& app, int rel_base) {
    const int n = int(app.size());
    leaf(tree, QStringLiteral("Channel Control Info + Business Header [12B]"),
         trl::L("非法:应用层报文仅 %1 B,不足报文头 12 B(帧截断) [FAIL]").arg(n)
             + (n > 0 ? QStringLiteral(" %1").arg(hex(app, 0, n)) : QString()),
         n > 0 ? rel_base : -1, n, FieldSeverity::Error);
}

/// 给首个名字以 prefix 开头的节点追加告警说明(severity 2,橙色;不进整行标红判据)
inline void warn(QVector<MsduFieldNode>& nodes, const char* prefix, const QString& why) {
    for (auto& n : nodes) {
        if (!n.name.startsWith(QLatin1String(prefix))) continue;
        n.value += QStringLiteral(" (%1)").arg(why);
        if (n.severity < quint8(FieldSeverity::Warning)) n.severity = quint8(FieldSeverity::Warning);
        return;
    }
}

/// 业务数据单元保留字段(RSV0/RSV1)非 0 ⇒ 告警
inline void warn_reserved(QVector<MsduFieldNode>& nodes) {
    for (auto& n : nodes) {
        if (!n.name.startsWith(QLatin1String("RSV"))) continue;
        bool ok = false;
        const quint64 v = n.value.section(QLatin1Char(' '), 0, 0).toULongLong(&ok, 16);
        if (ok && v != 0) {
            n.value += QStringLiteral(" (%1)").arg(trl::L("不符:保留位应为 0"));
            if (n.severity < quint8(FieldSeverity::Warning)) n.severity = quint8(FieldSeverity::Warning);
        }
    }
}

/// 通道控制信息与业务报文头的固定取值核对(双模第2部分 9.2 表272-表280;SPLC 第5部分 6.1-6.3 同口径),
/// 不符只告警(severity 2),不标整行红:
///   报文端口号 ∈ {0x11, 0x13};报文标识符固定 0x0101;通道控制信息保留字节与控制域保留位为 0
///   (标准版本号 1/未知:双模第2部分 表274 控制域保留为 D11~D4;标准版本号 2:SPLC 第5部分 表3 仅 D7~D4 保留,
///   D11~D8 为任务优先级,不核对);
///   应用版本号本版本固定为 1;端口号 + 帧类型 + 业务标识组合须在表9 有定义(厂家调试/厂测帧类型除外)。
/// 传输方向位、启动标志位、响应标识位两种取值均合法,规约未规定与业务标识的强制对应,不作校验;
/// 南网应用层报文头无安全(加密)标识位。
/// @param cci_idx / bh_idx 通道控制信息、业务报文头分组在 tree 中的下标;bid_defined = 表9 有释义
///        (控制域保留位范围按 ctrl_is_splc():标准版本号 2 ⇒ 仅 D7~D4,否则 D11~D4)
inline void check_header(QVector<MsduFieldNode>& tree, int cci_idx, int bh_idx, const QByteArray& app,
                         bool bid_defined) {
    const bool splc_ctrl = ctrl_is_splc();
    if (app.size() < 12 || cci_idx < 0 || bh_idx < 0 || cci_idx >= tree.size() || bh_idx >= tree.size()) return;
    const quint8 port = quint8(app[0]);
    const int pid = le16(app, 1);
    const int pt = quint8(app[4]) & 0x0F;
    const int ctrl_rsv = splc_ctrl ? (quint8(app[4]) >> 4)
                                   : ((quint8(app[4]) >> 4) | ((quint8(app[5]) & 0x0F) << 4));
    QVector<MsduFieldNode>& cci = tree[cci_idx].children;
    if (NwAppPort(port) != NwAppPort::Business && NwAppPort(port) != NwAppPort::Mgmt) warn(cci, "Port Number", trl::L("不符:报文端口号应为 0x11 或 0x13"));
    if (pid != int(NwAppPacketId::AppPacket)) warn(cci, "Packet ID", trl::L("不符:应用层报文标识符固定为 0x0101"));
    if (quint8(app[3]) != 0) warn(cci, "RSVBits0", trl::L("不符:保留位应为 0"));
    QVector<MsduFieldNode>& bh = tree[bh_idx].children;
    if (ctrl_rsv != 0) warn(bh, "RSVBits1", trl::L("不符:保留位应为 0"));
    if (AppVersion(quint8(app[7])) != AppVersion::Current) warn(bh, "Application Version", trl::L("不符:本版本应用版本号固定为 1"));
    if (!bid_defined && pt < int(NwAppPacketType::Test)) warn(bh, "Business ID (BID)", trl::L("不符:SPLC 第5部分 表9 未定义此端口号、帧类型与业务标识组合"));
}

/// 透传类业务数据单元(region = [region_off, region_end),APP 内偏移)
inline void parse_transparent(QVector<MsduFieldNode>& tree, const QByteArray& app, int region_off,
                              int region_end, int rel_base, int pt, quint8 bid, quint8 dir) {
    const Layout L = layout(pt, bid, dir);
    const int du_len = region_end - region_off;
    MsduFieldNode& du = group(tree, trl::L_en("业务数据单元 [%1B]").arg(du_len), QString(), "Business Data Unit");
    du.rel_start = rel_base + region_off;
    du.rel_len = du_len;
    add_fields(du.children, app.left(region_end), region_off, L.spec, L.n, rel_base);   // 读取不越过业务报文域
    warn_reserved(du.children);
    // 并发抄读配置字(SPLC 第5部分 表22)/应答状态(SPLC 第5部分 表24):保留原始字节节点,并嵌套展示有定义的高位字段和独立低位保留字段。
    if (NwAppPacketType(pt) == NwAppPacketType::DataForward && bid == quint8(NwDataForwardBid::ConcurrentMeterReading) && du_len >= L.hdr) {
        const quint8 b = quint8(app[region_off + 12]);
        const char* fname = NwTransDirection(dir) == NwTransDirection::Downlink ? "Config Word" : "Response State";
        for (auto& n : du.children) {
            if (!n.name.startsWith(QLatin1String(fname))) continue;
            n.value = QStringLiteral("0x%1").arg(QString::number(b, 16).rightJustified(2, QLatin1Char('0')).toUpper());
            const bool is_cfg_word = NwTransDirection(dir) == NwTransDirection::Downlink;
            const FieldSpec* bit_specs = is_cfg_word ? kParaCfgWordBitsSpec : kParaRespStateBitsSpec;
            const int bit_specs_n = is_cfg_word ? kParaCfgWordBitsSpecN : kParaRespStateBitsSpecN;
            add_fields(n.children, app.left(region_end), region_off + 12, bit_specs, bit_specs_n, rel_base);
            warn_reserved(n.children);
            for (auto& bit : n.children) {
                if (bit.name.startsWith(QLatin1String("No-Reply Retry Flag"))
                    || bit.name.startsWith(QLatin1String("Denial Retry Flag"))) {
                    bit.value += bit.value == QLatin1String("0")
                        ? QStringLiteral(" - %1").arg(trl::L("不重试"))
                        : QStringLiteral(" - %1").arg(trl::L("重试"));
                } else if (bit.name.startsWith(QLatin1String("Response State Code"))) {
                    if (bit.value == QLatin1String("0")) {
                        bit.value += QStringLiteral(" - %1").arg(trl::L("正常应答"));
                    } else {
                        bit.value += QStringLiteral(" (%1)").arg(
                            trl::L("不符:应答状态码非 0；规约仅说明 0 为正常应答"));
                        if (bit.severity < quint8(FieldSeverity::Warning)) bit.severity = quint8(FieldSeverity::Warning);
                    }
                }
            }
            break;
        }
    }
    const quint8 code = (du_len >= 14) ? quint8(app[region_off + 13]) : quint8(0xFF);
    if (NwAppPacketType(pt) == NwAppPacketType::DataForward && bid == quint8(NwDataForwardBid::ToModule) && du_len >= 14) {
        for (auto& n : du.children)
            if (n.name.startsWith(QLatin1String("Business Code (Table 15)")))
                n.value = QStringLiteral("0x%1 - %2").arg(code, 2, 16, QChar('0')).arg(biz_code_name(code));
    }
    // 透传电表入口:数据透传至设备、并发抄读、透传至模块且业务代码 = 0x00(透传 645 报文)
    const bool forced = NwAppPacketType(pt) == NwAppPacketType::DataForward
        && (bid == quint8(NwDataForwardBid::ToDevice) || bid == quint8(NwDataForwardBid::ConcurrentMeterReading)
            || (bid == quint8(NwDataForwardBid::ToModule) && BizCode(code) == BizCode::Transparent645));
    if (du_len < L.hdr) {
        leaf(du.children, QStringLiteral("%1 [16b]").arg(QLatin1String(L.len_name)),
             trl::L("非法:业务数据单元仅 %1 B,不足头长 %2 B(帧截断) [FAIL]").arg(du_len).arg(L.hdr), -1, 0, FieldSeverity::Error);
        return;
    }
    const int declared = le16(app, region_off + L.hdr - 2);
    const int c_off = region_off + L.hdr;
    const int c_avail = region_end - c_off;
    for (auto& n : du.children) {
        if (!n.name.startsWith(QLatin1String(L.len_name))) continue;
        if (declared > c_avail) {
            n.value = trl::L("%1 - 非法:声明 %1 大于实际可用 %2(帧截断) [FAIL]").arg(declared).arg(c_avail);
            n.severity = quint8(FieldSeverity::Error);
        } else if (declared == 0 && c_avail > 0) {
            n.value = trl::L("0 - 非法:声明长度为 0,其后有 %1 B [FAIL]").arg(c_avail);
            n.severity = quint8(FieldSeverity::Error);
        }
        break;
    }
    // 声明长度即内容边界:其后字节不进内容解析,以 TrailingBytes 原文展示
    const int c_end = c_off + qMin(declared, c_avail);
    const int c_len = c_end - c_off;
    auto add_trailing = [&]() {
        if (c_end < region_end)
            leaf(du.children, QStringLiteral("TrailingBytes [%1B]").arg(region_end - c_end),
                 hex(app, c_end, region_end - c_end), rel_base + c_end, region_end - c_end);
    };
    if (NwAppPacketType(pt) == NwAppPacketType::DataForward && bid == quint8(NwDataForwardBid::ConcurrentMeterReading)) {
        // 报文列表对象(SPLC 第5部分 表23):报文条数 + n×[16b(低 12 位 = 报文长度)+ 报文内容]
        MsduFieldNode& obj = group(du.children, trl::L_en("报文列表对象 [%1B]").arg(c_len), QString(), "Message List Object");
        obj.rel_start = c_len > 0 ? rel_base + c_off : -1;
        obj.rel_len = c_len;
        if (c_len < 1) { add_trailing(); return; }
        const int cnt = quint8(app[c_off]);
        const int cnt_idx = int(obj.children.size());
        leaf(obj.children, QStringLiteral("MsgCount [8b]"), QString::number(cnt), rel_base + c_off, 1);
        int p = c_off + 1;
        int got = 0;
        for (int i = 0; i < cnt && p + 2 <= c_end; ++i, ++got) {
            const int eraw = le16(app, p);
            const int elen = eraw & 0x0FFF;
            const int d_avail = c_end - (p + 2);
            const int show = qMin(elen, qMax(d_avail, 0));
            // 名后标注条目实际字节数(16b 长度 + 报文内容)。
            MsduFieldNode& ent = group(obj.children, QStringLiteral("MeterMsg[%1] [%2B]").arg(i).arg(2 + show), QString(), "MeterMsg");
            ent.rel_start = rel_base + p;
            ent.rel_len = 2 + show;
            const bool bad = elen > d_avail || elen == 0;
            leaf(ent.children, QStringLiteral("Message Length [12b]"),
                 elen > d_avail ? trl::L("%1 - 非法:声明 %1 大于实际可用 %2(帧截断) [FAIL]")
                                      .arg(elen).arg(qMax(d_avail, 0))
                 : elen == 0    ? trl::L("0 - 非法:报文长度为 0 [FAIL]")
                                : QString::number(elen),
                 rel_base + p, 2, bad ? FieldSeverity::Error : FieldSeverity::None);
            if (eraw & 0xF000)   // 16b 中高 4 位保留
                warn(ent.children, "Message Length", trl::L("不符:高 4 位保留应为 0(0x%1)")
                                                 .arg(eraw >> 12, 1, 16).toUpper());
            if (show > 0 && !nw_meter_frame::decode(ent.children, app, p + 2, p + 2 + show, rel_base, true))
                leaf(ent.children, QStringLiteral("MsgData [%1B]").arg(show), hex(app, p + 2, show),
                     rel_base + p + 2, show);
            p += 2 + show;
        }
        if (got < cnt) {   // 报文条数大于列表内实际能容纳的条目
            MsduFieldNode& c = obj.children[cnt_idx];
            c.value = trl::L("%1 - 非法:报文条数 %1 大于实际 %2 [FAIL]").arg(cnt).arg(got);
            c.severity = quint8(FieldSeverity::Error);
        }
        if (p < c_end)     // 声明条数解析完后列表内仍有剩余字节
            leaf(obj.children, QStringLiteral("ListRemainder [%1B]").arg(c_end - p),
                 trl::L("非法:报文条数之外仍有 %1 B [FAIL] %2").arg(c_end - p).arg(hex(app, p, c_end - p)),
                 rel_base + p, c_end - p, FieldSeverity::Error);
        add_trailing();
        return;
    }
    if (c_len > 0 && !nw_meter_frame::decode(du.children, app, c_off, c_end, rel_base, forced))
        leaf(du.children,
             QStringLiteral("%1 [%2B]").arg(NwAppPacketType(pt) == NwAppPacketType::ReaderFrame ? QStringLiteral("MsgData") : QStringLiteral("FwdData")).arg(c_len),
             hex(app, c_off, c_len), rel_base + c_off, c_len);
    add_trailing();
}

/// 业务报文头之后的处理:帧长校验 → 业务扩展域定位 → 透传业务数据单元 / 其他业务电表帧识别。
/// @param tree 应用层报文树;@param bh_idx 业务报文头分组(含 PacketLen)在 tree 中的下标
///        (按下标取:tree 追加节点会使引用失效);app 自通道控制信息起
/// @return 业务报文域终点(APP 内偏移,不含业务扩展域);帧长为 0、大于实际载荷或扩展域定位失败 ⇒ -1
///         (调用方据此决定是否继续解析业务体,如停上电事件)
inline int parse_region(QVector<MsduFieldNode>& tree, int bh_idx, const QByteArray& app,
                        int rel_base, quint8 port, int pt, quint8 bid, quint8 dir, bool ext_flag) {
    if (app.size() < 12) return -1;
    const int pkt_len = le16(app, 10);
    const int payload_avail = int(app.size()) - 12;
    auto mark_len = [&](const QString& v) {
        if (bh_idx < 0 || bh_idx >= tree.size()) return;
        for (auto& n : tree[bh_idx].children) {
            if (!n.name.startsWith(QLatin1String("Packet Length"))) continue;
            n.value = v;
            n.severity = quint8(FieldSeverity::Error);
            break;
        }
    };
    if (pkt_len > payload_avail)
        mark_len(trl::L("%1 B - 非法:帧长 %1 大于实际 %2(帧截断) [FAIL]").arg(pkt_len).arg(payload_avail));
    if (pkt_len == 0) {
        // 帧长 0:无业务报文域、无扩展域;其后仍有载荷 ⇒ 非法,载荷只以 APP Data 原文展示
        if (payload_avail > 0) mark_len(trl::L("0 B - 非法:帧长为 0,其后有 %1 B 载荷 [FAIL]").arg(payload_avail));
        return -1;
    }
    bool region_ok = pkt_len <= payload_avail;
    int region_end = 12 + qMin(pkt_len, payload_avail);
    const bool fwd = is_transparent(port, pt, bid);
    if (ext_flag) {
        const int pkt_end = region_end;
        auto ext_ok = [&](int pos, int v) {
            leaf(tree, QStringLiteral("Ext Domain [%1B]").arg(v + 1), hex(app, pos, v + 1), rel_base + pos, v + 1);
            region_end = pos;
        };
        auto ext_fail = [&](const QString& why) {
            leaf(tree, QStringLiteral("Ext Domain"), why, -1, 0, FieldSeverity::Error);
            region_ok = false;
        };
        if (fwd) {
            const Layout L = layout(pt, bid, dir);
            if (pkt_end - 12 >= L.hdr) {
                // 业务报文域终点 = 头长 + 声明内容长度;扩展域须恰好占满其余字节
                const int biz_end = 12 + L.hdr + le16(app, 12 + L.hdr - 2);
                if (biz_end >= pkt_end) {
                    ext_fail(trl::L("非法:扩展域标识置位,但业务报文域已占满帧长 [FAIL]"));
                } else {
                    const int v = quint8(app[biz_end]);
                    if (v >= 2 && biz_end + 1 + v == pkt_end) ext_ok(biz_end, v);
                    else ext_fail(trl::L("非法:扩展域长度字节 %1 与剩余 %2 B 不符 [FAIL]")
                                      .arg(v).arg(pkt_end - biz_end - 1));
                }
            }   // 头不足:由业务数据单元报非法
        } else {
            int found = 0, pos0 = -1, v0 = 0;
            for (int v = 2; v <= qMin(255, pkt_end - 13); ++v) {
                const int pos = pkt_end - 1 - v;
                if (quint8(app[pos]) != v) continue;
                if (found++ == 0) { pos0 = pos; v0 = v; }
            }
            if (found == 1) ext_ok(pos0, v0);
            else if (found == 0) ext_fail(trl::L("非法:扩展域标识置位,但尾部无匹配的扩展域长度字节 [FAIL]"));
            else leaf(tree, QStringLiteral("Ext Domain"),
                      trl::L("位置不唯一(%1 处候选),按业务报文域整段处理").arg(found), -1, 0, FieldSeverity::Warning);
        }
    }
    if (region_end <= 12) return region_ok ? region_end : -1;
    if (fwd) parse_transparent(tree, app, 12, region_end, rel_base, pt, bid, dir);
    else nw_meter_frame::decode(tree, app, 12, region_end, rel_base, false);
    return region_ok ? region_end : -1;
}

/// 本文件及 nw_meter_frame.h 文案英文登记(NW 解析器 i18n 登记处调用)
inline void register_i18n() {
    nw_meter_frame::register_i18n();
    trl::register_en("业务数据单元 [%1B]", "Service Data Unit [%1B]");
    trl::register_en("报文列表对象 [%1B]", "Message List Object [%1B]");
    trl::register_en("透传 645 报文", "DL/T 645 passthrough");
    trl::register_en("精准对时", "Precise Time Sync");
    trl::register_en("负荷曲线采集与存储", "Load Curve Collection & Storage");
    trl::register_en("模块监测", "Module Monitoring");
    trl::register_en("保留", "Reserved");
    trl::register_en("%1 - 非法:声明 %1 大于实际可用 %2(帧截断) [FAIL]",
                     "%1 - Illegal: declared %1 > actual %2 (truncated) [FAIL]");
    trl::register_en("非法:业务数据单元仅 %1 B,不足头长 %2 B(帧截断) [FAIL]",
                     "Illegal: service data unit only %1 B, header needs %2 B (truncated) [FAIL]");
    trl::register_en("0 - 非法:声明长度为 0,其后有 %1 B [FAIL]", "0 - Illegal: declared length 0, %1 B follow [FAIL]");
    trl::register_en("0 - 非法:报文长度为 0 [FAIL]", "0 - Illegal: message length is 0 [FAIL]");
    trl::register_en("%1 B - 非法:帧长 %1 大于实际 %2(帧截断) [FAIL]",
                     "%1 B - Illegal: packet length %1 > actual %2 (truncated) [FAIL]");
    trl::register_en("0 B - 非法:帧长为 0,其后有 %1 B 载荷 [FAIL]",
                     "0 B - Illegal: packet length 0, %1 B payload follow [FAIL]");
    trl::register_en("非法:扩展域标识置位,但业务报文域已占满帧长 [FAIL]",
                     "Illegal: extension flag set, but business data fills the packet length [FAIL]");
    trl::register_en("非法:扩展域长度字节 %1 与剩余 %2 B 不符 [FAIL]",
                     "Illegal: extension length byte %1 does not match remaining %2 B [FAIL]");
    trl::register_en("非法:扩展域标识置位,但尾部无匹配的扩展域长度字节 [FAIL]",
                     "Illegal: extension flag set, but no matching length byte at tail [FAIL]");
    trl::register_en("非法:应用层报文仅 %1 B,不足报文头 12 B(帧截断) [FAIL]",
                     "Illegal: application packet only %1 B, header needs 12 B (truncated) [FAIL]");
    trl::register_en("不符:保留位应为 0", "Mismatch: reserved bits should be 0");
    trl::register_en("不重试", "No Retry");
    trl::register_en("重试", "Retry");
    trl::register_en("正常应答", "Normal Response");
    trl::register_en("不符:应答状态码非 0；规约仅说明 0 为正常应答",
                     "Nonzero response status; the spec only identifies 0 as a normal response");
    trl::register_en("不符:高 4 位保留应为 0(0x%1)", "Mismatch: upper 4 reserved bits should be 0 (0x%1)");
    trl::register_en("%1 - 非法:报文条数 %1 大于实际 %2 [FAIL]", "%1 - Illegal: message count %1 > actual %2 [FAIL]");
    trl::register_en("非法:报文条数之外仍有 %1 B [FAIL] %2", "Illegal: %1 B remain after the declared messages [FAIL] %2");
    trl::register_en("不符:报文端口号应为 0x11 或 0x13", "Mismatch: port number should be 0x11 or 0x13");
    trl::register_en("不符:应用层报文标识符固定为 0x0101", "Mismatch: application packet ID is fixed at 0x0101");
    trl::register_en("不符:本版本应用版本号固定为 1", "Mismatch: application version is fixed at 1");
    trl::register_en("不符:SPLC 第5部分 表9 未定义此端口号、帧类型与业务标识组合",
                     "Mismatch: port / frame type / business ID combination not defined in SPLC Part 5 Table 9");
    trl::register_en("位置不唯一(%1 处候选),按业务报文域整段处理",
                     "Position ambiguous (%1 candidates), whole region treated as business data");
}

}  // namespace nw_app_sdu

#endif  // BPLC_NW_APP_SDU_H
