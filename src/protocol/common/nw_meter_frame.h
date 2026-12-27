/// @file nw_meter_frame.h
/// @brief 南网应用层载荷内嵌电表帧的识别、校验与字段树(NW_2021 / NW_2026 共用)
/// @details 识别/校验/字段树全部走公共模块 meter_frame.h + meter_frame_tree.h(与 GW_2022 / GW_2026 同口径),
///          本文件只做两件事:
///            1. 把南网解析器的节点模型(MsduFieldNode,rel_start = 载荷在 MSDU 帧内起点 + 字节号)适配成
///               meter_frame_tree.h 要求的 Ops / Ctx;
///            2. 决定期望规约:南网透传类业务数据单元不带规约类型字段,先按自动识别(645/698 须完整校验通过,
///               其后 DLMS HDLC / wrapper / Modbus)。只有明确的透传电表入口(forced = true)在识别不出
///               而起始符为 0x68 时,按 645 结构(第 1、8 字节均为 0x68)选 DL/T 645,否则选 DL/T 698.45,
///               走声明路径逐字段校验,使 CS/HCS/FCS 错、长度不符、帧不完整等失败字段标红;
///               其他业务(forced = false)识别不出或识别结果有失败字段就不加节点,载荷保留原文 hex,不标红。
///               透传入口的完整口径见 decode。
///          输出挂在一个「MeterFrame [NB]」分组下(值为识别出的规约名)。分组内任一字段 severity = 3
///          ⇒ 整行标红(msdu_crc_state.h app_check_failed_scan)。
///          Lua 侧同口径:packet-nw_2021.lua / packet-nw_2026.lua 调 hplc_meter_frame.lua 的 M.decode。
/// @note 头文件常驻 inline,无 .cpp。
#ifndef BPLC_NW_METER_FRAME_H
#define BPLC_NW_METER_FRAME_H

#include "bplcframe.h"
#include "i18n.h"
#include "meter_frame.h"
#include "meter_frame_tree.h"
#include "msdu_crc_state.h"
#include <QByteArray>
#include <QString>
#include <QVector>

namespace nw_meter_frame {

/// 分组节点名前缀(展示用;整行标红按应用层子树 severity 判定,见 msdu_crc_state.h app_check_failed_scan)
inline QLatin1String group_prefix() { return QLatin1String("MeterFrame"); }

/// meter_frame_tree.h 要求的 Ctx:b = 应用层载荷,base = b[0] 在 MSDU 帧内的偏移
struct Ctx {
    const QByteArray& b;
    int n;
    int base;
    Ctx(const QByteArray& d, int bs) : b(d), n(int(d.size())), base(bs) {}
    /// n_ = 读取上界(声明边界):字段值构造不读边界外字节
    Ctx(const QByteArray& d, int bs, int n_) : b(d), n(qMin(n_, int(d.size()))), base(bs) {}
    int u8(int off) const { return (off >= 0 && off < n) ? int((quint8)b[off]) : 0; }
};

/// meter_frame_tree.h 要求的 Ops(节点助手,口径与 GW 解析器的 app_spec_* 一致)
struct Ops {
    /// 节点名按 app_field_size.h 规则加「[Nb]/[NB]」大小标注(var = 变长字节串,见 addv)
    static int add(QVector<MsduFieldNode>& out, const Ctx& c, const QString& name, const QString& value,
                   int off, int len, int lim = -1, bool var = false) {
        const int e = (lim < 0 || lim > c.n) ? c.n : lim;
        MsduFieldNode f;
        f.value = value;
        f.rel_start = -1;
        f.rel_len = 0;
        const int l = qMin(len, e - off);
        if (off >= 0 && l > 0) {
            f.rel_start = c.base + off;
            f.rel_len = l;
        }
        f.name = app_field_size::annotate(name, value.isEmpty(), len, f.rel_len, var);
        out.append(f);
        return int(out.size()) - 1;
    }
    static int addv(QVector<MsduFieldNode>& out, const Ctx& c, const QString& name, const QString& value,
                    int off, int len, int lim = -1) {
        return add(out, c, name, value, off, len, lim, true);
    }
    static void err(QVector<MsduFieldNode>& out, int idx, const QString& why) {
        if (idx < 0 || idx >= out.size()) return;
        MsduFieldNode& f = out[idx];
        f.severity = quint8(FieldSeverity::Error);
        f.value = f.value.isEmpty() ? why : QStringLiteral("%1 (%2)").arg(f.value, why);
    }
    static QString hex(const Ctx& c, int off, int len) {
        if (off < 0 || len <= 0 || off >= c.n) return QString();
        return QString(c.b.mid(off, qMin(len, c.n - off)).toHex(' '));
    }
    static int tail(QVector<MsduFieldNode>& out, const Ctx& c, const QString& name, int off, int lim) {
        const int e = (lim < 0 || lim > c.n) ? c.n : lim;
        if (off < 0 || off >= e) return -1;
        return add(out, c, name, hex(c, off, e - off), off, e - off, e, true);
    }
    static QString rhex(const Ctx& c, int off, int len) {
        QString s;
        for (int i = len - 1; i >= 0; --i) s += QStringLiteral("%1").arg(c.u8(off + i), 2, 16, QChar('0'));
        return s;
    }
    static QString hexnum(quint64 v, int digits) { return QStringLiteral("0x%1").arg(v, digits, 16, QChar('0')); }
    static QString req(const QString& v) { return trl::L("规约应为 %1").arg(v); }
    static QString unparsed() { return trl::L_en("未解析数据"); }
    static QString extra_name() { return trl::L_en("多余字节"); }
};

/// 子树内是否有标红字段(severity >= 3)
inline bool has_error(const QVector<MsduFieldNode>& nodes) {
    for (const MsduFieldNode& n : nodes) {
        if (n.severity >= quint8(FieldSeverity::Error) || has_error(n.children)) return true;
    }
    return false;
}

/// 分组节点
inline void add_group(QVector<MsduFieldNode>& parent, const QVector<MsduFieldNode>& kids, const QString& value,
                      int off, int end, int rel_base) {
    MsduFieldNode g;
    g.name = QStringLiteral("%1 [%2B]").arg(group_prefix()).arg(end - off);
    g.value = value;
    g.rel_start = rel_base + off;
    g.rel_len = end - off;
    g.children = kids;
    parent.append(g);
}

/// [off, end) 识别电表帧并挂到 parent 的「MeterFrame [NB]」分组下;app = 应用层载荷,
/// rel_base = app[0] 在 MSDU 帧内的偏移。
///   forced = true(透传电表入口):自动识别出 645/698/DLMS/Modbus 后按该规约走声明路径(后续帧须同规约,
///            帧后多余字节、后续帧损坏均标红);识别不出而起始符为 0x68 ⇒ 按 645 结构选 645,否则选 698
///            逐字段校验;起始符不是 0x68 或按 698 也建不出字段 ⇒ 分组值「无法识别」,载荷节点标红。
///            forced 时总会加节点,返回 true。
///   forced = false(其他业务):只收自动识别结果且字段全部无失败;否则不加节点,返回 false,
///            由调用方保留原文 hex。
inline bool decode(QVector<MsduFieldNode>& parent, const QByteArray& app, int off, int end, int rel_base,
                   bool forced) {
    using meter_frame::MeterFrameKind;
    if (off < 0 || end > app.size() || off >= end) return false;
    const Ctx c(app, rel_base, end);   // 以 [off, end) 为界,截断帧的字段值不带出界外字节
    const quint8* d = reinterpret_cast<const quint8*>(app.constData());
    const meter_frame::MeterFrameHit hit =
        meter_frame::detect_meter_frame(d, c.n, off, end, MeterFrameKind::None, false, true);
    QVector<MsduFieldNode> kids;
    QVector<MsduFieldNode> none;   // 无「规约类型」节点:ip = -1,声明不符的提示由 Ops::err 忽略
    if (!forced) {
        if (hit.kind == MeterFrameKind::None) return false;
        meter_frame::tree_decode<Ops>(kids, none, -1, c, MeterFrameKind::None, off, end, 0);
        if (kids.isEmpty() || has_error(kids)) return false;
        add_group(parent, kids, meter_frame::kind_name(hit.kind), off, end, rel_base);
        return true;
    }
    MeterFrameKind want = hit.kind;
    if (want == MeterFrameKind::None && c.u8(hit.start) == int(meter_frame::DltFrameMarker::Start))
        want = meter_frame::is645(d, c.n, hit.start, end) ? MeterFrameKind::Dlt645 : MeterFrameKind::Dlt698;
    if (want != MeterFrameKind::None) {
        if (hit.kind != MeterFrameKind::None)
            Ops::add(kids, c, trl::L_en("识别为 %1").arg(meter_frame::kind_name(hit.kind)), QString(), off, end - off, end);
        meter_frame::tree_decode<Ops>(kids, none, -1, c, want, off, end, 0);
    }
    if (want == MeterFrameKind::None || kids.isEmpty()) {
        kids.clear();
        const int i = Ops::addv(kids, c, trl::L_en("转发数据"), Ops::hex(c, off, end - off), off, end - off, end);
        Ops::err(kids, i, trl::L("未识别为电表帧(645/698/DLMS/Modbus)"));
        add_group(parent, kids, trl::L_en("无法识别"), off, end, rel_base);
        return true;
    }
    add_group(parent, kids, meter_frame::kind_name(want), off, end, rel_base);
    return true;
}

/// 本文件及其用到的公共模块文案英文登记(NW 解析器 i18n 登记处调用;与 GW 登记重复无害)
inline void register_i18n() {
    meter_frame::register_i18n();
    trl::register_en("%1 字节", "%1 Bytes");
    trl::register_en("CS 计算值 %1，帧中 %2", "CS Calculated %1, Frame Has %2");
    trl::register_en("FCS 计算值 %1，帧中 %2", "FCS Calculated %1, Frame Has %2");
    trl::register_en("HCS 计算值 %1，帧中 %2", "HCS Calculated %1, Frame Has %2");
    trl::register_en("保留", "Reserved");
    trl::register_en("前导 FE×%1", "Preamble FE×%1");
    trl::register_en("地址域 A0-A5", "Address A0-A5");
    trl::register_en("地址特征 AF", "Address Flag AF");
    trl::register_en("声明 %1，实际帧结构为 %2", "Declared %1, Actual Frame Structure Is %2");
    trl::register_en("声明 %1，实际帧结构无法识别", "Declared %1, Frame Structure Not Recognized");
    trl::register_en("客户机地址 CA", "Client Address CA");
    trl::register_en("帧不完整：需要 %1 字节，实际 %2 字节", "Incomplete Frame: Needs %1 Bytes, Got %2");
    trl::register_en("帧后多出 %1 字节", "%1 Extra Bytes After Frame");
    trl::register_en("帧头校验 HCS", "Header Check HCS");
    trl::register_en("帧校验 FCS", "Frame Check FCS");
    trl::register_en("控制域 C", "Control Field C");
    trl::register_en("控制码 C", "Control Code C");
    trl::register_en("数据域(+33H)", "Data Field (+33H)");
    trl::register_en("数据长度 L", "Data Length L");
    trl::register_en("数据长度字段为 %1，实际剩余 %2 字节", "Data Length Field Is %1, but %2 Bytes Remain");
    trl::register_en("服务器地址 SA", "Server Address SA");
    trl::register_en("校验正确", "Check Passed");
    trl::register_en("校验码 CS", "Checksum CS");
    trl::register_en("校验结果", "Check Result");
    trl::register_en("用户数据 APDU", "User Data APDU");
    trl::register_en("第%1帧", "Frame %1");
    trl::register_en("结束符", "End Byte");
    trl::register_en("起始符", "Start Byte");
    trl::register_en("长度域 L", "Length Field L");
    trl::register_en("规约应为 %1", "Spec Requires %1");
    trl::register_en("未解析数据", "Unparsed Data");
    trl::register_en("多余字节", "Extra Bytes");
    trl::register_en("转发数据", "Forward Data");
    trl::register_en("未识别为电表帧(645/698/DLMS/Modbus)", "Not a Meter Frame (645/698/DLMS/Modbus)");
    trl::register_en("无法识别", "Not Recognized");
}

}  // namespace nw_meter_frame

#endif  // BPLC_NW_METER_FRAME_H
