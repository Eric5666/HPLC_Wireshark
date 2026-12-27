/// @file meter_frame_tree.h
/// @brief 转发数据(DL/T 645 / DL/T 698.45)字段树构建公共模板,GW_2022 / GW_2026 / NW_2021 / NW_2026 共用(南网见 nw_meter_frame.h)
/// @details 识别/校验算法在 meter_frame.h;本文件按解析器自己的节点助手出字段树。
///          解析器提供 Ops(静态函数适配器)与 Ctx(须有 const QByteArray& b、int n、int u8(int)):
///            int     Ops::add(QVector<MsduFieldNode>&, const Ctx&, name, value, off, len, lim)
///            int     Ops::addv(...同 add)  变长字节串(数据域/APDU/信息域/校验结果等),名标「[NB]」
///          Ops::add/addv/tail 按 app_field_size.h 给节点名加比特位/字节数标注(用户 2026-12-16)。
///            void    Ops::err(QVector<MsduFieldNode>&, int idx, const QString& why)
///            int     Ops::tail(QVector<MsduFieldNode>&, const Ctx&, name, off, lim)
///            QString Ops::hex(const Ctx&, off, len) / Ops::rhex(const Ctx&, off, len)
///            QString Ops::hexnum(quint64, digits) / Ops::req(const QString&)
///            QString Ops::unparsed() / Ops::extra_name()
///          输出(节点名/值/高亮范围/标红原因)与合并前两份 app_fwd_* 逐字节一致。
///          Lua 侧同口径:wireshark_support_plugins/hplc_meter_frame.lua(decode)。
/// @note 头文件常驻 inline/模板,无 .cpp。
#ifndef BPLC_METER_FRAME_TREE_H
#define BPLC_METER_FRAME_TREE_H

#include "app_field_size.h"
#include "bplcframe.h"
#include "i18n.h"
#include "meter_frame.h"
#include <QPair>
#include <QString>
#include <QVector>

namespace meter_frame {

/// "值 - 含义"
inline QString vm(const QString& v, const QString& m) { return QStringLiteral("%1 - %2").arg(v, m); }
inline QString hexb(int v) { return QStringLiteral("0x%1").arg(v, 2, 16, QChar('0')); }

template <class Ctx>
inline const quint8* bytes(const Ctx& c) { return reinterpret_cast<const quint8*>(c.b.constData()); }

/// 「帧不完整」:off 起至 end 的 hex 标红
template <class Ops, class Ctx>
void tree_trunc(QVector<MsduFieldNode>& fr, const Ctx& c, int off, int end, int need, int got) {
    const int i = Ops::tail(fr, c, Ops::unparsed(), off, end);
    if (i >= 0) Ops::err(fr, i, trl::L("帧不完整：需要 %1 字节，实际 %2 字节").arg(need).arg(got));
}

/// DL/T 645 功能码(控制码 C 的 D4-D0)名称。
///   ver = 2007:DL/T 645—2007《多功能电能表通信协议》「帧结构」控制码 C 的功能码 D4-D0 定义(03H 安全认证取自 645—2007 备案文件);
///   ver = 1997:DL/T 645—1997《多功能电能表通信规约》「帧格式」控制码 C 的功能码 D4-D0;
///   ver = 0(版本未知:自动识别 / GW_2026 保留规约类型):按 2007 表;2007 未定义而 1997 定义的取值注明 1997 含义。
inline QString fc645_name(int fc, int ver) {
    auto n07 = [](int f) -> QString {
        switch (Dlt645FunctionCode2007(f)) {
        case Dlt645FunctionCode2007::SecurityAuthentication: return trl::L("安全认证");
        case Dlt645FunctionCode2007::BroadcastTimeSync: return trl::L("广播校时");
        case Dlt645FunctionCode2007::ReadData: return trl::L("读数据");
        case Dlt645FunctionCode2007::ReadFollowingData: return trl::L("读后续数据");
        case Dlt645FunctionCode2007::ReadCommAddress: return trl::L("读通信地址");
        case Dlt645FunctionCode2007::WriteData: return trl::L("写数据");
        case Dlt645FunctionCode2007::WriteCommAddress: return trl::L("写通信地址");
        case Dlt645FunctionCode2007::Freeze: return trl::L("冻结命令");
        case Dlt645FunctionCode2007::ChangeBaudRate: return trl::L("更改通信速率");
        case Dlt645FunctionCode2007::ChangePassword: return trl::L("修改密码");
        case Dlt645FunctionCode2007::ClearMaxDemand: return trl::L("最大需量清零");
        case Dlt645FunctionCode2007::ClearMeter: return trl::L("电表清零");
        case Dlt645FunctionCode2007::ClearEvent: return trl::L("事件清零");
        case Dlt645FunctionCode2007::TripCloseAlarmPower: return trl::L("跳合闸、报警、保电");
        case Dlt645FunctionCode2007::MultifunctionTerminal: return trl::L("多功能端子输出控制");
        default: return QString();
        }
    };
    auto n97 = [](int f) -> QString {
        switch (Dlt645FunctionCode1997(f)) {
        case Dlt645FunctionCode1997::ReadData: return trl::L("读数据");
        case Dlt645FunctionCode1997::ReadFollowingData: return trl::L("读后续数据");
        case Dlt645FunctionCode1997::RereadData: return trl::L("重读数据");
        case Dlt645FunctionCode1997::WriteData: return trl::L("写数据");
        case Dlt645FunctionCode1997::BroadcastTimeSync: return trl::L("广播校时");
        case Dlt645FunctionCode1997::WriteDeviceAddress: return trl::L("写设备地址");
        case Dlt645FunctionCode1997::ChangeBaudRate: return trl::L("更改通信速率");
        case Dlt645FunctionCode1997::ChangePassword: return trl::L("修改密码");
        case Dlt645FunctionCode1997::ClearMaxDemand: return trl::L("最大需量清零");
        default: return QString();
        }
    };
    QString m = (Dlt645Version(ver) == Dlt645Version::V1997) ? n97(fc) : n07(fc);
    if (m.isEmpty() && Dlt645Version(ver) == Dlt645Version::Unknown && !n97(fc).isEmpty()) m = trl::L("保留(DL/T 645—1997：%1)").arg(n97(fc));
    if (m.isEmpty()) m = trl::L("保留");
    return vm(hexb(fc), m);
}
/// 645 控制码 C 子字段(DL/T 645—2007 / —1997「帧结构/帧格式」控制码 C:D7 传送方向、D6 从站应答标志、D5 后续帧标志、D4-D0 功能码)
template <class Ops, class Ctx>
void tree_645_ctrl(QVector<MsduFieldNode>& fr, int ic, const Ctx& c, int off, int end, int ver) {
    const int v = c.u8(off);
    QVector<MsduFieldNode> k;
    Ops::add(k, c, trl::L_en("传送方向 D7 [1b]"),
             vm(QString::number((v >> 7) & 1), (v & 0x80) ? trl::L("从站发出的应答帧") : trl::L("主站发出的命令帧")),
             off, 1, end);
    Ops::add(k, c, trl::L_en("从站应答标志 D6 [1b]"),
             vm(QString::number((v >> 6) & 1), (v & 0x40) ? trl::L("从站异常应答") : trl::L("从站正确应答")), off, 1, end);
    Ops::add(k, c, trl::L_en("后续帧标志 D5 [1b]"),
             vm(QString::number((v >> 5) & 1), (v & 0x20) ? trl::L("有后续数据帧") : trl::L("无后续数据帧")), off, 1, end);
    Ops::add(k, c, trl::L_en("功能码 D4-D0 [5b]"), fc645_name(v & 0x1F, ver), off, 1, end);
    if (ic >= 0) fr[ic].children = k;
}

/// 一帧 DL/T 645:p = 第一个 0x68,end = 数据区末(不含);ver = 645 版本(2007/1997/0 未知,只影响功能码名称);
/// 返回帧末(不含)
template <class Ops, class Ctx>
int tree_645(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int end, int ver = 0) {
    Ops::add(fr, c, trl::L_en("起始符"), hexb(0x68), p, 1, end);
    Ops::add(fr, c, trl::L_en("地址域 A0-A5"), Ops::rhex(c, p + 1, 6), p + 1, 6, end);
    Ops::add(fr, c, trl::L_en("起始符"), hexb(0x68), p + 7, 1, end);
    if (p + 10 > end) { tree_trunc<Ops>(fr, c, p + 8, end, 12, end - p); return end; }
    const int icc = Ops::add(fr, c, trl::L_en("控制码 C"), hexb(c.u8(p + 8)), p + 8, 1, end);
    tree_645_ctrl<Ops>(fr, icc, c, p + 8, end, ver);
    const int L = c.u8(p + 9);
    const int il = Ops::add(fr, c, trl::L_en("数据长度 L"), QString::number(L), p + 9, 1, end);
    const int rem = end - (p + 10);   // L 之后的字节(应 = L + CS + 结束符)
    if (L + 2 > rem) {
        Ops::err(fr, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(L).arg(qMax(0, rem - 2)));
        Ops::tail(fr, c, trl::L_en("数据域(+33H)"), p + 10, end);
        return end;
    }
    bool ok = true;
    if (L > 0) Ops::addv(fr, c, trl::L_en("数据域(+33H)"), Ops::hex(c, p + 10, L), p + 10, L, end);
    const int sum = cs645(bytes(c), c.n, p, 10 + L);
    const int cs = c.u8(p + 10 + L);
    const int ics = Ops::add(fr, c, trl::L_en("校验码 CS"), hexb(cs), p + 10 + L, 1, end);
    if (cs != sum) {
        Ops::err(fr, ics, trl::L("CS 计算值 %1，帧中 %2").arg(hexb(sum), hexb(cs)));
        ok = false;
    }
    const int e = c.u8(p + 11 + L);
    const int ie = Ops::add(fr, c, trl::L_en("结束符"), hexb(e), p + 11 + L, 1, end);
    if (e != int(DltFrameMarker::End)) { Ops::err(fr, ie, Ops::req(QStringLiteral("0x16"))); ok = false; }
    if (ok) Ops::addv(fr, c, trl::L_en("校验结果"), trl::L("校验正确"), p, 12 + L, end);
    return p + 12 + L;
}

/// DL/T 698.45—2017《面向对象的用电信息数据交换协议》链路层「帧结构」(长度域 L、控制域 C、地址域 A 及地址标志 AF)
/// 帧头(起始符 → 客户机地址 CA)共用部分的输出结果
struct Head698 {
    int il = -1;     ///< 长度域 L 节点下标
    int hcs = -1;    ///< HCS 偏移;帧头不完整(已输出「帧不完整」)为 -1
    bool ok = true;  ///< 帧头内保留位/地址合法性无标红
};
/// 698 帧头:起始符、长度域 L、控制域 C、地址域 A(AF + SA + CA),各位按 DL/T 698.45—2017 链路层「帧结构」拆子字段:
///   L(2B 小端):bit0-13 长度(68 与 16 之外的字节数)、bit14 单位(0 字节 / 1 千字节)、bit15 保留(应为 0,否则标红);
///   C:bit7 DIR(0 客户机发出 / 1 服务器发出)、bit6 PRM(1 客户机发起 / 0 服务器发起)、bit5 分帧标志、
///      bit4 保留、bit3 扰码标志 SC、bit0-2 功能码(1 链路管理 / 3 用户数据 / 其他保留);
///   AF:bit0-3 地址长度-1、bit4 逻辑地址、bit5 扩展逻辑地址标志(1 ⇒ SA 首字节为扩展逻辑地址,单独显示)、
///      bit6-7 地址类型(0 单地址 / 1 通配地址 / 2 组地址 / 3 广播地址)。
/// end = 本帧字节末(不含);last = 0x16 所在字节(L 与实际不符的帧头-only 路径传 -1,只受 end 约束)。
template <class Ops, class Ctx>
Head698 tree_698_head(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int end, int last) {
    Head698 r;
    Ops::add(fr, c, trl::L_en("起始符"), hexb(0x68), p, 1, end);
    const int lraw = c.u8(p + 1) | (c.u8(p + 2) << 8);
    int rsv = 0;
    r.il = Ops::add(fr, c, trl::L_en("长度域 L"), (lraw & 0x4000)
                 ? QStringLiteral("%1 KB").arg(lraw & 0x3FFF) : trl::L("%1 字节").arg(lraw & 0x3FFF), p + 1, 2, end);
    {
        QVector<MsduFieldNode> k;
        Ops::add(k, c, trl::L_en("长度 [14b]"), QString::number(lraw & 0x3FFF), p + 1, 2, end);
        Ops::add(k, c, trl::L_en("长度单位 [1b]"),
                 vm(QString::number((lraw >> 14) & 1), (lraw & 0x4000) ? trl::L("千字节") : trl::L("字节")), p + 2, 1, end);
        const int ir = Ops::add(k, c, QStringLiteral("RSV%1 [1b]").arg(rsv++), QString::number((lraw >> 15) & 1),
                                p + 2, 1, end);
        if (lraw & 0x8000) { Ops::err(k, ir, trl::L("保留位应为 0")); r.ok = false; }
        if (r.il >= 0) fr[r.il].children = k;
    }
    if (last >= 0 && p + 5 > last) { tree_trunc<Ops>(fr, c, p + 3, end, 12, end - p); return r; }
    const int cv = c.u8(p + 3);
    const int ic = Ops::add(fr, c, trl::L_en("控制域 C"), hexb(cv), p + 3, 1, end);
    {
        QVector<MsduFieldNode> k;
        const int o = p + 3;
        Ops::add(k, c, trl::L_en("传输方向位 DIR [1b]"),
                 vm(QString::number((cv >> 7) & 1), (cv & 0x80) ? trl::L("服务器发出") : trl::L("客户机发出")), o, 1, end);
        Ops::add(k, c, trl::L_en("启动标志位 PRM [1b]"),
                 vm(QString::number((cv >> 6) & 1), (cv & 0x40) ? trl::L("客户机发起") : trl::L("服务器发起")), o, 1, end);
        Ops::add(k, c, trl::L_en("分帧标志位 [1b]"),
                 vm(QString::number((cv >> 5) & 1), (cv & 0x20) ? trl::L("APDU 片段") : trl::L("完整 APDU")), o, 1, end);
        Ops::add(k, c, QStringLiteral("RSV%1 [1b]").arg(rsv++), QString::number((cv >> 4) & 1), o, 1, end);
        Ops::add(k, c, trl::L_en("扰码标志位 SC [1b]"),
                 vm(QString::number((cv >> 3) & 1), (cv & 0x08) ? trl::L("扰码") : trl::L("不扰码")), o, 1, end);
        const int fn = cv & 0x07;
        Ops::add(k, c, trl::L_en("功能码 [3b]"),
                 vm(QString::number(fn), Dlt698FunctionCode(fn) == Dlt698FunctionCode::LinkManagement ? trl::L("链路管理") : Dlt698FunctionCode(fn) == Dlt698FunctionCode::UserData ? trl::L("用户数据") : trl::L("保留")),
                 o, 1, end);
        if (ic >= 0) fr[ic].children = k;
    }
    const int af = c.u8(p + 4);
    const int alen = (af & 0x0F) + 1;
    const bool ext = (af & 0x20) != 0;
    const int iaf = Ops::add(fr, c, trl::L_en("地址特征 AF"), hexb(af), p + 4, 1, end);
    int iext = -1;
    {
        QVector<MsduFieldNode> k;
        const int o = p + 4;
        Ops::add(k, c, trl::L_en("地址长度 [4b]"), trl::L("%1 - 服务器地址 %2 字节").arg(af & 0x0F).arg(alen), o, 1, end);
        Ops::add(k, c, trl::L_en("逻辑地址 [1b]"), QString::number((af >> 4) & 1), o, 1, end);
        iext = Ops::add(k, c, trl::L_en("扩展逻辑地址标志 [1b]"),
                        vm(QString::number((af >> 5) & 1), ext ? trl::L("有扩展逻辑地址") : trl::L("无扩展逻辑地址")),
                        o, 1, end);
        const int at = (af >> 6) & 3;
        Ops::add(k, c, trl::L_en("地址类型 [2b]"),
                 vm(QString::number(at), Dlt698AddressType(at) == Dlt698AddressType::Single ? trl::L("单地址") : Dlt698AddressType(at) == Dlt698AddressType::Wildcard ? trl::L("通配地址")
                                         : Dlt698AddressType(at) == Dlt698AddressType::Group ? trl::L("组地址") : trl::L("广播地址")), o, 1, end);
        if (ext && alen < 2) { Ops::err(k, iext, trl::L("地址长度 %1 字节，容不下扩展逻辑地址与服务器地址").arg(alen)); r.ok = false; }
        if (iaf >= 0) fr[iaf].children = k;
    }
    const int hcs = p + 6 + alen;
    if (hcs + 2 > end || (last >= 0 && hcs + 4 > last)) {
        tree_trunc<Ops>(fr, c, p + 5, end, 12 + alen - 1, end - p);
        return r;
    }
    if (ext && alen >= 2) {
        Ops::add(fr, c, trl::L_en("扩展逻辑地址"), QString::number(c.u8(p + 5)), p + 5, 1, end);
        Ops::add(fr, c, trl::L_en("服务器地址 SA"), Ops::rhex(c, p + 6, alen - 1), p + 6, alen - 1, end);
    } else {
        Ops::add(fr, c, trl::L_en("服务器地址 SA"), Ops::rhex(c, p + 5, alen), p + 5, alen, end);
    }
    Ops::add(fr, c, trl::L_en("客户机地址 CA"), hexb(c.u8(p + 5 + alen)), p + 5 + alen, 1, end);
    r.hcs = hcs;
    return r;
}

/// 一帧 DL/T 698.45:p = 0x68,last = 0x16 所在字节(find698_last 已确认);返回帧末(不含)
template <class Ops, class Ctx>
int tree_698(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int last) {
    const int end = last + 1;
    const Head698 h = tree_698_head<Ops>(fr, c, p, end, last);
    if (h.hcs < 0) return end;
    const int hcs = h.hcs;
    bool ok = h.ok;
    const quint8* d = bytes(c);
    const int hrx = c.u8(hcs) | (c.u8(hcs + 1) << 8);
    const int hcalc = fcs16_698(d, c.n, p + 1, hcs - (p + 1));
    const int ih = Ops::add(fr, c, trl::L_en("帧头校验 HCS"), Ops::hexnum(hrx, 4), hcs, 2, end);
    if (hrx != hcalc) {
        Ops::err(fr, ih, trl::L("HCS 计算值 %1，帧中 %2").arg(Ops::hexnum(hcalc, 4), Ops::hexnum(hrx, 4)));
        ok = false;
    }
    const int fcs = last - 2;
    if (fcs > hcs + 2)
        Ops::addv(fr, c, trl::L_en("用户数据 APDU"), Ops::hex(c, hcs + 2, fcs - hcs - 2), hcs + 2, fcs - hcs - 2, end);
    const int frx = c.u8(fcs) | (c.u8(fcs + 1) << 8);
    const int fcalc = fcs16_698(d, c.n, p + 1, fcs - (p + 1));
    const int iF = Ops::add(fr, c, trl::L_en("帧校验 FCS"), Ops::hexnum(frx, 4), fcs, 2, end);
    if (frx != fcalc) {
        Ops::err(fr, iF, trl::L("FCS 计算值 %1，帧中 %2").arg(Ops::hexnum(fcalc, 4), Ops::hexnum(frx, 4)));
        ok = false;
    }
    Ops::add(fr, c, trl::L_en("结束符"), hexb(0x16), last, 1, end);
    if (ok) Ops::addv(fr, c, trl::L_en("校验结果"), trl::L("校验正确"), p, end - p, end);
    return end;
}

/// 声明 698、起始符 0x68 与 HCS 正确,但长度域 L 指向数据之外或所指字节不是 0x16(hdr698_hcs 已确认):
/// 帧头照常拆字段,L 标红「长度域 L 与实际不符」,HCS 之后到 end 的字节作「未解析数据」hex。返回 end。
template <class Ops, class Ctx>
int tree_698_badlen(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int end) {
    const Head698 h = tree_698_head<Ops>(fr, c, p, end, -1);
    const int lraw = c.u8(p + 1) | (c.u8(p + 2) << 8);
    const int flen = (lraw & 0x3FFF) * ((lraw & 0x4000) ? 1024 : 1);
    if (h.il >= 0)
        Ops::err(fr, h.il, trl::L("长度域 L 与实际不符：按 L 帧长 %1 字节，实际剩余 %2 字节").arg(flen + 2).arg(end - p));
    if (h.hcs < 0) return end;
    Ops::add(fr, c, trl::L_en("帧头校验 HCS"), Ops::hexnum(c.u8(h.hcs) | (c.u8(h.hcs + 1) << 8), 4), h.hcs, 2, end);
    Ops::tail(fr, c, Ops::unparsed(), h.hcs + 2, end);
    return end;
}

inline QString kind_name(MeterFrameKind k) {
    switch (k) {
    case MeterFrameKind::Dlt645: return QStringLiteral("DL/T 645");
    case MeterFrameKind::Dlt698: return QStringLiteral("DL/T 698.45");
    case MeterFrameKind::Modbus: return QStringLiteral("Modbus RTU");
    case MeterFrameKind::Dlms: return QStringLiteral("DLMS HDLC");
    case MeterFrameKind::DlmsWrapper: return QStringLiteral("DLMS Wrapper");
    default: return QString();
    }
}

// ================= Modbus RTU =================
// Modbus Application Protocol Specification V1.1b3 §6「Function codes descriptions」(01/02/03/04/05/06/0F/10/17 逐字段;
// §5.1 其余公共功能码 07/08/0B/0C/11/14/15/16/18/2B 只出名称 + 数据 hex,帧长自洽已由 modbus_len 保证)
// 与 §7「MODBUS Exception Responses」;RTU 帧(地址 1B + 功能码 + 数据 + CRC-16 低字节在前)与从站地址 1-247
// 见 Modbus over Serial Line Specification and Implementation Guide V1.02 §2.2「MODBUS Addressing rules」、
// §2.5.1「RTU Transmission Mode」及附录 B「LRC/CRC Generation」
inline QString modbus_fc_name(int fc) {
    switch (ModbusFunctionCode(fc)) {
    case ModbusFunctionCode::ReadCoils: return trl::L("读线圈");
    case ModbusFunctionCode::ReadDiscreteInputs: return trl::L("读离散输入");
    case ModbusFunctionCode::ReadHoldingRegisters: return trl::L("读保持寄存器");
    case ModbusFunctionCode::ReadInputRegisters: return trl::L("读输入寄存器");
    case ModbusFunctionCode::WriteSingleCoil: return trl::L("写单个线圈");
    case ModbusFunctionCode::WriteSingleRegister: return trl::L("写单个寄存器");
    case ModbusFunctionCode::WriteMultipleCoils: return trl::L("写多个线圈");
    case ModbusFunctionCode::WriteMultipleRegisters: return trl::L("写多个寄存器");
    case ModbusFunctionCode::ReadWriteMultipleRegisters: return trl::L("读写多个寄存器");
    case ModbusFunctionCode::ReadExceptionStatus: return trl::L("读异常状态");
    case ModbusFunctionCode::Diagnostics: return trl::L("诊断");
    case ModbusFunctionCode::GetCommEventCounter: return trl::L("读通信事件计数");
    case ModbusFunctionCode::GetCommEventLog: return trl::L("读通信事件记录");
    case ModbusFunctionCode::ReportSlaveId: return trl::L("报告从站标识");
    case ModbusFunctionCode::ReadFileRecord: return trl::L("读文件记录");
    case ModbusFunctionCode::WriteFileRecord: return trl::L("写文件记录");
    case ModbusFunctionCode::MaskWriteRegister: return trl::L("屏蔽写寄存器");
    case ModbusFunctionCode::ReadFifoQueue: return trl::L("读 FIFO 队列");
    case ModbusFunctionCode::EncapsulatedInterface: return trl::L("封装接口传输");
    default: return trl::L("未知功能码");
    }
}
inline QString modbus_ex_name(int ec) {
    switch (ModbusExceptionCode(ec)) {
    case ModbusExceptionCode::IllegalFunction: return trl::L("非法功能");
    case ModbusExceptionCode::IllegalDataAddress: return trl::L("非法数据地址");
    case ModbusExceptionCode::IllegalDataValue: return trl::L("非法数据值");
    case ModbusExceptionCode::SlaveDeviceFailure: return trl::L("从站设备故障");
    case ModbusExceptionCode::Acknowledge: return trl::L("确认(已受理)");
    case ModbusExceptionCode::SlaveDeviceBusy: return trl::L("从站设备忙");
    case ModbusExceptionCode::MemoryParityError: return trl::L("存储奇偶差错");
    case ModbusExceptionCode::GatewayPathUnavailable: return trl::L("网关路径不可用");
    case ModbusExceptionCode::GatewayTargetFailed: return trl::L("网关目标设备响应失败");
    default: return trl::L("未知异常码");
    }
}
/// 寄存器值列表(每个 2B 大端);奇数尾字节以「数据」hex 输出
template <class Ops, class Ctx>
void modbus_regs(QVector<MsduFieldNode>& fr, const Ctx& c, const QString& fmt, int off, int len, int end) {
    const quint8* d = bytes(c);
    int i = 0;
    for (; i + 1 < len; i += 2)
        Ops::add(fr, c, QString(fmt).arg(i / 2 + 1), Ops::hexnum(be16(d, c.n, off + i), 4), off + i, 2, end);
    if (i < len) Ops::addv(fr, c, trl::L_en("数据"), Ops::hex(c, off + i, len - i), off + i, len - i, end);
}
/// 一帧 Modbus RTU:q = 地址,flen = 帧长(modbus_len 已确认 CRC 位置);返回帧末(不含)
template <class Ops, class Ctx>
int tree_modbus(QVector<MsduFieldNode>& fr, const Ctx& c, int q, int flen) {
    const quint8* d = bytes(c);
    const int end = q + flen;
    bool ok = true;
    auto bad = [&](int i, const QString& why) { Ops::err(fr, i, why); ok = false; };
    const int addr = c.u8(q);
    const int ia = Ops::add(fr, c, trl::L_en("从站地址"), addr == int(ModbusSlaveAddress::Broadcast) ? vm(QStringLiteral("0"), trl::L("广播")) : QString::number(addr),
                            q, 1, end);
    if (addr > 247) bad(ia, Ops::req(QStringLiteral("0-247")));
    const int fc = c.u8(q + 1);
    const bool exc = (fc & 0x80) != 0;
    const int base = fc & 0x7F;
    const int ifc = Ops::add(fr, c, trl::L_en("功能码"),
                             vm(hexb(fc), exc ? trl::L("异常响应(%1)").arg(modbus_fc_name(base)) : modbus_fc_name(fc)), q + 1, 1, end);
    const int b = q + 2;          // 功能码之后
    const int dlen = flen - 4;    // 功能码之后、CRC 之前的字节数
    auto lenbad = [&](int need) {
        bad(ifc, trl::L("帧长 %1 字节，按功能码应为 %2 字节").arg(flen).arg(need));
        if (dlen > 0) Ops::addv(fr, c, trl::L_en("数据"), Ops::hex(c, b, dlen), b, dlen, end);
    };
    auto bytecount = [&](int bc_off, int actual) {
        const int bc = c.u8(bc_off);
        const int i = Ops::add(fr, c, trl::L_en("字节数"), QString::number(bc), bc_off, 1, end);
        if (bc != actual) bad(i, trl::L("字节数为 %1，实际数据 %2 字节").arg(bc).arg(actual));
        return i;
    };
    if (exc) {
        if (flen != 5) lenbad(5);
        else {
            const int ec = c.u8(b);
            Ops::add(fr, c, trl::L_en("异常码"), vm(hexb(ec), modbus_ex_name(ec)), b, 1, end);
        }
    } else if (!modbus_fc_known(fc)) {
        if (dlen > 0) Ops::addv(fr, c, trl::L_en("数据"), Ops::hex(c, b, dlen), b, dlen, end);
    } else if (fc <= int(ModbusFunctionCode::ReadInputRegisters)) {
        const bool reg = fc >= int(ModbusFunctionCode::ReadHoldingRegisters);
        // 短于结构最小长(响应:地址+功能码+字节数+CRC = 5B)走 lenbad,避免字节数节点压在 CRC 上
        if (flen < 5) lenbad(5);
        else if (flen == 8) {
            Ops::add(fr, c, reg ? trl::L_en("起始寄存器地址") : trl::L_en("起始地址"), Ops::hexnum(be16(d, c.n, b), 4), b, 2, end);
            Ops::add(fr, c, reg ? trl::L_en("寄存器数量") : trl::L_en("数量"), QString::number(be16(d, c.n, b + 2)), b + 2, 2, end);
        } else {
            bytecount(b, flen - 5);
            if (reg) modbus_regs<Ops>(fr, c, trl::L_en("寄存器值 %1"), b + 1, flen - 5, end);
            else if (flen > 5) Ops::addv(fr, c, trl::L_en("数据"), Ops::hex(c, b + 1, flen - 5), b + 1, flen - 5, end);
        }
    } else if (fc == int(ModbusFunctionCode::WriteSingleCoil) || fc == int(ModbusFunctionCode::WriteSingleRegister)) {
        if (flen != 8) lenbad(8);
        else if (fc == int(ModbusFunctionCode::WriteSingleCoil)) {
            Ops::add(fr, c, trl::L_en("输出地址"), Ops::hexnum(be16(d, c.n, b), 4), b, 2, end);
            const int v = be16(d, c.n, b + 2);
            const int iv = Ops::add(fr, c, trl::L_en("输出值"), v == int(ModbusCoilValue::On) ? vm(Ops::hexnum(v, 4), QStringLiteral("ON"))
                                    : v == int(ModbusCoilValue::Off) ? vm(Ops::hexnum(v, 4), QStringLiteral("OFF")) : Ops::hexnum(v, 4), b + 2, 2, end);
            if (v != int(ModbusCoilValue::On) && v != int(ModbusCoilValue::Off)) bad(iv, Ops::req(QStringLiteral("0xFF00/0x0000")));
        } else {
            Ops::add(fr, c, trl::L_en("寄存器地址"), Ops::hexnum(be16(d, c.n, b), 4), b, 2, end);
            Ops::add(fr, c, trl::L_en("寄存器值"), Ops::hexnum(be16(d, c.n, b + 2), 4), b + 2, 2, end);
        }
    } else if ((fc == int(ModbusFunctionCode::WriteMultipleCoils) || fc == int(ModbusFunctionCode::WriteMultipleRegisters)) && flen < 8) {
        // 短于结构最小长(响应:地址+功能码+起始地址2+数量2+CRC = 8B)走 lenbad,避免起始地址/数量节点压 CRC、越过帧末
        lenbad(8);
    } else if (fc == int(ModbusFunctionCode::WriteMultipleCoils) || fc == int(ModbusFunctionCode::WriteMultipleRegisters)) {
        Ops::add(fr, c, trl::L_en("起始地址"), Ops::hexnum(be16(d, c.n, b), 4), b, 2, end);
        const int qty = be16(d, c.n, b + 2);
        Ops::add(fr, c, trl::L_en("数量"), QString::number(qty), b + 2, 2, end);
        if (flen != 8) {
            const int actual = flen - 9;
            const int ib = bytecount(b + 4, actual);
            const int need = (fc == int(ModbusFunctionCode::WriteMultipleRegisters)) ? qty * 2 : (qty + 7) / 8;
            if (c.u8(b + 4) != need) bad(ib, trl::L("数量 %1 需 %2 字节，字节数为 %3").arg(qty).arg(need).arg(c.u8(b + 4)));
            if (fc == int(ModbusFunctionCode::WriteMultipleRegisters)) modbus_regs<Ops>(fr, c, trl::L_en("寄存器值 %1"), b + 5, actual, end);
            else if (actual > 0) Ops::addv(fr, c, trl::L_en("数据"), Ops::hex(c, b + 5, actual), b + 5, actual, end);
        }
    } else {   // 0x17
        if (flen == 5 + c.u8(b)) {
            bytecount(b, flen - 5);
            modbus_regs<Ops>(fr, c, trl::L_en("寄存器值 %1"), b + 1, flen - 5, end);
        } else if (flen < 13) {
            lenbad(13);
        } else {
            Ops::add(fr, c, trl::L_en("读起始地址"), Ops::hexnum(be16(d, c.n, b), 4), b, 2, end);
            Ops::add(fr, c, trl::L_en("读数量"), QString::number(be16(d, c.n, b + 2)), b + 2, 2, end);
            Ops::add(fr, c, trl::L_en("写起始地址"), Ops::hexnum(be16(d, c.n, b + 4), 4), b + 4, 2, end);
            Ops::add(fr, c, trl::L_en("写数量"), QString::number(be16(d, c.n, b + 6)), b + 6, 2, end);
            bytecount(b + 8, flen - 13);
            modbus_regs<Ops>(fr, c, trl::L_en("写寄存器值 %1"), b + 9, flen - 13, end);
        }
    }
    const int rx = le16(d, c.n, end - 2);
    const int calc = crc16_modbus_at(d, c.n, q, flen - 2);
    const int ic = Ops::add(fr, c, trl::L_en("校验码 CRC16"),
                            trl::L("帧中 %1，计算值 %2").arg(Ops::hexnum(rx, 4), Ops::hexnum(calc, 4)), end - 2, 2, end);
    if (rx != calc) bad(ic, trl::L("CRC 计算值 %1，帧中 %2").arg(Ops::hexnum(calc, 4), Ops::hexnum(rx, 4)));
    if (ok) Ops::addv(fr, c, trl::L_en("校验结果"), trl::L("校验正确"), q, flen, end);
    return end;
}

// ================= DLMS/COSEM APDU(HDLC 信息域 / wrapper 共用)=================
// IEC 62056-53 COSEM 应用层:xDLMS APDU 标签(GET/SET/ACTION/EVENT-NOTIFICATION 请求/响应、
// glo-/ded-/general- 加密 APDU、Exception-Response);AARQ/AARE/RLRQ/RLRE 为 ACSE APDU
inline QString dlms_tag_name(int tag) {
    switch (DlmsApduTag(tag)) {
    case DlmsApduTag::Aarq: return QStringLiteral("AARQ");
    case DlmsApduTag::Aare: return QStringLiteral("AARE");
    case DlmsApduTag::Rlrq: return QStringLiteral("RLRQ");
    case DlmsApduTag::Rlre: return QStringLiteral("RLRE");
    case DlmsApduTag::GetRequest: return QStringLiteral("Get-Request");
    case DlmsApduTag::SetRequest: return QStringLiteral("Set-Request");
    case DlmsApduTag::EventNotificationRequest: return QStringLiteral("Event-Notification-Request");
    case DlmsApduTag::ActionRequest: return QStringLiteral("Action-Request");
    case DlmsApduTag::GetResponse: return QStringLiteral("Get-Response");
    case DlmsApduTag::SetResponse: return QStringLiteral("Set-Response");
    case DlmsApduTag::ActionResponse: return QStringLiteral("Action-Response");
    case DlmsApduTag::ExceptionResponse: return QStringLiteral("Exception-Response");
    default: break;
    }
    const char* glo[] = {"glo-get-request", "glo-set-request", "glo-event-notification-request", "glo-action-request",
                         "glo-get-response", "glo-set-response", nullptr, "glo-action-response"};
    const char* ded[] = {"ded-get-request", "ded-set-request", "ded-event-notification-request", "ded-action-request",
                         "ded-get-response", "ded-set-response", nullptr, "ded-action-response"};
    const char* gen = nullptr;
    if (tag >= int(DlmsApduTag::GloFirst) && tag <= int(DlmsApduTag::GloLast)) gen = glo[tag - int(DlmsApduTag::GloFirst)];
    else if (tag >= int(DlmsApduTag::DedFirst) && tag <= int(DlmsApduTag::DedLast)) gen = ded[tag - int(DlmsApduTag::DedFirst)];
    else if (tag == int(DlmsApduTag::GeneralGloCiphering)) gen = "general-glo-ciphering";
    else if (tag == int(DlmsApduTag::GeneralDedCiphering)) gen = "general-ded-ciphering";
    else if (tag == int(DlmsApduTag::GeneralCiphering)) gen = "general-ciphering";
    if ((tag >= int(DlmsApduTag::GloFirst) && tag <= int(DlmsApduTag::GloLast)) || (tag >= int(DlmsApduTag::DedFirst) && tag <= int(DlmsApduTag::DedLast)) || (tag >= int(DlmsApduTag::GeneralGloCiphering) && tag <= int(DlmsApduTag::GeneralCiphering)))
        return trl::L("加密 APDU (%1)").arg(gen ? QString::fromLatin1(gen) : hexb(tag));
    return trl::L("未知 APDU");
}
/// Get/Set/Action 请求/响应类型名;未列出为「保留」
inline QString dlms_type_name(int tag, int t) {
    static const char* const get_req[] = {"Normal", "Next", "With-List"};
    static const char* const set_req[] = {"Normal", "With-First-Datablock", "With-Datablock", "With-List",
                                          "With-List-And-First-Datablock"};
    static const char* const act_req[] = {"Normal", "Next-Pblock", "With-List", "With-First-Pblock",
                                          "With-List-And-First-Pblock", "With-Pblock"};
    static const char* const get_rsp[] = {"Normal", "With-Datablock", "With-List"};
    static const char* const set_rsp[] = {"Normal", "Datablock", "Last-Datablock", "Last-Datablock-With-List", "With-List"};
    static const char* const act_rsp[] = {"Normal", "With-Pblock", "With-List", "Next-Pblock"};
    const char* const* tbl = nullptr;
    int cnt = 0;
    switch (DlmsApduTag(tag)) {
    case DlmsApduTag::GetRequest: tbl = get_req; cnt = 3; break;
    case DlmsApduTag::SetRequest: tbl = set_req; cnt = 5; break;
    case DlmsApduTag::ActionRequest: tbl = act_req; cnt = 6; break;
    case DlmsApduTag::GetResponse: tbl = get_rsp; cnt = 3; break;
    case DlmsApduTag::SetResponse: tbl = set_rsp; cnt = 5; break;
    case DlmsApduTag::ActionResponse: tbl = act_rsp; cnt = 4; break;
    default: break;
    }
    const QString m = (tbl && t >= 1 && t <= cnt) ? QString::fromLatin1(tbl[t - 1]) : trl::L("保留");
    return vm(QString::number(t), m);
}
/// APDU:[p, e);返回是否无标红
template <class Ops, class Ctx>
bool tree_dlms_apdu(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int e) {
    const quint8* d = bytes(c);
    if (p >= e) return true;
    const int tag = c.u8(p);
    Ops::add(fr, c, trl::L_en("APDU 标签"), vm(hexb(tag), dlms_tag_name(tag)), p, 1, e);
    const bool req = tag == int(DlmsApduTag::GetRequest) || tag == int(DlmsApduTag::SetRequest) || tag == int(DlmsApduTag::ActionRequest);
    const bool rsp = tag == int(DlmsApduTag::GetResponse) || tag == int(DlmsApduTag::SetResponse) || tag == int(DlmsApduTag::ActionResponse);
    if (!req && !rsp) {
        if (e - p > 1) Ops::addv(fr, c, trl::L_en("APDU 数据"), Ops::hex(c, p + 1, e - p - 1), p + 1, e - p - 1, e);
        return true;
    }
    // 请求/响应标签后缺类型字节或调用标识:截断标红(0 字节时节点无高亮),不再静默返回
    auto apdu_short = [&](int at, int need) {
        const int i = Ops::addv(fr, c, trl::L_en("APDU 不完整"), Ops::hex(c, at, e - at), at, e - at, e);
        Ops::err(fr, i, trl::L("帧不完整：需要 %1 字节，实际 %2 字节").arg(need).arg(e - p));
        return false;
    };
    if (p + 2 > e) return apdu_short(p + 1, 2);
    const int t = c.u8(p + 1);
    Ops::add(fr, c, req ? trl::L_en("请求类型") : trl::L_en("响应类型"), dlms_type_name(tag, t), p + 1, 1, e);
    if (p + 3 > e) return apdu_short(p + 2, 3);
    Ops::add(fr, c, trl::L_en("调用标识与优先级"), hexb(c.u8(p + 2)), p + 2, 1, e);
    int r = p + 3;
    if (req && DlmsApduType(t) == DlmsApduType::Normal) {
        if (p + 12 > e) { tree_trunc<Ops>(fr, c, p + 3, e, 12, e - p); return false; }
        Ops::add(fr, c, trl::L_en("类标识 Class ID"), QString::number(be16(d, c.n, p + 3)), p + 3, 2, e);
        Ops::add(fr, c, QStringLiteral("OBIS"), QStringLiteral("%1-%2:%3.%4.%5*%6").arg(c.u8(p + 5)).arg(c.u8(p + 6))
                     .arg(c.u8(p + 7)).arg(c.u8(p + 8)).arg(c.u8(p + 9)).arg(c.u8(p + 10)), p + 5, 6, e);
        Ops::add(fr, c, tag == int(DlmsApduTag::ActionRequest) ? trl::L_en("方法标识") : trl::L_en("属性标识"), QString::number(c.u8(p + 11)), p + 11, 1, e);
        r = p + 12;
    }
    if (r < e) Ops::addv(fr, c, trl::L_en("其余数据"), Ops::hex(c, r, e - r), r, e - r, e);
    return true;
}

// ================= DLMS/COSEM HDLC 帧 =================
// IEC 62056-46 数据链路层(HDLC)「帧格式」:起止标志 0x7E、帧格式域(类型 + 分段位 S + 11bit 帧长度)、
// 目的/源地址(扩展地址,末字节 LSB=1)、控制域、HCS、信息域、FCS(HCS/FCS 为 CRC-16/X.25)
template <class Ops, class Ctx>
QString hdlc_addr_text(const Ctx& c, int p, int len) {
    const QString raw = Ops::hex(c, p, len);
    const int b0 = c.u8(p) >> 1, b1 = c.u8(p + 1) >> 1, b2 = c.u8(p + 2) >> 1, b3 = c.u8(p + 3) >> 1;
    if (len == 1) return raw + trl::L(" (高位地址 %1)").arg(b0);
    if (len == 2) return raw + trl::L(" (高位地址 %1，低位地址 %2)").arg(b0).arg(b1);
    return raw + trl::L(" (高位地址 %1，低位地址 %2)").arg((b0 << 7) | b1).arg((b2 << 7) | b3);
}
inline QString hdlc_ctrl_text(int ctl) {
    const int pf = (ctl >> 4) & 1;
    if ((ctl & 1) == int(HdlcControlFrameKind::InformationLowBit))
        return trl::L("I 帧 N(S)=%1 N(R)=%2 P/F=%3").arg((ctl >> 1) & 7).arg((ctl >> 5) & 7).arg(pf);
    if ((ctl & 3) == int(HdlcControlFrameKind::SupervisoryLowBits)) {
        const int s = ctl & 0x0F;
        const QString nm = HdlcSupervisoryType(s) == HdlcSupervisoryType::ReceiveReady ? QStringLiteral("RR") : HdlcSupervisoryType(s) == HdlcSupervisoryType::ReceiveNotReady ? QStringLiteral("RNR") : trl::L("S 帧");
        return QStringLiteral("%1 N(R)=%2 P/F=%3").arg(nm).arg((ctl >> 5) & 7).arg(pf);
    }
    QString nm;
    switch (HdlcUnnumberedType(ctl & 0xEF)) {
    case HdlcUnnumberedType::Snrm: nm = QStringLiteral("SNRM"); break;
    case HdlcUnnumberedType::Disc: nm = QStringLiteral("DISC"); break;
    case HdlcUnnumberedType::Ua: nm = QStringLiteral("UA"); break;
    case HdlcUnnumberedType::Dm: nm = QStringLiteral("DM"); break;
    case HdlcUnnumberedType::Frmr: nm = QStringLiteral("FRMR"); break;
    case HdlcUnnumberedType::Ui: nm = QStringLiteral("UI"); break;
    default: nm = trl::L("未知 U 帧"); break;
    }
    return QStringLiteral("%1 P/F=%2").arg(nm).arg(pf);
}
/// 一帧 DLMS HDLC:q = 起始标志,close = 结束标志(hdlc_close 已确认);返回帧末(不含)
template <class Ops, class Ctx>
int tree_hdlc(QVector<MsduFieldNode>& fr, const Ctx& c, int q, int close) {
    const quint8* d = bytes(c);
    const int end = close + 1;
    HdlcLayout h;
    hdlc_layout(d, c.n, q, close, h);
    bool ok = true;
    Ops::add(fr, c, trl::L_en("起始标志"), hexb(0x7E), q, 1, end);
    const int fmt = be16(d, c.n, q + 1);
    const int type = fmt >> 12;
    const int it = Ops::add(fr, c, trl::L_en("帧类型 [4b]"), QStringLiteral("0x%1").arg(type, 0, 16), q + 1, 1, end);
    if (HdlcFrameFormatType(type) != HdlcFrameFormatType::Type3) { Ops::err(fr, it, Ops::req(QStringLiteral("0xA"))); ok = false; }
    const int seg = (fmt >> 11) & 1;
    Ops::add(fr, c, trl::L_en("分段位 S [1b]"), vm(QString::number(seg), seg ? trl::L("有后续分段") : trl::L("未分段")), q + 1, 1, end);
    const int L = fmt & 0x7FF;
    const int A = close - q - 1;
    const int il = Ops::add(fr, c, trl::L_en("帧长度 [11b]"), QString::number(L), q + 1, 2, end);
    if (L != A) { Ops::err(fr, il, trl::L("帧长度字段为 %1，实际 %2 字节").arg(L).arg(A)); ok = false; }
    int p = q + 3;
    Ops::add(fr, c, trl::L_en("目的地址"), hdlc_addr_text<Ops>(c, p, h.dl), p, h.dl, end);
    p += h.dl;
    Ops::add(fr, c, trl::L_en("源地址"), hdlc_addr_text<Ops>(c, p, h.sl), p, h.sl, end);
    p += h.sl;
    const int ctl = c.u8(p);
    Ops::add(fr, c, trl::L_en("控制域"), vm(hexb(ctl), hdlc_ctrl_text(ctl)), p, 1, end);
    p += 1;
    if (h.has_hcs) {
        const int hrx = le16(d, c.n, p);
        const int hcalc = fcs16_698(d, c.n, q + 1, h.hdr);
        const int ih = Ops::add(fr, c, trl::L_en("帧头校验 HCS"), Ops::hexnum(hrx, 4), p, 2, end);
        if (hrx != hcalc) {
            Ops::err(fr, ih, trl::L("HCS 计算值 %1，帧中 %2").arg(Ops::hexnum(hcalc, 4), Ops::hexnum(hrx, 4)));
            ok = false;
        }
        p += 2;
        const int ie = close - 2;
        if (ie > p) {
            const int g = Ops::addv(fr, c, trl::L_en("信息域"), Ops::hex(c, p, ie - p), p, ie - p, end);
            // 只有 I 帧 / UI 帧的信息域承载 LLC + APDU;SNRM/UA 等 U 帧信息域为参数协商,只出 hex
            if ((ctl & 1) == int(HdlcControlFrameKind::InformationLowBit) || (ctl & 0xEF) == int(HdlcUnnumberedType::Ui)) {
                QVector<MsduFieldNode> k;
                int a = p;
                if (ie - a >= 3 && c.u8(a) == int(LlcHeaderByte::Command) && (c.u8(a + 1) == int(LlcHeaderByte::Command) || c.u8(a + 1) == int(LlcHeaderByte::Response)) && c.u8(a + 2) == int(LlcHeaderByte::ControlUi)) {
                    Ops::add(k, c, trl::L_en("LLC 头"), vm(Ops::hex(c, a, 3), c.u8(a + 1) == int(LlcHeaderByte::Command) ? trl::L("命令") : trl::L("响应")),
                             a, 3, end);
                    a += 3;
                }
                if (!tree_dlms_apdu<Ops>(k, c, a, ie)) ok = false;
                fr[g].children = k;
            }
        }
    }
    const int frx = le16(d, c.n, close - 2);
    const int fcalc = fcs16_698(d, c.n, q + 1, A - 2);
    const int iF = Ops::add(fr, c, trl::L_en("帧校验 FCS"), Ops::hexnum(frx, 4), close - 2, 2, end);
    if (frx != fcalc) {
        Ops::err(fr, iF, trl::L("FCS 计算值 %1，帧中 %2").arg(Ops::hexnum(fcalc, 4), Ops::hexnum(frx, 4)));
        ok = false;
    }
    Ops::add(fr, c, trl::L_en("结束标志"), hexb(0x7E), close, 1, end);
    if (ok) Ops::addv(fr, c, trl::L_en("校验结果"), trl::L("校验正确"), q, end - q, end);
    return end;
}

// ================= DLMS/COSEM wrapper(IEC 62056-47)=================
// IEC 62056-47 COSEM 传输层「wrapper」协议数据单元:版本 0x0001、源 wPort、目的 wPort、长度(各 2B 大端)
template <class Ops, class Ctx>
int tree_wrapper(QVector<MsduFieldNode>& fr, const Ctx& c, int q, int flen) {
    const quint8* d = bytes(c);
    const int end = q + flen;
    const int ver = be16(d, c.n, q);
    const int iv = Ops::add(fr, c, trl::L_en("版本号"), Ops::hexnum(ver, 4), q, 2, end);
    if (ver != int(DlmsWrapperVersion::Version1)) Ops::err(fr, iv, Ops::req(QStringLiteral("0x0001")));
    Ops::add(fr, c, trl::L_en("源 wPort"), QString::number(be16(d, c.n, q + 2)), q + 2, 2, end);
    Ops::add(fr, c, trl::L_en("目的 wPort"), QString::number(be16(d, c.n, q + 4)), q + 4, 2, end);
    const int len = be16(d, c.n, q + 6);
    const int il = Ops::add(fr, c, trl::L_en("数据长度"), QString::number(len), q + 6, 2, end);
    bool ok = ver == int(DlmsWrapperVersion::Version1);
    if (q + 8 + len != end) {
        Ops::err(fr, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(len).arg(qMax(0, end - q - 8)));
        ok = false;
    }
    if (!tree_dlms_apdu<Ops>(fr, c, q + 8, end)) ok = false;
    // wrapper 本身不带校验码(IEC 62056-47):与其余四种帧一致出「校验结果」,写明仅结构核对、无校验码
    if (ok) Ops::addv(fr, c, trl::L_en("校验结果"), trl::L("结构正确(wrapper 无校验码)"), q, flen, end);
    return end;
}

/// 转发数据 [off, end) 识别并出字段树,字段挂到 kids。
///   want = Dlt645/Dlt698:按声明规约校验;out[ip] 为规约类型节点,识别结果与声明不符/无法识别时标红;
///   ver645 = 645 版本(2007 / 1997 / 0 未知),只决定控制码功能码名称(fc645_name);
///   want = None:自动识别(透明传输/保留/0x0041 报文内容)——识别出则先挂「识别为 X」节点(不标红),
///          帧后不识别的字节为「帧后多余字节」(不标红);一帧都识别不出则什么都不加(只保留原 hex)。
template <class Ops, class Ctx>
void tree_decode(QVector<MsduFieldNode>& kids, QVector<MsduFieldNode>& out, int ip, const Ctx& c,
                 MeterFrameKind want, int off, int end, int ver645 = 0) {
    const bool autod = want == MeterFrameKind::None;
    const QString decl = kind_name(want);
    const quint8* d = bytes(c);
    int p = off;
    MeterFrameKind kind = MeterFrameKind::None;
    QVector<QVector<MsduFieldNode>> frames;
    QVector<QPair<int, int>> spans;
    while (p < end) {
        const bool follow = kind != MeterFrameKind::None;
        const MeterFrameHit h = detect_meter_frame(d, c.n, p, end, follow ? kind : want, follow, autod);
        if (!follow) {
            if (h.kind == MeterFrameKind::None) {
                if (!autod) Ops::err(out, ip, trl::L("声明 %1，实际帧结构无法识别").arg(decl));
                return;
            }
            if (!autod && h.kind != want)
                Ops::err(out, ip, trl::L("声明 %1，实际帧结构为 %2").arg(decl, kind_name(h.kind)));
            kind = h.kind;
        } else if (h.kind == MeterFrameKind::None) {
            // 后续帧:须与首帧同规约,否则剩余字节为帧后多余字节(自动识别时不标红)
            QVector<MsduFieldNode> tail;
            const int i = Ops::tail(tail, c, autod ? trl::L_en("帧后多余字节") : Ops::extra_name(), p, end);
            if (i >= 0 && !autod) Ops::err(tail, i, trl::L("帧后多出 %1 字节").arg(end - p));
            frames.append(tail);
            spans.append(qMakePair(-1, 0));
            break;
        }
        QVector<MsduFieldNode> fr;
        const int k = h.fe;
        if (k > 0) Ops::addv(fr, c, trl::L_en("前导 FE×%1").arg(k), Ops::hex(c, p, k), p, k, end);
        int fe = end;
        switch (h.kind) {
        case MeterFrameKind::Dlt645: fe = tree_645<Ops>(fr, c, h.start, end, ver645); break;
        case MeterFrameKind::Dlt698:
            fe = h.bad_len ? tree_698_badlen<Ops>(fr, c, h.start, end) : tree_698<Ops>(fr, c, h.start, h.last);
            break;
        case MeterFrameKind::Modbus: fe = tree_modbus<Ops>(fr, c, h.start, h.flen); break;
        case MeterFrameKind::Dlms: fe = tree_hdlc<Ops>(fr, c, h.start, h.last); break;
        case MeterFrameKind::DlmsWrapper: fe = tree_wrapper<Ops>(fr, c, h.start, h.flen); break;
        default: break;
        }
        frames.append(fr);
        spans.append(qMakePair(p, fe - p));
        p = fe;
    }
    int real = 0, last_end = off;
    for (const auto& s : spans)
        if (s.first >= 0) { ++real; last_end = s.first + s.second; }
    if (autod) Ops::add(kids, c, trl::L_en("识别为 %1").arg(kind_name(kind)), QString(), off, last_end - off, end);
    for (int i = 0; i < frames.size(); ++i) {
        if (real <= 1 || spans[i].first < 0) { kids += frames[i]; continue; }
        const int g = Ops::add(kids, c, trl::L_en("第%1帧").arg(i + 1), QString(), spans[i].first, spans[i].second, end);
        kids[g].children = frames[i];
    }
}

/// 本模块 trl::L 文案的英文登记(各解析器 i18n 登记处调用;与 Lua hplc_meter_frame.lua 的 T() 英文一致)
inline void register_i18n() {
    trl::register_en("读线圈", "Read Coils");
    trl::register_en("读离散输入", "Read Discrete Inputs");
    trl::register_en("读保持寄存器", "Read Holding Registers");
    trl::register_en("读输入寄存器", "Read Input Registers");
    trl::register_en("写单个线圈", "Write Single Coil");
    trl::register_en("写单个寄存器", "Write Single Register");
    trl::register_en("写多个线圈", "Write Multiple Coils");
    trl::register_en("写多个寄存器", "Write Multiple Registers");
    trl::register_en("读写多个寄存器", "Read/Write Multiple Registers");
    trl::register_en("读异常状态", "Read Exception Status");
    trl::register_en("诊断", "Diagnostics");
    trl::register_en("读通信事件计数", "Get Comm Event Counter");
    trl::register_en("读通信事件记录", "Get Comm Event Log");
    trl::register_en("报告从站标识", "Report Server ID");
    trl::register_en("读文件记录", "Read File Record");
    trl::register_en("写文件记录", "Write File Record");
    trl::register_en("屏蔽写寄存器", "Mask Write Register");
    trl::register_en("读 FIFO 队列", "Read FIFO Queue");
    trl::register_en("封装接口传输", "Encapsulated Interface Transport");
    trl::register_en("未知功能码", "Unknown Function Code");
    trl::register_en("非法功能", "Illegal Function");
    trl::register_en("非法数据地址", "Illegal Data Address");
    trl::register_en("非法数据值", "Illegal Data Value");
    trl::register_en("从站设备故障", "Slave Device Failure");
    trl::register_en("确认(已受理)", "Acknowledge");
    trl::register_en("从站设备忙", "Slave Device Busy");
    trl::register_en("存储奇偶差错", "Memory Parity Error");
    trl::register_en("网关路径不可用", "Gateway Path Unavailable");
    trl::register_en("网关目标设备响应失败", "Gateway Target Device Failed to Respond");
    trl::register_en("未知异常码", "Unknown Exception Code");
    trl::register_en("数据", "Data");
    trl::register_en("从站地址", "Slave Address");
    trl::register_en("广播", "Broadcast");
    trl::register_en("功能码", "Function Code");
    trl::register_en("异常响应(%1)", "Exception Response (%1)");
    trl::register_en("帧长 %1 字节，按功能码应为 %2 字节", "Frame Is %1 Bytes, Function Code Requires %2 Bytes");
    trl::register_en("字节数", "Byte Count");
    trl::register_en("字节数为 %1，实际数据 %2 字节", "Byte Count Is %1, Actual Data Is %2 Bytes");
    trl::register_en("异常码", "Exception Code");
    trl::register_en("起始寄存器地址", "Starting Register Address");
    trl::register_en("起始地址", "Starting Address");
    trl::register_en("寄存器数量", "Register Quantity");
    trl::register_en("数量", "Quantity");
    trl::register_en("寄存器值 %1", "Register Value %1");
    trl::register_en("输出地址", "Output Address");
    trl::register_en("输出值", "Output Value");
    trl::register_en("寄存器地址", "Register Address");
    trl::register_en("寄存器值", "Register Value");
    trl::register_en("数量 %1 需 %2 字节，字节数为 %3", "Quantity %1 Needs %2 Bytes, Byte Count Is %3");
    trl::register_en("读起始地址", "Read Starting Address");
    trl::register_en("读数量", "Read Quantity");
    trl::register_en("写起始地址", "Write Starting Address");
    trl::register_en("写数量", "Write Quantity");
    trl::register_en("写寄存器值 %1", "Write Register Value %1");
    trl::register_en("校验码 CRC16", "Checksum CRC16");
    trl::register_en("帧中 %1，计算值 %2", "Frame Has %1, Calculated %2");
    trl::register_en("CRC 计算值 %1，帧中 %2", "CRC Calculated %1, Frame Has %2");
    trl::register_en("加密 APDU (%1)", "Ciphered APDU (%1)");
    trl::register_en("未知 APDU", "Unknown APDU");
    trl::register_en("APDU 标签", "APDU Tag");
    trl::register_en("APDU 不完整", "APDU Incomplete");
    trl::register_en("结构正确(wrapper 无校验码)", "Structure OK (Wrapper Has No Checksum)");
    trl::register_en("APDU 数据", "APDU Data");
    trl::register_en("请求类型", "Request Type");
    trl::register_en("响应类型", "Response Type");
    trl::register_en("调用标识与优先级", "Invoke-Id And Priority");
    trl::register_en("类标识 Class ID", "Class ID");
    trl::register_en("方法标识", "Method ID");
    trl::register_en("属性标识", "Attribute ID");
    trl::register_en("其余数据", "Remaining Data");
    trl::register_en(" (高位地址 %1)", " (Upper Address %1)");
    trl::register_en(" (高位地址 %1，低位地址 %2)", " (Upper Address %1, Lower Address %2)");
    trl::register_en("I 帧 N(S)=%1 N(R)=%2 P/F=%3", "I-Frame N(S)=%1 N(R)=%2 P/F=%3");
    trl::register_en("S 帧", "S-Frame");
    trl::register_en("未知 U 帧", "Unknown U-Frame");
    trl::register_en("起始标志", "Opening Flag");
    trl::register_en("帧类型 [4b]", "Frame Type [4b]");
    trl::register_en("分段位 S [1b]", "Segmentation Bit S [1b]");
    trl::register_en("有后续分段", "More Segments Follow");
    trl::register_en("未分段", "Not Segmented");
    trl::register_en("帧长度 [11b]", "Frame Length [11b]");
    trl::register_en("帧长度字段为 %1，实际 %2 字节", "Frame Length Field Is %1, Actual %2 Bytes");
    trl::register_en("目的地址", "Destination Address");
    trl::register_en("源地址", "Source Address");
    trl::register_en("控制域", "Control Field");
    trl::register_en("信息域", "Information Field");
    trl::register_en("LLC 头", "LLC Header");
    trl::register_en("命令", "Command");
    trl::register_en("响应", "Response");
    trl::register_en("结束标志", "Closing Flag");
    trl::register_en("版本号", "Version");
    trl::register_en("源 wPort", "Source wPort");
    trl::register_en("目的 wPort", "Destination wPort");
    trl::register_en("数据长度", "Data Length");
    trl::register_en("识别为 %1", "Detected as %1");
    trl::register_en("帧后多余字节", "Trailing Extra Bytes");
    trl::register_en("安全认证", "Security Authentication");
    trl::register_en("广播校时", "Broadcast Time Sync");
    trl::register_en("读数据", "Read Data");
    trl::register_en("读后续数据", "Read Follow-Up Data");
    trl::register_en("读通信地址", "Read Communication Address");
    trl::register_en("写数据", "Write Data");
    trl::register_en("写通信地址", "Write Communication Address");
    trl::register_en("冻结命令", "Freeze Command");
    trl::register_en("更改通信速率", "Change Baud Rate");
    trl::register_en("修改密码", "Change Password");
    trl::register_en("最大需量清零", "Clear Maximum Demand");
    trl::register_en("电表清零", "Clear Meter");
    trl::register_en("事件清零", "Clear Events");
    trl::register_en("跳合闸、报警、保电", "Trip/Close, Alarm, Power Hold");
    trl::register_en("多功能端子输出控制", "Multi-Function Terminal Output Control");
    trl::register_en("重读数据", "Re-Read Data");
    trl::register_en("写设备地址", "Write Device Address");
    trl::register_en("保留(DL/T 645—1997：%1)", "Reserved (DL/T 645-1997: %1)");
    trl::register_en("传送方向 D7 [1b]", "Transfer Direction D7 [1b]");
    trl::register_en("从站发出的应答帧", "Response Frame from Slave");
    trl::register_en("主站发出的命令帧", "Command Frame from Master");
    trl::register_en("从站应答标志 D6 [1b]", "Slave Response Flag D6 [1b]");
    trl::register_en("从站异常应答", "Slave Abnormal Response");
    trl::register_en("从站正确应答", "Slave Normal Response");
    trl::register_en("后续帧标志 D5 [1b]", "Follow-Up Frame Flag D5 [1b]");
    trl::register_en("有后续数据帧", "Follow-Up Data Frame Present");
    trl::register_en("无后续数据帧", "No Follow-Up Data Frame");
    trl::register_en("功能码 D4-D0 [5b]", "Function Code D4-D0 [5b]");
    trl::register_en("长度 [14b]", "Length [14b]");
    trl::register_en("长度单位 [1b]", "Length Unit [1b]");
    trl::register_en("千字节", "Kilobytes");
    trl::register_en("字节", "Bytes");
    trl::register_en("保留位应为 0", "Reserved Bit Must Be 0");
    trl::register_en("传输方向位 DIR [1b]", "Direction Bit DIR [1b]");
    trl::register_en("服务器发出", "Sent by Server");
    trl::register_en("客户机发出", "Sent by Client");
    trl::register_en("启动标志位 PRM [1b]", "Initiator Flag PRM [1b]");
    trl::register_en("客户机发起", "Initiated by Client");
    trl::register_en("服务器发起", "Initiated by Server");
    trl::register_en("分帧标志位 [1b]", "Fragmentation Flag [1b]");
    trl::register_en("APDU 片段", "APDU Fragment");
    trl::register_en("完整 APDU", "Complete APDU");
    trl::register_en("扰码标志位 SC [1b]", "Scrambling Flag SC [1b]");
    trl::register_en("扰码", "Scrambled");
    trl::register_en("不扰码", "Not Scrambled");
    trl::register_en("功能码 [3b]", "Function Code [3b]");
    trl::register_en("链路管理", "Link Management");
    trl::register_en("用户数据", "User Data");
    trl::register_en("地址长度 [4b]", "Address Length [4b]");
    trl::register_en("%1 - 服务器地址 %2 字节", "%1 - Server Address %2 Bytes");
    trl::register_en("逻辑地址 [1b]", "Logical Address [1b]");
    trl::register_en("扩展逻辑地址标志 [1b]", "Extended Logical Address Flag [1b]");
    trl::register_en("有扩展逻辑地址", "Extended Logical Address Present");
    trl::register_en("无扩展逻辑地址", "No Extended Logical Address");
    trl::register_en("地址类型 [2b]", "Address Type [2b]");
    trl::register_en("单地址", "Single Address");
    trl::register_en("通配地址", "Wildcard Address");
    trl::register_en("组地址", "Group Address");
    trl::register_en("广播地址", "Broadcast Address");
    trl::register_en("地址长度 %1 字节，容不下扩展逻辑地址与服务器地址", "Address Length %1 Bytes Cannot Hold Extended Logical Address and Server Address");
    trl::register_en("扩展逻辑地址", "Extended Logical Address");
    trl::register_en("长度域 L 与实际不符：按 L 帧长 %1 字节，实际剩余 %2 字节", "Length Field L Does Not Match: L Gives a %1-Byte Frame, %2 Bytes Remain");
}

}  // namespace meter_frame

#endif  // BPLC_METER_FRAME_TREE_H
