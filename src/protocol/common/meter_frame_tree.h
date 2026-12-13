/// @file meter_frame_tree.h
/// @brief 转发数据(DL/T 645 / DL/T 698.45)字段树构建公共模板,GW_2022 / GW_2026 共用
/// @details 识别/校验算法在 meter_frame.h;本文件按解析器自己的节点助手出字段树。
///          解析器提供 Ops(静态函数适配器)与 Ctx(须有 const QByteArray& b、int n、int u8(int)):
///            int     Ops::add(QVector<MsduFieldNode>&, const Ctx&, name, value, off, len, lim)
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

#include "bplcframe.h"
#include "i18n.h"
#include "meter_frame.h"
#include <QPair>
#include <QString>
#include <QVector>

namespace meter_frame {

inline QString hexb(int v) { return QStringLiteral("0x%1").arg(v, 2, 16, QChar('0')); }

template <class Ctx>
inline const quint8* bytes(const Ctx& c) { return reinterpret_cast<const quint8*>(c.b.constData()); }

/// 「帧不完整」:off 起至 end 的 hex 标红
template <class Ops, class Ctx>
void tree_trunc(QVector<MsduFieldNode>& fr, const Ctx& c, int off, int end, int need, int got) {
    const int i = Ops::tail(fr, c, Ops::unparsed(), off, end);
    if (i >= 0) Ops::err(fr, i, trl::L("帧不完整：需要 %1 字节，实际 %2 字节").arg(need).arg(got));
}

/// 一帧 DL/T 645:p = 第一个 0x68,end = 数据区末(不含);返回帧末(不含)
template <class Ops, class Ctx>
int tree_645(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int end) {
    Ops::add(fr, c, trl::L("起始符"), hexb(0x68), p, 1, end);
    Ops::add(fr, c, trl::L("地址域 A0-A5"), Ops::rhex(c, p + 1, 6), p + 1, 6, end);
    Ops::add(fr, c, trl::L("起始符"), hexb(0x68), p + 7, 1, end);
    if (p + 10 > end) { tree_trunc<Ops>(fr, c, p + 8, end, 12, end - p); return end; }
    Ops::add(fr, c, trl::L("控制码 C"), hexb(c.u8(p + 8)), p + 8, 1, end);
    const int L = c.u8(p + 9);
    const int il = Ops::add(fr, c, trl::L("数据长度 L"), QString::number(L), p + 9, 1, end);
    const int rem = end - (p + 10);   // L 之后的字节(应 = L + CS + 结束符)
    if (L + 2 > rem) {
        Ops::err(fr, il, trl::L("数据长度字段为 %1，实际剩余 %2 字节").arg(L).arg(qMax(0, rem - 2)));
        Ops::tail(fr, c, trl::L("数据域(+33H)"), p + 10, end);
        return end;
    }
    bool ok = true;
    if (L > 0) Ops::add(fr, c, trl::L("数据域(+33H)"), Ops::hex(c, p + 10, L), p + 10, L, end);
    const int sum = cs645(bytes(c), c.n, p, 10 + L);
    const int cs = c.u8(p + 10 + L);
    const int ics = Ops::add(fr, c, trl::L("校验码 CS"), hexb(cs), p + 10 + L, 1, end);
    if (cs != sum) {
        Ops::err(fr, ics, trl::L("CS 计算值 %1，帧中 %2").arg(hexb(sum), hexb(cs)));
        ok = false;
    }
    const int e = c.u8(p + 11 + L);
    const int ie = Ops::add(fr, c, trl::L("结束符"), hexb(e), p + 11 + L, 1, end);
    if (e != 0x16) { Ops::err(fr, ie, Ops::req(QStringLiteral("0x16"))); ok = false; }
    if (ok) Ops::add(fr, c, trl::L("校验结果"), trl::L("校验正确"), p, 12 + L, end);
    return p + 12 + L;
}

/// 一帧 DL/T 698.45:p = 0x68,last = 0x16 所在字节(find698_last 已确认);返回帧末(不含)
template <class Ops, class Ctx>
int tree_698(QVector<MsduFieldNode>& fr, const Ctx& c, int p, int last) {
    const int end = last + 1;
    Ops::add(fr, c, trl::L("起始符"), hexb(0x68), p, 1, end);
    const int lraw = c.u8(p + 1) | (c.u8(p + 2) << 8);
    Ops::add(fr, c, trl::L("长度域 L"), (lraw & 0x4000)
                 ? QStringLiteral("%1 KB").arg(lraw & 0x3FFF) : trl::L("%1 字节").arg(lraw & 0x3FFF), p + 1, 2, end);
    if (p + 5 > last) { tree_trunc<Ops>(fr, c, p + 3, end, 12, end - p); return end; }
    Ops::add(fr, c, trl::L("控制域 C"), hexb(c.u8(p + 3)), p + 3, 1, end);
    const int af = c.u8(p + 4);
    const int alen = (af & 0x0F) + 1;
    Ops::add(fr, c, trl::L("地址特征 AF"), hexb(af) + trl::L(" (地址类型 %1，逻辑地址 %2，地址长度 %3)")
                 .arg((af >> 6) & 3).arg((af >> 4) & 3).arg(alen), p + 4, 1, end);
    const int hcs = p + 6 + alen;
    if (hcs + 4 > last) { tree_trunc<Ops>(fr, c, p + 5, end, 12 + alen - 1, end - p); return end; }
    Ops::add(fr, c, trl::L("服务器地址 SA"), Ops::rhex(c, p + 5, alen), p + 5, alen, end);
    Ops::add(fr, c, trl::L("客户机地址 CA"), hexb(c.u8(p + 5 + alen)), p + 5 + alen, 1, end);
    bool ok = true;
    const quint8* d = bytes(c);
    const int hrx = c.u8(hcs) | (c.u8(hcs + 1) << 8);
    const int hcalc = fcs16_698(d, c.n, p + 1, hcs - (p + 1));
    const int ih = Ops::add(fr, c, trl::L("帧头校验 HCS"), Ops::hexnum(hrx, 4), hcs, 2, end);
    if (hrx != hcalc) {
        Ops::err(fr, ih, trl::L("HCS 计算值 %1，帧中 %2").arg(Ops::hexnum(hcalc, 4), Ops::hexnum(hrx, 4)));
        ok = false;
    }
    const int fcs = last - 2;
    if (fcs > hcs + 2)
        Ops::add(fr, c, trl::L("用户数据 APDU"), Ops::hex(c, hcs + 2, fcs - hcs - 2), hcs + 2, fcs - hcs - 2, end);
    const int frx = c.u8(fcs) | (c.u8(fcs + 1) << 8);
    const int fcalc = fcs16_698(d, c.n, p + 1, fcs - (p + 1));
    const int iF = Ops::add(fr, c, trl::L("帧校验 FCS"), Ops::hexnum(frx, 4), fcs, 2, end);
    if (frx != fcalc) {
        Ops::err(fr, iF, trl::L("FCS 计算值 %1，帧中 %2").arg(Ops::hexnum(fcalc, 4), Ops::hexnum(frx, 4)));
        ok = false;
    }
    Ops::add(fr, c, trl::L("结束符"), hexb(0x16), last, 1, end);
    if (ok) Ops::add(fr, c, trl::L("校验结果"), trl::L("校验正确"), p, end - p, end);
    return end;
}

inline QString kind_name(MeterFrameKind k) {
    switch (k) {
    case MeterFrameKind::Dlt645: return QStringLiteral("DL/T 645");
    case MeterFrameKind::Dlt698: return QStringLiteral("DL/T 698.45");
    default: return QString();
    }
}

/// 转发数据 [off, end) 按声明规约 want 校验,字段挂到 kids;out[ip] 为规约类型节点(不符时标红)。
/// want 由解析器按各自规约类型取值表映射(None/预留 ⇒ 只显示 hex,不识别、不标红)。
template <class Ops, class Ctx>
void tree_decode(QVector<MsduFieldNode>& kids, QVector<MsduFieldNode>& out, int ip, const Ctx& c,
                 MeterFrameKind want, int off, int end) {
    if (want != MeterFrameKind::Dlt645 && want != MeterFrameKind::Dlt698) return;
    const QString decl = kind_name(want);
    const quint8* d = bytes(c);
    int p = off;
    MeterFrameKind kind = MeterFrameKind::None;
    QVector<QVector<MsduFieldNode>> frames;
    QVector<QPair<int, int>> spans;
    while (p < end) {
        const bool follow = kind != MeterFrameKind::None;
        const MeterFrameHit h = detect_meter_frame(d, c.n, p, end, follow ? kind : want, follow);
        if (!follow) {
            if (h.kind == MeterFrameKind::None) {
                Ops::err(out, ip, trl::L("声明 %1，实际帧结构无法识别").arg(decl));
                return;
            }
            if (h.kind != want)
                Ops::err(out, ip, trl::L("声明 %1，实际帧结构为 %2").arg(decl, kind_name(h.kind)));
            kind = h.kind;
        } else if (h.kind == MeterFrameKind::None) {
            // 后续帧:须与首帧同规约,否则剩余字节为帧后多余字节
            QVector<MsduFieldNode> tail;
            const int i = Ops::tail(tail, c, Ops::extra_name(), p, end);
            if (i >= 0) Ops::err(tail, i, trl::L("帧后多出 %1 字节").arg(end - p));
            frames.append(tail);
            spans.append(qMakePair(-1, 0));
            break;
        }
        QVector<MsduFieldNode> fr;
        const int k = h.fe;
        if (k > 0) Ops::add(fr, c, trl::L("前导 FE×%1").arg(k), Ops::hex(c, p, k), p, k, end);
        const int fe = (h.kind == MeterFrameKind::Dlt645) ? tree_645<Ops>(fr, c, h.start, end)
                                                          : tree_698<Ops>(fr, c, h.start, h.last);
        frames.append(fr);
        spans.append(qMakePair(p, fe - p));
        p = fe;
    }
    int real = 0;
    for (const auto& s : spans) real += (s.first >= 0) ? 1 : 0;
    for (int i = 0; i < frames.size(); ++i) {
        if (real <= 1 || spans[i].first < 0) { kids += frames[i]; continue; }
        const int g = Ops::add(kids, c, trl::L("第%1帧").arg(i + 1), QString(), spans[i].first, spans[i].second, end);
        kids[g].children = frames[i];
    }
}

}  // namespace meter_frame

#endif  // BPLC_METER_FRAME_TREE_H
