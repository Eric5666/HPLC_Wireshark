/// @file meter_frame.h
/// @brief 电表/采集类规约帧识别与校验公共实现(协议无关,GW_2022 / GW_2026 / NW_2021 / NW_2026 共用;南网经 nw_meter_frame.h 适配)
/// @details 作用于字节区间 (const quint8* d, int n):所有偏移都是相对 d[0] 的下标,
///          读越界(off < 0 或 off >= n)一律按 0 处理,与各解析器 ctx.u8() 口径一致。
///          帧检测只看字节结构,不出字段树;字段树见 meter_frame_tree.h(模板,按解析器节点助手实例化)。
///          Lua 侧同口径实现:wireshark_support_plugins/hplc_meter_frame.lua。
///
///          识别规则(用户 2026-12-11 裁定,原 gw_2022/gw_2026 两份 app_fwd_* 合并于此,行为不变):
///            · 先跳过任意个前导 0xFE;
///            · 645 = 68 + 6B 地址 + 68(第 1、8 字节均为 0x68);
///            · 698 = 68 + L(2B,bit0-13 长度,bit14 单位 0 字节/1 千字节),68 后第 L+1 字节为 0x16,
///              且(需要时)HCS = CRC-16/PPP 正确;
///            · 首帧:期望 645 ⇒ 645 → 698(HCS 正确) → 645;期望 698 ⇒ 698(HCS 正确) → 698(仅结构) →
///              698(HCS 正确) → 645;后续帧只认与首帧同规约(698 须 HCS 正确)。
///          校验(字段树见 meter_frame_tree.h):
///            · 645:两个 0x68、L 与实际一致、CS = 第一个 0x68 至 CS 前字节和 mod 256、结束符 0x16;
///              DL/T 645-1997 与 -2007 帧结构相同,一并支持;可连续多帧,逐帧解析为「第N帧」;
///            · 698:L 与实际一致、HCS/FCS = CRC-16/PPP(低字节在前)、结束符 0x16;
///              L/C/AF 各位按 DL/T 698.45—2017 拆子字段(见 meter_frame_tree.h tree_698_head);
///              声明 698 而 L 指向数据之外或所指字节不是 0x16:若起始符 0x68 且 HCS 正确 ⇒ 仍按 698 出帧头,
///              L 标红「长度域 L 与实际不符」、其余 hex(bad_len);HCS 也错 ⇒ 维持「实际帧结构无法识别」。
///              自动识别(透明传输/0x0041)维持严格规则:HCS + FCS 都正确才认(用户确认)。
///            · 645 控制码 C:D7 传送方向、D6 从站应答标志、D5 后续帧标志、D4-D0 功能码(645—2007 / —1997 名称);
///            · 通过 ⇒ 帧字段 + 「校验结果 = 校验正确」;失败字段标红写明原因(如「CS 计算值 0x5A，帧中 0x5B」)。
///          声明 645/698 而首帧都不像时,再依次试 DLMS HDLC(起止 0x7E + HCS/FCS 至少一个正确)→
///          DLMS wrapper(版本 1 + 长度恰好)→ Modbus RTU(CRC-16/MODBUS 必须正确)(用户 2026-12-13 裁定)。
///          用户 2026-12-14 追加:HDLC 还须帧格式类型 = 0xA;Modbus 还须功能码在公共功能码白名单(含异常响应
///          0x80|fc)且按功能码结构推得的帧长与实际自洽(见 modbus_len)。不满足则不识别(出 hex,不标红)。
/// @note 头文件常驻 inline,无 .cpp(与 pb_assembler.h 同款,免去给每个探针/工程追加源文件)。
#ifndef BPLC_METER_FRAME_H
#define BPLC_METER_FRAME_H

#include "crc.h"
#include <QtGlobal>

namespace meter_frame {

/// 帧规约种类(Dlms = DLMS/COSEM HDLC 帧,DlmsWrapper = IEC 62056-47 wrapper)
enum class MeterFrameKind { None = 0, Dlt645, Dlt698, Modbus, Dlms, DlmsWrapper };

/// 越界读按 0(与解析器 ctx.u8 一致)
inline int u8(const quint8* d, int n, int off) { return (off >= 0 && off < n) ? int(d[off]) : 0; }

/// CRC-16/PPP(FCS16,DL/T 698.45 HCS/FCS):反射多项式 0x8408、初值 0xFFFF、结果取反;[off, off+len)
inline int fcs16_698(const quint8* d, int n, int off, int len) {
    unsigned fcs = 0xFFFF;
    for (int i = 0; i < len; ++i) {
        fcs ^= unsigned(u8(d, n, off + i));
        for (int k = 0; k < 8; ++k) fcs = (fcs & 1u) ? ((fcs >> 1) ^ 0x8408u) : (fcs >> 1);
    }
    return int((~fcs) & 0xFFFFu);
}

/// DL/T 645 CS:[off, off+len) 字节和 mod 256
inline int cs645(const quint8* d, int n, int off, int len) {
    int sum = 0;
    for (int i = off; i < off + len; ++i) sum += u8(d, n, i);
    return sum & 0xFF;
}

/// p 起连续 0xFE 个数(不越过 end)
inline int fe_count(const quint8* d, int n, int p, int end) {
    int k = 0;
    while (p + k < end && u8(d, n, p + k) == 0xFE) ++k;
    return k;
}

/// 645 帧结构:p 与 p+7 均为 0x68(p+7 < end)
inline bool is645(const quint8* d, int n, int p, int end) {
    return p + 7 < end && u8(d, n, p) == 0x68 && u8(d, n, p + 7) == 0x68;
}

/// 698 帧末结束符位置(0x16 所在字节);不像 698 返回 -1。need_hcs:还要求 HCS 正确
inline int find698_last(const quint8* d, int n, int p, int end, bool need_hcs) {
    if (p + 3 > end || u8(d, n, p) != 0x68) return -1;
    const int lraw = u8(d, n, p + 1) | (u8(d, n, p + 2) << 8);
    const int flen = (lraw & 0x3FFF) * ((lraw & 0x4000) ? 1024 : 1);
    const int last = p + 1 + flen;
    if (flen < 3 || last >= end || u8(d, n, last) != 0x16) return -1;
    if (!need_hcs) return last;
    const int alen = (u8(d, n, p + 4) & 0x0F) + 1;
    const int hcs = p + 6 + alen;
    if (hcs + 4 > last) return -1;
    if ((u8(d, n, hcs) | (u8(d, n, hcs + 1) << 8)) != fcs16_698(d, n, p + 1, hcs - (p + 1))) return -1;
    return last;
}

/// 698 帧头 HCS 校验(不看 L):起始符 0x68 + AF 给出的地址长度下帧头完整且 HCS 正确 ⇒ 返回 HCS 偏移,否则 -1。
/// 用于「声明 698 但长度域 L 指向数据之外 / 所指字节不是 0x16」的判定:帧头可信 ⇒ 报 L 与实际不符(而非整帧无法识别)。
inline int hdr698_hcs(const quint8* d, int n, int p, int end) {
    if (p + 5 > end || u8(d, n, p) != 0x68) return -1;
    const int alen = (u8(d, n, p + 4) & 0x0F) + 1;
    const int hcs = p + 6 + alen;
    if (hcs + 2 > end) return -1;
    if ((u8(d, n, hcs) | (u8(d, n, hcs + 1) << 8)) != fcs16_698(d, n, p + 1, hcs - (p + 1))) return -1;
    return hcs;
}

/// 大端 16 位
inline int be16(const quint8* d, int n, int off) { return (u8(d, n, off) << 8) | u8(d, n, off + 1); }
/// 小端 16 位
inline int le16(const quint8* d, int n, int off) { return u8(d, n, off) | (u8(d, n, off + 1) << 8); }

/// 645 完整校验通过(自动识别用,比声明路径的结构识别更严):两个 0x68、L 不越界、CS 正确、结束符 0x16。
/// 返回帧末(不含),否则 -1
inline int valid645_end(const quint8* d, int n, int q, int end) {
    if (!is645(d, n, q, end) || q + 10 > end) return -1;
    const int L = u8(d, n, q + 9);
    const int fe = q + 12 + L;
    if (fe > end) return -1;
    if (cs645(d, n, q, 10 + L) != u8(d, n, q + 10 + L) || u8(d, n, q + 11 + L) != 0x16) return -1;
    return fe;
}
/// 698 完整校验通过(自动识别用):结构 + HCS + FCS 均正确。返回结束符位置,否则 -1
inline int valid698_last(const quint8* d, int n, int q, int end) {
    const int last = find698_last(d, n, q, end, true);
    if (last < 0) return -1;
    if (le16(d, n, last - 2) != fcs16_698(d, n, q + 1, last - 2 - (q + 1))) return -1;
    return last;
}

// ---------------- Modbus RTU ----------------
// Modbus Application Protocol Specification V1.1b3 §6「Function codes descriptions」(01/02/03/04/05/06/0F/10/17)
// 与 §7「MODBUS Exception Responses」;RTU 帧(地址 1B + 功能码 + 数据 + CRC-16 低字节在前)与从站地址 1-247
// 见 Modbus over Serial Line Specification and Implementation Guide V1.02 §2.2「MODBUS Addressing rules」、
// §2.5.1「RTU Transmission Mode」及附录 B「LRC/CRC Generation」
/// CRC-16/MODBUS([off, off+len),须在 [0, n) 内),复用 crc.h
inline int crc16_modbus_at(const quint8* d, int n, int off, int len) {
    if (off < 0 || len < 0 || off + len > n) return -1;
    return int(crc16_modbus(d + off, len));
}
/// 字段树逐字段拆解的功能码(非异常):01/02/03/04/05/06/0F/10/17;其余公共功能码只出名称 + 数据 hex
inline bool modbus_fc_known(int fc) {
    switch (fc) {
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x0F: case 0x10: case 0x17: return true;
    default: return false;
    }
}
/// 公共功能码白名单(Modbus Application Protocol Specification V1.1b3 §5.1「Public Function Code Definition」):
/// 01/02/03/04/05/06/07/08/0B/0C/0F/10/11/14/15/16/17/18/2B(用户 2026-12-14 裁定:自动识别只认白名单及其异常响应)
inline bool modbus_fc_public(int fc) {
    switch (fc) {
    case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07: case 0x08: case 0x0B: case 0x0C:
    case 0x0F: case 0x10: case 0x11: case 0x14: case 0x15: case 0x16: case 0x17: case 0x18: case 0x2B: return true;
    default: return false;
    }
}
/// 0x2B / MEI 0x0E(Read Device Identification,V1.1b3 §6.21)响应帧长:
/// 地址 + 功能码 + MEI + 读设备标识码 + 一致性等级 + 后续标志 + 下一对象标识 + 对象个数 + N×(对象标识 + 长度 + 值) + CRC。
/// 对象越出 [q, end) 返回 -1
inline int modbus_mei0e_rsp_len(const quint8* d, int n, int q, int end) {
    if (q + 8 > end) return -1;
    const int num = u8(d, n, q + 7);
    int p = q + 8;
    for (int i = 0; i < num; ++i) {
        if (p + 2 > end) return -1;
        p += 2 + u8(d, n, p + 1);
    }
    return p + 2 - q;
}
/// Modbus RTU 识别(用户 2026-12-14 裁定,三项同时满足才认,否则不识别 ⇒ 出 hex、不标红):
///   ① 功能码在公共功能码白名单内,或为其异常响应 0x80|fc;
///   ② 长度自洽:按功能码结构(V1.1b3 §6 各功能码请求/响应 PDU)推得的帧长 = 实际帧长(CRC 所在位置),
///      请求/响应二义时任一自洽即可:
///        01-04:请求 8 / 响应 5+字节数;05/06:8;07:请求 4 / 响应 5;08:8(子功能 0x0000 回送任意数据 ⇒
///        [q, end) 整段,至少 6);0B:请求 4 / 响应 8;0C/11:请求 4 / 响应 5+字节数;0F/10:请求 9+字节数 /
///        响应 8;14/15:5+字节数(请求响应同构);16:10;17:请求 13+写字节数 / 响应 5+字节数(此前误为 11+,被整段兜底掩盖);
///        18:请求 6 / 响应 6+字节数(2B);2B:仅 MEI 0x0E,请求 7 / 响应按对象列表逐项累加(MEI 0x0D 无长度结构不认);
///        异常响应:5;
///   ③ 末 2B CRC-16/MODBUS(低字节在前)正确。
/// 不再以 [q, end) 整段兜底(08/0000 除外);可连续多帧,后续帧同样须满足 ①②③。返回帧长,否则 -1。
inline int modbus_len(const quint8* d, int n, int q, int end) {
    if (q + 4 > end) return -1;
    const int fc = u8(d, n, q + 1);
    int cand[3];
    int nc = 0;
    if (fc & 0x80) {
        if (!modbus_fc_public(fc & 0x7F)) return -1;
        cand[nc++] = 5;
    } else {
        switch (fc) {
        case 0x01: case 0x02: case 0x03: case 0x04: cand[nc++] = 8; cand[nc++] = 5 + u8(d, n, q + 2); break;
        case 0x05: case 0x06: cand[nc++] = 8; break;
        case 0x07: cand[nc++] = 4; cand[nc++] = 5; break;
        case 0x08:
            cand[nc++] = 8;
            if (be16(d, n, q + 2) == 0x0000 && end - q >= 6) cand[nc++] = end - q;
            break;
        case 0x0B: cand[nc++] = 4; cand[nc++] = 8; break;
        case 0x0C: case 0x11: cand[nc++] = 4; cand[nc++] = 5 + u8(d, n, q + 2); break;
        case 0x0F: case 0x10: cand[nc++] = 9 + u8(d, n, q + 6); cand[nc++] = 8; break;
        case 0x14: case 0x15: cand[nc++] = 5 + u8(d, n, q + 2); break;
        case 0x16: cand[nc++] = 10; break;
        case 0x17: cand[nc++] = 13 + u8(d, n, q + 10); cand[nc++] = 5 + u8(d, n, q + 2); break;
        case 0x18: cand[nc++] = 6; cand[nc++] = 6 + be16(d, n, q + 2); break;
        case 0x2B:
            if (u8(d, n, q + 2) != 0x0E) return -1;
            cand[nc++] = 7;
            { const int r = modbus_mei0e_rsp_len(d, n, q, end); if (r > 0) cand[nc++] = r; }
            break;
        default: return -1;
        }
    }
    for (int i = 0; i < nc; ++i) {
        const int len = cand[i];
        if (len < 4 || q + len > end) continue;
        if (crc16_modbus_at(d, n, q, len - 2) == le16(d, n, q + len - 2)) return len;
    }
    return -1;
}

// ---------------- DLMS/COSEM HDLC(IEC 62056-46)----------------
// IEC 62056-46 数据链路层(HDLC)「帧格式」:起止标志 0x7E、帧格式域(类型 + 分段位 S + 11bit 帧长度)、
// 目的/源地址(扩展地址,末字节 LSB=1)、控制域、HCS、信息域、FCS(HCS/FCS 为 CRC-16/X.25)
/// HDLC 地址域长度:逐字节直到 LSB = 1,只接受 1/2/4 字节;否则 -1
inline int hdlc_addr_len(const quint8* d, int n, int p, int lim) {
    for (int k = 0; k < 4 && p + k < lim; ++k) {
        if (u8(d, n, p + k) & 1) {
            const int len = k + 1;
            return (len == 3) ? -1 : len;
        }
    }
    return -1;
}
/// HDLC 帧结构(检测与字段树共用)。close = 结束标志位置
struct HdlcLayout {
    int close = -1;
    int dl = 0, sl = 0;   ///< 目的/源地址长度
    int hdr = 0;          ///< 帧格式 + 地址 + 控制域字节数(HCS 覆盖范围)
    bool has_hcs = false;
    bool hcs_ok = false;
    bool fcs_ok = false;
};
/// 以 close 为结束标志计算布局;结构不成立返回 false
inline bool hdlc_layout(const quint8* d, int n, int q, int close, HdlcLayout& h) {
    h = HdlcLayout();
    h.dl = hdlc_addr_len(d, n, q + 3, close);
    if (h.dl < 0) return false;
    h.sl = hdlc_addr_len(d, n, q + 3 + h.dl, close);
    if (h.sl < 0) return false;
    h.hdr = 2 + h.dl + h.sl + 1;
    const int A = close - q - 1;   // 两标志之间的实际字节数
    if (A < h.hdr + 2) return false;
    h.close = close;
    h.has_hcs = A > h.hdr + 2;
    if (h.has_hcs && A < h.hdr + 4) return false;
    if (h.has_hcs) h.hcs_ok = le16(d, n, q + 1 + h.hdr) == fcs16_698(d, n, q + 1, h.hdr);
    h.fcs_ok = le16(d, n, close - 2) == fcs16_698(d, n, q + 1, A - 2);
    return true;
}
/// DLMS HDLC 识别:起止标志 0x7E + 帧格式类型 0xA + 地址域合法 + HCS/FCS(CRC-16/X.25,与 698 FCS16 同算法)至少一个正确。
/// 结束标志候选:帧长度字段给出的位置,其次 [q, end) 末字节。返回结束标志位置,否则 -1
inline int hdlc_close(const quint8* d, int n, int q, int end) {
    if (q + 9 > end || u8(d, n, q) != 0x7E) return -1;
    // 帧格式域高 4 位 = 帧格式类型,IEC 62056-46 只定义类型 3(0xA);不符不识别为 HDLC(用户 2026-12-14 裁定)
    if ((u8(d, n, q + 1) >> 4) != 0xA) return -1;
    const int L = be16(d, n, q + 1) & 0x7FF;
    const int c1 = q + 1 + L;
    const int cands[2] = {c1, end - 1};
    for (int i = 0; i < 2; ++i) {
        const int close = cands[i];
        if (i == 1 && close == c1) break;
        if (close < q + 8 || close >= end || u8(d, n, close) != 0x7E) continue;
        HdlcLayout h;
        if (!hdlc_layout(d, n, q, close, h)) continue;
        if (h.fcs_ok || (h.has_hcs && h.hcs_ok)) return close;
    }
    return -1;
}

// ---------------- DLMS/COSEM wrapper(IEC 62056-47)----------------
// IEC 62056-47 COSEM 传输层「wrapper」协议数据单元:版本 0x0001、源 wPort、目的 wPort、长度(各 2B 大端)
/// 版本号 0x0001 + 源/目的 wPort + 长度(大端),且 8 + 长度恰为 [q, end) 剩余字节。返回帧末(不含),否则 -1
inline int wrapper_end(const quint8* d, int n, int q, int end) {
    // 头 8B 即可:数据长度为 0 的 wrapper 合法(此前要求 q+9 ≤ end 漏识别)
    if (q + 8 > end || be16(d, n, q) != 0x0001) return -1;
    const int len = be16(d, n, q + 6);
    return (q + 8 + len == end) ? end : -1;
}

/// 一次识别结果:fe = 前导 0xFE 个数,start = 帧首(跳过 FE 后),
/// last = 698 结束符 / HDLC 结束标志位置(其他 -1),flen = Modbus 帧长 / wrapper 帧长(其他 0)
struct MeterFrameHit {
    MeterFrameKind kind = MeterFrameKind::None;
    int fe = 0;
    int start = -1;
    int last = -1;
    int flen = 0;
    bool bad_len = false;   ///< Dlt698 且 L 与实际不符(仅帧头 + HCS 可信;仅声明 698 的首帧)
};

/// 在 q 处按指定规约识别(new kinds:Dlms/DlmsWrapper/Modbus);成功填 h 返回 true
inline bool detect_kind_at(const quint8* d, int n, int q, int end, MeterFrameKind k, MeterFrameHit& h) {
    switch (k) {
    case MeterFrameKind::Dlms: {
        const int close = hdlc_close(d, n, q, end);
        if (close < 0) return false;
        h.kind = k; h.last = close; return true;
    }
    case MeterFrameKind::DlmsWrapper: {
        const int fe = wrapper_end(d, n, q, end);
        if (fe < 0) return false;
        h.kind = k; h.flen = fe - q; return true;
    }
    case MeterFrameKind::Modbus: {
        const int len = modbus_len(d, n, q, end);
        if (len < 0) return false;
        h.kind = k; h.flen = len; return true;
    }
    default: return false;
    }
}

/// 在 [p, end) 识别一帧。
///   want = Dlt645/Dlt698(声明路径):首帧先按原 645/698 顺序结构识别(见文件头),都不像再依次试
///          DLMS HDLC → DLMS wrapper → Modbus RTU;
///   want = None(自动识别,透明传输/保留/0x0041 报文内容):698(HCS+FCS 正确)→ 645(CS/结束符正确)→
///          DLMS HDLC → DLMS wrapper → Modbus RTU;
///   follow = true 为后续帧:只认 want(= 首帧规约;698 须 HCS 正确,自动识别时 645/698 仍须完整校验)。
inline MeterFrameHit detect_meter_frame(const quint8* d, int n, int p, int end, MeterFrameKind want, bool follow,
                                        bool strict = false) {
    MeterFrameHit h;
    h.fe = fe_count(d, n, p, end);
    h.start = p + h.fe;
    const int q = h.start;
    if (follow) {
        if (want == MeterFrameKind::Dlt645) {
            if (strict ? valid645_end(d, n, q, end) >= 0 : is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        } else if (want == MeterFrameKind::Dlt698) {
            if ((h.last = strict ? valid698_last(d, n, q, end) : find698_last(d, n, q, end, true)) >= 0)
                h.kind = MeterFrameKind::Dlt698;
            else h.last = -1;
        } else {
            detect_kind_at(d, n, q, end, want, h);
        }
        return h;
    }
    int last = -1;
    if (want == MeterFrameKind::None) {
        if ((last = valid698_last(d, n, q, end)) >= 0) { h.kind = MeterFrameKind::Dlt698; h.last = last; return h; }
        if (valid645_end(d, n, q, end) >= 0) { h.kind = MeterFrameKind::Dlt645; return h; }
    } else {
        if (want == MeterFrameKind::Dlt645 && is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, false)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if ((last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if (is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        if (h.kind != MeterFrameKind::None) {
            h.last = (h.kind == MeterFrameKind::Dlt698) ? last : -1;
            return h;
        }
        // 声明 698:L 与实际不符但帧头 + HCS 正确(HCS 也错 ⇒ 仍判无法识别)⇒ L 标红。排在 645 结构兜底之后:
        // 实为 645 帧时 HCS 位置 CRC16 偶然命中(约 1/65536)不再误报「698 长度不符」
        if (want == MeterFrameKind::Dlt698 && hdr698_hcs(d, n, q, end) >= 0) {
            h.kind = MeterFrameKind::Dlt698;
            h.bad_len = true;
            return h;
        }
    }
    const MeterFrameKind order[3] = {MeterFrameKind::Dlms, MeterFrameKind::DlmsWrapper, MeterFrameKind::Modbus};
    for (MeterFrameKind k : order)
        if (detect_kind_at(d, n, q, end, k, h)) return h;
    return h;
}

}  // namespace meter_frame

#endif  // BPLC_METER_FRAME_H
