/// @file meter_frame.h
/// @brief 电表/采集类规约帧识别与校验公共实现(协议无关,GW_2022 / GW_2026 共用)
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
///              地址域 SA 首字节 AF:bit0-3 = 地址长度-1、bit4-5 逻辑地址、bit6-7 地址类型;
///            · 通过 ⇒ 帧字段 + 「校验结果 = 校验正确」;失败字段标红写明原因(如「CS 计算值 0x5A，帧中 0x5B」)。
///          Modbus / DLMS 为预留枚举值,尚未实现识别(detect_meter_frame 对其返回 None)。
/// @note 头文件常驻 inline,无 .cpp(与 pb_assembler.h 同款,免去给每个探针/工程追加源文件)。
#ifndef BPLC_METER_FRAME_H
#define BPLC_METER_FRAME_H

#include <QtGlobal>

namespace meter_frame {

/// 帧规约种类(Modbus / Dlms 预留,未实现)
enum class MeterFrameKind { None = 0, Dlt645, Dlt698, Modbus, Dlms };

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

/// 一次识别结果:fe = 前导 0xFE 个数,start = 帧首(跳过 FE 后),last = 698 结束符位置(其他 -1)
struct MeterFrameHit {
    MeterFrameKind kind = MeterFrameKind::None;
    int fe = 0;
    int start = -1;
    int last = -1;
};

/// 在 [p, end) 识别一帧。want = 声明的规约(None/预留值 ⇒ 不识别);
/// follow = false 为首帧(可识别出与 want 不同的规约),true 为后续帧(只认 want,698 须 HCS 正确)。
inline MeterFrameHit detect_meter_frame(const quint8* d, int n, int p, int end, MeterFrameKind want, bool follow) {
    MeterFrameHit h;
    if (want != MeterFrameKind::Dlt645 && want != MeterFrameKind::Dlt698) return h;   // Modbus/DLMS 预留
    h.fe = fe_count(d, n, p, end);
    h.start = p + h.fe;
    const int q = h.start;
    if (follow) {
        if (want == MeterFrameKind::Dlt645) {
            if (is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        } else if ((h.last = find698_last(d, n, q, end, true)) >= 0) {
            h.kind = MeterFrameKind::Dlt698;
        }
        return h;
    }
    int last = -1;
    if (want == MeterFrameKind::Dlt645 && is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
    else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
    else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, false)) >= 0) h.kind = MeterFrameKind::Dlt698;
    else if ((last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
    else if (is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
    h.last = (h.kind == MeterFrameKind::Dlt698) ? last : -1;
    return h;
}

}  // namespace meter_frame

#endif  // BPLC_METER_FRAME_H
