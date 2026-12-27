/// @file pb_crc_text.h
/// @brief PB CRC 状态文案唯一实现(列表 Info 列与 CSV 导出共用)
#pragma once
#include "bplcframe.h"
#include "i18n.h"
#include <QString>
#include <QVector>

namespace pbcrc {

// ── PB 序列号派生信息(全部由已持久化字段推导,不新增存储) ──────────
// pb_heads 按**到达序**保存块头原始字节:国网 pb_head 低 6 位 = 序列号
// (bit7=END / bit6=START);南网 PB 头 byte0 = 16bit 序列号的低 8 位
// (BPLC 表133 / SPLC 表47)。据此可重建「乱序/缺块/序号异常」,
// 会话文件重载后表现一致(无需新增序列化字段)。
constexpr quint8 kPbSeqMaskGw = 0x3F;   ///< 国网:pb_head 低 6 位
constexpr quint8 kPbSeqMaskNw = 0xFF;   ///< 南网:PB 头 byte0 全 8 位

/// 按协议取 PB 头序列号掩码
inline quint8 pb_seq_mask(const PacketEntry& e) {
    const quint8 p = quint8(e.protocol & ~kProtocolPluginBit);
    return (p == kProtocolGw2022 || p == kProtocolGw2026) ? kPbSeqMaskGw : kPbSeqMaskNw;
}

/// pb_heads/pb_num 推导出的序列号分布
struct PbSeqInfo {
    int  dup = 0;             ///< 重复序列号块数
    int  oob = 0;             ///< 序列号越界(>= pb_num)块数
    int  missing = 0;         ///< 缺失槽位数
    int  first_missing = -1;  ///< 首个缺失槽位
    bool reordered = false;   ///< 乱序到达
    bool all_same = false;    ///< 全部块序列号相同(设备未填,退回按位置拼接)
};

/// 由「块头字节序列 + 声明块数」推导序列号分布(单站帧与多站帧逐站复用同一规则)
inline PbSeqInfo analyze_pb_seq_heads(const QVector<quint8>& heads, int pb_num, quint8 mask) {
    PbSeqInfo si;
    const int n = heads.size();
    if (pb_num <= 1 || n <= 0) return si;
    QVector<int> slot(pb_num, 0);
    int first = -1;
    bool same = true;
    for (int i = 0; i < n; ++i) {
        const int seq = int(quint8(heads[i]) & mask);
        if (i == 0) first = seq;
        else if (seq != first) same = false;
        if (seq < 0 || seq >= pb_num) { ++si.oob; continue; }
        ++slot[seq];
        if (i != seq) si.reordered = true;
    }
    si.all_same = same;
    // 全部块序列号相同 = 设备未填序列号(主流情形)。与 pb_assembler 的
    // `seq_uniform_fallback` 同口径:此时序列号不携带信息,按位置拼接,
    // 不得报「重复/缺块/乱序」,否则 UI 会与实际重组结果矛盾。
    // 仅在「收到的块数 == 声明块数」时成立(少于声明仍是截断,必须报缺块)。
    if (same && n == pb_num) {
        si.dup = 0;
        si.missing = 0;
        si.oob = 0;
        si.reordered = false;
        si.first_missing = -1;
        return si;
    }
    for (int s = 0; s < pb_num; ++s) {
        if (slot[s] == 0) ++si.missing, si.first_missing = (si.first_missing < 0 ? s : si.first_missing);
        else if (slot[s] > 1) si.dup += slot[s] - 1;
    }
    return si;
}

inline PbSeqInfo analyze_pb_seq(const MpduInfo& mpdu, quint8 mask) {
    return analyze_pb_seq_heads(mpdu.pb_heads, int(mpdu.pb_num), mask);
}

/// 多站(OFDMA/TDA)帧的 CRC/缺块/序号文案:逐站按序列号落位判定。
/// 优先级:CRC 失败 > 缺块 > 序号异常 > 乱序已重排 > CRC OK。
inline QString multi_station_crc_text(const MpduInfo& m, quint8 mask) {
    int fail_cnt = 0;
    for (bool ok : m.pb_crc_oks) if (!ok) ++fail_cnt;
    int first_missing = -1, oob = 0, dup = 0;
    bool reordered = false;
    for (const auto& st : m.sof_stations) {
        const PbSeqInfo si = analyze_pb_seq_heads(st.pb_heads, int(st.pb_num), mask);
        // 真截断:本站已收块数 < 声明块数(未收到的块无法判 seq)
        const int arrived_missing = int(st.pb_num) - st.pb_crc_oks.size();
        const int missing = qMax(si.missing, arrived_missing);
        if (missing > 0 && first_missing < 0)
            first_missing = (si.first_missing >= 0) ? si.first_missing : st.pb_crc_oks.size();
        oob += si.oob;
        dup += si.dup;
        if (si.reordered) reordered = true;
    }
    if (fail_cnt > 0)
        return trl::L("CRC FAIL(%1/%2)").arg(fail_cnt).arg(m.pb_crc_oks.size());
    // 序号越界/重复(冲突)优先于缺块:重复 seq 必然同时造成槽位空洞,
    // 但根因是序号异常,文案按「序号异常」报(与单站 pb_crc_incomplete_text 同序)。
    if (oob > 0 || dup > 0) return trl::L("PB 序号异常");
    if (first_missing >= 0)
        return trl::L("CRC 不完整（缺块 %1）").arg(first_missing);
    if (m.pb_crc_oks.isEmpty()) return QString();
    return reordered ? trl::L("CRC OK（乱序已重排）") : trl::L("CRC OK");
}

/// 乱序已重排提示(有序到达/全同兜底/序号异常时不显示)
inline QString pb_reordered_text(const MpduInfo& mpdu, quint8 mask) {
    const PbSeqInfo si = analyze_pb_seq(mpdu, mask);
    if (si.all_same || si.oob > 0 || si.dup > 0 || si.missing > 0) return QString();
    return si.reordered ? trl::L("CRC OK（乱序已重排）") : QString();
}

// pb_crc_ok=false 不仅表示抓包截断:也可能是缺块/序列号越界/重复冲突导致不重组。
// 只有已收块少于声明块时,才能确定是截断(块根本没到 / 被帧长截断)。
inline QString pb_crc_incomplete_text(const MpduInfo& mpdu, quint8 mask) {
    if (mpdu.pb_crc_oks.size() < mpdu.pb_num)
        return trl::L("CRC 不完整（截断）");
    const PbSeqInfo si = analyze_pb_seq(mpdu, mask);
    if (si.oob > 0 || si.dup > 0) return trl::L("PB 序号异常");
    if (si.missing > 0 && si.first_missing >= 0)
        return trl::L("CRC 不完整（缺块 %1）").arg(si.first_missing);
    return trl::L("CRC 不完整（重组失败）");
}

/// 帧级 PB CRC 状态文案(CRC OK / CRC OK（乱序已重排） / 失败原因)
inline QString pb_crc_state_text(const MpduInfo& mpdu, quint8 mask) {
    if (!mpdu.pb_crc_ok) return pb_crc_incomplete_text(mpdu, mask);
    const QString r = pb_reordered_text(mpdu, mask);
    return r.isEmpty() ? trl::L("CRC OK") : r;
}

/// 单站帧(训练帧/普通 SOF)CRC 状态文案:有失败块报 FAIL 计数,
/// oks 为空不断言 CRC OK(避免与红行矛盾),否则走 pb_crc_state_text。
/// 列表 Info 列与 CSV 导出共用,不得各写一份计数。
inline QString single_station_crc_text(const MpduInfo& mpdu, quint8 mask) {
    int fail_cnt = 0;
    for (bool ok : mpdu.pb_crc_oks) if (!ok) ++fail_cnt;
    if (fail_cnt > 0)
        return trl::L("CRC FAIL(%1/%2)").arg(fail_cnt).arg(mpdu.pb_crc_oks.size());
    if (mpdu.pb_crc_oks.isEmpty()) return QString();
    return pb_crc_state_text(mpdu, mask);
}

// ── Info 列物理层速率/块大小文案(列表 Info 列与 CSV 导出共用) ──────────
/// 速率段:载波 "TMI=n";无线 "MCS=n Option=k"(Option 取物理头 meta.option)
inline QString phy_rate_text(const PacketEntry& e) {
    if (e.meta.is_rf)
        return QStringLiteral("MCS=%1 Option=%2").arg(e.mpdu.mcs).arg(e.meta.option);
    return QStringLiteral("TMI=%1").arg(e.mpdu.tmi);
}

/// 块大小段:" PBSize=nB";pb_size<=0(查表无效)时返回空,不占位
inline QString pb_size_text(const MpduInfo& m) {
    return m.pb_size > 0 ? QStringLiteral(" PBSize=%1B").arg(m.pb_size) : QString();
}

}  // namespace pbcrc
