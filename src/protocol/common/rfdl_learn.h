#pragma once
/// @file rfdl_learn.h
/// @brief 单跳发现列表(无线 RFDL / HDC2.0 载波发现列表)的发送方 TEI 回填
/// @details 单跳帧 MSDU 无 MSDU_BASE 头,发现列表载荷头只带发送节点 MAC(HDC1.0 4-2 表123/HDC2.0 4-2 表85/表57 @0-5),
///          发送节点 TEI 只在 MPDU 帧控制的源 TEI 里。MSDU 解析器看不到 MPDU,故 parse_rfdl
///          先登记 {TEI=0, 发送方 MAC} 占位,由协议解析器在拿到 mpdu.src_tei 后调本函数回填:
///          - 占位对改为 {src_tei, MAC},同时进 tei_mac_pairs(全局 TEI→MAC 映射学习);
///          - src_tei==CCO(1) 时把 MAC 作为 cco_mac;
///          - src_tei 无效(0/广播/越界)时删掉占位,不学假对(TopoState 对 TEI=0 的非关联请求条目本就跳过)。
///          仅作用于 kind==DiscoverList 的事件(含 topo_extra_events,覆盖聚合子帧);MMe 发现列表
///          (0x0055 等)的 nodes 不含 TEI=0 占位,不受影响。
#include "bplcframe.h"

/// 发现列表发送方 TEI 占位值(载荷头只带 MAC,TEI 待 MPDU 源 TEI 回填;非协议取值)
constexpr quint16 kTeiPlaceholder = 0;

inline void rfdl_bind_sender_event(TopoEvent& e, quint16 src_tei, QVector<TeiMacPair>& pairs) {
    if (e.kind != TopoEventKind::DiscoverList) return;
    const bool valid = src_tei != kTeiPlaceholder && src_tei < kTeiBroadcast;
    for (int i = e.nodes.size() - 1; i >= 0; --i) {
        TeiMacPair& p = e.nodes[i];
        if (p.tei != kTeiPlaceholder) continue;
        if (!valid || !p.mac) { e.nodes.remove(i); continue; }
        p.tei = src_tei;
        bool dup = false;
        for (const TeiMacPair& q : pairs)
            if (q.tei == src_tei && q.mac == p.mac) { dup = true; break; }
        if (!dup) pairs.append({src_tei, p.mac});
        if (src_tei == kTeiCco && !e.cco_mac) e.cco_mac = p.mac;
    }
}

inline void rfdl_bind_sender(MsduInfo& m, quint16 src_tei) {
    rfdl_bind_sender_event(m.topo_event, src_tei, m.tei_mac_pairs);
    for (TopoEvent& e : m.topo_extra_events)
        rfdl_bind_sender_event(e, src_tei, m.tei_mac_pairs);
}
