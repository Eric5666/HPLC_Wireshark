#include "topo_input.h"

namespace {

bool valid_tei(quint16 tei) {
    return tei != 0 && tei != kTeiInvalid && tei != kTeiBroadcast;
}

/// @brief 本帧归一出动画事件(蜜蜂/喇叭/ACK 红叉);信标等不飞,返回空
/// @details 只读解析器已填字段,不动解析器与盘块。ACK 失败只认 ACK 自身
///          证据(RxRes/RxStatus,见 topo_anim::derive_ack_outcome);
///          南网选择确认帧内无发送方 TEI(只有目的=原数据发送方),
///          标记 ack_sender_unknown 交视图侧按同链路 10ms 内数据帧
///          配对推断发送方;南网 SACK 无逐块状态字段,归一为
///          Unknown(飞回但不打叉)。
QVector<TopoFrameAnimEvent> make_anim_events(const PacketEntry& e) {
    QVector<TopoFrameAnimEvent> out;
    const MpduInfo& m = e.mpdu;
    const auto frame_type = static_cast<MpduFrameType>(m.frame_type);
    TopoFrameAnimEvent ev;
    ev.nid = m.net_id;
    ev.src_tei = m.src_tei;
    ev.dst_tei = m.dst_tei;
    const quint8 proto = quint8(e.protocol & 0x7F);
    ev.is_nw = (proto == kProtocolNw2021 || proto == kProtocolNw2026);
    ev.is_rf = e.meta.is_rf;
    ev.channel = e.meta.channel;
    // 帧时刻(南网 ACK 10ms 配对计时):NTB tick 优先(40ns 分辨),
    // 否则 epoch ms;两者都无则时刻无效,配对器不臆测
    if (e.meta.frame_ts_is_ntb) {
        ev.frame_time_valid = true;
        ev.frame_time_is_ntb = true;
        ev.frame_ntb = e.meta.timestamp;
    } else if (e.epoch_ms > 0) {
        ev.frame_time_valid = true;
        ev.frame_epoch_us = e.epoch_ms * 1000;
    }
    // 中继发的帧同样动画:发送方为转发者时标记中继(判据与 Dir 列 R
    // 共用 is_relay_frame),蜜蜂自中继节点飞向下一跳并带 R 标识;
    // 原始源只作标识信息,不重复画上一跳(上一跳帧到达时已播过)。
    ev.is_relay = is_relay_frame(e);
    if (ev.is_relay && e.msdu.msdu_src_tei > 0)
        ev.orig_src_tei = quint16(e.msdu.msdu_src_tei);
    if (frame_type == MpduFrameType::Ack) {
        // 南网选择确认:帧内只有目的 TEI(原数据发送方),发送方未知,
        // 先出事件交视图侧配对(同链路 10ms 内数据帧的目的方即发送方);
        // 搜索/同步等扩展帧目的 TEI 未填,valid_tei(dst) 不过,自然排除。
        // 国网 ACK 发送方在帧内,仍要求源/目的都有效。
        const bool nw_sender_unknown = ev.is_nw && !valid_tei(ev.src_tei)
            && valid_tei(ev.dst_tei);
        if (!nw_sender_unknown
            && (!valid_tei(ev.src_tei) || !valid_tei(ev.dst_tei)
                || ev.src_tei == ev.dst_tei))
            return out;
        ev.kind = TopoFrameAnimKind::Ack;
        ev.ack_sender_unknown = nw_sender_unknown;
        if (nw_sender_unknown) ev.src_tei = 0;
        ev.is_relay = false;  // ACK 是本跳确认,发送方是接收节点而非中继
        ev.orig_src_tei = 0;
        TopoAckFields f;
        f.family = (proto == kProtocolGw2026) ? TopoAckFamily::Gw2026
                 : (proto == kProtocolNw2021 || proto == kProtocolNw2026)
                     ? TopoAckFamily::Nw
                     : TopoAckFamily::Gw2022;
        f.is_rf = e.meta.is_rf;
        f.rx_res = m.ack_rx_res;
        f.rx_status = m.ack_rx_status;
        f.rx_pb_num = m.ack_rx_pb_num;
        ev.ack_outcome = topo_anim::derive_ack_outcome(
            f, ev.failed_pb_mask, ev.pb_index_base);
        out.append(ev);
        return out;
    }
    if (frame_type != MpduFrameType::Sof)
        return out;  // 信标/协调/搜索/切换帧不飞
    if (m.sof_kind == MpduInfo::SofKind::NwDlOfdmaSack
        || m.sof_kind == MpduInfo::SofKind::NwUlOfdmaSack) {
        // SACK 是确认语义:蜜蜂反向飞回;无逐块状态证据,不打叉
        if (valid_tei(ev.src_tei) && valid_tei(ev.dst_tei)
            && ev.src_tei != ev.dst_tei) {
            ev.kind = TopoFrameAnimKind::Ack;
            ev.is_relay = false;
            ev.orig_src_tei = 0;
            ev.ack_outcome = TopoAckOutcome::Unknown;
            out.append(ev);
        }
        return out;
    }
    if (!valid_tei(ev.src_tei))
        return out;
    if (m.bc_flag || ev.dst_tei == kTeiBroadcast) {
        ev.kind = TopoFrameAnimKind::Broadcast;
        ev.dst_tei = kTeiBroadcast;
        out.append(ev);
        return out;
    }
    if (!m.sof_stations.isEmpty()) {
        // 多站点帧(OFDMA/TDA):每站一只蜜蜂,采样合并在视图侧限流
        for (const SofStationPb& st : m.sof_stations) {
            if (!valid_tei(st.tei) || st.tei == ev.src_tei) continue;
            TopoFrameAnimEvent one = ev;
            one.kind = TopoFrameAnimKind::Data;
            one.dst_tei = st.tei;
            out.append(one);
        }
        return out;
    }
    if (valid_tei(ev.dst_tei) && ev.dst_tei != ev.src_tei) {
        ev.kind = TopoFrameAnimKind::Data;
        out.append(ev);
    }
    return out;
}

}  // namespace

TopoFrameInput make_topo_frame_input(const PacketEntry& e) {
    TopoFrameInput frame;
    frame.frame_index = e.index;
    frame.epoch_ms = e.epoch_ms;
    frame.net_id = e.mpdu.net_id;
    frame.is_rf = e.meta.is_rf;
    frame.frame_src_tei = e.mpdu.src_tei;
    frame.frame_dst_tei = e.mpdu.dst_tei;
    frame.msdu_present = e.msdu.present;
    frame.msdu_src_tei = quint16(e.msdu.msdu_src_tei);
    frame.msdu_src_mac = e.msdu.msdu_src_mac;
    frame.restart_count = int(e.msdu.restart_count);
    frame.frame_kind = e.msdu.topo_event.kind;
    frame.anim_events = make_anim_events(e);
    auto normalize = [&](TopoEvent& event) {
        event.nid = e.mpdu.net_id;
        if (event.nid == 0) return false;
        event.epoch_ms = e.epoch_ms;
        if (event.link_type >= 0) {
            event.is_rf = (event.link_type == LinkTypeRf);
            event.is_rf_known = true;
        } else if ((e.protocol & 0x7F) == kProtocolNw2021 || (e.protocol & 0x7F) == kProtocolNw2026) {
            event.is_rf = e.meta.is_rf;
            event.is_rf_known = true;
        } else if (!event.is_rf_known) {
            event.is_rf = e.meta.is_rf;
            event.is_rf_known = true;
        }
        event.frame_index = e.index;
        return true;
    };
    if (e.msdu.topo_event.kind != TopoEventKind::Other) {
        TopoEvent event = e.msdu.topo_event;
        if (normalize(event)) frame.events.append(std::move(event));
    }
    for (TopoEvent event : e.msdu.topo_extra_events) {
        if (event.kind != TopoEventKind::Other && normalize(event))
            frame.events.append(std::move(event));
    }
    const TopoEvent& channel = e.msdu.topo_event;
    if (e.mpdu.net_id != 0 && e.msdu.simple_head && e.msdu.present
        && (!channel.neighbor_rates.isEmpty() || !channel.neighbor_snrs.isEmpty()
            || !channel.rssi_entries.isEmpty() || channel.proxy_tei != kTeiInvalid)) {
        frame.has_channel_info = true;
        frame.reporter_tei = e.mpdu.src_tei;
        frame.channel_event = channel;
        frame.channel_event.epoch_ms = e.epoch_ms;
        frame.channel_event.frame_index = e.index;
        // Keep the decoded network id; single-hop observations often have no event NID.
        frame.channel_event.nid = e.mpdu.net_id;
    }
    return frame;
}
