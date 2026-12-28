#include "topo_input.h"

namespace {

bool valid_tei(quint16 tei) {
    return tei != 0 && tei != kTeiInvalid && tei != kTeiBroadcast;
}

/// @brief 本帧归一出动画事件(蜜蜂/喇叭/ACK 红叉);搜索/切换等不飞,返回空
/// @details 信标与网间协调都算广播,走喇叭动画,国网南网同口径。
/// @details 只读解析器已填字段,不动解析器与盘块。ACK 失败只认 ACK 自身
///          证据(RxRes/RxStatus,见 topo_anim::derive_ack_outcome);
///          南网选择确认帧内无发送方 TEI(只有目的=原数据发送方),
///          标记 ack_sender_unknown 交视图侧按同链路数据帧后
///          帧长预留窗内数据帧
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
    const quint8 proto = quint8(e.protocol & ~kProtocolPluginBit);
    ev.is_nw = (proto == kProtocolNw2021 || proto == kProtocolNw2026);
    ev.is_rf = e.meta.is_rf;
    ev.channel = e.meta.channel;
    // 帧长占用时长(配对窗见 NwAckPairer):载波 10us/单位,
    // 无线 100us/单位(帧长字段单位随媒介)
    ev.frame_duration_us = qint64(m.frame_len) * (e.meta.is_rf ? 100 : 10);
    // 帧时刻(南网 ACK 配对计时):NTB tick 优先(40ns 分辨),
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
        // 扩展帧类型非 0 不是选择确认:南网 SPLC 第4部分 表33
        // 扩展类型 1=网络搜索 2=同步 3=Bitloading 扩展(表34,
        // 训练控制帧,源/目的 TEI 都填且无接收结果域),其余保留。
        // 一律不动画,不得按接收成功画绿蜂;各协议同口径。
        enum class AckExtType : quint8 { SelectiveAck = 0 };
        if (static_cast<AckExtType>(m.ack_ext_type)
                != AckExtType::SelectiveAck)
            return out;
        // 南网选择确认:帧内只有目的 TEI(原数据发送方),发送方未知,
        // 先出事件交视图侧配对(同链路数据帧的目的方即发送方)。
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
    if (frame_type == MpduFrameType::Beacon
        || frame_type == MpduFrameType::Coord) {
        // 信标与网间协调都算广播:喇叭动画,国网南网同口径。
        // 信标源 TEI 在帧内(中心信标为 CCO,代理信标为代理站),
        // 按帧内源挂喇叭;网间协调帧内无源 TEI 字段,发送方即
        // 该网络的 CCO,喇叭挂 CCO 节点。信标源无效时同样回落
        // CCO,不臆测其它站点。周期信标由采样合并限流。
        ev.kind = TopoFrameAnimKind::Broadcast;
        if (!valid_tei(ev.src_tei)) ev.src_tei = kTeiCco;
        ev.dst_tei = kTeiBroadcast;
        ev.is_relay = false;  // 广播源即本跳发送方,不标中继
        ev.orig_src_tei = 0;
        out.append(ev);
        return out;
    }
    if (frame_type != MpduFrameType::Sof)
        return out;  // 搜索/切换帧不飞
    // 南网 OFDMA 先按解析器分类分派(SPLC 第4部分 表26 多站标识
    // 与 OFDMA 帧类型),再走通用广播判定:DL 多站数据目的为广播
    // 不是广播帧,UL 数据源为广播不是无效,DL-SACK 源为广播、
    // UL-SACK 目的为广播,逐站 TEI 在 sof_stations。
    using SofKind = MpduInfo::SofKind;
    switch (m.sof_kind) {
    case SofKind::NwUlOfdmaTrigger:
    case SofKind::NwUlOfdmaDataNeedsTrigger:
    case SofKind::TrainingMimo:
    case SofKind::TrainingBitloading:
        return out;  // 调度控制/训练帧不飞(无 trigger 上下文站点未知)
    case SofKind::NwDlOfdma: {
        // DL 数据:发送方 -> 各目的站;逐站表缺失时单站目的有效
        // 才画,广播目的无逐站表不画喇叭(不是广播语义)
        if (!valid_tei(ev.src_tei)) return out;
        if (!m.sof_stations.isEmpty()) {
            for (const SofStationPb& st : m.sof_stations) {
                if (!valid_tei(st.tei) || st.tei == ev.src_tei) continue;
                TopoFrameAnimEvent one = ev;
                one.kind = TopoFrameAnimKind::Data;
                one.dst_tei = st.tei;
                out.append(one);
            }
        } else if (valid_tei(ev.dst_tei) && ev.dst_tei != ev.src_tei
                   && !m.bc_flag) {
            ev.kind = TopoFrameAnimKind::Data;
            out.append(ev);
        }
        return out;
    }
    case SofKind::NwUlOfdmaData: {
        // UL 数据:各站 -> 目的接收方(源 TEI 为广播,逐站表给发送方)
        if (!valid_tei(ev.dst_tei)) return out;
        for (const SofStationPb& st : m.sof_stations) {
            if (!valid_tei(st.tei) || st.tei == ev.dst_tei) continue;
            TopoFrameAnimEvent one = ev;
            one.kind = TopoFrameAnimKind::Data;
            one.src_tei = st.tei;
            one.is_relay = false;
            one.orig_src_tei = 0;
            out.append(one);
        }
        return out;
    }
    case SofKind::NwDlOfdmaSack: {
        // DL-SACK:各站 -> 目的接收方,确认语义;无逐块状态,不打叉
        if (!valid_tei(ev.dst_tei)) return out;
        for (const SofStationPb& st : m.sof_stations) {
            if (!valid_tei(st.tei) || st.tei == ev.dst_tei) continue;
            TopoFrameAnimEvent one = ev;
            one.kind = TopoFrameAnimKind::Ack;
            one.src_tei = st.tei;
            one.is_relay = false;
            one.orig_src_tei = 0;
            one.ack_outcome = TopoAckOutcome::Unknown;
            out.append(one);
        }
        return out;
    }
    case SofKind::NwUlOfdmaSack: {
        // UL-SACK:发送方 -> 各站,确认语义;逐站表缺失不臆测站点
        if (!valid_tei(ev.src_tei)) return out;
        for (const SofStationPb& st : m.sof_stations) {
            if (!valid_tei(st.tei) || st.tei == ev.src_tei) continue;
            TopoFrameAnimEvent one = ev;
            one.kind = TopoFrameAnimKind::Ack;
            one.dst_tei = st.tei;
            one.is_relay = false;
            one.orig_src_tei = 0;
            one.ack_outcome = TopoAckOutcome::Unknown;
            out.append(one);
        }
        return out;
    }
    default:
        break;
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
        // 多站点帧(国网 OFDMA/TDA):每站一只蜜蜂,采样合并在视图侧限流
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
        } else if ((e.protocol & ~kProtocolPluginBit) == kProtocolNw2021 || (e.protocol & ~kProtocolPluginBit) == kProtocolNw2026) {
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
