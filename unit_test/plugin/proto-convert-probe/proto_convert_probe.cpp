/// @file proto_convert_probe.cpp
/// @brief 统一 protobuf 阶段0 探针:域结构体 ↔ proto 逐字段往返等值
/// @details 每结构体全字段填充互异值(含哨兵/空容器/深树/GW_2026 SOF
///          九字段与 sof_stations/TopoEvent 全字段——此前 QDataStream
///          丢弃的字段),经 proto 序列化字节往返后逐字段断言相等。
///          另验:feed 选项不带 tree、字段树深度/节点预算拒绝、
///          未知 proto 字段容忍(旧插件读新契约不崩)、proto 缺省
///          方向归一(字段契约 P0:不填 topo_event 不得产生幻影
///          DiscoverList,保留 C++ 默认 kind=Other 与哨兵)。
///          预期输出 `RESULT: ALL PASS (0 failures)`,exit 0。
#include "plugin_proto_convert.h"

#include <QCoreApplication>
#include <cstdio>
#include <string>

static int g_pass = 0;
static int g_fail = 0;
static void check(bool ok, const char* name) {
    if (ok) { ++g_pass; std::printf("  [PASS] %s\n", name); }
    else    { ++g_fail; std::printf("  [FAIL] %s\n", name); }
    std::fflush(stdout);
}
namespace wire = ::bplc::plugin::ipc;
using namespace plugin_proto;

// 经序列化字节往返:to_proto → Serialize → Parse → from_proto
template <typename T, typename P>
static bool roundtrip(const T& in, T* out) {
    P p;
    if constexpr (std::is_same_v<decltype(to_proto(in, &p)), bool>) {
        if (!to_proto(in, &p)) return false;
    } else {
        to_proto(in, &p);
    }
    std::string s;
    if (!p.SerializeToString(&s)) return false;
    P q;
    if (!q.ParseFromString(s)) return false;
    if constexpr (std::is_same_v<decltype(from_proto(q, out)), bool>) {
        return from_proto(q, out);
    } else {
        from_proto(q, out);
        return true;
    }
}

static TopoEvent make_topo() {
    TopoEvent e;
    e.kind = TopoEventKind::PowerOff;
    e.nid = 0xABCDEF;
    e.cco_mac = 0x112233445566ULL;
    e.nodes = {{1, 0xA1}, {0x123, 0xB2}};
    e.routes = {{0x123, 1}, {0x124, 0x123}};
    e.up_routes = {{0x125, 0x124}};
    e.discover_src_tei = 0x126;
    e.neighbor_teis = {2, 3, 0xFFF};
    e.neighbor_teis_present = true;
    e.leaves = {0xC3, 0xD4};
    e.comm_rates = {{0x123, 91, 82}, {0x124, 73, 64}};
    e.is_rf = true;
    e.is_rf_known = true;
    e.rssi_entries = {{0x123, -57}, {0x124, -88}};
    e.neighbor_rates = {{0x123, 95}};
    e.neighbor_snrs = {{0x123, -9}, {0x124, 21}};
    e.proxy_tei = 0x127;
    e.proxy_up_rate = 88;
    e.proxy_down_rate = 77;
    e.min_link_rate = 66;
    e.rf_hop = 3;
    e.rf_role = 2;
    e.link_type = 1;
    e.module_type = 1;
    e.node_link_types = {{0x123, 1}, {0x124, 0}};
    e.proxy_comm_rate = 55;
    e.proxy_down_comm_rate = 44;
    e.min_comm_rate = 33;
    e.child_teis = {0x128, 0x129};
    e.restart_count = 9;
    e.sender_mac = 0xFFEEDDCCBBAAULL;
    e.desc = QStringLiteral("拓扑变更说明");
    e.epoch_ms = 1766000000123LL;
    e.frame_index = 4242;
    return e;
}
static bool topo_equal(const TopoEvent& a, const TopoEvent& b) {
    auto pairs = [](const auto& x, const auto& y) {
        if (x.size() != y.size()) return false;
        for (int i = 0; i < x.size(); ++i)
            if (x[i].first != y[i].first || x[i].second != y[i].second) return false;
        return true;
    };
    bool nodes = a.nodes.size() == b.nodes.size();
    for (int i = 0; nodes && i < a.nodes.size(); ++i)
        nodes = a.nodes[i].tei == b.nodes[i].tei && a.nodes[i].mac == b.nodes[i].mac;
    bool rates = a.comm_rates.size() == b.comm_rates.size();
    for (int i = 0; rates && i < a.comm_rates.size(); ++i)
        rates = a.comm_rates[i].tei == b.comm_rates[i].tei
             && a.comm_rates[i].down == b.comm_rates[i].down
             && a.comm_rates[i].up == b.comm_rates[i].up;
    return a.kind == b.kind && a.nid == b.nid && a.cco_mac == b.cco_mac && nodes
        && pairs(a.routes, b.routes) && pairs(a.up_routes, b.up_routes)
        && a.discover_src_tei == b.discover_src_tei
        && a.neighbor_teis == b.neighbor_teis
        && a.neighbor_teis_present == b.neighbor_teis_present
        && a.leaves == b.leaves && rates && a.is_rf == b.is_rf
        && a.is_rf_known == b.is_rf_known
        && pairs(a.rssi_entries, b.rssi_entries)
        && pairs(a.neighbor_rates, b.neighbor_rates)
        && pairs(a.neighbor_snrs, b.neighbor_snrs)
        && a.proxy_tei == b.proxy_tei && a.proxy_up_rate == b.proxy_up_rate
        && a.proxy_down_rate == b.proxy_down_rate
        && a.min_link_rate == b.min_link_rate && a.rf_hop == b.rf_hop
        && a.rf_role == b.rf_role && a.link_type == b.link_type
        && a.module_type == b.module_type
        && pairs(a.node_link_types, b.node_link_types)
        && a.proxy_comm_rate == b.proxy_comm_rate
        && a.proxy_down_comm_rate == b.proxy_down_comm_rate
        && a.min_comm_rate == b.min_comm_rate
        && a.child_teis == b.child_teis
        && a.restart_count == b.restart_count
        && a.sender_mac == b.sender_mac && a.desc == b.desc
        && a.epoch_ms == b.epoch_ms && a.frame_index == b.frame_index;
}

static MpduInfo make_mpdu() {
    MpduInfo m;
    m.frame_type = 1;
    m.net_type = 1;
    m.net_id = 0xABCDEF;
    m.version = 2;
    m.src_tei = 0x123;
    m.dst_tei = 0x456;
    m.link_id = 0x77;
    m.frame_len = 0x9AB;
    m.pb_num = 3;
    m.pb_num_field = 4;
    m.pblen = 5;
    m.mcs = 6;
    m.symbol_num = 0x1CD;
    m.bc_flag = true;
    m.re_send_flag = true;
    m.encryp_flag = true;
    m.tmi = 0x0D;
    m.tmi_ext = 0x0E;
    m.pb_size = 520;
    m.fch_crc_ok = true;
    m.fch_crc_checked = true;
    m.pb_crc_ok = true;
    m.pb_head = 0xC5;
    m.beacon_timestamp = 0xDEADBEEF;
    m.beacon_line = 2;
    m.beacon_rsv = 0x1F3;
    m.beacon_type = 2;
    m.beacon_netsn = 0x5A;
    m.beacon_cco_mac = 0x112233445566ULL;
    m.beacon_period_cnt = 0x10203040;
    m.beacon_rf_channel = 9;
    m.beacon_rf_option = 3;
    m.beacon_mech_state = 1;
    m.beacon_discover_en = 1;
    m.beacon_item_num = 17;
    m.sof_data_type = 2;
    m.sof_tf_symbol_pos = 1;
    m.sof_tf_symbol_num = 5;
    m.sof_fch_sym_num = 2;
    m.sof_mod_mode = 1;
    m.sof_mod_param = 0x15;
    m.sof_band = 6;
    m.sof_gain = 0x0B;
    m.sof_load_table_id = 1;
    m.beacon_fch_sym = 1;
    m.ack_bru_snr_flag = 1;
    m.ack_sat_id_flag = 1;
    m.ack_remain_sta_num = 3;
    m.coord_duration = 0x1234;
    m.coord_shift = 0x2345;
    m.coord_neighbour_nid = 0x3456;
    m.coord_rf_channel = 7;
    m.coord_rsv0 = 0x0A;
    m.coord_rsv1 = 0x2BC;
    m.coord_rsv2 = 1;
    m.coord_rsv3 = 0x2D;
    m.coord_band_end_flag = 1;
    m.coord_band_end_offset = 0x4567;
    m.coord_band_start_offset = 0x5678;
    m.ack_ext_type = 2;
    m.ack_rx_res = 1;
    m.ack_rx_status = 0x0D;
    m.ack_rx_pb_num = 3;
    m.ack_rsv0 = 0x1E;
    m.ack_channel_quality = 0x7F;
    m.ack_sta_load = 0x40;
    m.ack_rsv1 = 0x99;
    m.ack_dst_addr = 0xAABBCCDDEEFFULL;
    m.ack_search_tei = 0x321;
    m.ack_sync_timestamp = 0x89ABCDEF;
    m.ack_sync_tei = 0x654;
    m.sof_kind = MpduInfo::SofKind::NwUlOfdmaDataNeedsTrigger;
    m.pb_heads = {0xC1, 0x02, 0x43};
    m.pb_crc_oks = {true, false, true};
    SofStationPb s1;
    s1.tei = 0x201; s1.copy_mode = 0x11; s1.pb_num = 2; s1.pb_size = 136;
    s1.block_base = 64; s1.pb_heads = {0x80, 0x41};
    s1.pb_crc_oks = {true, true}; s1.msdu = QByteArray("station-one");
    SofStationPb s2;
    s2.tei = 0x202; s2.copy_mode = 0x12; s2.pb_num = 1; s2.pb_size = 72;
    s2.block_base = 336; s2.pb_heads = {0xC0};
    s2.pb_crc_oks = {false}; s2.msdu = QByteArray("s2");
    m.sof_stations = {s1, s2};
    return m;
}
static bool mpdu_equal(const MpduInfo& a, const MpduInfo& b) {
    bool stations = a.sof_stations.size() == b.sof_stations.size();
    for (int i = 0; stations && i < a.sof_stations.size(); ++i) {
        const auto& x = a.sof_stations[i];
        const auto& y = b.sof_stations[i];
        stations = x.tei == y.tei && x.copy_mode == y.copy_mode
            && x.pb_num == y.pb_num && x.pb_size == y.pb_size
            && x.block_base == y.block_base && x.pb_heads == y.pb_heads
            && x.pb_crc_oks == y.pb_crc_oks && x.msdu == y.msdu;
    }
    return a.frame_type == b.frame_type && a.net_type == b.net_type && a.net_id == b.net_id && a.version == b.version && a.src_tei == b.src_tei && a.dst_tei == b.dst_tei && a.link_id == b.link_id && a.frame_len == b.frame_len && a.pb_num == b.pb_num && a.pb_num_field == b.pb_num_field && a.pblen == b.pblen && a.mcs == b.mcs && a.symbol_num == b.symbol_num && a.bc_flag == b.bc_flag && a.re_send_flag == b.re_send_flag && a.encryp_flag == b.encryp_flag && a.tmi == b.tmi && a.tmi_ext == b.tmi_ext && a.pb_size == b.pb_size && a.fch_crc_ok == b.fch_crc_ok && a.fch_crc_checked == b.fch_crc_checked && a.pb_crc_ok == b.pb_crc_ok && a.pb_head == b.pb_head && a.beacon_timestamp == b.beacon_timestamp && a.beacon_line == b.beacon_line && a.beacon_rsv == b.beacon_rsv && a.beacon_type == b.beacon_type && a.beacon_netsn == b.beacon_netsn && a.beacon_cco_mac == b.beacon_cco_mac && a.beacon_period_cnt == b.beacon_period_cnt && a.beacon_rf_channel == b.beacon_rf_channel && a.beacon_rf_option == b.beacon_rf_option && a.beacon_mech_state == b.beacon_mech_state && a.beacon_discover_en == b.beacon_discover_en && a.beacon_item_num == b.beacon_item_num && a.sof_data_type == b.sof_data_type && a.sof_tf_symbol_pos == b.sof_tf_symbol_pos && a.sof_tf_symbol_num == b.sof_tf_symbol_num && a.sof_fch_sym_num == b.sof_fch_sym_num && a.sof_mod_mode == b.sof_mod_mode && a.sof_mod_param == b.sof_mod_param && a.sof_band == b.sof_band && a.sof_gain == b.sof_gain && a.sof_load_table_id == b.sof_load_table_id && a.beacon_fch_sym == b.beacon_fch_sym && a.ack_bru_snr_flag == b.ack_bru_snr_flag && a.ack_sat_id_flag == b.ack_sat_id_flag && a.ack_remain_sta_num == b.ack_remain_sta_num && a.coord_duration == b.coord_duration && a.coord_shift == b.coord_shift && a.coord_neighbour_nid == b.coord_neighbour_nid && a.coord_rf_channel == b.coord_rf_channel && a.coord_rsv0 == b.coord_rsv0 && a.coord_rsv1 == b.coord_rsv1 && a.coord_rsv2 == b.coord_rsv2 && a.coord_rsv3 == b.coord_rsv3 && a.coord_band_end_flag == b.coord_band_end_flag && a.coord_band_end_offset == b.coord_band_end_offset && a.coord_band_start_offset == b.coord_band_start_offset && a.ack_ext_type == b.ack_ext_type && a.ack_rx_res == b.ack_rx_res && a.ack_rx_status == b.ack_rx_status && a.ack_rx_pb_num == b.ack_rx_pb_num && a.ack_rsv0 == b.ack_rsv0 && a.ack_channel_quality == b.ack_channel_quality && a.ack_sta_load == b.ack_sta_load && a.ack_rsv1 == b.ack_rsv1 && a.ack_dst_addr == b.ack_dst_addr && a.ack_search_tei == b.ack_search_tei && a.ack_sync_timestamp == b.ack_sync_timestamp && a.ack_sync_tei == b.ack_sync_tei && a.sof_kind == b.sof_kind
        && a.pb_heads == b.pb_heads && a.pb_crc_oks == b.pb_crc_oks && stations;
}

static MsduFieldNode make_tree() {
    MsduFieldNode root;
    root.name = QStringLiteral("MSDU [8bit]");
    root.tmpl = "MSDU [%1bit]";
    root.value = QStringLiteral("根值");
    root.rel_start = 0; root.rel_len = 16; root.severity = 2;
    MsduFieldNode child;
    child.name = QStringLiteral("子字段");
    child.value = QStringLiteral("v1");
    child.rel_start = 2; child.rel_len = 4; child.severity = 3;
    MsduFieldNode grand;
    grand.name = QStringLiteral("孙字段");
    grand.tmpl = "孙 %1";
    grand.value = QStringLiteral("v2");
    grand.rel_start = -1; grand.rel_len = 0; grand.severity = 1;
    child.children = {grand};
    MsduFieldNode leaf;
    leaf.name = QStringLiteral("叶");
    leaf.value = QString();
    leaf.rel_start = 6; leaf.rel_len = 1;
    root.children = {child, leaf};
    return root;
}
static bool tree_equal(const MsduFieldNode& a, const MsduFieldNode& b) {
    if (a.name != b.name || a.value != b.value || a.rel_start != b.rel_start
        || a.rel_len != b.rel_len || a.severity != b.severity
        || a.children.size() != b.children.size()) return false;
    const QString ta = a.tmpl ? QString::fromUtf8(a.tmpl) : QString();
    const QString tb = b.tmpl ? QString::fromUtf8(b.tmpl) : QString();
    if (ta != tb) return false;
    for (int i = 0; i < a.children.size(); ++i)
        if (!tree_equal(a.children[i], b.children[i])) return false;
    return true;
}

static MsduInfo make_msdu() {
    MsduInfo m;
    m.cascade_break_len = 123;
    m.present = true; m.simple_head = true; m.msdu_seq = 0xBEEF;
    m.msdu_src_tei = 0x123; m.msdu_dst_tei = 0xFFF; m.msdu_send_type = 1;
    m.msdu_src_mac = 0x112233445566ULL; m.msdu_dst_mac = 0x665544332211ULL;
    m.sta_mac = 0xAABBCCDDEEFFULL;
    m.vlan_tag = 0x89ABCDEF; m.msdu_type = 0x1234;
    m.restart_count = 0xFF; m.broadcast_direction = 2; m.route_hops_left = 5;
    m.business_id = 0x0ABC; m.app_packet_type = 9; m.mme_type = 0x0036;
    m.trans_direction_flag = 1; m.total_len = 520; m.cascade = true;
    m.summary = QStringLiteral("APP EventPacket 概要");
    m.tree = {make_tree()};
    m.tei_mac_pairs = {{1, 0xA1}, {0x123, 0xB2}};
    m.orig_srcs = {{0x201, 0xC3}};
    m.orig_dsts = {{0x202, 0}};
    m.topo_event = make_topo();
    TopoEvent extra = make_topo();
    extra.kind = TopoEventKind::LeaveInd;
    extra.frame_index = 4243;
    m.topo_extra_events = {extra};
    return m;
}
static bool msdu_equal(const MsduInfo& a, const MsduInfo& b, bool with_tree) {
    auto pairs = [](const QVector<TeiMacPair>& x, const QVector<TeiMacPair>& y) {
        if (x.size() != y.size()) return false;
        for (int i = 0; i < x.size(); ++i)
            if (x[i].tei != y[i].tei || x[i].mac != y[i].mac) return false;
        return true;
    };
    bool tree = with_tree
        ? (a.tree.size() == b.tree.size()
           && (a.tree.isEmpty() || tree_equal(a.tree[0], b.tree[0])))
        : b.tree.isEmpty();
    bool extra = a.topo_extra_events.size() == b.topo_extra_events.size()
        && (a.topo_extra_events.isEmpty()
            || topo_equal(a.topo_extra_events[0], b.topo_extra_events[0]));
    return a.cascade_break_len == b.cascade_break_len
        && a.present == b.present && a.simple_head == b.simple_head
        && a.msdu_seq == b.msdu_seq && a.msdu_src_tei == b.msdu_src_tei
        && a.msdu_dst_tei == b.msdu_dst_tei
        && a.msdu_send_type == b.msdu_send_type
        && a.msdu_src_mac == b.msdu_src_mac && a.msdu_dst_mac == b.msdu_dst_mac
        && a.sta_mac == b.sta_mac && a.vlan_tag == b.vlan_tag
        && a.msdu_type == b.msdu_type && a.restart_count == b.restart_count
        && a.broadcast_direction == b.broadcast_direction
        && a.route_hops_left == b.route_hops_left
        && a.business_id == b.business_id
        && a.app_packet_type == b.app_packet_type && a.mme_type == b.mme_type
        && a.trans_direction_flag == b.trans_direction_flag
        && a.total_len == b.total_len && a.cascade == b.cascade
        && a.summary == b.summary && tree
        && pairs(a.tei_mac_pairs, b.tei_mac_pairs)
        && pairs(a.orig_srcs, b.orig_srcs) && pairs(a.orig_dsts, b.orig_dsts)
        && topo_equal(a.topo_event, b.topo_event) && extra;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);

    {   // PhysicalMeta:含 QDataStream 丢的 has_time_tag/seg_start 等
        PhysicalMeta a;
        a.timestamp = 0x89ABCDEF; a.phr_mcs = 6; a.option = 2; a.channel = 0x123;
        a.is_rf = true; a.has_time_tag = true; a.epoch_ms = 1766000000123LL;
        a.from_raw = true; a.frame_ts_is_ntb = true; a.seg_start = true;
        a.replay_time_tag = true;
        PhysicalMeta b;
        check(roundtrip<PhysicalMeta, wire::PhysicalMeta>(a, &b)
              && b.timestamp == a.timestamp && b.phr_mcs == a.phr_mcs
              && b.option == a.option && b.channel == a.channel
              && b.is_rf && b.has_time_tag && b.epoch_ms == a.epoch_ms
              && b.frame_time.toMSecsSinceEpoch() == a.epoch_ms
              && b.local_rx_ms == 0
              && b.from_raw && b.frame_ts_is_ntb && b.seg_start
              && b.replay_time_tag, "PhysicalMeta roundtrip");
    }
    {   // MsduState:reasm_proto 代际标记往返
        MsduState a;
        a.buffer = QByteArray("partial-msdu\x00\x01", 13);
        a.received_count = 3; a.expected_len = 520; a.complete = true;
        a.reasm_proto = 1;
        MsduState b;
        check(roundtrip<MsduState, wire::MsduState>(a, &b)
              && b.buffer == a.buffer && b.received_count == 3
              && b.expected_len == 520 && b.complete && b.reasm_proto == 1,
              "MsduState roundtrip (reasm_proto)");
    }
    {   // MpduInfo 全字段 + sof_stations
        MpduInfo a = make_mpdu(), b;
        check(roundtrip<MpduInfo, wire::MpduInfo>(a, &b) && mpdu_equal(a, b),
              "MpduInfo roundtrip (74 fields + sof_stations)");
    }
    {   // TopoEvent 全字段
        TopoEvent a = make_topo(), b;
        check(roundtrip<TopoEvent, wire::TopoEvent>(a, &b) && topo_equal(a, b),
              "TopoEvent roundtrip (full fields)");
        TopoEvent dflt, d2;  // 哨兵缺省:-1/0xFFFF/0xFF
        check(roundtrip<TopoEvent, wire::TopoEvent>(dflt, &d2)
              && d2.proxy_tei == kTeiInvalid && d2.proxy_up_rate == -1
              && d2.link_type == -1 && d2.module_type == 0xFF
              && d2.restart_count == -1 && d2.frame_index == -1,
              "TopoEvent sentinel defaults");
    }
    {   // MsduInfo 全量(含 tree)与 feed 选项(不带 tree)
        MsduInfo a = make_msdu(), b;
        check(roundtrip<MsduInfo, wire::MsduInfo>(a, &b) && msdu_equal(a, b, true),
              "MsduInfo roundtrip (with tree)");
        wire::MsduInfo p;
        MsduConvertOptions opt; opt.include_tree = false;
        MsduInfo c;
        check(to_proto(a, &p, opt) && p.tree_size() == 0
              && from_proto(p, &c) && msdu_equal(a, c, false),
              "MsduInfo feed option excludes tree");
    }
    {   // BplcFrame
        BplcFrame a;
        a.meta.timestamp = 123456; a.meta.epoch_ms = 1766000000000LL;
        a.meta.has_time_tag = true; a.meta.seg_start = true;
        a.data = QByteArray("frame-data");
        a.error_reason = QStringLiteral("丢弃原因");
        a.arrival_us = 987654321LL;
        a.raw_wire = QByteArray("<wire>");
        a.decoded_index = 777; a.decoded_epoch_ms = 1766000000999LL;
        a.topo_event = make_topo();
        a.accepted = false;
        a.mpdu = make_mpdu();
        a.msdu_summary = QStringLiteral("MMeDiscoverNodeList");
        a.msdu_present = true;
        BplcFrame b;
        check(roundtrip<BplcFrame, wire::BplcFrame>(a, &b)
              && b.meta.timestamp == a.meta.timestamp && b.meta.seg_start
              && b.data == a.data && b.error_reason == a.error_reason
              && b.arrival_us == a.arrival_us && b.raw_wire == a.raw_wire
              && b.decoded_index == 777
              && b.decoded_epoch_ms == a.decoded_epoch_ms
              && topo_equal(a.topo_event, b.topo_event) && !b.accepted
              && mpdu_equal(a.mpdu, b.mpdu)
              && b.msdu_summary == a.msdu_summary && b.msdu_present,
              "BplcFrame roundtrip");
    }
    {   // ParseFilter
        ParseFilter a;
        a.enable_type_filter = true; a.allow_beacon = false; a.allow_sof = true;
        a.allow_ack = false; a.allow_coord = true;
        a.link_hplc = false; a.link_hrf = true;
        a.nid_filter = true; a.nid_mask = 0xFF00FF;
        a.nid_list = {0x111111, 0x222222};
        a.tei_filter = true; a.tei_list = {1, 0x123, 0xFFF};
        ParseFilter b;
        check(roundtrip<ParseFilter, wire::ParseFilter>(a, &b)
              && b.enable_type_filter && !b.allow_beacon && b.allow_sof
              && !b.allow_ack && b.allow_coord && !b.link_hplc && b.link_hrf
              && b.nid_filter && b.nid_mask == 0xFF00FF
              && b.nid_list == a.nid_list && b.tei_filter
              && b.tei_list == a.tei_list, "ParseFilter roundtrip");
    }
    {   // ParseResult 全字段(display_delta_us 真值往返)
        ParseResult a;
        a.protocol = static_cast<ProtocolVariant>(quint8(ProtocolVariant::GW_2026)
                                                  | kProtocolPluginBit);
        a.meta.timestamp = 555; a.meta.epoch_ms = 1766000000111LL;
        a.mpdu = make_mpdu();
        a.msdu_body = QByteArray("msdu-body-bytes");
        a.msdu = make_msdu();
        a.msdu_raw_base = 42;
        a.beacon = make_msdu();
        a.beacon.summary = QStringLiteral("BEACON");
        a.arrival_us = 123456789LL;
        a.raw_wire = QByteArray("<raw>");
        a.accept = true;
        a.reject_reason = QStringLiteral("无");
        a.payload_for_log = QByteArray("payload-for-log");
        DissectField f;
        f.name = QStringLiteral("字段A"); f.value = QStringLiteral("1");
        f.start = 3; f.len = 2; f.severity = 3;
        DissectField fc;
        fc.name = QStringLiteral("子"); fc.value = QStringLiteral("2");
        fc.start = -1; fc.len = 0; fc.severity = 1;
        f.children = {fc};
        a.dissect_fields = {f};
        a.display_delta_us = 40000;
        ParseResult b;
        bool ok = roundtrip<ParseResult, wire::ParseResult>(a, &b);
        check(ok && quint8(b.protocol) == quint8(a.protocol)
              && mpdu_equal(a.mpdu, b.mpdu) && b.msdu_body == a.msdu_body
              && msdu_equal(a.msdu, b.msdu, true) && b.msdu_raw_base == 42
              && b.beacon.summary == QStringLiteral("BEACON")
              && b.arrival_us == a.arrival_us && b.raw_wire == a.raw_wire
              && b.accept && b.reject_reason == a.reject_reason
              && b.payload_for_log == a.payload_for_log
              && b.dissect_fields.size() == 1
              && b.dissect_fields[0].children.size() == 1
              && b.dissect_fields[0].children[0].severity == 1
              && b.display_delta_us == 40000, "ParseResult roundtrip");
    }
    {   // GraphicsEvent / DisplayContext
        GraphicsEvent a;
        a.type = GraphicsEventType::MouseDblClick;
        a.x = -10; a.y = 20; a.button = 1; a.modifiers = 0x04000000;
        a.delta_y = -120; a.width = 800; a.height = 600;
        GraphicsEvent b;
        check(roundtrip<GraphicsEvent, wire::GraphicsEvent>(a, &b)
              && b.type == a.type && b.x == -10 && b.y == 20 && b.button == 1
              && b.modifiers == a.modifiers && b.delta_y == -120
              && b.width == 800 && b.height == 600, "GraphicsEvent roundtrip");
        DisplayContext d{99, 1766000000222LL}, d2;
        check(roundtrip<DisplayContext, wire::DisplayContext>(d, &d2)
              && d2.row_index == 99 && d2.now_ms == d.now_ms,
              "DisplayContext roundtrip");
    }
    {   // 消息体 message 形状:ParseRequest/Response 组装往返
        wire::ParseRequest req;
        req.set_seq(0x1122334455667788ULL);
        BplcFrame frame; frame.data = QByteArray("x");
        to_proto(frame, req.mutable_frame());
        MsduState st; st.reasm_proto = 0;
        to_proto(st, req.mutable_msdu_state());
        ParseFilter flt; flt.nid_mask = 0xABCDEF;
        to_proto(flt, req.mutable_filter());
        DisplayContext dc{7, 8};
        to_proto(dc, req.mutable_display_context());
        std::string s = req.SerializeAsString();
        wire::ParseRequest req2;
        check(req2.ParseFromString(s) && req2.seq() == req.seq()
              && req2.msdu_state().reasm_proto() == 0
              && req2.filter().nid_mask() == 0xABCDEF
              && req2.display_context().row_index() == 7,
              "ParseRequest message shape");
        wire::Hello hello;
        hello.set_api_version(1); hello.set_name("demo");
        hello.set_protocol_id("DEMO"); hello.set_wire_version(11);
        hello.set_capabilities(7); hello.set_min_host_wire(11);
        wire::Hello hello2;
        check(hello2.ParseFromString(hello.SerializeAsString())
              && hello2.min_host_wire() == 11 && hello2.capabilities() == 7,
              "Hello min-version fields");
    }
    {   // 字段树预算:深度超限写/读均拒绝
        MsduFieldNode deep;
        MsduFieldNode* cur = &deep;
        for (int i = 0; i < kMaxTreeDepth + 5; ++i) {
            cur->children = {MsduFieldNode()};
            cur = &cur->children[0];
        }
        wire::FieldNode p;
        check(!to_proto(deep, &p), "tree depth budget (write)");
        wire::FieldNode* pc = &p;
        p.Clear();
        for (int i = 0; i < kMaxTreeDepth + 5; ++i) pc = pc->add_children();
        MsduFieldNode back;
        check(!from_proto(p, &back), "tree depth budget (read)");
    }
    {   // 缺省方向归一(字段契约 P0):proto 侧不填 topo_event 时保留
        // C++ 默认,不得按 proto 缺省 kind=0 产生幻影 DiscoverList。
        // 旧代码(无条件转换)下本组断言 FAIL(kind=DiscoverList、
        // proxy_tei=0、restart_count=0)。
        auto msdu_from_wire = [](const wire::MsduInfo& p, MsduInfo* out) {
            wire::MsduInfo q;
            return q.ParseFromString(p.SerializeAsString())
                && from_proto(q, out);
        };
        auto is_default_topo = [](const TopoEvent& e) {
            return e.kind == TopoEventKind::Other
                && e.proxy_tei == kTeiInvalid && e.restart_count == -1
                && e.link_type == -1 && e.module_type == 0xFF
                && e.proxy_up_rate == -1 && e.frame_index == -1
                && e.nodes.isEmpty() && e.leaves.isEmpty();
        };
        {   // 不填 topo_event(插件自然写法)
            wire::MsduInfo p;
            p.set_present(true);
            p.set_simple_head(true);
            MsduInfo m;
            check(msdu_from_wire(p, &m) && m.present && m.simple_head
                  && is_default_topo(m.topo_event)
                  && m.topo_extra_events.isEmpty(),
                  "absent topo_event -> C++ default Other (no phantom)");
        }
        {   // topo_event 在场但全缺省(mutable 后未填任何字段)
            wire::MsduInfo p;
            p.set_present(true);
            p.mutable_topo_event();
            MsduInfo m;
            check(msdu_from_wire(p, &m) && is_default_topo(m.topo_event),
                  "empty topo_event -> C++ default Other (no phantom)");
        }
        {   // 裸 kind=DISCOVER_LIST:proto3 零值不序列化,与不填不可区分
            wire::MsduInfo p;
            p.set_present(true);
            p.mutable_topo_event()->set_kind(
                wire::TOPO_EVENT_KIND_DISCOVER_LIST);
            MsduInfo m;
            check(msdu_from_wire(p, &m) && is_default_topo(m.topo_event),
                  "bare kind=DISCOVER_LIST -> Other (must carry payload)");
        }
        {   // 真实 DiscoverList(带载荷)不被归一吞掉
            wire::MsduInfo p;
            p.set_present(true);
            auto* t = p.mutable_topo_event();
            t->set_kind(wire::TOPO_EVENT_KIND_DISCOVER_LIST);
            auto* n = t->add_nodes();
            n->set_tei(2);
            n->set_mac(0xAABBCCDDEEFFULL);
            MsduInfo m;
            check(msdu_from_wire(p, &m)
                  && m.topo_event.kind == TopoEventKind::DiscoverList
                  && m.topo_event.nodes.size() == 1
                  && m.topo_event.nodes[0].tei == 2,
                  "real DiscoverList with payload preserved");
        }
        {   // topo_extra_events 空元素归一为默认 Other,条数保留;
            // 非空元素照常转换
            wire::MsduInfo p;
            p.set_present(true);
            p.add_topo_extra_events();
            auto* x = p.add_topo_extra_events();
            x->set_kind(wire::TOPO_EVENT_KIND_LEAVE_IND);
            x->add_leaves(0xAABBCCDDEEFFULL);
            MsduInfo m;
            check(msdu_from_wire(p, &m) && m.topo_extra_events.size() == 2
                  && is_default_topo(m.topo_extra_events[0])
                  && m.topo_extra_events[1].kind == TopoEventKind::LeaveInd
                  && m.topo_extra_events[1].leaves.size() == 1,
                  "empty topo_extra_events element -> default Other");
        }
        {   // 显式 kind=OTHER 但标量未填:kind 照读,标量按 proto 缺省 0
            // (无 presence,宿主不猜;插件须显式写哨兵,见 .proto 注释。
            // TOPO 侧 proxy_tei=0 不作信道观测,由 ext-topo 探针钉死)
            wire::MsduInfo p;
            p.set_present(true);
            p.set_simple_head(true);
            p.mutable_topo_event()->set_kind(wire::TOPO_EVENT_KIND_OTHER);
            MsduInfo m;
            check(msdu_from_wire(p, &m)
                  && m.topo_event.kind == TopoEventKind::Other
                  && m.topo_event.proxy_tei == 0
                  && m.topo_event.restart_count == 0,
                  "explicit OTHER bare: scalars read proto default 0");
        }
        {   // ParseResult 不填 msdu/beacon:保留 C++ 默认哨兵
            wire::ParseResult p;
            p.set_accept(true);
            wire::ParseResult q;
            ParseResult r;
            check(q.ParseFromString(p.SerializeAsString())
                  && from_proto(q, &r) && r.accept
                  && !r.msdu.present && r.msdu.msdu_src_tei == -1
                  && r.msdu.restart_count == kRestartCountInvalid
                  && r.msdu.mme_type == kMMeTypeNone
                  && is_default_topo(r.msdu.topo_event)
                  && !r.beacon.present
                  && is_default_topo(r.beacon.topo_event),
                  "absent msdu/beacon -> C++ defaults");
        }
        {   // BplcFrame 不填 topo_event:同口径
            wire::BplcFrame p;
            p.set_data("frame");
            wire::BplcFrame q;
            BplcFrame f;
            const bool parsed = q.ParseFromString(p.SerializeAsString());
            if (parsed) from_proto(q, &f);
            check(parsed && is_default_topo(f.topo_event),
                  "absent BplcFrame topo_event -> C++ default Other");
        }
    }
    {   // 未知字段容忍:新契约多出字段,旧读端不崩(最小版本兼容地基)
        wire::MsduState p;
        p.set_reasm_proto(1);
        std::string s = p.SerializeAsString();
        // 手工追加未知字段 99 (varint):tag = 99<<3|0 = 792 -> 0x98 0x06
        s += std::string("\x98\x06\x2a", 3);
        wire::MsduState q;
        check(q.ParseFromString(s) && q.reasm_proto() == 1,
              "unknown field tolerated");
    }

    std::printf("RESULT: %s (%d failures)\n",
                g_fail == 0 ? "ALL PASS" : "FAIL", g_fail);
    return g_fail == 0 ? 0 : 1;
}
