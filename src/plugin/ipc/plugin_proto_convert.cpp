/// @file plugin_proto_convert.cpp
/// @brief C++ 域结构体 ↔ proto message 逐字段转换实现
#include "plugin_proto_convert.h"

#include <mutex>
#include <string>
#include <unordered_set>

namespace plugin_proto {
namespace {

std::string to_std(const QString& s) { return s.toStdString(); }
QString from_std(const std::string& s) {
    return QString::fromUtf8(s.data(), int(s.size()));
}
std::string to_std(const QByteArray& b) {
    return std::string(b.constData(), size_t(b.size()));
}
QByteArray from_std_bytes(const std::string& s) {
    return QByteArray(s.data(), int(s.size()));
}
std::string to_std(const QVector<quint8>& v) {
    return std::string(reinterpret_cast<const char*>(v.constData()),
                       size_t(v.size()));
}
QVector<quint8> from_std_u8vec(const std::string& s) {
    QVector<quint8> v;
    v.reserve(int(s.size()));
    for (char c : s) v.append(quint8(c));
    return v;
}

// tmpl 字面量 intern:回程 const char* 指向进程内驻留表,永不释放
// (模板名集合有界;与字面量同生命周期语义)。
const char* intern_tmpl(const std::string& s) {
    if (s.empty()) return nullptr;
    static std::mutex mu;
    static std::unordered_set<std::string> table;
    std::lock_guard<std::mutex> lock(mu);
    return table.insert(s).first->c_str();
}

void fill_pairs_proto(const QVector<TeiMacPair>& in,
                      ::google::protobuf::RepeatedPtrField<pb::TeiMacPair>* out) {
    out->Reserve(int(in.size()));
    for (const TeiMacPair& p : in) {
        pb::TeiMacPair* q = out->Add();
        q->set_tei(p.tei);
        q->set_mac(p.mac);
    }
}
template <typename T>
void fill_value_pairs_proto(const QVector<QPair<quint16, T>>& in,
                            ::google::protobuf::RepeatedPtrField<pb::TeiValuePair>* out) {
    out->Reserve(int(in.size()));
    for (const auto& p : in) {
        pb::TeiValuePair* q = out->Add();
        q->set_tei(p.first);
        q->set_value(int(p.second));
    }
}
void fill_pairs_from_proto(const ::google::protobuf::RepeatedPtrField<pb::TeiMacPair>& in,
                           QVector<TeiMacPair>* out) {
    out->clear();
    out->reserve(int(in.size()));
    for (const pb::TeiMacPair& q : in)
        out->append(TeiMacPair{quint16(q.tei()), q.mac()});
}
template <typename T>
void fill_value_pairs_from_proto(const ::google::protobuf::RepeatedPtrField<pb::TeiValuePair>& in,
                                 QVector<QPair<quint16, T>>* out) {
    out->clear();
    out->reserve(int(in.size()));
    for (const pb::TeiValuePair& q : in)
        out->append(QPair<quint16, T>(quint16(q.tei()), T(q.value())));
}

bool field_node_to_proto(const MsduFieldNode& in, pb::FieldNode* out,
                         int depth, int* budget) {
    if (depth >= kMaxTreeDepth || --(*budget) < 0) return false;
    out->set_name(to_std(in.name));
    out->set_value(to_std(in.value));
    if (in.tmpl) out->set_tmpl(in.tmpl);
    out->set_rel_start(in.rel_start);
    out->set_rel_len(in.rel_len);
    out->set_severity(in.severity);
    for (const MsduFieldNode& c : in.children)
        if (!field_node_to_proto(c, out->add_children(), depth + 1, budget))
            return false;
    return true;
}
bool field_node_from_proto(const pb::FieldNode& in, MsduFieldNode* out,
                           int depth, int* budget) {
    if (depth >= kMaxTreeDepth || --(*budget) < 0) return false;
    out->name = from_std(in.name());
    out->value = from_std(in.value());
    out->tmpl = intern_tmpl(in.tmpl());
    out->rel_start = in.rel_start();
    out->rel_len = in.rel_len();
    out->severity = quint8(in.severity());
    out->children.clear();
    out->children.reserve(in.children_size());
    for (const pb::FieldNode& c : in.children()) {
        MsduFieldNode child;
        if (!field_node_from_proto(c, &child, depth + 1, budget)) return false;
        out->children.append(std::move(child));
    }
    return true;
}
bool dissect_to_proto(const DissectField& in, pb::DissectField* out,
                      int depth, int* budget) {
    if (depth >= kMaxTreeDepth || --(*budget) < 0) return false;
    out->set_name(to_std(in.name));
    out->set_value(to_std(in.value));
    out->set_start(in.start);
    out->set_len(in.len);
    out->set_severity(in.severity);
    for (const DissectField& c : in.children)
        if (!dissect_to_proto(c, out->add_children(), depth + 1, budget))
            return false;
    return true;
}
bool dissect_from_proto(const pb::DissectField& in, DissectField* out,
                        int depth, int* budget) {
    if (depth >= kMaxTreeDepth || --(*budget) < 0) return false;
    out->name = from_std(in.name());
    out->value = from_std(in.value());
    out->start = in.start();
    out->len = in.len();
    out->severity = quint8(in.severity());
    out->children.clear();
    out->children.reserve(in.children_size());
    for (const pb::DissectField& c : in.children()) {
        DissectField child;
        if (!dissect_from_proto(c, &child, depth + 1, budget)) return false;
        out->children.append(std::move(child));
    }
    return true;
}

}  // namespace

void to_proto(const PhysicalMeta& in, pb::PhysicalMeta* out) {
    out->set_timestamp(in.timestamp);
    out->set_phr_mcs(in.phr_mcs);
    out->set_option(in.option);
    out->set_channel(in.channel);
    out->set_is_rf(in.is_rf);
    out->set_has_time_tag(in.has_time_tag);
    out->set_epoch_ms(in.epoch_ms);
    out->set_from_raw(in.from_raw);
    out->set_frame_ts_is_ntb(in.frame_ts_is_ntb);
    out->set_seg_start(in.seg_start);
    out->set_replay_time_tag(in.replay_time_tag);
}
void from_proto(const pb::PhysicalMeta& in, PhysicalMeta* out) {
    out->timestamp = in.timestamp();
    out->phr_mcs = quint8(in.phr_mcs());
    out->option = quint8(in.option());
    out->channel = quint16(in.channel());
    out->is_rf = in.is_rf();
    out->has_time_tag = in.has_time_tag();
    out->epoch_ms = in.epoch_ms();
    out->frame_time = in.epoch_ms() != 0
        ? QDateTime::fromMSecsSinceEpoch(in.epoch_ms()) : QDateTime();
    out->local_rx_ms = 0;  // 不进契约:reader 本地采样
    out->from_raw = in.from_raw();
    out->frame_ts_is_ntb = in.frame_ts_is_ntb();
    out->seg_start = in.seg_start();
    out->replay_time_tag = in.replay_time_tag();
}

void to_proto(const MsduState& in, pb::MsduState* out) {
    out->set_buffer(to_std(in.buffer));
    out->set_received_count(in.received_count);
    out->set_expected_len(in.expected_len);
    out->set_complete(in.complete);
    out->set_reasm_proto(in.reasm_proto);
}
void from_proto(const pb::MsduState& in, MsduState* out) {
    out->buffer = from_std_bytes(in.buffer());
    out->received_count = in.received_count();
    out->expected_len = in.expected_len();
    out->complete = in.complete();
    out->reasm_proto = in.reasm_proto();
}

void to_proto(const SofStationPb& in, pb::SofStationPb* out) {
    out->set_tei(in.tei);
    out->set_copy_mode(in.copy_mode);
    out->set_pb_num(in.pb_num);
    out->set_pb_size(in.pb_size);
    out->set_block_base(in.block_base);
    out->set_pb_heads(to_std(in.pb_heads));
    for (bool ok : in.pb_crc_oks) out->add_pb_crc_oks(ok);
    out->set_msdu(to_std(in.msdu));
}
void from_proto(const pb::SofStationPb& in, SofStationPb* out) {
    out->tei = quint16(in.tei());
    out->copy_mode = quint8(in.copy_mode());
    out->pb_num = quint8(in.pb_num());
    out->pb_size = quint16(in.pb_size());
    out->block_base = in.block_base();
    out->pb_heads = from_std_u8vec(in.pb_heads());
    out->pb_crc_oks.clear();
    out->pb_crc_oks.reserve(in.pb_crc_oks_size());
    for (int i = 0; i < in.pb_crc_oks_size(); ++i)
        out->pb_crc_oks.append(in.pb_crc_oks(i));
    out->msdu = from_std_bytes(in.msdu());
}

void to_proto(const MpduInfo& in, pb::MpduInfo* out) {
    out->set_frame_type(in.frame_type);
    out->set_net_type(in.net_type);
    out->set_net_id(in.net_id);
    out->set_version(in.version);
    out->set_src_tei(in.src_tei);
    out->set_dst_tei(in.dst_tei);
    out->set_link_id(in.link_id);
    out->set_frame_len(in.frame_len);
    out->set_pb_num(in.pb_num);
    out->set_pb_num_field(in.pb_num_field);
    out->set_pblen(in.pblen);
    out->set_mcs(in.mcs);
    out->set_symbol_num(in.symbol_num);
    out->set_bc_flag(in.bc_flag);
    out->set_re_send_flag(in.re_send_flag);
    out->set_encryp_flag(in.encryp_flag);
    out->set_tmi(in.tmi);
    out->set_tmi_ext(in.tmi_ext);
    out->set_pb_size(in.pb_size);
    out->set_fch_crc_ok(in.fch_crc_ok);
    out->set_fch_crc_checked(in.fch_crc_checked);
    out->set_pb_crc_ok(in.pb_crc_ok);
    out->set_pb_head(in.pb_head);
    out->set_pb_heads(to_std(in.pb_heads));
    for (bool ok : in.pb_crc_oks) out->add_pb_crc_oks(ok);
    out->set_beacon_timestamp(in.beacon_timestamp);
    out->set_beacon_line(in.beacon_line);
    out->set_beacon_rsv(in.beacon_rsv);
    out->set_beacon_type(in.beacon_type);
    out->set_beacon_netsn(in.beacon_netsn);
    out->set_beacon_cco_mac(in.beacon_cco_mac);
    out->set_beacon_period_cnt(in.beacon_period_cnt);
    out->set_beacon_rf_channel(in.beacon_rf_channel);
    out->set_beacon_rf_option(in.beacon_rf_option);
    out->set_beacon_mech_state(in.beacon_mech_state);
    out->set_beacon_discover_en(in.beacon_discover_en);
    out->set_beacon_item_num(in.beacon_item_num);
    out->set_sof_data_type(in.sof_data_type);
    out->set_sof_tf_symbol_pos(in.sof_tf_symbol_pos);
    out->set_sof_tf_symbol_num(in.sof_tf_symbol_num);
    out->set_sof_fch_sym_num(in.sof_fch_sym_num);
    out->set_sof_mod_mode(in.sof_mod_mode);
    out->set_sof_mod_param(in.sof_mod_param);
    out->set_sof_band(in.sof_band);
    out->set_sof_gain(in.sof_gain);
    out->set_sof_load_table_id(in.sof_load_table_id);
    out->set_beacon_fch_sym(in.beacon_fch_sym);
    out->set_ack_bru_snr_flag(in.ack_bru_snr_flag);
    out->set_ack_sat_id_flag(in.ack_sat_id_flag);
    out->set_ack_remain_sta_num(in.ack_remain_sta_num);
    out->mutable_sof_stations()->Reserve(int(in.sof_stations.size()));
    for (const SofStationPb& s : in.sof_stations)
        to_proto(s, out->add_sof_stations());
    out->set_coord_duration(in.coord_duration);
    out->set_coord_shift(in.coord_shift);
    out->set_coord_neighbour_nid(in.coord_neighbour_nid);
    out->set_coord_rf_channel(in.coord_rf_channel);
    out->set_coord_rsv0(in.coord_rsv0);
    out->set_coord_rsv1(in.coord_rsv1);
    out->set_coord_rsv2(in.coord_rsv2);
    out->set_coord_rsv3(in.coord_rsv3);
    out->set_coord_band_end_flag(in.coord_band_end_flag);
    out->set_coord_band_end_offset(in.coord_band_end_offset);
    out->set_coord_band_start_offset(in.coord_band_start_offset);
    out->set_ack_ext_type(in.ack_ext_type);
    out->set_ack_rx_res(in.ack_rx_res);
    out->set_ack_rx_status(in.ack_rx_status);
    out->set_ack_rx_pb_num(in.ack_rx_pb_num);
    out->set_ack_rsv0(in.ack_rsv0);
    out->set_ack_channel_quality(in.ack_channel_quality);
    out->set_ack_sta_load(in.ack_sta_load);
    out->set_ack_rsv1(in.ack_rsv1);
    out->set_ack_dst_addr(in.ack_dst_addr);
    out->set_ack_search_tei(in.ack_search_tei);
    out->set_ack_sync_timestamp(in.ack_sync_timestamp);
    out->set_ack_sync_tei(in.ack_sync_tei);
    out->set_sof_kind(quint8(in.sof_kind));
}
void from_proto(const pb::MpduInfo& in, MpduInfo* out) {
    out->frame_type = quint8(in.frame_type());
    out->net_type = quint8(in.net_type());
    out->net_id = in.net_id();
    out->version = quint8(in.version());
    out->src_tei = quint16(in.src_tei());
    out->dst_tei = quint16(in.dst_tei());
    out->link_id = quint8(in.link_id());
    out->frame_len = quint16(in.frame_len());
    out->pb_num = quint8(in.pb_num());
    out->pb_num_field = quint8(in.pb_num_field());
    out->pblen = quint8(in.pblen());
    out->mcs = quint8(in.mcs());
    out->symbol_num = quint16(in.symbol_num());
    out->bc_flag = in.bc_flag();
    out->re_send_flag = in.re_send_flag();
    out->encryp_flag = in.encryp_flag();
    out->tmi = quint8(in.tmi());
    out->tmi_ext = quint8(in.tmi_ext());
    out->pb_size = quint16(in.pb_size());
    out->fch_crc_ok = in.fch_crc_ok();
    out->fch_crc_checked = in.fch_crc_checked();
    out->pb_crc_ok = in.pb_crc_ok();
    out->pb_head = quint8(in.pb_head());
    out->pb_heads = from_std_u8vec(in.pb_heads());
    out->pb_crc_oks.clear();
    out->pb_crc_oks.reserve(in.pb_crc_oks_size());
    for (int i = 0; i < in.pb_crc_oks_size(); ++i)
        out->pb_crc_oks.append(in.pb_crc_oks(i));
    out->beacon_timestamp = in.beacon_timestamp();
    out->beacon_line = quint8(in.beacon_line());
    out->beacon_rsv = quint16(in.beacon_rsv());
    out->beacon_type = quint8(in.beacon_type());
    out->beacon_netsn = quint8(in.beacon_netsn());
    out->beacon_cco_mac = in.beacon_cco_mac();
    out->beacon_period_cnt = in.beacon_period_cnt();
    out->beacon_rf_channel = quint8(in.beacon_rf_channel());
    out->beacon_rf_option = quint8(in.beacon_rf_option());
    out->beacon_mech_state = quint8(in.beacon_mech_state());
    out->beacon_discover_en = quint8(in.beacon_discover_en());
    out->beacon_item_num = in.beacon_item_num();
    out->sof_data_type = quint8(in.sof_data_type());
    out->sof_tf_symbol_pos = quint8(in.sof_tf_symbol_pos());
    out->sof_tf_symbol_num = quint8(in.sof_tf_symbol_num());
    out->sof_fch_sym_num = quint8(in.sof_fch_sym_num());
    out->sof_mod_mode = quint8(in.sof_mod_mode());
    out->sof_mod_param = quint8(in.sof_mod_param());
    out->sof_band = quint8(in.sof_band());
    out->sof_gain = quint8(in.sof_gain());
    out->sof_load_table_id = quint8(in.sof_load_table_id());
    out->beacon_fch_sym = quint8(in.beacon_fch_sym());
    out->ack_bru_snr_flag = quint8(in.ack_bru_snr_flag());
    out->ack_sat_id_flag = quint8(in.ack_sat_id_flag());
    out->ack_remain_sta_num = quint8(in.ack_remain_sta_num());
    out->sof_stations.clear();
    out->sof_stations.reserve(in.sof_stations_size());
    for (const pb::SofStationPb& s : in.sof_stations()) {
        SofStationPb st;
        from_proto(s, &st);
        out->sof_stations.append(std::move(st));
    }
    out->coord_duration = quint16(in.coord_duration());
    out->coord_shift = quint16(in.coord_shift());
    out->coord_neighbour_nid = in.coord_neighbour_nid();
    out->coord_rf_channel = quint8(in.coord_rf_channel());
    out->coord_rsv0 = quint8(in.coord_rsv0());
    out->coord_rsv1 = quint16(in.coord_rsv1());
    out->coord_rsv2 = quint8(in.coord_rsv2());
    out->coord_rsv3 = quint8(in.coord_rsv3());
    out->coord_band_end_flag = quint8(in.coord_band_end_flag());
    out->coord_band_end_offset = quint16(in.coord_band_end_offset());
    out->coord_band_start_offset = quint16(in.coord_band_start_offset());
    out->ack_ext_type = quint8(in.ack_ext_type());
    out->ack_rx_res = quint8(in.ack_rx_res());
    out->ack_rx_status = quint8(in.ack_rx_status());
    out->ack_rx_pb_num = quint8(in.ack_rx_pb_num());
    out->ack_rsv0 = quint8(in.ack_rsv0());
    out->ack_channel_quality = quint8(in.ack_channel_quality());
    out->ack_sta_load = quint8(in.ack_sta_load());
    out->ack_rsv1 = quint8(in.ack_rsv1());
    out->ack_dst_addr = in.ack_dst_addr();
    out->ack_search_tei = quint16(in.ack_search_tei());
    out->ack_sync_timestamp = in.ack_sync_timestamp();
    out->ack_sync_tei = quint16(in.ack_sync_tei());
    out->sof_kind = static_cast<MpduInfo::SofKind>(quint8(in.sof_kind()));
}

bool to_proto(const MsduFieldNode& in, pb::FieldNode* out) {
    int budget = kMaxTreeNodes;
    return field_node_to_proto(in, out, 0, &budget);
}
bool from_proto(const pb::FieldNode& in, MsduFieldNode* out) {
    int budget = kMaxTreeNodes;
    return field_node_from_proto(in, out, 0, &budget);
}
bool to_proto(const DissectField& in, pb::DissectField* out) {
    int budget = kMaxTreeNodes;
    return dissect_to_proto(in, out, 0, &budget);
}
bool from_proto(const pb::DissectField& in, DissectField* out) {
    int budget = kMaxTreeNodes;
    return dissect_from_proto(in, out, 0, &budget);
}

void to_proto(const TopoEvent& in, pb::TopoEvent* out) {
    out->set_kind(static_cast<pb::TopoEventKind>(in.kind));
    out->set_nid(in.nid);
    out->set_cco_mac(in.cco_mac);
    fill_pairs_proto(in.nodes, out->mutable_nodes());
    fill_value_pairs_proto(in.routes, out->mutable_routes());
    fill_value_pairs_proto(in.up_routes, out->mutable_up_routes());
    out->set_discover_src_tei(in.discover_src_tei);
    for (quint16 t : in.neighbor_teis) out->add_neighbor_teis(t);
    out->set_neighbor_teis_present(in.neighbor_teis_present);
    for (quint64 m : in.leaves) out->add_leaves(m);
    out->mutable_comm_rates()->Reserve(int(in.comm_rates.size()));
    for (const CommRateInfo& c : in.comm_rates) {
        pb::CommRateInfo* q = out->add_comm_rates();
        q->set_tei(c.tei);
        q->set_down(c.down);
        q->set_up(c.up);
    }
    out->set_is_rf(in.is_rf);
    out->set_is_rf_known(in.is_rf_known);
    fill_value_pairs_proto(in.rssi_entries, out->mutable_rssi_entries());
    fill_value_pairs_proto(in.neighbor_rates, out->mutable_neighbor_rates());
    fill_value_pairs_proto(in.neighbor_snrs, out->mutable_neighbor_snrs());
    out->set_proxy_tei(in.proxy_tei);
    out->set_proxy_up_rate(in.proxy_up_rate);
    out->set_proxy_down_rate(in.proxy_down_rate);
    out->set_min_link_rate(in.min_link_rate);
    out->set_rf_hop(in.rf_hop);
    out->set_rf_role(in.rf_role);
    out->set_link_type(in.link_type);
    out->set_module_type(in.module_type);
    fill_value_pairs_proto(in.node_link_types, out->mutable_node_link_types());
    out->set_proxy_comm_rate(in.proxy_comm_rate);
    out->set_proxy_down_comm_rate(in.proxy_down_comm_rate);
    out->set_min_comm_rate(in.min_comm_rate);
    for (quint16 t : in.child_teis) out->add_child_teis(t);
    out->set_restart_count(in.restart_count);
    out->set_sender_mac(in.sender_mac);
    out->set_desc(to_std(in.desc));
    out->set_epoch_ms(in.epoch_ms);
    out->set_frame_index(in.frame_index);
}
void from_proto(const pb::TopoEvent& in, TopoEvent* out) {
    out->kind = static_cast<TopoEventKind>(in.kind());
    out->nid = in.nid();
    out->cco_mac = in.cco_mac();
    fill_pairs_from_proto(in.nodes(), &out->nodes);
    fill_value_pairs_from_proto(in.routes(), &out->routes);
    fill_value_pairs_from_proto(in.up_routes(), &out->up_routes);
    out->discover_src_tei = quint16(in.discover_src_tei());
    out->neighbor_teis.clear();
    out->neighbor_teis.reserve(in.neighbor_teis_size());
    for (int i = 0; i < in.neighbor_teis_size(); ++i)
        out->neighbor_teis.append(quint16(in.neighbor_teis(i)));
    out->neighbor_teis_present = in.neighbor_teis_present();
    out->leaves.clear();
    out->leaves.reserve(in.leaves_size());
    for (int i = 0; i < in.leaves_size(); ++i) out->leaves.append(in.leaves(i));
    out->comm_rates.clear();
    out->comm_rates.reserve(in.comm_rates_size());
    for (const pb::CommRateInfo& q : in.comm_rates())
        out->comm_rates.append(CommRateInfo{quint16(q.tei()), quint8(q.down()),
                                            quint8(q.up())});
    out->is_rf = in.is_rf();
    out->is_rf_known = in.is_rf_known();
    fill_value_pairs_from_proto(in.rssi_entries(), &out->rssi_entries);
    fill_value_pairs_from_proto(in.neighbor_rates(), &out->neighbor_rates);
    fill_value_pairs_from_proto(in.neighbor_snrs(), &out->neighbor_snrs);
    out->proxy_tei = quint16(in.proxy_tei());
    out->proxy_up_rate = qint16(in.proxy_up_rate());
    out->proxy_down_rate = qint16(in.proxy_down_rate());
    out->min_link_rate = qint16(in.min_link_rate());
    out->rf_hop = quint8(in.rf_hop());
    out->rf_role = quint8(in.rf_role());
    out->link_type = in.link_type();
    out->module_type = quint8(in.module_type());
    fill_value_pairs_from_proto(in.node_link_types(), &out->node_link_types);
    out->proxy_comm_rate = in.proxy_comm_rate();
    out->proxy_down_comm_rate = in.proxy_down_comm_rate();
    out->min_comm_rate = qint16(in.min_comm_rate());
    out->child_teis.clear();
    out->child_teis.reserve(in.child_teis_size());
    for (int i = 0; i < in.child_teis_size(); ++i)
        out->child_teis.append(quint16(in.child_teis(i)));
    out->restart_count = in.restart_count();
    out->sender_mac = in.sender_mac();
    out->desc = from_std(in.desc());
    out->epoch_ms = in.epoch_ms();
    out->frame_index = in.frame_index();
}

bool to_proto(const MsduInfo& in, pb::MsduInfo* out, MsduConvertOptions opt) {
    out->set_present(in.present);
    out->set_simple_head(in.simple_head);
    out->set_msdu_seq(in.msdu_seq);
    out->set_msdu_src_tei(in.msdu_src_tei);
    out->set_msdu_dst_tei(in.msdu_dst_tei);
    out->set_msdu_send_type(in.msdu_send_type);
    out->set_msdu_src_mac(in.msdu_src_mac);
    out->set_msdu_dst_mac(in.msdu_dst_mac);
    out->set_sta_mac(in.sta_mac);
    out->set_vlan_tag(in.vlan_tag);
    out->set_msdu_type(in.msdu_type);
    out->set_restart_count(in.restart_count);
    out->set_broadcast_direction(in.broadcast_direction);
    out->set_route_hops_left(in.route_hops_left);
    out->set_business_id(in.business_id);
    out->set_app_packet_type(in.app_packet_type);
    out->set_mme_type(in.mme_type);
    out->set_trans_direction_flag(in.trans_direction_flag);
    out->set_total_len(in.total_len);
    out->set_cascade(in.cascade);
    out->set_cascade_break_len(in.cascade_break_len);
    out->set_summary(to_std(in.summary));
    if (opt.include_tree) {
        int budget = kMaxTreeNodes;
        for (const MsduFieldNode& n : in.tree)
            if (!field_node_to_proto(n, out->add_tree(), 0, &budget))
                return false;
    }
    fill_pairs_proto(in.tei_mac_pairs, out->mutable_tei_mac_pairs());
    fill_pairs_proto(in.orig_srcs, out->mutable_orig_srcs());
    fill_pairs_proto(in.orig_dsts, out->mutable_orig_dsts());
    to_proto(in.topo_event, out->mutable_topo_event());
    out->mutable_topo_extra_events()->Reserve(int(in.topo_extra_events.size()));
    for (const TopoEvent& e : in.topo_extra_events)
        to_proto(e, out->add_topo_extra_events());
    // msdu_body 槽(29)不在此填:本体走 ParseResult.msdu_body,feed 不带。
    return true;
}
// topo_event 缺席或全缺省(空 message)时保留 C++ 默认(kind=Other 及
// proxy_tei=0xFFFF / restart_count=-1 等哨兵),不按 proto 缺省值转换:
// proto3 枚举缺省 0=DiscoverList,无条件转换会让"不填 topo_event"的
// 插件每帧产生一条空 DiscoverList 幻影事件进 TOPO(simple_head 时
// proxy_tei=0 还会触发信道旁路建 Online 占位、假复活离线节点)。
// 裸 kind=DISCOVER_LIST 不上线(proto3 零值不序列化),与不填不可区分,
// 同样归一为无事件;真实 DiscoverList 必须带载荷字段。
// topo_extra_events 的空元素同理归一为默认 Other(条数保留)。
void topo_event_from_proto_or_default(bool present, const pb::TopoEvent& in,
                                      TopoEvent* out) {
    if (!present || in.ByteSizeLong() == 0) {
        *out = TopoEvent{};
        return;
    }
    from_proto(in, out);
}

bool from_proto(const pb::MsduInfo& in, MsduInfo* out) {
    out->cascade_break_len = in.cascade_break_len();
    out->present = in.present();
    out->simple_head = in.simple_head();
    out->msdu_seq = quint16(in.msdu_seq());
    out->msdu_src_tei = in.msdu_src_tei();
    out->msdu_dst_tei = in.msdu_dst_tei();
    out->msdu_send_type = in.msdu_send_type();
    out->msdu_src_mac = in.msdu_src_mac();
    out->msdu_dst_mac = in.msdu_dst_mac();
    out->sta_mac = in.sta_mac();
    out->vlan_tag = in.vlan_tag();
    out->msdu_type = quint16(in.msdu_type());
    out->restart_count = quint8(in.restart_count());
    out->broadcast_direction = quint8(in.broadcast_direction());
    out->route_hops_left = quint8(in.route_hops_left());
    out->business_id = quint16(in.business_id());
    out->app_packet_type = quint8(in.app_packet_type());
    out->mme_type = quint16(in.mme_type());
    out->trans_direction_flag = quint8(in.trans_direction_flag());
    out->total_len = in.total_len();
    out->cascade = in.cascade();
    out->summary = from_std(in.summary());
    out->tree.clear();
    out->tree.reserve(in.tree_size());
    {
        int budget = kMaxTreeNodes;
        for (const pb::FieldNode& n : in.tree()) {
            MsduFieldNode node;
            if (!field_node_from_proto(n, &node, 0, &budget)) return false;
            out->tree.append(std::move(node));
        }
    }
    fill_pairs_from_proto(in.tei_mac_pairs(), &out->tei_mac_pairs);
    fill_pairs_from_proto(in.orig_srcs(), &out->orig_srcs);
    fill_pairs_from_proto(in.orig_dsts(), &out->orig_dsts);
    topo_event_from_proto_or_default(in.has_topo_event(), in.topo_event(),
                                     &out->topo_event);
    out->topo_extra_events.clear();
    out->topo_extra_events.reserve(in.topo_extra_events_size());
    for (const pb::TopoEvent& q : in.topo_extra_events()) {
        TopoEvent e;
        topo_event_from_proto_or_default(true, q, &e);
        out->topo_extra_events.append(std::move(e));
    }
    return true;
}

void to_proto(const BplcFrame& in, pb::BplcFrame* out) {
    to_proto(in.meta, out->mutable_meta());
    out->set_data(to_std(in.data));
    out->set_error_reason(to_std(in.error_reason));
    out->set_arrival_us(in.arrival_us);
    out->set_raw_wire(to_std(in.raw_wire));
    out->set_decoded_index(in.decoded_index);
    out->set_decoded_epoch_ms(in.decoded_epoch_ms);
    to_proto(in.topo_event, out->mutable_topo_event());
    out->set_accepted(in.accepted);
    to_proto(in.mpdu, out->mutable_mpdu());
    out->set_msdu_summary(to_std(in.msdu_summary));
    out->set_msdu_present(in.msdu_present);
}
void from_proto(const pb::BplcFrame& in, BplcFrame* out) {
    from_proto(in.meta(), &out->meta);
    out->data = from_std_bytes(in.data());
    out->error_reason = from_std(in.error_reason());
    out->arrival_us = in.arrival_us();
    out->raw_wire = from_std_bytes(in.raw_wire());
    out->decoded_index = in.decoded_index();
    out->decoded_epoch_ms = in.decoded_epoch_ms();
    topo_event_from_proto_or_default(in.has_topo_event(), in.topo_event(),
                                     &out->topo_event);
    out->accepted = in.accepted();
    from_proto(in.mpdu(), &out->mpdu);
    out->msdu_summary = from_std(in.msdu_summary());
    out->msdu_present = in.msdu_present();
}

void to_proto(const ParseFilter& in, pb::ParseFilter* out) {
    out->set_enable_type_filter(in.enable_type_filter);
    out->set_allow_beacon(in.allow_beacon);
    out->set_allow_sof(in.allow_sof);
    out->set_allow_ack(in.allow_ack);
    out->set_allow_coord(in.allow_coord);
    out->set_link_hplc(in.link_hplc);
    out->set_link_hrf(in.link_hrf);
    out->set_nid_filter(in.nid_filter);
    out->set_nid_mask(in.nid_mask);
    for (quint32 n : in.nid_list) out->add_nid_list(n);
    out->set_tei_filter(in.tei_filter);
    for (quint16 t : in.tei_list) out->add_tei_list(t);
}
void from_proto(const pb::ParseFilter& in, ParseFilter* out) {
    out->enable_type_filter = in.enable_type_filter();
    out->allow_beacon = in.allow_beacon();
    out->allow_sof = in.allow_sof();
    out->allow_ack = in.allow_ack();
    out->allow_coord = in.allow_coord();
    out->link_hplc = in.link_hplc();
    out->link_hrf = in.link_hrf();
    out->nid_filter = in.nid_filter();
    out->nid_mask = in.nid_mask();
    out->nid_list.clear();
    for (int i = 0; i < in.nid_list_size(); ++i)
        out->nid_list.append(in.nid_list(i));
    out->tei_filter = in.tei_filter();
    out->tei_list.clear();
    for (int i = 0; i < in.tei_list_size(); ++i)
        out->tei_list.append(quint16(in.tei_list(i)));
}

bool to_proto(const ParseResult& in, pb::ParseResult* out) {
    out->set_protocol(quint32(in.protocol));
    to_proto(in.meta, out->mutable_meta());
    to_proto(in.mpdu, out->mutable_mpdu());
    out->set_msdu_body(to_std(in.msdu_body));
    if (!to_proto(in.msdu, out->mutable_msdu())) return false;
    out->set_msdu_raw_base(in.msdu_raw_base);
    if (!to_proto(in.beacon, out->mutable_beacon())) return false;
    out->set_arrival_us(in.arrival_us);
    out->set_raw_wire(to_std(in.raw_wire));
    out->set_accept(in.accept);
    out->set_reject_reason(to_std(in.reject_reason));
    out->set_payload_for_log(to_std(in.payload_for_log));
    int budget = kMaxTreeNodes;
    for (const DissectField& f : in.dissect_fields)
        if (!dissect_to_proto(f, out->add_dissect_fields(), 0, &budget))
            return false;
    out->set_display_delta_us(in.display_delta_us);
    return true;
}
bool from_proto(const pb::ParseResult& in, ParseResult* out) {
    out->protocol = static_cast<ProtocolVariant>(quint8(in.protocol()));
    from_proto(in.meta(), &out->meta);
    from_proto(in.mpdu(), &out->mpdu);
    out->msdu_body = from_std_bytes(in.msdu_body());
    // msdu/beacon 子 message 缺席时保留 C++ 默认(present=false 及
    // msdu_src_tei=-1 / restart_count=0xFF / mme_type=0xFFFF 等哨兵),
    // 不按 proto 全零值转换(与 topo_event 缺席同口径)。
    if (in.has_msdu()) {
        if (!from_proto(in.msdu(), &out->msdu)) return false;
    } else {
        out->msdu = MsduInfo{};
    }
    out->msdu_raw_base = in.msdu_raw_base();
    if (in.has_beacon()) {
        if (!from_proto(in.beacon(), &out->beacon)) return false;
    } else {
        out->beacon = MsduInfo{};
    }
    out->arrival_us = in.arrival_us();
    out->raw_wire = from_std_bytes(in.raw_wire());
    out->accept = in.accept();
    out->reject_reason = from_std(in.reject_reason());
    out->payload_for_log = from_std_bytes(in.payload_for_log());
    out->dissect_fields.clear();
    out->dissect_fields.reserve(in.dissect_fields_size());
    int budget = kMaxTreeNodes;
    for (const pb::DissectField& f : in.dissect_fields()) {
        DissectField df;
        if (!dissect_from_proto(f, &df, 0, &budget)) return false;
        out->dissect_fields.append(std::move(df));
    }
    out->display_delta_us = in.display_delta_us();
    return true;
}

void to_proto(const GraphicsEvent& in, pb::GraphicsEvent* out) {
    out->set_type(static_cast<pb::GraphicsEventType>(in.type));
    out->set_x(in.x);
    out->set_y(in.y);
    out->set_button(in.button);
    out->set_modifiers(in.modifiers);
    out->set_delta_y(in.delta_y);
    out->set_width(in.width);
    out->set_height(in.height);
}
void from_proto(const pb::GraphicsEvent& in, GraphicsEvent* out) {
    out->type = static_cast<GraphicsEventType>(quint8(in.type()));
    out->x = in.x();
    out->y = in.y();
    out->button = in.button();
    out->modifiers = in.modifiers();
    out->delta_y = in.delta_y();
    out->width = in.width();
    out->height = in.height();
}

void to_proto(const DisplayContext& in, pb::DisplayContext* out) {
    out->set_row_index(in.row_index);
    out->set_now_ms(in.now_ms);
}
void from_proto(const pb::DisplayContext& in, DisplayContext* out) {
    out->row_index = in.row_index();
    out->now_ms = in.now_ms();
}

}  // namespace plugin_proto
