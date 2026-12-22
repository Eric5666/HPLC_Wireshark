/// @file plugin_feed.cpp
/// @brief A-1 MsduInfo feed:protobuf 编解码实现(转换走 plugin_proto_convert)
#include "plugin_feed.h"

#include "plugin_proto_convert.h"
#include "plugin_wire.pb.h"

namespace bplc_ipc = ::bplc::plugin::ipc;

namespace plugin_feed {

QByteArray encode_msdu_feed(const ParseResult& r, const BplcFrame& frame) {
    Q_UNUSED(frame);
    bplc_ipc::MsduInfoFeed feed;
    bplc_ipc::FrameMeta* meta = feed.mutable_meta();
    meta->set_epoch_ms(r.meta.epoch_ms);
    meta->set_ntb_timestamp(r.meta.timestamp);
    meta->set_arrival_us(r.arrival_us);
    meta->set_net_id(r.mpdu.net_id);
    meta->set_channel(r.meta.channel);
    meta->set_is_rf(r.meta.is_rf);
    meta->set_protocol(entry_protocol_id(r.protocol));
    meta->set_accepted(r.accept);
    meta->set_sof_kind(quint32(r.mpdu.sof_kind));
    // feed 不带字段树/原始 MSDU 体(A-1 定版);其余字段全量。
    plugin_proto::MsduConvertOptions opt;
    opt.include_tree = false;
    if (!plugin_proto::to_proto(r.msdu, feed.mutable_msdu(), opt)) return {};
    std::string s;
    if (!feed.SerializeToString(&s)) return {};
    return QByteArray(s.data(), int(s.size()));
}

bool decode_msdu_feed(const QByteArray& payload, MsduInfo* msdu,
                      plugin_ipc::MsduFeedMeta* meta) {
    if (!msdu || !meta) return false;
    bplc_ipc::MsduInfoFeed feed;
    if (!feed.ParseFromArray(payload.constData(), int(payload.size()))) return false;
    const bplc_ipc::FrameMeta& fm = feed.meta();
    meta->epoch_ms = fm.epoch_ms();
    meta->ntb_timestamp = fm.ntb_timestamp();
    meta->arrival_us = fm.arrival_us();
    meta->net_id = fm.net_id();
    meta->channel = fm.channel();
    meta->is_rf = fm.is_rf();
    meta->protocol = fm.protocol();
    meta->accepted = fm.accepted();
    meta->sof_kind = fm.sof_kind();
    *msdu = MsduInfo();
    return plugin_proto::from_proto(feed.msdu(), msdu);
}

} // namespace plugin_feed
