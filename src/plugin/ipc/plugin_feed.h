/// @file plugin_feed.h
/// @brief A-1 MsduInfo feed:protobuf 编解码(manager 编码 / host 解码共用)
/// @details 载荷必须是 protobuf(见 plugin_wire.proto 注释):QDataStream
///          MsduInfo 编解码会悄悄丢 6 个字段(cascade、cascade_break_len、
///          orig_srcs、orig_dsts、topo_extra_events、trans_direction_flag),
///          不可用于 feed。proto 字段集见 plugin_wire.proto(用户 2026-12-07
///          定:标量+摘要+学习对+拓扑事件,不含字段树、不含原始 MSDU 体)。
#ifndef BPLC_PLUGIN_FEED_H
#define BPLC_PLUGIN_FEED_H

#include <QByteArray>

#include "bplcframe.h"
#include "iprotocolparser.h"  // ParseResult
#include "plugin_ipc.h"       // MsduFeedMeta

namespace plugin_feed {

/// @brief 把一次解析结果(内置或外置)编码为 MsduInfoFeed protobuf 载荷(不含 Envelope)
/// @details 只由 manager 的 broadcast_msdu_feed 调用;调用方保证 r.accept
///          且 r.msdu.present(粒度门在调用点,不在此重复判定)。
///          元信息取自 ParseResult(r.meta/r.mpdu/r.arrival_us):显示时间锚
///          链已把 r.meta.epoch_ms 调成与行显示一致的值,便于插件按
///          (epoch_ms, ntb_timestamp, arrival_us) 关联行;frame 参数保留
///          供以后扩展,当前编码不取 frame 的字段。
///          编码失败(不应发生)返回空串,调用方直接丢弃该帧。
QByteArray encode_msdu_feed(const ParseResult& r, const BplcFrame& frame);

/// @brief 解码 MsduInfoFeed protobuf 载荷(不含 Envelope)
/// @return false = 解析失败(调用方丢弃 + 告警,不回复、不停用插件:
///         feed 由 manager 生成,损坏是 manager 侧 bug,不是插件 bug)
bool decode_msdu_feed(const QByteArray& payload, MsduInfo* msdu,
                      plugin_ipc::MsduFeedMeta* meta);

} // namespace plugin_feed

#endif // BPLC_PLUGIN_FEED_H
