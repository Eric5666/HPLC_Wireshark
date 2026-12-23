/// @file plugin_proto_convert.h
/// @brief C++ 域结构体 ↔ plugin_wire.proto message 逐字段转换(统一契约转换层)
/// @details 发布的 .proto 是唯一契约:跨插件边界只传 protobuf 字节,
///          宿主内部结构体与 proto message 的互转收敛在此一处,逐字段对全
///          (防 A-1 式悄悄丢字段;QDataStream 旧路径丢的 PhysicalMeta 8 /
///          MpduInfo 17 / TopoEvent 19 等字段在此全部往返)。
///          阶段 0 只建转换层,不切换线上 payload。
/// @note 不进契约的字段:PhysicalMeta::frame_time(由 epoch_ms 重建)、
///       local_rx_ms(reader 本地采样,恒置 0)。MsduFieldNode::tmpl
///       (const char* 字面量)以 string 往返,回程 intern 到进程内驻留表。
/// @note 缺省归一:proto 侧 topo_event 缺席或全缺省(空 message)、
///       topo_extra_events 空元素、ParseResult 的 msdu/beacon 缺席时,
///       from_proto 保留 C++ 默认(kind=Other 与各哨兵),不按 proto
///       缺省值转换——proto3 枚举缺省 0=DiscoverList,无条件转换会
///       产生幻影拓扑事件。已填 message 内的标量无 presence,缺失
///       字段按 proto 缺省 0 读,插件须显式写哨兵值(见 .proto 注释)。
#ifndef BPLC_PLUGIN_PROTO_CONVERT_H
#define BPLC_PLUGIN_PROTO_CONVERT_H

#include "bplcframe.h"
#include "graphics_event.h"   // GraphicsEvent
#include "iprotocolparser.h"   // ParseResult / ParseFilter / DisplayContext
#include "plugin_wire.pb.h"

namespace plugin_proto {

namespace pb = ::bplc::plugin::ipc;

// 字段树预算(与旧 QDataStream 读端同口径):proto 解析器自身递归上限
// 之外,转换层再设深度/节点预算,超限 from_proto 返回 false,调用方按
// protocol-error 处理。写端同样设防,超限 to_proto 返回 false。
inline constexpr int kMaxTreeDepth = 64;
inline constexpr int kMaxTreeNodes = 10000;

// MsduInfo 转换选项:feed 路径不带 tree/msdu_body(A-1 定版),
// ParseResult 路径全量。
struct MsduConvertOptions {
    bool include_tree = true;
};

void to_proto(const PhysicalMeta& in, pb::PhysicalMeta* out);
void from_proto(const pb::PhysicalMeta& in, PhysicalMeta* out);

void to_proto(const MsduState& in, pb::MsduState* out);
void from_proto(const pb::MsduState& in, MsduState* out);

void to_proto(const SofStationPb& in, pb::SofStationPb* out);
void from_proto(const pb::SofStationPb& in, SofStationPb* out);

void to_proto(const MpduInfo& in, pb::MpduInfo* out);
void from_proto(const pb::MpduInfo& in, MpduInfo* out);

bool to_proto(const MsduFieldNode& in, pb::FieldNode* out);
bool from_proto(const pb::FieldNode& in, MsduFieldNode* out);

bool to_proto(const DissectField& in, pb::DissectField* out);
bool from_proto(const pb::DissectField& in, DissectField* out);

void to_proto(const TopoEvent& in, pb::TopoEvent* out);
void from_proto(const pb::TopoEvent& in, TopoEvent* out);

bool to_proto(const MsduInfo& in, pb::MsduInfo* out,
              MsduConvertOptions opt = {});
bool from_proto(const pb::MsduInfo& in, MsduInfo* out);

void to_proto(const BplcFrame& in, pb::BplcFrame* out);
void from_proto(const pb::BplcFrame& in, BplcFrame* out);

void to_proto(const ParseFilter& in, pb::ParseFilter* out);
void from_proto(const pb::ParseFilter& in, ParseFilter* out);

bool to_proto(const ParseResult& in, pb::ParseResult* out);
bool from_proto(const pb::ParseResult& in, ParseResult* out);

void to_proto(const GraphicsEvent& in, pb::GraphicsEvent* out);
void from_proto(const pb::GraphicsEvent& in, GraphicsEvent* out);

void to_proto(const DisplayContext& in, pb::DisplayContext* out);
void from_proto(const pb::DisplayContext& in, DisplayContext* out);

}  // namespace plugin_proto

#endif  // BPLC_PLUGIN_PROTO_CONVERT_H
