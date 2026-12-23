/// @file tree_redissect.h
/// @brief 导出字段树重剖会话:换页插件帧重新送解析器解剖出 dissect_fields
/// @details dissect_fields 不进换页盘块(见 bplcframe.h DissectField),
///          CSV 字段树列对换页插件帧原本只有占位文案。本模块按当前
///          协议选择建一个探针模式解析器会话,导出工作线程内按导出
///          顺序逐帧重剖,MsduState 随序推进;失败(插件不可用/拒收/
///          超时/无树)返回 false,渲染器保留降级占位文案。
#ifndef BPLC_TREE_REDISSECT_H
#define BPLC_TREE_REDISSECT_H

#include <memory>

#include "exportservice.h"      // FieldTreeRedissectFn
#include "iprotocolparser.h"
#include "protocolfactory.h"    // ProtocolSelection

/// @brief PacketEntry → 送解析器的 BplcFrame(尽量还原原采集输入)
/// @details 还原口径(核 entrybuilder 反向字段):
///          - data:raw_wire 在册时剥哨兵+反转义,逐字节等于原 data;
///            无 raw_wire 时按信封重构([BCD 时间标签]+dlen2+ts4+
///            phr/option/channel/isRF4+raw_bytes,与 playbackwriter
///            frame_to_playback 同构;from_raw 则 isRF1+raw_bytes)。
///            注意重构假定 raw_bytes 是纯 MPDU(payload_for_log 契约);
///            插件未回填 raw_wire 又把 payload_for_log 填成整信封时
///            会双层封装,属插件违约,重剖多半拒收降级占位。
///          - meta 原样带回(local_rx_ms 不落盘,以 epoch_ms 补);
///            raw_wire 原样带回。
///          - arrival_us 不落盘,重建为 0;decoded_*/mpdu/msdu 标量
///            透传不回填——原采集送解析器时它们本就是空的,回填反而
///            与原输入不一致。
BplcFrame frame_for_redissect(const PacketEntry& e);

/// @brief 以现成解析器建重剖会话回调(探针/测试注入假解析器用)
/// @details 解析器切探针模式:失败不禁用插件、不触发停采集(见
///          IProtocolParser::set_probe_mode)。会话非线程安全,只供
///          一次导出在工作线程顺序调用;插件不可用后熔断,不再逐帧
///          等超时。
FieldTreeRedissectFn make_tree_redissect_fn(
    std::unique_ptr<IProtocolParser> parser);

/// @brief 按当前协议选择建重剖会话:仅外置选择(owner 非空)才建
/// @details 归属条目已注销/插件未就绪时返回空回调(导出保留占位
///          文案),绝不回退同 id 内置解析器顶替——故不用
///          make_parser_by_id_for_owner(它在归属条目消失时回退内置),
///          改与 FrameDispatcher 同款:find_protocol_for_owner +
///          归属核对后 create_parser。
/// @note  限制:PacketEntry 只记协议变体+插件位,不记归属插件。
///        帧采集后若用户改选了另一个外置解析器,重剖会用当前选择
///        的解析器解旧帧,字段树可能与采集时不一致(甚至被拒收降级
///        占位);改选内置则不重剖、只出占位文案。
FieldTreeRedissectFn make_tree_redissect_fn(const ProtocolSelection& sel);

#endif  // BPLC_TREE_REDISSECT_H
