/// @file tree_redissect.cpp
/// @brief 导出字段树重剖会话实现
#include "tree_redissect.h"

#include "playbackwriter.h"          // unescape_frame_data / bcd_time_tag
#include "plugin_parser_proxy.h"     // kPluginUnavailableReason(仅常量)

namespace {

/// @brief 一次导出的重剖会话:解析器 + 顺序推进的 MsduState + 熔断
struct RedissectSession {
    std::unique_ptr<IProtocolParser> parser;
    MsduState msdu;        ///< 随导出顺序推进,与原采集同序
    bool dead = false;     ///< 插件已不可用:熔断,余帧直接降级占位
};

}  // namespace

BplcFrame frame_for_redissect(const PacketEntry& e) {
    BplcFrame f;
    f.meta = e.meta;
    if (f.meta.local_rx_ms <= 0)
        f.meta.local_rx_ms = e.epoch_ms;  // 不落盘字段以帧时刻补
    f.raw_wire = e.raw_wire;
    f.arrival_us = 0;  // 不落盘,无法还原
    const QByteArray& wire = e.raw_wire;
    if (wire.size() >= 2 && quint8(wire.front()) == 0x3C
        && quint8(wire.back()) == 0x3E) {
        // 原始串口帧在册:剥哨兵+反转义即原 data,逐字节一致
        f.data = playback::unescape_frame_data(wire.mid(1, wire.size() - 2));
    } else if (e.meta.from_raw) {
        // 裸 hex 文本:行首 isRF 字节 + 纯 MPDU(解析器 from_raw 口径)
        f.data.append(char(e.meta.is_rf ? 1 : 0)).append(e.raw_bytes);
    } else {
        // 无 raw_wire:按信封重构(与 frame_to_playback 的 data 同构)
        if (e.meta.has_time_tag)
            f.data.append(playback::bcd_time_tag(e.epoch_ms));
        const quint16 dlen = quint16(e.raw_bytes.size() + 4);
        const quint32 ts = e.meta.timestamp;
        f.data.append(char(dlen & 0xFF)).append(char(dlen >> 8));
        f.data.append(char(ts & 0xFF)).append(char((ts >> 8) & 0xFF))
            .append(char((ts >> 16) & 0xFF)).append(char((ts >> 24) & 0xFF));
        f.data.append(char(e.meta.phr_mcs)).append(char(e.meta.option))
            .append(char(e.meta.channel)).append(char(e.meta.is_rf ? 1 : 0));
        f.data.append(e.raw_bytes);
    }
    return f;
}

FieldTreeRedissectFn make_tree_redissect_fn(
    std::unique_ptr<IProtocolParser> parser) {
    if (!parser) return {};
    // 探针模式:重剖失败不禁用插件、不发状态、不停采集
    parser->set_probe_mode(true);
    auto session = std::make_shared<RedissectSession>();
    session->parser = std::move(parser);
    return [session](const PacketEntry& e, QVector<DissectField>* out) {
        if (session->dead || !out) return false;
        BplcFrame frame = frame_for_redissect(e);
        DisplayContext ctx;
        ctx.row_index = e.index;
        ctx.now_ms = e.epoch_ms;
        session->parser->set_display_context(ctx);
        // 解析时不过滤,与 FrameDispatcher 同口径(默认空过滤)
        ParseResult r = session->parser->parse(frame, session->msdu,
                                              ParseFilter{});
        if (!r.accept) {
            // 插件不可用(未就绪/崩溃/超时/注销)与正常拒帧区分:
            // 前者熔断,余帧不再逐帧等 5s 超时;后者只本帧降级。
            if (r.reject_reason
                == QLatin1String(kPluginUnavailableReason))
                session->dead = true;
            return false;
        }
        if (r.dissect_fields.isEmpty()) return false;  // 只填 msdu.tree 不渲染
        *out = std::move(r.dissect_fields);
        return true;
    };
}

FieldTreeRedissectFn make_tree_redissect_fn(const ProtocolSelection& sel) {
    if (sel.owner_plugin_id.isEmpty()) return {};  // 内置选择:不重剖
    ProtocolProviderPtr p =
        find_protocol_for_owner(sel.protocol_id, sel.owner_plugin_id);
    if (!p || p->owner_plugin_id() != sel.owner_plugin_id)
        return {};  // 归属条目已注销:不回退内置顶替,保留占位文案
    return make_tree_redissect_fn(p->create_parser());
}
