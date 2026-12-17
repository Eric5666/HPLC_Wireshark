/// @file capture_store.cpp
/// @brief 抓包文件解析实现(复刻主程序 DispatcherWorker + EntryBuilder 口径)
#include "capture_store.h"

#include "gw_2022_parser.h"
#include "gw_2026_parser.h"
#include "iprotocolparser.h"
#include "nw_2021_parser.h"
#include "nw_2026_parser.h"
#include "playbackwriter.h"          // playback::next_delta_us(Delta 回退链)
#include "common/msdu_crc_state.h"   // msdu_crc_state(信标学习门控)
#include "serialreader.h"

#include <QDateTime>
#include <QFileInfo>
#include <QMutexLocker>
#include <utility>
#ifdef __linux__
#include <malloc.h>  // malloc_trim:大解析后把空闲堆页归还系统
#endif

bool protocol_variant_of(const QString& name, ProtocolVariant& out) {
    if (name == QLatin1String("GW_2022")) { out = ProtocolVariant::GW_2022; return true; }
    if (name == QLatin1String("GW_2026")) { out = ProtocolVariant::GW_2026; return true; }
    if (name == QLatin1String("NW_2021")) { out = ProtocolVariant::NW_2021; return true; }
    if (name == QLatin1String("NW_2026")) { out = ProtocolVariant::NW_2026; return true; }
    return false;
}

namespace {

std::unique_ptr<IProtocolParser> make_parser(ProtocolVariant protocol) {
    switch (protocol) {
        case ProtocolVariant::GW_2022: return std::make_unique<GW_2022_Parser>();
        case ProtocolVariant::GW_2026: return std::make_unique<GW_2026_Parser>();
        case ProtocolVariant::NW_2021: return std::make_unique<NW_2021_Parser>();
        case ProtocolVariant::NW_2026: return std::make_unique<NW_2026_Parser>();
    }
    return std::make_unique<GW_2026_Parser>();
}

/// @brief 字段树驻内存估算:节点本体 + 名称/值文本(UTF-16)+ 分配开销
qint64 estimate_tree_bytes(const QVector<MsduFieldNode>& tree) {
    qint64 total = 0;
    for (const MsduFieldNode& node : tree) {
        total += qint64(sizeof(MsduFieldNode)) + 64
            + qint64(node.name.size() + node.value.size()) * 2
            + estimate_tree_bytes(node.children);
        if (total > (qint64(1) << 62)) return qint64(1) << 62;  // 防溢出
    }
    return total;
}

/// @brief 单帧条目驻内存估算(预算判定用,宁可高估不可低估):
///        条目本体 + 原始字节三份 + 搜索文本 + MSDU/信标字段树 +
///        拓扑事件向量。实测约 16 KB/帧量级(字段树为主)。
qint64 estimate_entry_bytes(const PacketEntry& e) {
    qint64 total = qint64(sizeof(PacketEntry)) + 1024
        + e.raw_wire.size() + e.raw_bytes.size() + e.msdu_body.size()
        + qint64(e.search_text.size() + e.reason.size()
                 + e.msdu.summary.size() + e.beacon.summary.size()) * 2
        + estimate_tree_bytes(e.msdu.tree)
        + estimate_tree_bytes(e.beacon.tree);
    const TopoEvent& ev = e.msdu.topo_event;
    total += qint64(ev.nodes.size() + ev.routes.size()
                    + ev.up_routes.size() + ev.neighbor_teis.size()
                    + ev.leaves.size() + ev.comm_rates.size()
                    + ev.rssi_entries.size() + ev.neighbor_rates.size()
                    + ev.neighbor_snrs.size() + ev.node_link_types.size()
                    + ev.child_teis.size()) * 32
        + qint64(e.msdu.tei_mac_pairs.size() + e.msdu.orig_srcs.size()
                 + e.msdu.orig_dsts.size()) * 32
        + qint64(e.msdu.topo_extra_events.size()) * 1024;
    return total;
}

/// @brief TEI→MAC 学习(复刻 PacketListModel::learn_tei_mac/update_tei_mac 口径)
/// @details 学习点与主界面一致:信标 CCO MAC(TEI=1,信标载荷 CRC32 失败时阻断)、
///          信标条目学习对、管理帧学习对、MSDU 头源/目的 TEI+MAC 同现对。
///          TEI 与 MAC 必须同帧同体出现才学,不单独配对。
struct TeiMacLearner {
    QHash<quint32, QHash<quint16, quint64>> tei_mac;  ///< NID → TEI → MAC
    QHash<quint32, QHash<quint64, quint16>> mac_tei;  ///< NID → MAC → TEI

    void learn(quint32 nid, quint16 tei, quint64 mac) {
        if (!tei || !mac) return;
        auto& fwd = tei_mac[nid];
        auto& rev = mac_tei[nid];
        const quint64 old_mac = fwd.value(tei, 0);
        if (old_mac == mac) {
            if (rev.value(mac, 0) != tei) rev[mac] = tei;
            return;
        }
        if (old_mac && old_mac != mac) {
            auto rit = rev.find(old_mac);
            if (rit != rev.end() && rit.value() == tei) rev.erase(rit);
        }
        fwd[tei] = mac;
        rev[mac] = tei;
    }

    void update(const PacketEntry& e) {
        if (!e.accepted) return;
        const quint32 nid = e.mpdu.net_id;
        const bool beacon_crc_ok = msdu_crc_state(e.beacon) != MsduCrcState::Fail;
        if (e.mpdu.frame_type == 0 && e.mpdu.beacon_cco_mac && beacon_crc_ok)
            learn(nid, 1, e.mpdu.beacon_cco_mac);
        for (const TeiMacPair& p : e.beacon.tei_mac_pairs)
            if (beacon_crc_ok && p.tei != 0 && p.mac) learn(nid, p.tei, p.mac);
        for (const TeiMacPair& p : e.msdu.tei_mac_pairs)
            if (p.tei != 0 && p.mac) learn(nid, p.tei, p.mac);
        if (e.msdu.present && !e.msdu.simple_head) {
            if (e.msdu.msdu_src_tei > 0 && e.msdu.msdu_src_mac)
                learn(nid, quint16(e.msdu.msdu_src_tei), e.msdu.msdu_src_mac);
            if (e.msdu.msdu_dst_tei > 0 && e.msdu.msdu_dst_mac)
                learn(nid, quint16(e.msdu.msdu_dst_tei), e.msdu.msdu_dst_mac);
        }
    }
};

}  // namespace

bool CaptureMemoryBudget::try_reserve(qint64 delta) {
    if (delta <= 0) return true;
    qint64 cur = reserved_bytes.load(std::memory_order_relaxed);
    while (true) {
        if (limit_bytes > 0 && cur + delta > limit_bytes) return false;
        if (reserved_bytes.compare_exchange_weak(
                cur, cur + delta, std::memory_order_relaxed))
            return true;
    }
}

void CaptureMemoryBudget::release(qint64 delta) {
    if (delta > 0)
        reserved_bytes.fetch_sub(delta, std::memory_order_relaxed);
}

namespace {
/// @brief 大解析结束/失败后归还空闲堆页(glibc 默认不还,RSS 会
///        停在峰值);仅 Linux,小解析不调用以免无谓开销
void trim_heap_if_large(qint64 estimated_bytes) {
#ifdef __linux__
    if (estimated_bytes >= 16LL * 1024 * 1024) ::malloc_trim(0);
#else
    (void)estimated_bytes;
#endif
}
}  // namespace

ParsedCapture::~ParsedCapture() {
    if (memory_budget) memory_budget->release(budget_reserved_bytes);
    trim_heap_if_large(estimated_memory_bytes);
}

std::shared_ptr<const ParsedCapture> parse_capture_file(
    const QString& canonical_path, ProtocolVariant protocol,
    const QString& protocol_name, qint64 now_ms,
    const CaptureLimits& limits, QString& error) {
    auto capture = std::make_shared<ParsedCapture>();
    capture->path = canonical_path;
    const QFileInfo file_info(canonical_path);
    capture->file_size = file_info.size();
    capture->file_mtime_ms = file_info.lastModified().toMSecsSinceEpoch();
    capture->protocol = protocol;
    capture->protocol_name = protocol_name;

    std::unique_ptr<IProtocolParser> parser = make_parser(protocol);
    MsduState msdu_state;
    TeiMacLearner learner;
    int index_counter = 0;
    qint64 estimated_bytes = 0;
    qint64 reserved_bytes = 0;  ///< 已向全局预算预留(成功转交抓包,失败归还)
    QString limit_error;   // 非空=已超限中止,后续帧不再解析
    quint32 last_ntb = 0;
    bool have_last_ntb = false;
    QString read_error;

    ReaderWorker reader;
    // 同线程直连:文件回放同步切帧,frame_ready 按序即时回调
    QObject::connect(&reader, &ReaderWorker::frame_ready, &reader,
        [&](BplcFrame frame, quint64) {
            if (!limit_error.isEmpty()) return;  // 已超限:只排空读帧
            if (limits.max_frames > 0
                && index_counter >= limits.max_frames) {
                limit_error = QStringLiteral(
                    "capture exceeds the frame limit: more than %1 "
                    "frames (max_capture_frames); raise "
                    "max_capture_frames in the server config to open "
                    "larger captures").arg(limits.max_frames);
                return;
            }
            ParseResult r;
            if (!frame.error_reason.isEmpty() || !frame.accepted) {
                // reader 已判定的成帧垃圾(DROP):不进解析器,合成拒收行
                // (与 FrameDispatcher 同口径,msdu 重组链不被垃圾污染)
                r.protocol = parser->variant();
                r.meta = frame.meta;
                r.raw_wire = frame.raw_wire;
                r.arrival_us = frame.arrival_us;
                r.accept = false;
                r.reject_reason = frame.error_reason;
                r.mpdu = MpduInfo();
                r.msdu = MsduInfo();
                r.beacon = MsduInfo();
            } else {
                DisplayContext ctx;
                ctx.row_index = index_counter + 1;
                ctx.now_ms = frame.meta.local_rx_ms > 0 ? frame.meta.local_rx_ms
                                                        : now_ms;
                parser->set_display_context(ctx);
                r = parser->parse(frame, msdu_state, ParseFilter{});
            }
            r.meta.seg_start = frame.meta.seg_start;
            r.meta.replay_time_tag = frame.meta.replay_time_tag;

            // 条目构建(复刻 prepare_entry + EntryBuilder::build,去掉拓扑/插件分发)
            PacketEntry e;
            e.accepted = r.accept;
            e.reason = std::move(r.reject_reason);
            e.meta = r.meta;
            e.mpdu = std::move(r.mpdu);
            e.protocol = entry_protocol_id(r.protocol);
            e.msdu_body = std::move(r.msdu_body);
            e.raw_wire = r.raw_wire;
            e.msdu = std::move(r.msdu);
            e.beacon = std::move(r.beacon);
            e.msdu_raw_base = r.msdu_raw_base;
            e.raw_bytes = std::move(r.payload_for_log);
            // dissect_fields 是插件解析器的通用字段树,本工具只跑内置
            // 解析器(恒空)且无工具消费它:不驻内存,直接丢弃
            r.dissect_fields.clear();
            e.index = ++index_counter;
            e.epoch_ms = e.meta.frame_time.isValid() ? e.meta.epoch_ms : now_ms;
            e.delta_us = (r.display_delta_us >= 0)
                ? r.display_delta_us
                : playback::next_delta_us(e.meta, last_ntb, have_last_ntb);
            e.search_text = make_search_text(e);
            const qint64 entry_bytes = estimate_entry_bytes(e);
            estimated_bytes += entry_bytes;
            if (limits.global_budget
                && !limits.global_budget->try_reserve(entry_bytes)) {
                limit_error = QStringLiteral(
                    "capture exceeds the shared parsed-memory budget: "
                    "concurrent parses and resident captures already "
                    "reserve the %1 byte total "
                    "(max_total_capture_memory_bytes) at frame %2; "
                    "close other captures, retry when parses finish, "
                    "or raise max_total_capture_memory_bytes in the "
                    "server config")
                    .arg(limits.global_budget->limit_bytes).arg(e.index);
                return;
            }
            reserved_bytes += entry_bytes;
            if (limits.max_memory_bytes > 0
                && estimated_bytes > limits.max_memory_bytes) {
                limit_error = QStringLiteral(
                    "capture exceeds the parsed-memory budget: "
                    "estimated %1 bytes at frame %2 over the %3 byte "
                    "limit (max_capture_memory_bytes); raise "
                    "max_capture_memory_bytes in the server config "
                    "if the host has RAM to spare")
                    .arg(estimated_bytes).arg(e.index)
                    .arg(limits.max_memory_bytes);
                return;
            }
            learner.update(e);
            capture->entries.append(std::move(e));
        }, Qt::DirectConnection);
    QObject::connect(&reader, &ReaderWorker::error_occurred, &reader,
                     [&](QString err) { read_error = err; },
                     Qt::DirectConnection);

    ReaderConfig cfg;
    cfg.mode = ReaderMode::FilePlayback;
    cfg.file_path = canonical_path;
    reader.start_reading(cfg);   // 同步读完整个文件后返回

    if (!limit_error.isEmpty()) {
        error = limit_error;
        // 预留随 capture 析构归还(先转交再销毁,口径单一)
        capture->estimated_memory_bytes = estimated_bytes;
        capture->memory_budget = limits.global_budget;
        capture->budget_reserved_bytes = reserved_bytes;
        capture.reset();
        trim_heap_if_large(estimated_bytes);
        return nullptr;
    }
    capture->estimated_memory_bytes = estimated_bytes;
    capture->memory_budget = limits.global_budget;
    capture->budget_reserved_bytes = reserved_bytes;
    if (!read_error.isEmpty() && capture->entries.isEmpty()) {
        error = read_error;
        capture.reset();
        trim_heap_if_large(estimated_bytes);
        return nullptr;
    }
    trim_heap_if_large(estimated_bytes);  // 解析期临时分配归还系统
    capture->mac_tei = learner.mac_tei;
    if (!capture->entries.isEmpty()) {
        capture->first_epoch_ms = capture->entries.first().epoch_ms;
        capture->last_epoch_ms = capture->entries.last().epoch_ms;
    }
    return capture;
}

namespace {
QString cache_key(const QString& path, ProtocolVariant protocol,
                  qint64 file_mtime_ms, qint64 file_size) {
    return path + QLatin1Char('\n') + QString::number(int(protocol))
        + QLatin1Char('\n') + QString::number(file_mtime_ms)
        + QLatin1Char('\n') + QString::number(file_size);
}
}  // namespace

std::shared_ptr<const ParsedCapture> CaptureCache::find(
    const QString& canonical_path, ProtocolVariant protocol,
    qint64 file_mtime_ms, qint64 file_size) {
    QMutexLocker lock(&m_mutex);
    auto it = m_cache.find(cache_key(canonical_path, protocol,
                                     file_mtime_ms, file_size));
    if (it == m_cache.end()) return nullptr;
    auto alive = it->lock();
    if (!alive) m_cache.erase(it);
    return alive;
}

std::shared_ptr<const ParsedCapture> CaptureCache::insert(
    std::shared_ptr<const ParsedCapture> capture) {
    QMutexLocker lock(&m_mutex);
    const QString key = cache_key(capture->path, capture->protocol,
                                  capture->file_mtime_ms, capture->file_size);
    auto it = m_cache.find(key);
    if (it != m_cache.end()) {
        if (auto alive = it->lock()) return alive;
    }
    m_cache[key] = capture;
    return capture;
}
