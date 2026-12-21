/// @file capture_store.cpp
/// @brief 抓包文件解析实现(复刻主程序 DispatcherWorker + EntryBuilder 口径)
/// @details 落盘模式流式解析:逐帧建紧凑索引,重数据攒满 256 帧一块
///          经 pser::encode_block 压缩后追加写溢出文件,不累积全部
///          条目;拓扑回放与 TEI-MAC 学习在解析期增量进行。关落盘时
///          条目全驻内存(旧路径)。两条路径的索引与拓扑结果一致。
#include "name_index.h"
#include "capture_store.h"

#include "gw_2022_parser.h"
#include "gw_2026_parser.h"
#include "iprotocolparser.h"
#include "nw_2021_parser.h"
#include "nw_2026_parser.h"
#include "packetentry_serialize.h"   // pser::encode_block/decode_block(块压缩编码)
#include "playbackwriter.h"          // playback::next_delta_us(Delta 回退链)
#include "common/msdu_crc_state.h"   // msdu_crc_state/frame_crc_red(学习门控/标红判据)
#include "serialreader.h"
#include "zip_stream.h"   // ZIP 抓包透明解压
#include "topo_input.h"              // make_topo_frame_input(帧 → 拓扑回放输入)

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMutexLocker>
#include <QStandardPaths>
#include <QUuid>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <utility>
#ifdef __linux__
#include <malloc.h>  // malloc_trim:大解析后把空闲堆页归还系统
#endif
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

bool protocol_variant_of(const QString& name, ProtocolVariant& out) {
    if (name == QLatin1String("GW_2022")) { out = ProtocolVariant::GW_2022; return true; }
    if (name == QLatin1String("GW_2026")) { out = ProtocolVariant::GW_2026; return true; }
    if (name == QLatin1String("NW_2021")) { out = ProtocolVariant::NW_2021; return true; }
    if (name == QLatin1String("NW_2026")) { out = ProtocolVariant::NW_2026; return true; }
    return false;
}

QString frame_summary_of(const PacketEntry& e) {
    if (!e.accepted) return e.reason;
    if (!e.msdu.summary.isEmpty()) return e.msdu.summary;
    if (!e.beacon.summary.isEmpty()) return e.beacon.summary;
    return e.mpdu.frame_type_name();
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

/// @brief 单帧条目全驻内存估算(关落盘预算判定用,宁可高估不可低估):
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

/// @brief 单帧索引驻内存估算(落盘预算判定用):索引本体 + 分配开销 +
///        搜索文本/摘要(UTF-16)+ Orig TEI 旁表条目(非空时)。
///        约 100 B/帧 + 文本,比全条目估算低两个数量级。
qint64 estimate_index_bytes(const FrameIndex& ix, int orig_tei_count) {
    qint64 total = qint64(sizeof(FrameIndex)) + 64
        + qint64(ix.search_text.size() + ix.summary.size()) * 2;
    if (orig_tei_count > 0)
        total += 128 + qint64(orig_tei_count) * 8;  // 旁表哈希条目+两列向量
    return total;
}

/// @brief 字段树最高 severity(递归;空树为 0)
quint8 tree_max_severity(const QVector<MsduFieldNode>& tree) {
    quint8 best = 0;
    for (const MsduFieldNode& node : tree) {
        if (node.severity > best) best = node.severity;
        const quint8 child = tree_max_severity(node.children);
        if (child > best) best = child;
    }
    return best;
}

/// @brief 条目 → 紧凑索引(标红判据/最高 severity/MSDU 指纹哈希在此
///        算定,analyze 与异常扫描只读索引,不再逐块解压字段树/body)
FrameIndex make_frame_index(const PacketEntry& e) {
    FrameIndex ix;
    ix.epoch_ms = e.epoch_ms;
    ix.delta_us = e.delta_us;
    ix.net_id = e.mpdu.net_id;
    ix.length = int(e.raw_bytes.size());
    ix.msdu_src_tei = e.msdu.msdu_src_tei;
    ix.msdu_dst_tei = e.msdu.msdu_dst_tei;
    ix.msdu_send_type = e.msdu.msdu_send_type;
    ix.src_tei = e.mpdu.src_tei;
    ix.dst_tei = e.mpdu.dst_tei;
    ix.msdu_seq = e.msdu.msdu_seq;
    ix.frame_type = e.mpdu.frame_type;
    ix.protocol = e.protocol;
    ix.ack_rx_res = e.mpdu.ack_rx_res;
    ix.route_hops_left = e.msdu.route_hops_left;
    ix.accepted = e.accepted;
    ix.red = frame_crc_red(e);
    ix.is_rf = e.meta.is_rf;
    ix.msdu_present = e.msdu.present;
    ix.bc_flag = e.mpdu.bc_flag;
    ix.re_send_flag = e.mpdu.re_send_flag;
    ix.msdu_summary_present = e.accepted && !e.msdu.summary.isEmpty();
    ix.max_severity = qMax(tree_max_severity(e.msdu.tree),
                           tree_max_severity(e.beacon.tree));
    if (e.accepted && e.msdu.present && !e.msdu_body.isEmpty()) {
        const QByteArray digest = QCryptographicHash::hash(
            e.msdu_body, QCryptographicHash::Sha1);
        quint64 h = 0;
        for (int i = 0; i < 8; ++i)
            h = (h << 8) | quint8(digest.at(i));
        ix.msdu_fingerprint_hash = h ? h : 1;  // 0 保留为"无指纹"
    }
    ix.summary = frame_summary_of(e);
    ix.search_text = e.search_text;
    ix.name_set = e.name_set;
    return ix;
}

/// @brief Orig TEI 两列(去重保序,与 packet_filter::entry_orig_teis 同口径)
QPair<QVector<quint16>, QVector<quint16>> orig_teis_of(const PacketEntry& e) {
    QPair<QVector<quint16>, QVector<quint16>> out;
    for (const auto& p : e.msdu.orig_srcs)
        if (p.tei != 0 && !out.first.contains(p.tei)) out.first.append(p.tei);
    for (const auto& p : e.msdu.orig_dsts)
        if (p.tei != 0 && !out.second.contains(p.tei)) out.second.append(p.tei);
    return out;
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
        if (e.mpdu.frame_type == quint8(MpduFrameType::Beacon) && e.mpdu.beacon_cco_mac && beacon_crc_ok)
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

/// @brief 单帧拓扑回放(复刻 TopoReplayWorker::apply_frame 的内存段,
///        去掉 SQLite 持久化):事件 apply + 信道信息 + 介质/双模/重启采样。
///        TEI-MAC 学习只来自解析器已编码的 TopoEvent,不新增学习点。
///        解析期逐帧增量调用,结果缓存在抓包对象上。
void apply_entry_to_topology(QHash<quint32, TopoState>& states,
                             const PacketEntry& e) {
    // 与主程序 EntryBuilder::build 同口径:net_id!=0 即送拓扑,
    // 拒收帧不跳过(其媒介/双模采样同样计入)
    const TopoFrameInput f = make_topo_frame_input(e);
    if (f.net_id == 0) return;
    for (const TopoEvent& ev : f.events) {
        if (ev.kind == TopoEventKind::Other || ev.nid == 0) continue;
        TopoState& ts = states[ev.nid];
        if (ts.nid == 0) ts.nid = ev.nid;
        ts.apply(ev);
    }
    if (f.has_channel_info) {
        auto it = states.find(f.net_id);
        if (it != states.end())
            it->apply_channel_info(f.reporter_tei, f.channel_event);
    }
    if (f.msdu_present)
        ensure_restart_sample_state(states, f.net_id, f.restart_count);
    auto it = states.find(f.net_id);
    if (it == states.end()) return;
    TopoState& ts = it.value();
    if (ts.nid == 0) ts.nid = f.net_id;
    const quint16 tei = f.frame_src_tei ? f.frame_src_tei : f.frame_dst_tei;
    ts.note_frame_medium(tei, f.is_rf);
    ts.note_rf_capable(f.frame_src_tei, f.is_rf);
    if (f.msdu_present) {
        ts.note_restart_count(f.msdu_src_tei, f.is_rf, f.restart_count,
                              f.epoch_ms, f.frame_index);
        ts.note_restart_origin(f.net_id, f.msdu_src_tei, f.msdu_src_mac,
                               f.restart_count, f.epoch_ms,
                               f.frame_index, f.is_rf, true, f.frame_kind);
    }
    if (f.msdu_src_mac) {
        auto pit = ts.pending.find(f.msdu_src_mac);
        if (pit != ts.pending.end() && !pit.value().is_rf_known) {
            pit.value().is_rf = f.is_rf;
            pit.value().is_rf_known = true;
        }
    }
}

/// @brief 大解析结束/失败后归还空闲堆页(glibc 默认不还,RSS 会
///        停在峰值);仅 Linux,小解析不调用以免无谓开销
void trim_heap_if_large(qint64 estimated_bytes) {
#ifdef __linux__
    if (estimated_bytes >= 16LL * 1024 * 1024) ::malloc_trim(0);
#else
    (void)estimated_bytes;
#endif
}

// ---- 溢出文件底层 IO(定位读写,线程安全) ----
// POSIX:open(O_CREAT|O_EXCL,0600)+pwrite/pread;析构 close+unlink。
// Windows:CreateFile(FILE_FLAG_DELETE_ON_CLOSE|FILE_ATTRIBUTE_TEMPORARY|
// FILE_FLAG_OVERLAPPED,FILE_SHARE_READ|FILE_SHARE_DELETE) 保持 HANDLE
// 打开,WriteFile/ReadFile 带 OVERLAPPED 偏移定位读写(并发安全);
// 析构 CloseHandle 即删除(独占语义由
// CREATE_NEW+delete-on-close 保证,进程崩溃亦不留文件)。

/// @brief 在 dir 内建唯一溢出文件;成功填 path 与 fd/handle 之一
bool spill_create(const QString& dir, QString& path, int& fd, void*& handle,
                  QString& error) {
#ifdef _WIN32
    (void)fd;
#else
    (void)handle;
#endif
    const qint64 pid = QCoreApplication::applicationPid();
    for (int attempt = 0; attempt < 16; ++attempt) {
        const QString name = QStringLiteral("spill-%1-%2.spill")
            .arg(pid)
            .arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
        path = QDir(dir).filePath(name);
#ifdef _WIN32
        HANDLE h = ::CreateFileW(
            reinterpret_cast<const wchar_t*>(path.utf16()),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE
                | FILE_FLAG_OVERLAPPED,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            handle = h;
            return true;
        }
        if (::GetLastError() != ERROR_FILE_EXISTS) break;
#else
        fd = ::open(path.toLocal8Bit().constData(),
                    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) return true;
        if (errno != EEXIST) break;
#endif
    }
    error = QStringLiteral("cannot create spill file in %1").arg(dir);
    path.clear();
    return false;
}

/// @brief 定位写全量字节;失败返回 false
bool spill_write_at(int fd, void* handle, qint64 offset,
                    const QByteArray& data) {
    qint64 done = 0;
    while (done < data.size()) {
#ifdef _WIN32
        (void)fd;
        // FILE_FLAG_OVERLAPPED 句柄 + OVERLAPPED 偏移 = 定位写,
        // 不动共享文件指针,可并发;IO_PENDING 时等完成事件
        OVERLAPPED ov{};
        const qint64 pos = offset + done;
        ov.Offset = DWORD(pos & 0xFFFFFFFF);
        ov.OffsetHigh = DWORD(quint64(pos) >> 32);
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return false;
        DWORD written = 0;
        const DWORD want = DWORD(qMin<qint64>(data.size() - done,
                                              64LL * 1024 * 1024));
        BOOL ok = ::WriteFile(static_cast<HANDLE>(handle),
                              data.constData() + done, want, &written, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING)
            ok = ::GetOverlappedResult(static_cast<HANDLE>(handle), &ov,
                                       &written, TRUE);
        ::CloseHandle(ov.hEvent);
        if (!ok || written == 0) return false;
        done += written;
#else
        (void)handle;
        const ssize_t n = ::pwrite(fd, data.constData() + done,
                                   size_t(data.size() - done),
                                   off_t(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += n;
#endif
    }
    return true;
}

/// @brief 定位读恰好 length 字节;短读/失败返回空
QByteArray spill_read_at(int fd, void* handle, qint64 offset, qint64 length) {
    if (length <= 0 || length > qint64(1) << 31) return QByteArray();
    QByteArray data(int(length), Qt::Uninitialized);
    qint64 done = 0;
    while (done < length) {
#ifdef _WIN32
        (void)fd;
        OVERLAPPED ov{};
        const qint64 pos = offset + done;
        ov.Offset = DWORD(pos & 0xFFFFFFFF);
        ov.OffsetHigh = DWORD(quint64(pos) >> 32);
        ov.hEvent = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!ov.hEvent) return QByteArray();
        DWORD got = 0;
        const DWORD want = DWORD(qMin<qint64>(length - done,
                                              64LL * 1024 * 1024));
        BOOL ok = ::ReadFile(static_cast<HANDLE>(handle),
                             data.data() + done, want, &got, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING)
            ok = ::GetOverlappedResult(static_cast<HANDLE>(handle), &ov,
                                       &got, TRUE);
        ::CloseHandle(ov.hEvent);
        if (!ok || got == 0) return QByteArray();
        done += got;
#else
        (void)handle;
        const ssize_t n = ::pread(fd, data.data() + done,
                                  size_t(length - done),
                                  off_t(offset + done));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return QByteArray();
        done += n;
#endif
    }
    return data;
}

/// @brief 属主进程是否存活(陈旧溢出文件清理判定)
bool process_alive(qint64 pid) {
    if (pid <= 0) return false;
    if (pid == QCoreApplication::applicationPid()) return true;
#ifdef _WIN32
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                             DWORD(pid));
    if (!h) return ::GetLastError() != ERROR_INVALID_PARAMETER;
    DWORD code = 0;
    const bool alive = ::GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    ::CloseHandle(h);
    return alive;
#else
    if (::kill(pid_t(pid), 0) == 0) return true;
    return errno == EPERM;  // 存在但无权发信号
#endif
}

/// @brief 溢出写线程流水线:解析线程攒满一块投递,写线程独占做
///        encode_block 压缩+定位写,解析与压缩并行(打开耗时不再
///        串行叠加压缩)。有界队列背压:队列满时投递阻塞,内存中
///        至多 kQueueBlocks 块待写条目。首块时建文件(0600/
///        delete-on-close),配额判定在写前;任一步失败置 error,
///        后续投递立即失败,finish() 返回首个错误供 open 报错
///        (不返回部分结果)。结果字段(spill_path/fd/handle/blocks/
///        spill_bytes)只由写线程写,调用方 finish() join 后读取,
///        无数据竞争。析构兜底 join:stop 路径经解析线程 join 本
///        线程,不会 detach 泄漏。
struct SpillWriter {
    struct BlockInfo {
        qint64 offset = 0;
        qint64 length = 0;
        int frame_count = 0;
    };
    static constexpr size_t kQueueBlocks = 4;  ///< 待写块队列上限(背压)

    SpillWriter(QString dir, qint64 max_spill_bytes)
        : dir_(std::move(dir)), max_spill_bytes_(max_spill_bytes) {}
    ~SpillWriter() { finish(); }
    SpillWriter(const SpillWriter&) = delete;
    SpillWriter& operator=(const SpillWriter&) = delete;

    /// @brief 投递一块(移动语义);队列满阻塞等待(背压)。
    /// @param last_frame_index 块末帧序号(错误定位用)
    /// @return 已入队 true;写线程已出错 false(错误见 finish())
    bool submit(QVector<PacketEntry>&& block, int last_frame_index) {
        {
            std::unique_lock<std::mutex> lock(mutex_);
            not_full_.wait(lock, [&] {
                return queue_.size() < kQueueBlocks || failed_.load()
                    || closed_;
            });
            if (failed_.load() || closed_) return false;
            queue_.push_back(
                Item{std::move(block), last_frame_index});
            if (!started_) {
                started_ = true;
                thread_ = std::thread([this] { run(); });
            }
        }
        not_empty_.notify_one();
        return true;
    }

    /// @brief 关闭队列并 join 写线程(幂等);返回首个写错误(无则空)
    QString finish() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        not_empty_.notify_all();
        not_full_.notify_all();
        if (thread_.joinable()) thread_.join();
        return error_;
    }

    // 以下结果字段 finish() 后读取(写线程已 join)
    QString spill_path;
    int spill_fd = -1;
    void* spill_handle = nullptr;
    QVector<BlockInfo> blocks;
    qint64 spill_bytes = 0;

private:
    struct Item {
        QVector<PacketEntry> entries;
        int last_frame_index = 0;
    };

    void run() {
        while (true) {
            Item item;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                not_empty_.wait(lock, [&] {
                    return !queue_.empty() || closed_;
                });
                if (queue_.empty()) return;  // closed 且排空
                item = std::move(queue_.front());
                queue_.pop_front();
            }
            not_full_.notify_one();
            if (failed_.load()) continue;  // 已出错:只排空队列
            write_block(item);
            if (failed_.load()) not_full_.notify_all();
        }
    }

    void set_error(QString message) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (error_.isEmpty()) error_ = std::move(message);
        }
        failed_.store(true);
    }

    void write_block(const Item& item) {
        const QByteArray blob = pser::encode_block(item.entries);
        if (blob.isEmpty()) {
            set_error(QStringLiteral("spill encode failed at frame %1")
                         .arg(item.last_frame_index));
            return;
        }
        if (max_spill_bytes_ > 0
            && spill_bytes + blob.size() > max_spill_bytes_) {
            set_error(QStringLiteral(
                "capture exceeds the spill quota: spilled %1 bytes "
                "plus next block %2 over the %3 byte limit "
                "(max_spill_bytes) at frame %4; raise max_spill_bytes "
                "in the server config or set spill_to_disk=false to "
                "keep captures in memory")
                .arg(spill_bytes).arg(blob.size())
                .arg(max_spill_bytes_).arg(item.last_frame_index));
            return;
        }
        if (spill_path.isEmpty()) {
            if (dir_.isEmpty()) {
                set_error(QStringLiteral(
                    "spill_to_disk is enabled but no spill directory "
                    "is configured (spill_dir)"));
                return;
            }
            QString create_error;
            if (!spill_create(dir_, spill_path, spill_fd, spill_handle,
                              create_error)) {
                set_error(create_error);
                return;
            }
        }
        if (!spill_write_at(spill_fd, spill_handle, spill_bytes, blob)) {
            set_error(QStringLiteral(
                "spill write failed at frame %1 (disk full?)")
                .arg(item.last_frame_index));
            return;
        }
        blocks.append(BlockInfo{spill_bytes, blob.size(),
                                int(item.entries.size())});
        spill_bytes += blob.size();
    }

    QString dir_;
    qint64 max_spill_bytes_ = 0;
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::deque<Item> queue_;
    bool started_ = false;
    bool closed_ = false;
    QString error_;  ///< 首个写错误(set_error 锁内写,finish 后读)
    std::atomic<bool> failed_{false};  ///< 已出错标志(投递/排空快速判定)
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

ParsedCapture::~ParsedCapture() {
    if (memory_budget) memory_budget->release(budget_reserved_bytes);
#ifdef _WIN32
    if (spill_handle) {
        // delete-on-close:关 HANDLE 即删文件
        ::CloseHandle(static_cast<HANDLE>(spill_handle));
        spill_handle = nullptr;
    }
#else
    if (spill_fd >= 0) {
        ::close(spill_fd);
        spill_fd = -1;
    }
    if (!spill_path.isEmpty()) QFile::remove(spill_path);
#endif
    trim_heap_if_large(estimated_memory_bytes);
}

std::shared_ptr<const QVector<PacketEntry>> ParsedCapture::load_block(
    int block_no) const {
    if (block_no < 0 || block_no >= blocks.size()) return nullptr;
    const SpillBlock& block = blocks[block_no];
    const QByteArray blob = spill_read_at(spill_fd, spill_handle,
                                          block.offset, block.length);
    if (blob.size() != block.length) return nullptr;
    auto entries = std::make_shared<QVector<PacketEntry>>();
    if (!pser::decode_block(blob, *entries)) return nullptr;
    if (entries->size() != block.frame_count) return nullptr;
    // 序号连续性抽查:块首帧序号须与块位置吻合(防偏移表错位静默串帧)
    if (!entries->isEmpty()
        && entries->first().index != block_no * kSpillBlockFrames + 1)
        return nullptr;
    return entries;
}

std::shared_ptr<const QVector<PacketEntry>> ParsedCapture::cached_block(
    int block_no) const {
    {
        QMutexLocker lock(&block_cache_mutex);
        auto it = block_cache.find(block_no);
        if (it != block_cache.end()) {
            block_cache_lru.removeOne(block_no);
            block_cache_lru.append(block_no);  // 刷新为最新
            return it.value();
        }
    }
    // 块读在锁外进行:并发随机读互不阻塞,同块重复解码结果一致,
    // 后插入者覆盖先插入者(内容相同,无一致性问题)
    auto loaded = load_block(block_no);
    if (!loaded) return nullptr;
    QMutexLocker lock(&block_cache_mutex);
    if (!block_cache.contains(block_no)) {
        block_cache.insert(block_no, loaded);
        block_cache_lru.append(block_no);
        while (block_cache_lru.size() > kBlockCacheBlocks) {
            const int evict = block_cache_lru.takeFirst();
            block_cache.remove(evict);
        }
    } else {
        block_cache_lru.removeOne(block_no);
        block_cache_lru.append(block_no);
        loaded = block_cache.value(block_no);
    }
    return loaded;
}

bool ParsedCapture::entry_at(int zero_based, PacketEntry& out) const {
    if (zero_based < 0 || zero_based >= frame_count()) return false;
    if (!spilled) {
        if (zero_based >= entries.size()) return false;
        out = entries[zero_based];
        return true;
    }
    const int block_no = zero_based / kSpillBlockFrames;
    const auto block = cached_block(block_no);
    if (!block) return false;
    const int within = zero_based - block_no * kSpillBlockFrames;
    if (within >= block->size()) return false;
    out = (*block)[within];
    return true;
}

bool ParsedCapture::for_each_entry(
    const std::function<bool(const PacketEntry&)>& fn) const {
    if (!spilled) {
        for (const PacketEntry& e : entries)
            if (!fn(e)) return true;  // 回调主动停止不算失败
        return true;
    }
    // 顺序扫描逐块解码且不进 LRU:全量扫描不冲掉随机读缓存
    for (int b = 0; b < blocks.size(); ++b) {
        const auto block = load_block(b);
        if (!block) return false;
        for (const PacketEntry& e : *block)
            if (!fn(e)) return true;
    }
    return true;
}

std::shared_ptr<const QHash<quint32, TopoState>>
ParsedCapture::topology_states() const {
    QMutexLocker lock(&topology_mutex);
    if (topology_cache) return topology_cache;
    // 解析期已增量算好并缓存,正常不走此路;兜底首用时全量回放一次
    auto states = std::make_shared<QHash<quint32, TopoState>>();
    for_each_entry([&](const PacketEntry& e) {
        apply_entry_to_topology(*states, e);
        return true;
    });
    topology_cache = states;
    return topology_cache;
}

QString resolve_spill_dir(const QString& configured_dir,
                          const QString& config_path) {
    if (!configured_dir.trimmed().isEmpty())
        return QFileInfo(configured_dir.trimmed()).absoluteFilePath();
    const QString cache = QStandardPaths::writableLocation(
        QStandardPaths::CacheLocation);
    if (!cache.isEmpty())
        return QDir(cache).filePath(QStringLiteral("hplc-mcp-spill"));
    if (!config_path.isEmpty())
        return QDir(QFileInfo(config_path).absolutePath())
            .filePath(QStringLiteral("hplc-mcp-spill"));
    return QDir(QDir::tempPath()).filePath(QStringLiteral("hplc-mcp-spill"));
}

bool prepare_spill_dir(const QString& dir, QString& error) {
    const QFileInfo info(dir);
    if (!info.exists()) {
        if (!QDir().mkpath(dir)) {
            error = QStringLiteral("cannot create spill directory: %1")
                        .arg(dir);
            return false;
        }
        // 新建目录收紧为仅属主可访问(溢出文件含抓包原文)
        QFile::setPermissions(dir, QFileDevice::ReadOwner
                                       | QFileDevice::WriteOwner
                                       | QFileDevice::ExeOwner);
    } else if (!info.isDir()) {
        error = QStringLiteral("spill directory is not a directory: %1")
                    .arg(dir);
        return false;
    }
    // 启动清理陈旧溢出文件:属主进程已退出的删除;属主不明(文件名
    // 不合格式)且超过 24 小时的删除。本进程与存活进程的文件不动,
    // 同目录多实例并存时不误删对方在用文件(Windows delete-on-close
    // 文件本就不残留,此清理主要兜 POSIX 崩溃残留)。
    const qint64 stale_before_ms
        = QDateTime::currentMSecsSinceEpoch() - 24LL * 60 * 60 * 1000;
    const QFileInfoList files = QDir(dir).entryInfoList(
        {QStringLiteral("spill-*.spill")}, QDir::Files);
    for (const QFileInfo& f : files) {
        const QStringList parts = f.fileName().split(QLatin1Char('-'));
        bool pid_ok = false;
        const qint64 pid = parts.size() >= 3 ? parts.at(1).toLongLong(&pid_ok)
                                             : 0;
        const bool stale = pid_ok
            ? !process_alive(pid)
            : f.lastModified().toMSecsSinceEpoch() < stale_before_ms;
        if (stale) QFile::remove(f.absoluteFilePath());
    }
    // 可写探针:目录存在但不可写时启动即报错,不等解析中途刷块失败
    QString probe_path, probe_error;
    int probe_fd = -1;
    void* probe_handle = nullptr;
    if (!spill_create(dir, probe_path, probe_fd, probe_handle, probe_error)) {
        error = probe_error;
        return false;
    }
#ifdef _WIN32
    ::CloseHandle(static_cast<HANDLE>(probe_handle));  // delete-on-close
#else
    ::close(probe_fd);
    QFile::remove(probe_path);
#endif
    return true;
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
    QHash<quint32, TopoState> topology;
    int index_counter = 0;
    qint64 estimated_bytes = 0;
    qint64 reserved_bytes = 0;  ///< 已向全局预算预留(成功转交抓包,失败归还)
    QString limit_error;   // 非空=已超限/溢出失败中止,后续帧不再解析
    quint32 last_ntb = 0;
    bool have_last_ntb = false;
    QString read_error;
    QVector<PacketEntry> block_buf;  // 落盘待刷块(至多 256 帧)
    if (limits.spill_to_disk) block_buf.reserve(ParsedCapture::kSpillBlockFrames);

    // 落盘流水线:攒满一块投递写线程(压缩+写入并行于解析,有界
    // 队列背压);写错误经 finish() 传播到 open 结果。关落盘不建线程。
    std::unique_ptr<SpillWriter> writer;
    if (limits.spill_to_disk)
        writer = std::make_unique<SpillWriter>(limits.spill_dir,
                                               limits.max_spill_bytes);
    auto flush_block = [&]() {
        if (block_buf.isEmpty() || !limit_error.isEmpty()) return;
        QVector<PacketEntry> block;
        block.swap(block_buf);
        block_buf.reserve(ParsedCapture::kSpillBlockFrames);
        if (!writer->submit(std::move(block), index_counter))
            limit_error = writer->finish();  // 写线程首个错误,中止解析
    };

    ReaderWorker reader;
    // ZIP 透明解压:解压量上限与单文件上限同口径(max_capture_bytes)
    reader.set_file_device_factory(
        [cap = limits.max_uncompressed_bytes](const QString& path, QString* err) {
            return zipstream::open_maybe_zip(path, cap, err);
        });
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
            e.name_set = name_index::set_id_for_entry(e);
            FrameIndex ix = make_frame_index(e);
            auto orig = orig_teis_of(e);
            const int orig_count = int(orig.first.size() + orig.second.size());
            const qint64 entry_bytes = limits.spill_to_disk
                ? estimate_index_bytes(ix, orig_count)
                : estimate_entry_bytes(e);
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
            apply_entry_to_topology(topology, e);
            if (orig_count > 0)
                capture->orig_teis.insert(e.index - 1, std::move(orig));
            capture->index.append(std::move(ix));
            if (limits.spill_to_disk) {
                block_buf.append(std::move(e));
                if (block_buf.size() >= ParsedCapture::kSpillBlockFrames)
                    flush_block();
            } else {
                capture->entries.append(std::move(e));
            }
        }, Qt::DirectConnection);
    QObject::connect(&reader, &ReaderWorker::error_occurred, &reader,
                     [&](QString err) { read_error = err; },
                     Qt::DirectConnection);

    ReaderConfig cfg;
    cfg.mode = ReaderMode::FilePlayback;
    cfg.file_path = canonical_path;
    reader.start_reading(cfg);   // 同步读完整个文件后返回
    if (limit_error.isEmpty()) flush_block();  // 末块(不足 256 帧)
    if (writer) {
        // join 写线程(排空队列)后才读结果字段并转交抓包;写错误
        // 传播为 open 失败,已写文件随 capture 析构删除
        const QString write_error = writer->finish();
        if (limit_error.isEmpty() && !write_error.isEmpty())
            limit_error = write_error;
        capture->spill_path = writer->spill_path;
        capture->spill_fd = writer->spill_fd;
        capture->spill_handle = writer->spill_handle;
        capture->spill_bytes = writer->spill_bytes;
        capture->spilled = !writer->blocks.isEmpty();
        for (const SpillWriter::BlockInfo& b : writer->blocks) {
            ParsedCapture::SpillBlock block;
            block.offset = b.offset;
            block.length = b.length;
            block.frame_count = b.frame_count;
            capture->blocks.append(block);
        }
        writer.reset();
    }

    if (!limit_error.isEmpty()) {
        error = limit_error;
        // 预留与溢出文件随 capture 析构归还/删除(先转交再销毁,口径单一)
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
    // 读错误(含 ZIP CRC 损坏)即使已解析出帧也整包失败,不静默交付残缺数据
    if (!read_error.isEmpty()) {
        error = read_error;
        capture.reset();
        trim_heap_if_large(estimated_bytes);
        return nullptr;
    }
    trim_heap_if_large(estimated_bytes);  // 解析期临时分配归还系统
    capture->mac_tei = learner.mac_tei;
    capture->topology_cache
        = std::make_shared<const QHash<quint32, TopoState>>(
            std::move(topology));
    if (!capture->index.isEmpty()) {
        capture->first_epoch_ms = capture->index.first().epoch_ms;
        capture->last_epoch_ms = capture->index.last().epoch_ms;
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
