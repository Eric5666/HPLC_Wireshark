/// @file mcp_server.cpp
/// @brief MCP Streamable HTTP 服务器实现
/// @details 传输:MCP Streamable HTTP(官方,兼容优先)。POST /mcp 承载
///          JSON-RPC 2.0;initialize 时发 Mcp-Session-Id,后续请求须带此头;
///          GET /mcp 本期无服务器推送流,返回 405;DELETE /mcp 终止会话。
///          登录门控:initialize/ping/tools/list 与 login 工具可在登录前调用,
///          其余工具须先 login 成功(句柄隔离见 McpSession);或 initialize
///          带请求头密码(Authorization Bearer / X-Hplc-Password +
///          X-Hplc-User)自动登录,供 magpie 资源库/路由统一入口。
#include "mcp_server.h"

#include "admin_page.h"

// frame_crc_red 标红判据在解析期算入帧索引(capture_store),工具扫描只读索引
#include "packet_filter.h"           // 显示过滤引擎(与 UI 共用)
#include "topo_state.h"              // 拓扑状态模型(纯 QtCore,无 QtSql)

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDirIterator>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QSslSocket>
#include <QTcpSocket>
#include <QUrl>
#include <QUuid>
#include <algorithm>
#include <cmath>
#include <iterator>
#include <thread>

namespace {

constexpr int kMaxHeaderBytes = 64 * 1024;
constexpr int kMaxBodyBytes = 16 * 1024 * 1024;
constexpr int kMaxTreeNodes = 5000;   ///< 单帧字段树节点上限(防灌满 agent 上下文)
constexpr int kMaxQueuedRequests = 16;      ///< 单连接 pipeline 排队上限
constexpr qint64 kConnectionIdleMs = 120 * 1000;  ///< 连接无字节空闲上限
const char* kServerName = "hplc-wireshark-mcp";
const char* kServerVersion = "0.1.0";
const char* kLatestProtocol = "2025-06-18";

/// @brief 字段树节点 severity(bplcframe.h MsduFieldNode::severity:0无 1提示 2警告 3错误)
enum class FieldSeverity : quint8 { None = 0, Hint = 1, Warning = 2, Error = 3 };
/// @brief MSDU 发送类型(bplcframe.h MsduInfo::msdu_send_type:0单播 1全网广播 2本地广播 3代理广播;-1无)
enum class MsduSendType : int {
    None = -1, Unicast = 0, GlobalBroadcast = 1, LocalBroadcast = 2, ProxyBroadcast = 3
};

/// @brief TLS 监听:入站连接包 QSslSocket 并启动加密握手
class TlsTcpServer : public QTcpServer {
public:
    QSslConfiguration ssl_config;
protected:
    void incomingConnection(qintptr descriptor) override {
        auto* socket = new QSslSocket(this);
        if (!socket->setSocketDescriptor(descriptor)) {
            socket->deleteLater();
            return;
        }
        socket->setSslConfiguration(ssl_config);
        addPendingConnection(socket);
        socket->startServerEncryption();
    }
};

QString protocol_name_of(quint8 entry_protocol) {
    switch (quint8(entry_protocol & ~kProtocolPluginBit)) {  // 掩掉插件位(bplcframe.h kProtocolPluginBit)
        case kProtocolGw2022: return QStringLiteral("GW_2022");
        case kProtocolNw2021: return QStringLiteral("NW_2021");
        case kProtocolGw2026: return QStringLiteral("GW_2026");
        case kProtocolNw2026: return QStringLiteral("NW_2026");
        default: return QStringLiteral("UNKNOWN");
    }
}

/// @brief 帧型名(与 MpduInfo::frame_type_name 同口径,索引扫描用)
QString frame_type_name_of(quint8 frame_type) {
    MpduInfo mpdu;
    mpdu.frame_type = frame_type;
    return mpdu.frame_type_name();
}

/// @brief 帧行 JSON(只读紧凑索引,落盘/全内存两模式输出一致);
///        index 为 1 起帧序号
QJsonObject frame_row_json(const FrameIndex& ix, int index) {
    QJsonObject row;
    row[QStringLiteral("index")] = index;
    row[QStringLiteral("epoch_ms")] = double(ix.epoch_ms);
    row[QStringLiteral("delta_us")] = double(ix.delta_us);
    row[QStringLiteral("protocol")] = protocol_name_of(ix.protocol);
    row[QStringLiteral("frame_type")] = frame_type_name_of(ix.frame_type);
    row[QStringLiteral("summary")] = ix.summary;
    row[QStringLiteral("accepted")] = ix.accepted;
    if (!ix.accepted) row[QStringLiteral("reason")] = ix.summary;
    row[QStringLiteral("red")] = ix.red;
    row[QStringLiteral("src_tei")] = int(ix.src_tei);
    row[QStringLiteral("dst_tei")] = int(ix.dst_tei);
    row[QStringLiteral("net_id")] = double(ix.net_id);
    row[QStringLiteral("length")] = ix.length;
    row[QStringLiteral("is_rf")] = ix.is_rf;
    return row;
}

/// @brief 字段树节点 → JSON(递归;budget 为剩余节点额度,耗尽置 truncated)
QJsonObject field_node_json(const MsduFieldNode& node, int& budget,
                            bool& truncated) {
    QJsonObject obj;
    obj[QStringLiteral("name")] = node.name;
    obj[QStringLiteral("value")] = node.value;
    obj[QStringLiteral("severity")] = int(node.severity);
    obj[QStringLiteral("rel_start")] = node.rel_start;
    obj[QStringLiteral("rel_len")] = node.rel_len;
    if (!node.children.isEmpty()) {
        QJsonArray children;
        for (const MsduFieldNode& child : node.children) {
            if (budget <= 0) { truncated = true; break; }
            --budget;
            children.append(field_node_json(child, budget, truncated));
        }
        obj[QStringLiteral("children")] = children;
    }
    return obj;
}

QJsonArray field_tree_json(const QVector<MsduFieldNode>& tree, bool& truncated) {
    int budget = kMaxTreeNodes;
    QJsonArray out;
    for (const MsduFieldNode& node : tree) {
        if (budget <= 0) { truncated = true; break; }
        --budget;
        out.append(field_node_json(node, budget, truncated));
    }
    return out;
}

QJsonObject count_map_json(const QHash<QString, int>& counts) {
    QJsonObject obj;
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it)
        obj[it.key()] = it.value();
    return obj;
}

/// @brief 抓包级统计(open_capture/capture_summary 共用)
QJsonObject capture_stats_json(const ParsedCapture& capture) {
    int accepted = 0, red = 0, msdu_present = 0;
    QHash<QString, int> frame_types, protocols, reject_reasons;
    for (const FrameIndex& ix : capture.index) {
        if (ix.accepted) {
            ++accepted;
            frame_types[frame_type_name_of(ix.frame_type)]++;
            protocols[protocol_name_of(ix.protocol)]++;
            if (ix.msdu_present) ++msdu_present;
        } else {
            reject_reasons[ix.summary]++;  // 拒收行 summary 即拒收原因
        }
        if (ix.red) ++red;
    }
    QJsonObject obj;
    obj[QStringLiteral("path")] = capture.path;
    obj[QStringLiteral("protocol")] = capture.protocol_name;
    obj[QStringLiteral("frame_count")] = capture.frame_count();
    obj[QStringLiteral("estimated_memory_bytes")]
        = double(capture.estimated_memory_bytes);
    obj[QStringLiteral("spill_bytes")] = double(capture.spill_bytes);
    obj[QStringLiteral("accepted")] = accepted;
    obj[QStringLiteral("rejected")] = capture.frame_count() - accepted;
    obj[QStringLiteral("red_frames")] = red;
    obj[QStringLiteral("msdu_present")] = msdu_present;
    obj[QStringLiteral("first_epoch_ms")] = double(capture.first_epoch_ms);
    obj[QStringLiteral("last_epoch_ms")] = double(capture.last_epoch_ms);
    obj[QStringLiteral("frame_types")] = count_map_json(frame_types);
    obj[QStringLiteral("protocols")] = count_map_json(protocols);
    if (!reject_reasons.isEmpty())
        obj[QStringLiteral("reject_reasons")] = count_map_json(reject_reasons);
    return obj;
}

/// @brief MAC 格式化:帧内字节序,低字节为首字节(与 topo_window 同口径)
QString format_mac(quint64 v) {
    QStringList parts;
    for (int i = 0; i < 6; ++i)
        parts.append(QStringLiteral("%1").arg((v >> (8 * i)) & 0xFF, 2, 16,
                                              QLatin1Char('0')));
    return parts.join(QLatin1Char(':')).toUpper();
}

/// @brief 字段树中首个 severity>=2 节点(深度优先);无则返回空名
bool first_severe_node(const QVector<MsduFieldNode>& tree, QString& name,
                       QString& value, int& severity) {
    for (const MsduFieldNode& node : tree) {
        if (node.severity >= quint8(FieldSeverity::Warning)) {
            name = node.name;
            value = node.value;
            severity = node.severity;
            return true;
        }
        if (first_severe_node(node.children, name, value, severity))
            return true;
    }
    return false;
}

/// ---- analyze_capture 三段分析(统计/冲突推断/路径追踪) ----
/// 口径:成功=accepted 且未标红(frame_crc_red 唯一判据);广播帧=
/// 信标帧,或目的 TEI=广播(0xFFF),或 SOF 广播标志,或 MSDU 发送类型
/// 非单播(1 全网/2 本地/3 代理广播)。冲突段全为推断,非实测。
bool is_broadcast_frame(const FrameIndex& ix) {
    return ix.accepted
        && (ix.frame_type == quint8(MpduFrameType::Beacon) || ix.dst_tei == kTeiBroadcast
            || ix.bc_flag
            || (ix.msdu_present && ix.msdu_send_type > int(MsduSendType::Unicast)));
}

double rate_of(int ok, int total) {
    return total > 0 ? double(ok) / total : 0.0;
}

/// @brief 周期统计:间隔序列 → 均值/中位/最小/最大/标准差/抖动/缺周期估计
QJsonObject period_stats_json(const QVector<qint64>& epochs_ms,
                              const QVector<int>& indices) {
    QJsonObject obj;
    obj[QStringLiteral("count")] = epochs_ms.size();
    if (!epochs_ms.isEmpty()) {
        obj[QStringLiteral("first_index")] = indices.first();
        obj[QStringLiteral("last_index")] = indices.last();
        obj[QStringLiteral("first_epoch_ms")] = double(epochs_ms.first());
        obj[QStringLiteral("last_epoch_ms")] = double(epochs_ms.last());
    }
    if (epochs_ms.size() < 2) return obj;
    QVector<double> gaps;
    for (int i = 1; i < epochs_ms.size(); ++i)
        gaps.append(double(epochs_ms[i] - epochs_ms[i - 1]));
    QVector<double> sorted = gaps;
    std::sort(sorted.begin(), sorted.end());
    const double median = sorted.size() % 2
        ? sorted[sorted.size() / 2]
        : (sorted[sorted.size() / 2 - 1] + sorted[sorted.size() / 2]) / 2.0;
    double sum = 0;
    for (double g : gaps) sum += g;
    const double mean = sum / gaps.size();
    double var = 0;
    for (double g : gaps) var += (g - mean) * (g - mean);
    const double stddev = std::sqrt(var / gaps.size());
    int missing = 0;
    if (median > 0)
        for (double g : gaps)
            if (g > 1.5 * median)
                missing += int(std::llround(g / median)) - 1;
    obj[QStringLiteral("period_mean_ms")] = mean;
    obj[QStringLiteral("period_median_ms")] = median;
    obj[QStringLiteral("period_min_ms")] = sorted.first();
    obj[QStringLiteral("period_max_ms")] = sorted.last();
    obj[QStringLiteral("period_stddev_ms")] = stddev;
    obj[QStringLiteral("jitter_ms")] = stddev;  // 抖动以间隔标准差计
    obj[QStringLiteral("missing_periods_est")] = missing;
    return obj;
}

struct BucketAgg {
    int frames = 0, accepted = 0, red = 0, ok = 0;
    int ack_total = 0, ack_fail = 0, retrans = 0;
    QVector<int> evidence;   // 标红/拒收帧号(封顶)
};

/// @brief 时间分桶:以首帧时刻为原点,bucket_seconds 一桶
QHash<int, BucketAgg> bucketize(const ParsedCapture& capture,
                                int bucket_seconds,
                                const QSet<int>& retrans_indices) {
    QHash<int, BucketAgg> buckets;
    const qint64 origin = capture.first_epoch_ms;
    const qint64 width = qint64(bucket_seconds) * 1000;
    for (int i = 0; i < capture.index.size(); ++i) {
        const FrameIndex& ix = capture.index[i];
        const int b = width > 0 && ix.epoch_ms >= origin
            ? int((ix.epoch_ms - origin) / width) : 0;
        BucketAgg& agg = buckets[b];
        ++agg.frames;
        if (ix.accepted) ++agg.accepted;
        if (ix.red) ++agg.red;
        if (ix.accepted && !ix.red) ++agg.ok;
        if (ix.accepted && ix.frame_type == quint8(MpduFrameType::Ack)) {
            ++agg.ack_total;
            if (ix.ack_rx_res != quint8(AckRxRes::AllOk)) ++agg.ack_fail;
        }
        if (retrans_indices.contains(i + 1)) ++agg.retrans;
        if ((!ix.accepted || ix.red) && agg.evidence.size() < 20)
            agg.evidence.append(i + 1);
    }
    return buckets;
}

/// @brief 重传估计:同源 TEI + 同 MSDU 序号 + 同摘要在短窗内重复出现,
///        或 SOF 重发标志置位。返回重传帧号集合(首发不计)。
QSet<int> retransmission_indices(const ParsedCapture& capture,
                                 qint64 window_ms = 10000) {
    QSet<int> out;
    QHash<QString, qint64> seen;   // 键 → 上次时刻
    for (int i = 0; i < capture.index.size(); ++i) {
        const FrameIndex& ix = capture.index[i];
        if (!ix.accepted) continue;
        if (ix.re_send_flag) out.insert(i + 1);
        if (!ix.msdu_present) continue;
        // 重传键用 MSDU 摘要原文:索引 summary 仅在 msdu_summary_present
        // 时即 MSDU 摘要,否则 MSDU 摘要为空串(见 FrameIndex 注释)
        const QString key = QStringLiteral("%1|%2|%3|%4")
            .arg(ix.src_tei).arg(ix.msdu_seq)
            .arg(ix.msdu_src_tei)
            .arg(ix.msdu_summary_present ? ix.summary : QString());
        auto it = seen.find(key);
        if (it != seen.end() && ix.epoch_ms - it.value() <= window_ms
            && ix.epoch_ms >= it.value())
            out.insert(i + 1);
        seen[key] = ix.epoch_ms;
    }
    return out;
}

/// @brief MSDU 指纹分组键:body 哈希(索引预存)+ 原始源/目的 TEI +
///        序号(跨跳不变部分),全读 FrameIndex,不解压溢出块。
///        局限:同内容周期报文会同指纹,靠拆段条件辅助判读,结果中明示。
struct FingerprintKey {
    quint64 hash = 0;
    qint32 src_tei = -1;
    qint32 dst_tei = -1;
    quint16 seq = 0;
    bool operator==(const FingerprintKey& o) const {
        return hash == o.hash && src_tei == o.src_tei
            && dst_tei == o.dst_tei && seq == o.seq;
    }
    bool operator!=(const FingerprintKey& o) const { return !(*this == o); }
    bool operator<(const FingerprintKey& o) const {
        if (hash != o.hash) return hash < o.hash;
        if (src_tei != o.src_tei) return src_tei < o.src_tei;
        if (dst_tei != o.dst_tei) return dst_tei < o.dst_tei;
        return seq < o.seq;
    }
};
inline size_t qHash(const FingerprintKey& k, size_t seed = 0) {
    quint64 h = k.hash + 0x9e3779b97f4a7c15ULL + seed;
    h ^= (quint64(quint32(k.src_tei)) << 32 | quint32(k.dst_tei))
        + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= quint64(k.seq) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return size_t(h);
}
FingerprintKey fingerprint_of(const FrameIndex& ix) {
    return FingerprintKey{ix.msdu_fingerprint_hash, ix.msdu_src_tei,
                          ix.msdu_dst_tei, ix.msdu_seq};
}

/// @brief 路径一跳的轻量记录(指纹分组时从条目摘出,余下字段查索引)
struct HopRef {
    int index = 0;              ///< 1 起帧序号
    qint64 epoch_ms = 0;
    quint16 src_tei = 0;
    quint8 route_hops_left = kRouteHopsUnknown;
};

QJsonObject hop_json(const ParsedCapture& capture, const HopRef& hop_ref,
                     qint64 prev_epoch_ms) {
    const FrameIndex& ix = capture.index[hop_ref.index - 1];
    QJsonObject hop;
    hop[QStringLiteral("index")] = hop_ref.index;
    hop[QStringLiteral("epoch_ms")] = double(hop_ref.epoch_ms);
    if (prev_epoch_ms >= 0)
        hop[QStringLiteral("delta_from_prev_ms")]
            = double(hop_ref.epoch_ms - prev_epoch_ms);
    hop[QStringLiteral("frame_type")] = frame_type_name_of(ix.frame_type);
    hop[QStringLiteral("src_tei")] = int(ix.src_tei);
    hop[QStringLiteral("dst_tei")] = int(ix.dst_tei);
    hop[QStringLiteral("orig_src_tei")] = ix.msdu_src_tei;
    hop[QStringLiteral("orig_dst_tei")] = ix.msdu_dst_tei;
    hop[QStringLiteral("route_hops_left")]
        = ix.route_hops_left == kRouteHopsUnknown
              ? QJsonValue() : QJsonValue(int(ix.route_hops_left));
    hop[QStringLiteral("summary")] = ix.summary;
    return hop;
}

const char* http_status_text(HttpStatus status) {
    switch (status) {
        case HttpStatus::Ok: return "OK";
        case HttpStatus::Accepted: return "Accepted";
        case HttpStatus::Found: return "Found";
        case HttpStatus::BadRequest: return "Bad Request";
        case HttpStatus::Unauthorized: return "Unauthorized";
        case HttpStatus::Forbidden: return "Forbidden";
        case HttpStatus::NotFound: return "Not Found";
        case HttpStatus::MethodNotAllowed: return "Method Not Allowed";
        case HttpStatus::PayloadTooLarge: return "Payload Too Large";
        case HttpStatus::TooManyRequests: return "Too Many Requests";
        case HttpStatus::InternalServerError: return "Internal Server Error";
        case HttpStatus::ServiceUnavailable: return "Service Unavailable";
        default: return "Status";
    }
}

/// @brief 用户名清洗:去首尾空白后非空、至多 64 字符、无控制字符
///        (含换行,防审计日志注入);不合返回 false
bool sanitize_username(const QString& raw, QString& out) {
    out = raw.trimmed();
    if (out.isEmpty() || out.size() > 64) return false;
    for (const QChar c : out) {
        const ushort u = c.unicode();
        if (u < 0x20 || (u >= 0x7f && u <= 0x9f)) return false;
    }
    return true;
}

}  // namespace

struct McpServer::Connection {
    QTcpSocket* socket = nullptr;
    QByteArray buffer;             ///< 未消费的入站字节
    bool busy = false;             ///< 异步工具处理中(同连接请求排队)
    qint64 last_activity_ms = 0;   ///< 最近收到字节时刻(空闲超时判定)
    struct QueuedRequest {
        QString method;
        QString path;
        QString query;
        QHash<QString, QString> headers;
        QByteArray body;
        QString http_version;
    };
    QVector<QueuedRequest> queue;
};

McpServer::McpServer(ServerConfig cfg, QObject* parent)
    : QObject(parent), m_cfg(std::move(cfg)) {
    m_memory_budget->limit_bytes = m_cfg.max_total_capture_memory_bytes;
    connect(&m_sweep_timer, &QTimer::timeout, this, &McpServer::sweep_sessions);
    // 连接空闲超时靠此扫除,间隔须远小于 120s;未登录会话短超时
    // 配置得更小时扫除间隔随之收紧(下限 1s)
    int sweep_ms = 10 * 1000;
    if (m_cfg.unauth_session_idle_timeout_sec > 0)
        sweep_ms = qBound(1000, m_cfg.unauth_session_idle_timeout_sec * 500,
                          sweep_ms);
    m_sweep_timer.start(sweep_ms);
}

McpServer::~McpServer() { stop(); }

void McpServer::prune_parse_tasks() {
    for (auto it = m_parse_tasks.begin(); it != m_parse_tasks.end();) {
        if ((*it)->done.load()) {
            if ((*it)->thread.joinable()) (*it)->thread.join();
            it = m_parse_tasks.erase(it);
        } else {
            ++it;
        }
    }
}

void McpServer::stop() {
    if (m_shutting_down) {
        // 析构路径二次进入:仍须确保线程全部 join
        for (auto& task : m_parse_tasks)
            if (task->thread.joinable()) task->thread.join();
        m_parse_tasks.clear();
        return;
    }
    m_shutting_down = true;
    m_sweep_timer.stop();
    if (m_tcp) m_tcp->close();
    // 先断开全部连接(回调排队请求不再处理),再等待解析线程:
    // 工作线程只做解析 + QueuedConnection 投递,join 不会死锁;
    // 投递到本对象的事件在 QObject 析构时被移除,QPointer 再兜底。
    for (auto it = m_conns.begin(); it != m_conns.end(); ++it) {
        QTcpSocket* socket = it.key();
        socket->disconnect(this);
        socket->abort();
    }
    m_conns.clear();
    for (auto& task : m_parse_tasks)
        if (task->thread.joinable()) task->thread.join();
    m_parse_tasks.clear();
}

bool McpServer::start(QString& error) {
    if (m_cfg.spill_to_disk) {
        // 落盘目录启动即备好并清理陈旧溢出文件:目录不可用则拒绝
        // 启动(否则每个 open_capture 都在解析中途失败,更难排查)
        m_spill_dir = resolve_spill_dir(m_cfg.spill_dir, m_cfg.config_path);
        if (!prepare_spill_dir(m_spill_dir, error)) return false;
    }
    if (m_cfg.password_hash.isEmpty()) {
        error = QStringLiteral(
            "no connection password configured (set password_hash in config "
            "or pass --password); refusing to start an open server");
        return false;
    }
    if (!m_cfg.listen_is_loopback() && !m_cfg.tls_enabled()
        && !m_cfg.allow_plain_external) {
        error = QStringLiteral(
            "plain HTTP on non-loopback address %1 refused: configure TLS "
            "(tls_cert_path/tls_key_path) or pass --insecure-allow-plain-external")
            .arg(m_cfg.listen_address);
        return false;
    }
    if (m_cfg.tls_enabled()) {
        QFile cert_file(m_cfg.tls_cert_path);
        QFile key_file(m_cfg.tls_key_path);
        if (!cert_file.open(QIODevice::ReadOnly)
            || !key_file.open(QIODevice::ReadOnly)) {
            error = QStringLiteral("cannot read TLS cert/key file");
            return false;
        }
        QSslCertificate cert(&cert_file, QSsl::Pem);
        QSslKey key(&key_file, QSsl::Rsa, QSsl::Pem);
        if (key.isNull()) {   // RSA 不合再试 EC 密钥
            key_file.seek(0);
            key = QSslKey(&key_file, QSsl::Ec, QSsl::Pem);
        }
        if (cert.isNull() || key.isNull()) {
            error = QStringLiteral("invalid TLS cert/key (PEM expected, RSA or EC key)");
            return false;
        }
        auto* tls = new TlsTcpServer();
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setLocalCertificate(cert);
        ssl.setPrivateKey(key);
        ssl.setProtocol(QSsl::TlsV1_2OrLater);
        tls->ssl_config = ssl;
        m_tcp = tls;
    } else {
        m_tcp = new QTcpServer(this);
    }
    m_tcp->setParent(this);
    connect(m_tcp, &QTcpServer::newConnection, this, &McpServer::on_new_connection);
    const QHostAddress addr = (m_cfg.listen_address == QLatin1String("localhost"))
        ? QHostAddress(QHostAddress::LocalHost)
        : QHostAddress(m_cfg.listen_address);
    if (addr.isNull()) {
        error = QStringLiteral("invalid listen address: %1").arg(m_cfg.listen_address);
        return false;
    }
    if (!m_cfg.admin_ticket.isEmpty())
        m_admin_ticket_expiry_ms
            = QDateTime::currentMSecsSinceEpoch() + 5 * 60 * 1000;
    if (m_cfg.admin_password_hash.isEmpty())
        qWarning().noquote() << QStringLiteral(
            "[mcp] admin page disabled: no admin_password_hash configured");
    if (!m_tcp->listen(addr, m_cfg.port)) {
        error = QStringLiteral("listen failed on %1:%2: %3")
                    .arg(m_cfg.listen_address).arg(m_cfg.port)
                    .arg(m_tcp->errorString());
        return false;
    }
    return true;
}

quint16 McpServer::server_port() const {
    return m_tcp ? m_tcp->serverPort() : 0;
}

QString McpServer::server_address() const {
    return m_tcp ? m_tcp->serverAddress().toString() : QString();
}

void McpServer::on_new_connection() {
    while (QTcpSocket* socket = m_tcp->nextPendingConnection()) {
        if (m_shutting_down) { socket->abort(); socket->deleteLater(); continue; }
        if (m_cfg.max_connections > 0
            && m_conns.size() >= m_cfg.max_connections) {
            // 超连接上限:明文(或已加密)回 503 后关闭;TLS 握手未完
            // 无法写 HTTP,直接断开
            auto* ssl = qobject_cast<QSslSocket*>(socket);
            if (ssl && !ssl->isEncrypted()) {
                socket->abort();
                socket->deleteLater();
            } else {
                connect(socket, &QTcpSocket::disconnected, socket,
                        &QObject::deleteLater);
                send_response(socket, HttpStatus::ServiceUnavailable,
                              QByteArray("{\"error\":\"too many connections\"}"),
                              QString(), true);
            }
            continue;
        }
        auto conn = std::make_shared<Connection>();
        conn->socket = socket;
        conn->last_activity_ms = QDateTime::currentMSecsSinceEpoch();
        m_conns[socket] = conn;
        connect(socket, &QTcpSocket::readyRead, this,
                [this, socket] { on_ready_read(socket); });
        connect(socket, &QTcpSocket::disconnected, this,
                [this, socket] { on_disconnected(socket); });
    }
}

void McpServer::on_disconnected(QTcpSocket* socket) {
    m_conns.remove(socket);
    socket->deleteLater();
}

void McpServer::on_ready_read(QTcpSocket* socket) {
    auto it = m_conns.find(socket);
    if (it == m_conns.end()) return;
    Connection& conn = **it;
    conn.last_activity_ms = QDateTime::currentMSecsSinceEpoch();
    conn.buffer += socket->readAll();

    // 增量解析 HTTP 请求(支持 keep-alive 顺序多请求与 chunked 请求体)
    while (true) {
        const int header_end = conn.buffer.indexOf("\r\n\r\n");
        if (header_end < 0) {
            if (conn.buffer.size() > kMaxHeaderBytes) socket->abort();
            return;
        }
        const QString head = QString::fromLatin1(conn.buffer.left(header_end));
        const QStringList lines = head.split(QStringLiteral("\r\n"));
        const QStringList request_line = lines.value(0).split(QLatin1Char(' '));
        if (request_line.size() < 2) { socket->abort(); return; }
        const QString method = request_line[0];
        QString path = request_line[1];
        const QString http_version = request_line.value(2);
        QString query;
        const int query_pos = path.indexOf(QLatin1Char('?'));
        if (query_pos >= 0) {
            query = path.mid(query_pos + 1);
            path = path.left(query_pos);
        }
        QHash<QString, QString> headers;
        // 重复头计数:QHash 会折叠同名头,须在解析时数清(防请求走私)
        QHash<QString, int> header_counts;
        bool malformed_header = false;
        for (int i = 1; i < lines.size(); ++i) {
            const int colon = lines[i].indexOf(QLatin1Char(':'));
            if (colon <= 0) { malformed_header = true; break; }
            const QString name = lines[i].left(colon).trimmed().toLower();
            if (name.isEmpty() || name.contains(QLatin1Char(' '))
                || name.contains(QLatin1Char('\t'))) {
                malformed_header = true;
                break;
            }
            ++header_counts[name];
            headers[name] = lines[i].mid(colon + 1).trimmed();
        }
        auto reject400 = [&] {
            send_response(socket, HttpStatus::BadRequest, QByteArray(), QString(), true);
        };
        // 请求边界严格校验:重复 Content-Length/Transfer-Encoding、
        // 两者同现、未知 Transfer-Encoding 一律 400 断开
        const bool has_cl = header_counts.contains(
            QStringLiteral("content-length"));
        const bool has_te = header_counts.contains(
            QStringLiteral("transfer-encoding"));
        if (malformed_header
            || header_counts.value(QStringLiteral("content-length")) > 1
            || header_counts.value(QStringLiteral("transfer-encoding")) > 1
            || header_counts.value(QStringLiteral("authorization")) > 1
            || header_counts.value(QStringLiteral("x-hplc-password")) > 1
            || header_counts.value(QStringLiteral("x-hplc-user")) > 1
            || header_counts.value(QStringLiteral("host")) > 1
            || header_counts.value(QStringLiteral("origin")) > 1
            || (has_cl && has_te)) {
            reject400();
            return;
        }
        bool chunked = false;
        if (has_te) {
            // 只接受恰好一个 chunked 编码(gzip 等未知值拒绝)
            const QStringList codings = headers.value(
                QStringLiteral("transfer-encoding")).toLower()
                .split(QLatin1Char(','));
            chunked = codings.size() == 1
                && codings[0].trimmed() == QLatin1String("chunked");
            if (!chunked) { reject400(); return; }
        }
        qint64 content_length = 0;
        if (has_cl) {
            const QString raw = headers.value(
                QStringLiteral("content-length"));
            bool ok = false;
            content_length = raw.toLongLong(&ok);
            // 非数字/负数/超上限:toInt 静默归零会错乱请求边界,必须拒绝
            const bool all_digits = !raw.isEmpty()
                && std::all_of(raw.begin(), raw.end(),
                               [](QChar c) { return c.isDigit(); });
            if (!ok || !all_digits || content_length > kMaxBodyBytes) {
                reject400();
                return;
            }
        }
        if (headers.value(QStringLiteral("expect")).toLower()
                == QLatin1String("100-continue"))
            socket->write("HTTP/1.1 100 Continue\r\n\r\n");

        const int body_start = header_end + 4;
        QByteArray body;
        int consumed = 0;
        if (chunked) {
            // chunked 严格解析(RFC 9112 §7.1):chunk-size 为纯十六进制,
            // 可带 chunk extension(分号后参数,忽略但须无控制字符);
            // 每块数据后两字节必须恰为 CRLF;0 块后 trailer 逐行校验
            // 并以空行结束,consumed 精确落在 trailer 之后(keep-alive
            // 下一请求不错位)。任一畸形一律 400 断开,不静默跳过。
            int pos = body_start;
            bool complete = false;
            auto has_control = [](const QByteArray& s) {
                return std::any_of(s.begin(), s.end(), [](char ch) {
                    const unsigned char c = static_cast<unsigned char>(ch);
                    return (c < 0x20 && c != '\t') || c == 0x7f;
                });
            };
            while (true) {
                const int line_end = conn.buffer.indexOf("\r\n", pos);
                if (line_end < 0) {
                    if (conn.buffer.size() - pos > kMaxHeaderBytes) {
                        reject400();
                        return;
                    }
                    break;
                }
                const QByteArray size_line =
                    conn.buffer.mid(pos, line_end - pos);
                const QList<QByteArray> parts = size_line.split(';');
                const QByteArray size_text = parts.value(0).trimmed();
                const bool all_hex = !size_text.isEmpty()
                    && std::all_of(size_text.begin(), size_text.end(),
                                   [](char ch) {
                                       return (ch >= '0' && ch <= '9')
                                           || (ch >= 'a' && ch <= 'f')
                                           || (ch >= 'A' && ch <= 'F');
                                   });
                bool ext_ok = true;
                for (int i = 1; i < parts.size(); ++i) {
                    // chunk extension:name 或 name=value,不能为空
                    if (parts[i].trimmed().isEmpty()
                        || has_control(parts[i]))
                        ext_ok = false;
                }
                bool ok = false;
                const qint64 chunk_size =
                    all_hex ? size_text.toLongLong(&ok, 16) : 0;
                if (!all_hex || !ext_ok || !ok || chunk_size < 0) {
                    reject400();
                    return;
                }
                if (chunk_size == 0) {
                    // trailer:逐行 name: value,以空行结束
                    int tpos = line_end + 2;
                    while (true) {
                        const int tend = conn.buffer.indexOf("\r\n", tpos);
                        if (tend < 0) {
                            if (conn.buffer.size() - pos
                                    > kMaxHeaderBytes) {
                                reject400();
                                return;
                            }
                            break;
                        }
                        if (tend == tpos) {   // 空行:trailer 结束
                            consumed = tend + 2;
                            complete = true;
                            break;
                        }
                        const QByteArray tline =
                            conn.buffer.mid(tpos, tend - tpos);
                        const int colon = tline.indexOf(':');
                        const QByteArray tname =
                            colon > 0 ? tline.left(colon).trimmed()
                                      : QByteArray();
                        if (colon <= 0 || tname.isEmpty()
                            || tname.contains(' ') || tname.contains('\t')
                            || has_control(tline)) {
                            reject400();
                            return;
                        }
                        tpos = tend + 2;
                        if (tpos - pos > kMaxHeaderBytes) {
                            reject400();
                            return;
                        }
                    }
                    break;
                }
                if (chunk_size > kMaxBodyBytes) {
                    send_response(socket, HttpStatus::PayloadTooLarge, QByteArray());
                    socket->disconnectFromHost();
                    return;
                }
                const int data_start = line_end + 2;
                const int data_end = data_start + int(chunk_size);
                if (conn.buffer.size() < data_end + 2) break;
                if (conn.buffer[data_end] != '\r'
                    || conn.buffer[data_end + 1] != '\n') {
                    reject400();
                    return;
                }
                body += conn.buffer.mid(data_start, int(chunk_size));
                if (body.size() > kMaxBodyBytes) {
                    send_response(socket, HttpStatus::PayloadTooLarge, QByteArray());
                    socket->disconnectFromHost();
                    return;
                }
                pos = data_end + 2;
            }
            if (!complete) return;   // 等更多数据
        } else {
            if (conn.buffer.size() < body_start + content_length) return;
            body = conn.buffer.mid(body_start, int(content_length));
            consumed = body_start + int(content_length);
        }
        conn.buffer.remove(0, consumed);
        if (conn.busy) {
            if (conn.queue.size() >= kMaxQueuedRequests) {
                send_response(socket, HttpStatus::TooManyRequests,
                              QByteArray("{\"error\":\"too many pipelined "
                                         "requests on this connection\"}"),
                              QString(), true);
                return;
            }
            conn.queue.append({method, path, query, headers, body,
                               http_version});
        } else {
            handle_request(conn, method, path, query, headers, body,
                           http_version);
            // handle_request 可能已断开连接
            if (!m_conns.contains(socket)) return;
        }
    }
}

void McpServer::send_response(QTcpSocket* socket, HttpStatus status,
                              const QByteArray& body,
                              const QString& session_id, bool close_after,
                              const QString& content_type,
                              const QVector<QPair<QString, QString>>& extra_headers) {
    if (!socket || socket->state() == QAbstractSocket::UnconnectedState) return;
    QByteArray head = QStringLiteral("HTTP/1.1 %1 %2\r\n")
                          .arg(int(status)).arg(http_status_text(status)).toLatin1();
    if (!body.isEmpty())
        head += QStringLiteral("Content-Type: %1\r\n")
                    .arg(content_type.isEmpty()
                             ? QStringLiteral("application/json")
                             : content_type)
                    .toLatin1();
    head += QStringLiteral("Content-Length: %1\r\n").arg(body.size()).toLatin1();
    if (!session_id.isEmpty())
        head += QStringLiteral("Mcp-Session-Id: %1\r\n").arg(session_id).toLatin1();
    for (const auto& h : extra_headers)
        head += QStringLiteral("%1: %2\r\n").arg(h.first, h.second).toLatin1();
    // 管理页与 API 不进缓存(会话数据敏感)
    head += "Cache-Control: no-store\r\n";
    head += close_after ? "Connection: close\r\n" : "Connection: keep-alive\r\n";
    head += "\r\n";
    socket->write(head + body);
    if (close_after) socket->disconnectFromHost();
}

void McpServer::send_jsonrpc(QTcpSocket* socket, HttpStatus status,
                             const QJsonObject& obj,
                             const QString& session_id, bool close_after) {
    send_response(socket, status,
                  QJsonDocument(obj).toJson(QJsonDocument::Compact),
                  session_id, close_after);
}

QJsonObject McpServer::rpc_error(const QJsonValue& id, JsonRpcErrorCode code,
                                 const QString& message) {
    QJsonObject err;
    err[QStringLiteral("code")] = int(code);
    err[QStringLiteral("message")] = message;
    QJsonObject obj;
    obj[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
    obj[QStringLiteral("id")] = id;
    obj[QStringLiteral("error")] = err;
    return obj;
}

QJsonObject McpServer::rpc_result(const QJsonValue& id,
                                  const QJsonObject& result) {
    QJsonObject obj;
    obj[QStringLiteral("jsonrpc")] = QStringLiteral("2.0");
    obj[QStringLiteral("id")] = id;
    obj[QStringLiteral("result")] = result;
    return obj;
}

QJsonObject McpServer::tool_result(const QJsonValue& id,
                                   const QJsonObject& structured,
                                   bool is_error) {
    QJsonObject content;
    content[QStringLiteral("type")] = QStringLiteral("text");
    content[QStringLiteral("text")] = QString::fromUtf8(
        QJsonDocument(structured).toJson(QJsonDocument::Compact));
    QJsonObject result;
    result[QStringLiteral("content")] = QJsonArray{content};
    result[QStringLiteral("structuredContent")] = structured;
    result[QStringLiteral("isError")] = is_error;
    return rpc_result(id, result);
}

QJsonObject McpServer::tool_error(const QJsonValue& id, const QString& message) {
    QJsonObject structured;
    structured[QStringLiteral("error")] = message;
    return tool_result(id, structured, true);
}

void McpServer::handle_request(Connection& conn, const QString& method,
                               const QString& path, const QString& query,
                               const QHash<QString, QString>& headers,
                               const QByteArray& body,
                               const QString& http_version) {
    QTcpSocket* socket = conn.socket;
    const bool close_after = headers.value(QStringLiteral("connection")).toLower()
        == QLatin1String("close");
    // DNS rebinding 防护:/mcp 与 /admin* 一律校验 Host/Origin
    // (管理页写请求另校验 Referer),违例 403
    const bool is_admin_path = path == QLatin1String("/admin")
        || path.startsWith(QLatin1String("/admin/"));
    if ((is_admin_path || path == QLatin1String("/mcp"))
        && !host_origin_ok(headers, http_version,
                           is_admin_path
                               && method == QLatin1String("POST"))) {
        qWarning().noquote()
            << QStringLiteral("[mcp] host/origin rejected path=%1 ip=%2")
                   .arg(path, socket->peerAddress().toString());
        send_response(socket, HttpStatus::Forbidden,
                      QByteArray("{\"error\":\"host/origin mismatch\"}"),
                      QString(), close_after);
        return;
    }
    if (path == QLatin1String("/admin")
        || path.startsWith(QLatin1String("/admin/"))) {
        handle_admin(conn, method, path, query, headers, body, close_after);
        return;
    }
    if (path != QLatin1String("/mcp")) {
        send_jsonrpc(socket, HttpStatus::NotFound,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::MethodNotFound,
                               QStringLiteral("unknown path (MCP endpoint is /mcp)")),
                     QString(), close_after);
        return;
    }
    const QString session_header
        = headers.value(QStringLiteral("mcp-session-id"));
    if (method == QLatin1String("GET")) {
        // v1 无服务器发起的 SSE 流
        send_jsonrpc(socket, HttpStatus::MethodNotAllowed,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::MethodNotFound,
                               QStringLiteral("GET stream not supported in v1")),
                     QString(), close_after);
        return;
    }
    if (method == QLatin1String("DELETE")) {
        auto session_it = m_sessions.find(session_header);
        if (session_it != m_sessions.end()
            && session_it.value()->ip
                   != socket->peerAddress().toString()) {
            // 会话只能由其来源 IP 终止,防他人凭句柄号踢会话
            send_jsonrpc(socket, HttpStatus::Forbidden,
                         rpc_error(QJsonValue(), JsonRpcErrorCode::SessionOrAuth,
                                   QStringLiteral("session belongs to a "
                                                  "different address")),
                         QString(), close_after);
            return;
        }
        if (session_it != m_sessions.end()) m_sessions.erase(session_it);
        send_response(socket, HttpStatus::Ok, QByteArray(), QString(), close_after);
        return;
    }
    if (method != QLatin1String("POST")) {
        send_jsonrpc(socket, HttpStatus::MethodNotAllowed,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::MethodNotFound,
                               QStringLiteral("method not allowed")),
                     QString(), close_after);
        return;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    if (doc.isNull()) {
        send_jsonrpc(socket, HttpStatus::BadRequest,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::ParseError,
                               QStringLiteral("parse error: body is not JSON")),
                     QString(), close_after);
        return;
    }
    if (doc.isArray()) {
        // 批请求已从 MCP 2025-06-18 移除;v1 明确报错而非半支持
        send_jsonrpc(socket, HttpStatus::BadRequest,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::InvalidRequest,
                               QStringLiteral("batch requests not supported")),
                     QString(), close_after);
        return;
    }
    if (!doc.isObject()) {
        send_jsonrpc(socket, HttpStatus::BadRequest,
                     rpc_error(QJsonValue(), JsonRpcErrorCode::InvalidRequest,
                               QStringLiteral("invalid request: expected JSON object")),
                     QString(), close_after);
        return;
    }
    dispatch_rpc(conn, doc.object(), session_header, headers);
}

bool McpServer::dispatch_rpc(Connection& conn, const QJsonObject& req,
                             const QString& session_header,
                             const QHash<QString, QString>& headers) {
    QTcpSocket* socket = conn.socket;
    const QJsonValue id = req.value(QStringLiteral("id"));
    const bool is_notification = !req.contains(QStringLiteral("id"));
    const QString method = req.value(QStringLiteral("method")).toString();
    const QJsonObject params = req.value(QStringLiteral("params")).toObject();
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();

    if (method == QLatin1String("initialize")) {
        auto session = std::make_shared<McpSession>();
        session->id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        session->ip = socket->peerAddress().toString();
        session->created_ms = now_ms;
        session->last_active_ms = now_ms;
        // 未登录会话不占已登录名额(max_sessions),另有单 IP 上限
        // 与短空闲超时;带密码头者登录成功才占已登录名额(校验完成
        // 时判定),失败不建会话。
        const QString auth_header
            = headers.value(QStringLiteral("authorization")).trimmed();
        const bool has_password_header
            = !headers.value(QStringLiteral("x-hplc-password")).isEmpty()
            || auth_header.startsWith(QStringLiteral("Bearer "),
                                      Qt::CaseInsensitive);
        if (!has_password_header
            && m_cfg.max_unauth_sessions_per_ip > 0
            && unauthenticated_session_count(session->ip)
                   >= m_cfg.max_unauth_sessions_per_ip) {
            send_jsonrpc(socket, HttpStatus::ServiceUnavailable,
                         rpc_error(id, JsonRpcErrorCode::ServerError,
                                   QStringLiteral("too many unauthenticated "
                                                  "sessions from this "
                                                  "address (max %1); log in "
                                                  "or retry later")
                                       .arg(m_cfg.max_unauth_sessions_per_ip)));
            return true;
        }
        // magpie 统一入口:请求头带密码则本句柄直接登录,免 login 工具;
        // 校验失败 401 且不建会话。无头走原流程。慢哈希校验异步,
        // 完成回调里建会话并应答(连接已断则回调不执行)。
        const QString wanted
            = params.value(QStringLiteral("protocolVersion")).toString();
        QPointer<QTcpSocket> socket_guard(socket);
        try_header_auth_async(
            conn, session, headers, id,
            [this, socket_guard, session, id, wanted](Connection&, bool proceed) {
                if (!proceed || !socket_guard) return;
                m_sessions[session->id] = session;
                static const QStringList kSupported = {
                    QStringLiteral("2025-06-18"),
                    QStringLiteral("2025-03-26"),
                    QStringLiteral("2024-11-05")};
                QJsonObject server_info;
                server_info[QStringLiteral("name")]
                    = QString::fromLatin1(kServerName);
                server_info[QStringLiteral("version")]
                    = QString::fromLatin1(kServerVersion);
                QJsonObject tools_cap;
                tools_cap[QStringLiteral("listChanged")] = false;
                QJsonObject caps;
                caps[QStringLiteral("tools")] = tools_cap;
                QJsonObject result;
                result[QStringLiteral("protocolVersion")]
                    = kSupported.contains(wanted)
                          ? wanted
                          : QString::fromLatin1(kLatestProtocol);
                result[QStringLiteral("capabilities")] = caps;
                result[QStringLiteral("serverInfo")] = server_info;
                result[QStringLiteral("instructions")] = session->logged_in
                    ? QStringLiteral(
                          "Logged in via request headers as %1. Each "
                          "session is an isolated handle. All tools are "
                          "read-only; frame references use 1-based index.")
                          .arg(session->username)
                    : QStringLiteral(
                          "Password login required: call the login tool "
                          "with username and password before other tools "
                          "(or reconnect with X-Hplc-Password: <password> "
                          "and X-Hplc-User headers). Each session is an "
                          "isolated handle. All tools are read-only; frame "
                          "references use 1-based index.");
                send_jsonrpc(socket_guard.data(), HttpStatus::Ok,
                             rpc_result(id, result), session->id);
            });
        return true;
    }

    // initialize 之外必须带有效会话
    auto session_it = m_sessions.find(session_header);
    if (session_header.isEmpty() || session_it == m_sessions.end()) {
        if (!is_notification)
            send_jsonrpc(socket, HttpStatus::NotFound,
                         rpc_error(id, JsonRpcErrorCode::SessionOrAuth,
                                   QStringLiteral("unknown or missing "
                                                  "Mcp-Session-Id; call "
                                                  "initialize first")));
        else
            send_response(socket, HttpStatus::Accepted, QByteArray());
        return true;
    }
    std::shared_ptr<McpSession> session = *session_it;
    session->last_active_ms = now_ms;
    // 路由转发可能只在后续请求带头:未登录句柄带头即自动登录;
    // 已登录句柄忽略请求头,不切换用户。
    if (!session->logged_in && !is_notification) {
        try_header_auth_async(
            conn, session, headers, id,
            [this, req, session](Connection& c, bool proceed) {
                if (proceed) dispatch_rpc_session(c, req, session);
            });
        return true;
    }
    return dispatch_rpc_session(conn, req, session);
}

bool McpServer::dispatch_rpc_session(Connection& conn, const QJsonObject& req,
                                     std::shared_ptr<McpSession> session) {
    QTcpSocket* socket = conn.socket;
    const QJsonValue id = req.value(QStringLiteral("id"));
    const bool is_notification = !req.contains(QStringLiteral("id"));
    const QString method = req.value(QStringLiteral("method")).toString();
    const QJsonObject params = req.value(QStringLiteral("params")).toObject();
    if (is_notification) {
        // notifications/initialized 等通知:确认收到即可
        send_response(socket, HttpStatus::Accepted, QByteArray(), session->id);
        return true;
    }
    if (method == QLatin1String("ping")) {
        send_jsonrpc(socket, HttpStatus::Ok, rpc_result(id, QJsonObject()), session->id);
        return true;
    }
    if (method == QLatin1String("tools/list")) {
        send_jsonrpc(socket, HttpStatus::Ok, rpc_result(id, tools_list_result()),
                     session->id);
        return true;
    }
    if (method == QLatin1String("tools/call")) {
        const QString name = params.value(QStringLiteral("name")).toString();
        const QJsonObject args
            = params.value(QStringLiteral("arguments")).toObject();
        return call_tool(conn, id, session->id, name, args);
    }
    send_jsonrpc(socket, HttpStatus::Ok,
                 rpc_error(id, JsonRpcErrorCode::MethodNotFound,
                           QStringLiteral("method not found: %1").arg(method)),
                 session->id);
    return true;
}

QJsonObject McpServer::tools_list_result() const {
    auto schema = [](const QJsonObject& properties,
                     const QStringList& required) {
        QJsonObject s;
        s[QStringLiteral("type")] = QStringLiteral("object");
        s[QStringLiteral("properties")] = properties;
        QJsonArray req;
        for (const QString& r : required) req.append(r);
        if (!req.isEmpty()) s[QStringLiteral("required")] = req;
        return s;
    };
    auto prop = [](const QString& type, const QString& desc) {
        QJsonObject p;
        p[QStringLiteral("type")] = type;
        p[QStringLiteral("description")] = desc;
        return p;
    };
    QJsonArray tools;
    auto add_tool = [&tools](const QString& name, const QString& desc,
                             const QJsonObject& input_schema) {
        QJsonObject t;
        t[QStringLiteral("name")] = name;
        t[QStringLiteral("description")] = desc;
        t[QStringLiteral("inputSchema")] = input_schema;
        tools.append(t);
    };

    {
        QJsonObject props;
        props[QStringLiteral("username")]
            = prop(QStringLiteral("string"), QStringLiteral("User name (identity for audit and black/whitelist)"));
        props[QStringLiteral("password")]
            = prop(QStringLiteral("string"), QStringLiteral("Shared connection password"));
        add_tool(QStringLiteral("login"),
                 QStringLiteral("Log in with username and the shared connection "
                                "password. Required before any other tool unless the "
                                "session auto-logged in via request headers "
                                "(Authorization Bearer / X-Hplc-Password). "
                                "Each session is an isolated handle."),
                 schema(props, {QStringLiteral("username"),
                                QStringLiteral("password")}));
    }
    add_tool(QStringLiteral("logout"),
             QStringLiteral("Log out and release this handle's opened capture."),
             schema(QJsonObject(), {}));
    {
        QJsonObject props;
        props[QStringLiteral("path")]
            = prop(QStringLiteral("string"),
                   QStringLiteral("Capture file path (must be under a server allowed directory)"));
        QJsonObject proto = prop(QStringLiteral("string"),
                                 QStringLiteral("Protocol of the capture (files carry no protocol id)"));
        proto[QStringLiteral("enum")] = QJsonArray{
            QStringLiteral("GW_2022"), QStringLiteral("GW_2026"),
            QStringLiteral("NW_2021"), QStringLiteral("NW_2026")};
        props[QStringLiteral("protocol")] = proto;
        add_tool(QStringLiteral("open_capture"),
                 QStringLiteral("Open and parse a capture file for this handle. "
                                "Returns frame count, time range and distributions."),
                 schema(props, {QStringLiteral("path"),
                                QStringLiteral("protocol")}));
    }
    add_tool(QStringLiteral("capture_summary"),
             QStringLiteral("Summary of the capture opened in this handle: "
                            "totals, accepted/rejected, red frames, distributions."),
             schema(QJsonObject(), {}));
    {
        QJsonObject props;
        props[QStringLiteral("filter")]
            = prop(QStringLiteral("string"),
                   QStringLiteral("Display filter expression, same syntax as the GUI: "
                                  "'|' or-groups, '&' and-terms; frame-type keywords "
                                  "beacon/sof/ack/coord/search/switch, sta-<tei>, "
                                  "MAC pattern aa:bb, other terms match search text. "
                                  "Empty matches all."));
        props[QStringLiteral("offset")]
            = prop(QStringLiteral("integer"), QStringLiteral("Row offset into matches (default 0)"));
        props[QStringLiteral("limit")]
            = prop(QStringLiteral("integer"), QStringLiteral("Max rows to return (default 100, max 1000)"));
        add_tool(QStringLiteral("query_frames"),
                 QStringLiteral("Query frames of the opened capture with a display "
                                "filter; paged rows carry 1-based frame index."),
                 schema(props, {}));
    }
    {
        QJsonObject props;
        props[QStringLiteral("index")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("1-based frame index as returned by query_frames"));
        add_tool(QStringLiteral("get_frame_tree"),
                 QStringLiteral("Field trees (MSDU and beacon) plus MPDU scalars "
                                "for one frame. FCH/MPDU bit-field tree is not "
                                "included in v1."),
                 schema(props, {QStringLiteral("index")}));
    }
    {
        QJsonObject props;
        props[QStringLiteral("index")]
            = prop(QStringLiteral("integer"), QStringLiteral("1-based center frame index"));
        props[QStringLiteral("before")]
            = prop(QStringLiteral("integer"), QStringLiteral("Frames before center (default 5, max 500)"));
        props[QStringLiteral("after")]
            = prop(QStringLiteral("integer"), QStringLiteral("Frames after center (default 5, max 500)"));
        add_tool(QStringLiteral("get_context_frames"),
                 QStringLiteral("Frame rows around a center frame, clamped to "
                                "file bounds; same row shape as query_frames."),
                 schema(props, {QStringLiteral("index")}));
    }
    add_tool(QStringLiteral("get_topology"),
             QStringLiteral("Topology state of the opened capture per network "
                            "(NID): nodes with TEI/MAC/parent/role/online "
                            "state, pending joiners and anomaly aggregates, "
                            "replayed from parser topology events."),
             schema(QJsonObject(), {}));
    {
        QJsonObject props;
        props[QStringLiteral("offset")]
            = prop(QStringLiteral("integer"), QStringLiteral("Row offset into anomalies (default 0)"));
        props[QStringLiteral("limit")]
            = prop(QStringLiteral("integer"), QStringLiteral("Max rows to return (default 100, max 1000)"));
        add_tool(QStringLiteral("list_anomalies"),
                 QStringLiteral("Anomalous frames: red (CRC/severity), rejected "
                                "with reason, or carrying severity>=2 field "
                                "nodes; paged with total count."),
                 schema(props, {}));
    }
    {
        QJsonObject props;
        props[QStringLiteral("query")]
            = prop(QStringLiteral("string"),
                   QStringLiteral("Case-insensitive substring to search in "
                                  "the user-provided protocol documents "
                                  "(md files under the configured docs_dir; "
                                  "no documents are shipped)"));
        props[QStringLiteral("limit")]
            = prop(QStringLiteral("integer"), QStringLiteral("Max hits (default 20, max 100)"));
        add_tool(QStringLiteral("search_protocol_docs"),
                 QStringLiteral("Search user-provided protocol documents "
                                "(md under configured docs_dir; none are "
                                "shipped, so with docs_dir unset/missing it "
                                "returns empty hits plus a note); returns "
                                "document path, line number and excerpt per hit."),
                 schema(props, {QStringLiteral("query")}));
    }
    {
        QJsonObject props;
        QJsonObject sections = prop(QStringLiteral("array"),
            QStringLiteral("Sections to include: statistics, conflicts, "
                           "path. Default: all three."));
        QJsonObject items;
        items[QStringLiteral("type")] = QStringLiteral("string");
        items[QStringLiteral("enum")] = QJsonArray{
            QStringLiteral("statistics"), QStringLiteral("conflicts"),
            QStringLiteral("path")};
        sections[QStringLiteral("items")] = items;
        props[QStringLiteral("sections")] = sections;
        props[QStringLiteral("bucket_seconds")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("Time bucket width in seconds for "
                                  "statistics/conflicts (default 60)"));
        props[QStringLiteral("limit")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("Cap for top stations, suspect windows "
                                  "and traces (default 50, max 500)"));
        props[QStringLiteral("index")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("Path section: trace the MSDU carried "
                                  "by this 1-based frame index"));
        props[QStringLiteral("src_tei")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("Path section: original source TEI filter"));
        props[QStringLiteral("dst_tei")]
            = prop(QStringLiteral("integer"),
                   QStringLiteral("Path section: original destination "
                                  "TEI filter"));
        add_tool(QStringLiteral("analyze_capture"),
                 QStringLiteral(
                     "One-shot analysis of the opened capture in three "
                     "sections. statistics: success rates (overall, per "
                     "frame type, per station, ACK rx), broadcast/beacon "
                     "count and period/jitter/missing periods, nodes per "
                     "topology level, neighbor counts, time buckets. "
                     "conflicts: inferred suspect time windows from "
                     "bad-frame density, ACK failure and retransmission "
                     "estimate, with evidence frame indices (inference, "
                     "not direct collision measurement). path: source-to-"
                     "destination hop trace and end-to-end duration by "
                     "MSDU fingerprint matching across hops (traces "
                     "split on >30 s gaps, >5 s segment duration, "
                     "source TEI reappearing, or route_hops_left "
                     "rising; at most 64 hops returned per trace, "
                     "first/last 32, with hops_omitted)."),
                 schema(props, {}));
    }
    QJsonObject result;
    result[QStringLiteral("tools")] = tools;
    return result;
}

bool McpServer::call_tool(Connection& conn, const QJsonValue& id,
                          const QString& session_id, const QString& name,
                          const QJsonObject& args) {
    QTcpSocket* socket = conn.socket;
    auto session_it = m_sessions.find(session_id);
    if (session_it == m_sessions.end()) {
        send_jsonrpc(socket, HttpStatus::NotFound,
                     rpc_error(id, JsonRpcErrorCode::SessionOrAuth, QStringLiteral("session gone")));
        return true;
    }
    std::shared_ptr<McpSession> session = *session_it;

    if (name == QLatin1String("login")) {
        const QString username
            = args.value(QStringLiteral("username")).toString();
        const QString password
            = args.value(QStringLiteral("password")).toString();
        authenticate_async(
            conn, session, username, password, QStringLiteral("tool"),
            [this, id, session, session_id](Connection& c, bool ok,
                                            const QString& error, HttpStatus) {
                // 校验期间会话被踢/扫除则不复活
                const bool alive = m_sessions.value(session_id) == session;
                send_jsonrpc(c.socket, HttpStatus::Ok,
                             ok && alive
                                 ? tool_result(id, tool_login_result(*session))
                                 : tool_error(id, ok ? QStringLiteral(
                                                           "session gone")
                                                     : error),
                             session_id);
            });
        return true;
    }
    if (!session->logged_in) {
        send_jsonrpc(socket, HttpStatus::Ok,
                     tool_error(id, QStringLiteral(
                         "not logged in: call the login tool first")),
                     session_id);
        return true;
    }
    qInfo().noquote() << QStringLiteral("[mcp] user=%1 ip=%2 tool=%3")
                             .arg(session->username, session->ip, name);

    if (name == QLatin1String("logout")) {
        ++session->generation;   // 在途异步 open_capture 完成时判废
        session->logged_in = false;
        session->username.clear();
        session->capture.reset();
        QJsonObject out;
        out[QStringLiteral("logged_out")] = true;
        send_jsonrpc(socket, HttpStatus::Ok, tool_result(id, out), session_id);
        return true;
    }
    if (name == QLatin1String("open_capture")) {
        const QString path = args.value(QStringLiteral("path")).toString();
        const QString protocol_name
            = args.value(QStringLiteral("protocol")).toString();
        ProtocolVariant protocol;
        if (!protocol_variant_of(protocol_name, protocol)) {
            send_jsonrpc(socket, HttpStatus::Ok,
                         tool_error(id, QStringLiteral(
                             "protocol must be one of GW_2022/GW_2026/"
                             "NW_2021/NW_2026")),
                         session_id);
            return true;
        }
        QString canonical, error;
        if (!path_allowed(path, canonical, error)) {
            send_jsonrpc(socket, HttpStatus::Ok, tool_error(id, error), session_id);
            return true;
        }
        const QFileInfo file_info(canonical);
        const qint64 file_size = file_info.size();
        const qint64 file_mtime_ms
            = file_info.lastModified().toMSecsSinceEpoch();
        if (m_cfg.max_capture_bytes > 0
            && file_size > m_cfg.max_capture_bytes) {
            send_jsonrpc(socket, HttpStatus::Ok,
                         tool_error(id, QStringLiteral(
                             "capture file too large: %1 bytes exceeds "
                             "the %2 byte limit (max_capture_bytes)")
                             .arg(file_size).arg(m_cfg.max_capture_bytes)),
                         session_id);
            return true;
        }
        if (auto cached = m_cache.find(canonical, protocol, file_mtime_ms,
                                       file_size)) {
            send_jsonrpc(socket, HttpStatus::Ok,
                         tool_result(id, tool_open_capture_done(*session, cached)),
                         session_id);
            return true;
        }
        // 解析放工作线程,完成前同连接请求排队(响应保序),其他连接不受影响。
        // 并发上限 4:超出直接拒绝,防大量连接耗尽 CPU/内存。
        prune_parse_tasks();
        if (m_shutting_down || !m_parse_slots.tryAcquire()) {
            send_jsonrpc(socket, HttpStatus::Ok,
                         tool_error(id, QStringLiteral(
                             "too many concurrent open_capture parses "
                             "(max %1); retry later")
                             .arg(kMaxConcurrentParses)),
                         session_id);
            return true;
        }
        conn.busy = true;
        // 捕获登录代次与用户名:解析期间 logout/换用户登录则完成判废,
        // 不把抓包挂到新登录态上
        const CaptureLimits limits{m_cfg.max_capture_frames,
                                   m_cfg.max_capture_memory_bytes,
                                   m_memory_budget,
                                   m_cfg.spill_to_disk,
                                   m_spill_dir,
                                   m_cfg.max_spill_bytes,
                                   m_cfg.max_capture_bytes};
        const quint64 generation = session->generation;
        const QString username = session->username;
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        QPointer<QTcpSocket> socket_guard(socket);
        QPointer<McpServer> server_guard(this);
        auto task = std::make_shared<ParseTask>();
        m_parse_tasks.push_back(task);
        task->thread = std::thread(
            [this, server_guard, socket_guard, id, session_id, canonical,
             protocol, protocol_name, now_ms, task, generation, username,
             limits] {
            QString parse_error;
            auto parsed = parse_capture_file(canonical, protocol,
                                             protocol_name, now_ms,
                                             limits, parse_error);
            m_parse_slots.release();
            task->done.store(true);
            // 服务器可能已在 stop() 中等待 join:回调投递后由事件循环
            // 处理;若对象已销毁,事件被移除且 QPointer 兜底判空。
            if (!server_guard) return;
            QMetaObject::invokeMethod(this, [this, server_guard, socket_guard,
                                             id, session_id, parsed,
                                             parse_error, generation,
                                             username] {
                if (!server_guard || m_shutting_down) return;
                QTcpSocket* sock = socket_guard.data();
                auto sess_it = m_sessions.find(session_id);
                if (sock) {
                    const bool session_changed
                        = sess_it == m_sessions.end()
                        || sess_it.value()->generation != generation
                        || !sess_it.value()->logged_in
                        || sess_it.value()->username != username;
                    if (session_changed) {
                        send_jsonrpc(sock, HttpStatus::Ok,
                                     tool_error(id, QStringLiteral(
                                         "session changed during "
                                         "open_capture; capture not "
                                         "attached, retry")),
                                     session_id);
                    } else if (!parsed) {
                        send_jsonrpc(sock, HttpStatus::Ok,
                                     tool_error(id, QStringLiteral(
                                         "open_capture failed: %1")
                                         .arg(parse_error)),
                                     session_id);
                    } else {
                        auto shared = m_cache.insert(parsed);
                        send_jsonrpc(sock, HttpStatus::Ok,
                                     tool_result(id, tool_open_capture_done(
                                                         *sess_it.value(),
                                                         shared)),
                                     session_id);
                    }
                }
                // 解除排队,继续处理同连接积压请求
                auto conn_it = sock ? m_conns.find(sock) : m_conns.end();
                if (conn_it != m_conns.end()) {
                    Connection& c = **conn_it;
                    c.busy = false;
                    while (!c.queue.isEmpty() && !c.busy) {
                        const Connection::QueuedRequest next
                            = c.queue.takeFirst();
                        handle_request(c, next.method, next.path, next.query,
                                       next.headers, next.body,
                                       next.http_version);
                        if (!m_conns.contains(sock)) break;
                    }
                }
            }, Qt::QueuedConnection);
        });
        return false;
    }

    QString error;
    QJsonObject out;
    if (name == QLatin1String("capture_summary"))
        out = tool_capture_summary(*session, error);
    else if (name == QLatin1String("query_frames"))
        out = tool_query_frames(*session, args, error);
    else if (name == QLatin1String("get_frame_tree"))
        out = tool_get_frame_tree(*session, args, error);
    else if (name == QLatin1String("get_context_frames"))
        out = tool_get_context_frames(*session, args, error);
    else if (name == QLatin1String("get_topology"))
        out = tool_get_topology(*session, error);
    else if (name == QLatin1String("list_anomalies"))
        out = tool_list_anomalies(*session, args, error);
    else if (name == QLatin1String("analyze_capture"))
        out = tool_analyze_capture(*session, args, error);
    else if (name == QLatin1String("search_protocol_docs"))
        out = tool_search_protocol_docs(args, error);
    else
        error = QStringLiteral("unknown tool: %1").arg(name);
    send_jsonrpc(socket, HttpStatus::Ok,
                 error.isEmpty() ? tool_result(id, out) : tool_error(id, error),
                 session_id);
    return true;
}

int McpServer::authenticated_session_count() const {
    int n = 0;
    for (const auto& s : m_sessions)
        if (s->logged_in) ++n;
    return n;
}

int McpServer::unauthenticated_session_count(const QString& ip) const {
    int n = 0;
    for (const auto& s : m_sessions)
        if (!s->logged_in && s->ip == ip) ++n;
    return n;
}

void McpServer::release_connection_queue(QTcpSocket* socket) {
    auto conn_it = socket ? m_conns.find(socket) : m_conns.end();
    if (conn_it == m_conns.end()) return;
    Connection& c = **conn_it;
    c.busy = false;
    while (!c.queue.isEmpty() && !c.busy) {
        const Connection::QueuedRequest next = c.queue.takeFirst();
        handle_request(c, next.method, next.path, next.query, next.headers,
                       next.body, next.http_version);
        if (!m_conns.contains(socket)) break;
    }
}

void McpServer::verify_password_async(
    Connection& conn, const QString& password, const QString& stored,
    bool compute_new_hash, const QString& new_password,
    std::function<void(Connection&, bool, bool, const QString&)> done) {
    bool cache_hit = false;
    const bool cached_ok = password_matches_cached(password, stored, cache_hit);
    if (cache_hit && !(cached_ok && compute_new_hash)) {
        // 重复校验走缓存:一次 SHA-256 加定长比较,同步完成,
        // 请求头自动登录的重复 initialize 不被慢哈希拖住
        done(conn, cached_ok, false, QString());
        return;
    }
    if (m_shutting_down || !m_auth_slots.tryAcquire()) {
        done(conn, false, true, QString());
        return;
    }
    prune_parse_tasks();
    conn.busy = true;   // 等待期间同连接请求排队保序
    QPointer<QTcpSocket> socket_guard(conn.socket);
    QPointer<McpServer> server_guard(this);
    auto task = std::make_shared<ParseTask>();
    m_parse_tasks.push_back(task);   // 与解析线程同持有,stop() 统一 join
    task->thread = std::thread(
        [this, server_guard, socket_guard, password, stored, compute_new_hash,
         new_password, cache_hit, cached_ok, done, task] {
            // PBKDF2 在工作线程跑,事件循环不阻塞;缓存已判对时
            // 只算新哈希(旧哈希升级/改密码)
            const bool ok = cache_hit ? cached_ok
                                      : password_matches(password, stored);
            QString new_hash;
            if (ok && compute_new_hash) new_hash = password_hash_of(new_password);
            m_auth_slots.release();
            task->done.store(true);
            if (!server_guard) return;
            QMetaObject::invokeMethod(
                this, [this, server_guard, socket_guard, ok, new_hash, done] {
                    if (!server_guard || m_shutting_down) return;
                    QTcpSocket* sock = socket_guard.data();
                    auto conn_it = sock ? m_conns.find(sock) : m_conns.end();
                    if (conn_it == m_conns.end()) return;   // 连接已断,丢弃
                    Connection& c = **conn_it;
                    c.busy = false;
                    done(c, ok, false, new_hash);
                    // 回调可能已启动新的异步处理(busy 再次置位),
                    // 仅在空闲时排空积压请求
                    if (!c.busy) release_connection_queue(sock);
                },
                Qt::QueuedConnection);
        });
}

void McpServer::authenticate_async(
    Connection& conn, std::shared_ptr<McpSession> session,
    const QString& username, const QString& password, const QString& via,
    std::function<void(Connection&, bool, const QString&, HttpStatus)> done) {
    QString clean_username;
    if (!sanitize_username(username, clean_username)) {
        done(conn, false,
             QStringLiteral("invalid username (required, at most 64 "
                            "characters, no control characters)"),
             HttpStatus::Unauthorized);
        return;
    }
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    LoginFail& fail = m_login_fails[session->ip];
    if (login_fail_locked(fail, now_ms)) {
        done(conn, false,
             QStringLiteral("too many failed logins from this address; "
                            "retry after %1 s")
                 .arg((fail.locked_until_ms - now_ms + 999) / 1000),
             HttpStatus::TooManyRequests);
        return;
    }
    QString deny_reason;
    const bool allowed
        = m_cfg.login_allowed(clean_username, session->ip, &deny_reason);
    const QString stored = m_cfg.password_hash;
    const bool legacy = password_hash_is_legacy(stored);
    // 名单拒绝也照常校验密码(时序不泄露拒绝原因),结果在回调合并
    verify_password_async(
        conn, password, stored, legacy, password,
        [this, session, clean_username, via, allowed, deny_reason, stored,
         done](Connection& c, bool password_ok, bool busy,
               const QString& upgraded_hash) {
            if (busy) {
                done(c, false,
                     QStringLiteral("too many concurrent login attempts; "
                                    "retry later"),
                     HttpStatus::TooManyRequests);
                return;
            }
            const qint64 done_ms = QDateTime::currentMSecsSinceEpoch();
            if (!allowed || !password_ok) {
                note_login_failure(m_login_fails[session->ip], done_ms);
                qWarning().noquote()
                    << QStringLiteral("[mcp] login failed user=%1 ip=%2 "
                                      "via=%3 reason=%4")
                           .arg(clean_username, session->ip, via,
                                allowed ? QStringLiteral("bad password")
                                        : deny_reason);
                // 不区分密码错与名单拒绝,避免给探测者反馈
                done(c, false, QStringLiteral("login failed"), HttpStatus::Unauthorized);
                return;
            }
            if (m_cfg.password_hash != stored) {
                // 校验期间连接密码已被管理页改掉:旧密码不再有效
                done(c, false, QStringLiteral("login failed"), HttpStatus::Unauthorized);
                return;
            }
            // 已登录名额只在未登录转已登录时占用;换用户重登不增
            if (!session->logged_in && m_cfg.max_sessions > 0
                && authenticated_session_count() >= m_cfg.max_sessions) {
                done(c, false,
                     QStringLiteral("too many sessions (max %1); retry later")
                         .arg(m_cfg.max_sessions),
                     HttpStatus::ServiceUnavailable);
                return;
            }
            m_login_fails.remove(session->ip);
            if (!upgraded_hash.isEmpty()) {
                // 旧格式哈希登录成功即升级为带盐哈希并回写配置
                // (新哈希已在工作线程算好)
                m_cfg.password_hash = upgraded_hash;
                persist_config();
            }
            ++session->generation;   // 登录/换用户:在途异步完成据此判废
            session->username = clean_username;
            session->logged_in = true;
            session->capture.reset();   // 换用户登录:旧句柄状态不带入
            qInfo().noquote()
                << QStringLiteral("[mcp] login ok user=%1 ip=%2 via=%3")
                       .arg(clean_username, session->ip, via);
            done(c, true, QString(), HttpStatus::Ok);
        });
}

void McpServer::try_header_auth_async(
    Connection& conn, std::shared_ptr<McpSession> session,
    const QHash<QString, QString>& headers, const QJsonValue& id,
    std::function<void(Connection&, bool)> done) {
    QTcpSocket* socket = conn.socket;
    QString password;
    bool has_password = false;
    const QString auth = headers.value(QStringLiteral("authorization")).trimmed();
    if (!auth.isEmpty()) {
        const int space = auth.indexOf(QLatin1Char(' '));
        const QString scheme = space > 0 ? auth.left(space) : QString();
        if (scheme.compare(QLatin1String("Bearer"), Qt::CaseInsensitive) == 0) {
            password = auth.mid(space + 1).trimmed();
            has_password = !password.isEmpty();
        }
        // 非 Bearer 的 Authorization 不归本服务管,忽略(走 login 工具)
    }
    const QString header_password
        = headers.value(QStringLiteral("x-hplc-password"));
    if (!header_password.isEmpty()) {
        if (has_password && password != header_password) {
            send_response(socket, HttpStatus::Unauthorized,
                          QJsonDocument(rpc_error(
                              id, JsonRpcErrorCode::SessionOrAuth,
                              QStringLiteral("conflicting password headers")))
                              .toJson(QJsonDocument::Compact),
                          QString(), false, QString(),
                          {{QStringLiteral("WWW-Authenticate"),
                            QStringLiteral("Bearer")}});
            done(conn, false);
            return;
        }
        password = header_password;
        has_password = true;
    }
    if (!has_password) {
        done(conn, true);   // 无头:原 login 工具流程
        return;
    }

    auto reject = [this, id, done](Connection& c, HttpStatus status,
                                   const QString& message) {
        send_response(c.socket, status,
                      QJsonDocument(rpc_error(id, JsonRpcErrorCode::SessionOrAuth, message))
                          .toJson(QJsonDocument::Compact),
                      QString(), false, QString(),
                      {{QStringLiteral("WWW-Authenticate"),
                        QStringLiteral("Bearer")}});
        done(c, false);
    };
    // 请求头密码只在 TLS 或回环对端接受:明文对外(即使显式放行监听)
    // 也不收头密码,防密码在链路上裸奔被统一入口放大。
    auto* ssl = qobject_cast<QSslSocket*>(socket);
    const bool encrypted = ssl && ssl->isEncrypted();
    QHostAddress peer = socket->peerAddress();
    bool peer_loopback = peer.isLoopback();
    if (!peer_loopback && peer.protocol() == QAbstractSocket::IPv6Protocol) {
        bool ok = false;
        const quint32 v4 = peer.toIPv4Address(&ok);
        peer_loopback = ok && QHostAddress(v4).isLoopback();
    }
    if (!encrypted && !peer_loopback) {
        reject(conn, HttpStatus::Unauthorized,
               QStringLiteral("header password login requires TLS or a "
                              "loopback connection"));
        return;
    }
    QString username = headers.value(QStringLiteral("x-hplc-user"));
    if (username.trimmed().isEmpty()) username = QStringLiteral("magpie");
    // 用户名清洗(长度/控制字符/空)在 authenticate_async 内统一做
    authenticate_async(
        conn, session, username, password, QStringLiteral("header"),
        [reject, done](Connection& c, bool ok, const QString& error,
                       HttpStatus http_status) {
            if (!ok) {
                reject(c, http_status, error);
                return;
            }
            done(c, true);
        });
}

QJsonObject McpServer::tool_login_result(const McpSession& session) {
    QJsonObject out;
    out[QStringLiteral("logged_in")] = true;
    out[QStringLiteral("username")] = session.username;
    out[QStringLiteral("handle")] = session.id;
    return out;
}

QJsonObject McpServer::tool_open_capture_done(
    McpSession& session, std::shared_ptr<const ParsedCapture> capture) {
    session.capture = capture;
    qInfo().noquote() << QStringLiteral("[mcp] user=%1 open %2 (%3, %4 frames)")
                             .arg(session.username, capture->path,
                                  capture->protocol_name)
                             .arg(capture->frame_count());
    return capture_stats_json(*capture);
}

QJsonObject McpServer::tool_capture_summary(const McpSession& session,
                                            QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    return capture_stats_json(*session.capture);
}

QJsonObject McpServer::tool_query_frames(const McpSession& session,
                                         const QJsonObject& args,
                                         QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    const QString filter = args.value(QStringLiteral("filter")).toString();
    const int offset = qMax(0, args.value(QStringLiteral("offset")).toInt(0));
    const int limit = qBound(1, args.value(QStringLiteral("limit")).toInt(100),
                             1000);
    const PacketPreparedFilter prepared
        = packet_filter::prepare_filter(filter, session.capture->mac_tei);
    const ParsedCapture& capture = *session.capture;
    const QVector<quint16> no_teis;
    QJsonArray rows;
    int matched = 0;
    for (int i = 0; i < capture.index.size(); ++i) {
        const FrameIndex& ix = capture.index[i];
        const auto orig = capture.orig_teis.constFind(i);
        const QVector<quint16>& o_src
            = orig != capture.orig_teis.constEnd() ? orig->first : no_teis;
        const QVector<quint16>& o_dst
            = orig != capture.orig_teis.constEnd() ? orig->second : no_teis;
        // 未索引帧:解码条目遍历树回退(与 UI 同口径)
        PacketEntry decoded;
        const PacketEntry* entry_ptr = nullptr;
        if (ix.name_set == name_index::kUnindexed
            && packet_filter::has_name_cond(prepared)
            && capture.entry_at(i, decoded))
            entry_ptr = &decoded;
        if (!packet_filter::prepared_match(
                prepared, ix.frame_type, ix.src_tei, ix.dst_tei,
                ix.msdu_src_tei, ix.msdu_dst_tei, o_src, o_dst,
                ix.search_text, ix.name_set, entry_ptr))
            continue;
        if (matched >= offset && rows.size() < limit)
            rows.append(frame_row_json(ix, i + 1));
        ++matched;
    }
    QJsonObject out;
    out[QStringLiteral("filter")] = filter;
    out[QStringLiteral("total_matched")] = matched;
    out[QStringLiteral("offset")] = offset;
    out[QStringLiteral("limit")] = limit;
    out[QStringLiteral("rows")] = rows;
    return out;
}

QJsonObject McpServer::tool_get_frame_tree(const McpSession& session,
                                           const QJsonObject& args,
                                           QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    const int index = args.value(QStringLiteral("index")).toInt(0);
    const ParsedCapture& capture = *session.capture;
    if (index < 1 || index > capture.frame_count()) {
        error = QStringLiteral("frame index %1 out of range 1..%2")
                    .arg(index).arg(capture.frame_count());
        return QJsonObject();
    }
    PacketEntry e;
    if (!capture.entry_at(index - 1, e)) {
        error = QStringLiteral(
            "frame %1 could not be read back from spill storage")
                    .arg(index);
        return QJsonObject();
    }
    QJsonObject out = frame_row_json(capture.index[index - 1], index);
    QJsonObject mpdu;
    mpdu[QStringLiteral("frame_type")] = int(e.mpdu.frame_type);
    mpdu[QStringLiteral("frame_type_name")] = e.mpdu.frame_type_name();
    mpdu[QStringLiteral("version")] = int(e.mpdu.version);
    mpdu[QStringLiteral("net_id")] = double(e.mpdu.net_id);
    mpdu[QStringLiteral("src_tei")] = int(e.mpdu.src_tei);
    mpdu[QStringLiteral("dst_tei")] = int(e.mpdu.dst_tei);
    mpdu[QStringLiteral("pb_num")] = int(e.mpdu.pb_num);
    mpdu[QStringLiteral("pb_size")] = int(e.mpdu.pb_size);
    mpdu[QStringLiteral("fch_crc_checked")] = e.mpdu.fch_crc_checked;
    mpdu[QStringLiteral("fch_crc_ok")] = e.mpdu.fch_crc_ok;
    mpdu[QStringLiteral("pb_crc_ok")] = e.mpdu.pb_crc_ok;
    QJsonArray pb_crc_oks;
    for (bool ok : e.mpdu.pb_crc_oks) pb_crc_oks.append(ok);
    mpdu[QStringLiteral("pb_crc_oks")] = pb_crc_oks;
    out[QStringLiteral("mpdu")] = mpdu;

    bool truncated = false;
    QJsonObject msdu;
    msdu[QStringLiteral("present")] = e.msdu.present;
    msdu[QStringLiteral("summary")] = e.msdu.summary;
    msdu[QStringLiteral("src_tei")] = e.msdu.msdu_src_tei;
    msdu[QStringLiteral("dst_tei")] = e.msdu.msdu_dst_tei;
    msdu[QStringLiteral("mme_type")] = int(e.msdu.mme_type);
    msdu[QStringLiteral("tree")] = field_tree_json(e.msdu.tree, truncated);
    out[QStringLiteral("msdu")] = msdu;

    QJsonObject beacon;
    beacon[QStringLiteral("present")] = e.beacon.present;
    beacon[QStringLiteral("summary")] = e.beacon.summary;
    beacon[QStringLiteral("tree")] = field_tree_json(e.beacon.tree, truncated);
    out[QStringLiteral("beacon")] = beacon;

    out[QStringLiteral("tree_truncated")] = truncated;
    out[QStringLiteral("note")] = QStringLiteral(
        "FCH/MPDU bit-field tree is not included in v1; msdu/beacon trees "
        "carry name/value/severity/rel_start/rel_len (rel offsets are "
        "relative to the reassembled MSDU body).");
    return out;
}


QJsonObject McpServer::tool_get_context_frames(const McpSession& session,
                                               const QJsonObject& args,
                                               QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    const ParsedCapture& capture = *session.capture;
    const int index = args.value(QStringLiteral("index")).toInt(0);
    if (index < 1 || index > capture.frame_count()) {
        error = QStringLiteral("frame index %1 out of range 1..%2")
                    .arg(index).arg(capture.frame_count());
        return QJsonObject();
    }
    const int before = qBound(0, args.value(QStringLiteral("before")).toInt(5), 500);
    const int after = qBound(0, args.value(QStringLiteral("after")).toInt(5), 500);
    const int first = qMax(1, index - before);
    const int last = qMin(capture.frame_count(), index + after);
    QJsonArray rows;
    for (int i = first; i <= last; ++i)
        rows.append(frame_row_json(capture.index[i - 1], i));
    QJsonObject out;
    out[QStringLiteral("center_index")] = index;
    out[QStringLiteral("first_index")] = first;
    out[QStringLiteral("last_index")] = last;
    out[QStringLiteral("frame_count")] = capture.frame_count();
    out[QStringLiteral("rows")] = rows;
    return out;
}

QJsonObject McpServer::tool_get_topology(const McpSession& session,
                                         QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    // 拓扑回放在解析期增量算好并缓存在抓包对象上,不再逐帧重放
    const auto states_ptr = session.capture->topology_states();
    const QHash<quint32, TopoState>& states = *states_ptr;

    QList<quint32> nids = states.keys();
    std::sort(nids.begin(), nids.end());
    QJsonArray networks;
    for (quint32 nid : nids) {
        const TopoState& ts = states[nid];
        if (!ts.has_topology_content()) continue;
        const TopoOnlineCounts counts = ts.online_counts();
        const QHash<quint16, int> levels = ts.compute_levels();
        // 有子节点的 TEI 视为代理(角色推导;rf_role 原始值另行给出)
        QSet<quint16> parents;
        for (const TopoNode& n : ts.nodes)
            if (n.parent_tei != kTeiInvalid && n.parent_tei != 0)
                parents.insert(n.parent_tei);

        QList<quint16> teis = ts.nodes.keys();
        std::sort(teis.begin(), teis.end());
        QJsonArray nodes;
        for (quint16 tei : teis) {
            const TopoNode& n = ts.nodes[tei];
            QJsonObject node;
            node[QStringLiteral("tei")] = int(tei);
            node[QStringLiteral("mac")]
                = n.mac ? QJsonValue(format_mac(n.mac)) : QJsonValue();
            node[QStringLiteral("parent_tei")]
                = n.parent_tei == kTeiInvalid
                      ? QJsonValue()
                      : QJsonValue(int(n.parent_tei));
            node[QStringLiteral("role")]
                = tei == kTeiCco ? QStringLiteral("cco")
                  : parents.contains(tei) ? QStringLiteral("proxy")
                                          : QStringLiteral("sta");
            node[QStringLiteral("rf_role")] = int(n.rf_role);
            node[QStringLiteral("status")]
                = n.status == NodeStatus::Online ? QStringLiteral("online")
                  : n.status == NodeStatus::Offline
                        ? QStringLiteral("offline")
                        : QStringLiteral("online_going");
            node[QStringLiteral("online")] = n.online();
            node[QStringLiteral("level")] = levels.value(tei, -1);
            node[QStringLiteral("link_type")]
                = n.link_type_known ? QJsonValue(int(n.link_type))
                                    : QJsonValue();
            node[QStringLiteral("rf_capable")] = n.rf_capable;
            node[QStringLiteral("is_rf")]
                = n.is_rf_known ? QJsonValue(n.is_rf) : QJsonValue();
            node[QStringLiteral("last_seen_ms")] = double(n.last_seen_ms);
            QJsonArray neighbors;
            for (quint16 nb : ts.neighbors.value(tei)) neighbors.append(int(nb));
            node[QStringLiteral("neighbors")] = neighbors;
            nodes.append(node);
        }
        QJsonArray pending;
        QList<quint64> pending_macs = ts.pending.keys();
        std::sort(pending_macs.begin(), pending_macs.end());
        for (quint64 mac : pending_macs) {
            const TopoNode& n = ts.pending[mac];
            QJsonObject item;
            item[QStringLiteral("mac")] = format_mac(mac);
            item[QStringLiteral("status")] = QStringLiteral("online_going");
            item[QStringLiteral("rf_capable")] = n.rf_capable;
            item[QStringLiteral("last_seen_ms")] = double(n.last_seen_ms);
            pending.append(item);
        }
        QJsonArray anomalies;
        for (const TopoAnomaly& a : ts.anomalies) {
            QJsonObject item;
            item[QStringLiteral("kind")] = int(a.kind);
            item[QStringLiteral("tei")] = int(a.tei);
            item[QStringLiteral("mac")]
                = a.mac ? QJsonValue(format_mac(a.mac)) : QJsonValue();
            item[QStringLiteral("trips")] = a.trips;
            item[QStringLiteral("first_frame")] = double(a.first_frame);
            item[QStringLiteral("last_frame")] = double(a.last_frame);
            anomalies.append(item);
            if (anomalies.size() >= 100) break;
        }
        QJsonObject net;
        net[QStringLiteral("nid")] = double(nid);
        net[QStringLiteral("cco_mac")]
            = ts.cco_mac ? QJsonValue(format_mac(ts.cco_mac)) : QJsonValue();
        net[QStringLiteral("online")] = counts.online;
        net[QStringLiteral("online_going")] = counts.online_going;
        net[QStringLiteral("offline")] = counts.offline;
        net[QStringLiteral("nodes")] = nodes;
        net[QStringLiteral("pending")] = pending;
        net[QStringLiteral("anomalies")] = anomalies;
        networks.append(net);
    }
    QJsonObject out;
    out[QStringLiteral("path")] = session.capture->path;
    out[QStringLiteral("protocol")] = session.capture->protocol_name;
    out[QStringLiteral("frame_count")] = session.capture->frame_count();
    out[QStringLiteral("networks")] = networks;
    return out;
}

QJsonObject McpServer::tool_list_anomalies(const McpSession& session,
                                           const QJsonObject& args,
                                           QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    const int offset = qMax(0, args.value(QStringLiteral("offset")).toInt(0));
    const int limit = qBound(1, args.value(QStringLiteral("limit")).toInt(100),
                             1000);
    const ParsedCapture& capture = *session.capture;
    QJsonArray rows;
    int total = 0;
    // 异常判定全读索引(max_severity 解析期预存),不解压溢出块;
    // 仅返回页内需 severity 详情(首个节点名/值)的行按帧取条目,
    // 至多 limit 帧走块 LRU 随机读
    for (int i = 0; i < capture.index.size(); ++i) {
        const FrameIndex& ix = capture.index[i];
        const bool severe = ix.max_severity >= quint8(FieldSeverity::Warning);
        if (ix.accepted && !ix.red && !severe) continue;
        if (total >= offset && rows.size() < limit) {
            QString detail = ix.summary;
            if (ix.accepted && severe) {
                PacketEntry e;
                QString severe_name, severe_value;
                int severe_level = 0;
                if (!capture.entry_at(i, e)
                    || !(first_severe_node(e.msdu.tree, severe_name,
                                           severe_value, severe_level)
                         || first_severe_node(e.beacon.tree, severe_name,
                                              severe_value,
                                              severe_level))) {
                    error = QStringLiteral(
                        "anomaly scan could not read back spill storage");
                    return QJsonObject();
                }
                detail = QStringLiteral("%1: %2 (severity %3)")
                             .arg(severe_name, severe_value)
                             .arg(severe_level);
            }
            QJsonArray kinds;
            if (!ix.accepted) kinds.append(QStringLiteral("rejected"));
            if (ix.red) kinds.append(QStringLiteral("red"));
            if (severe) kinds.append(QStringLiteral("severity"));
            QJsonObject row;
            row[QStringLiteral("index")] = i + 1;
            row[QStringLiteral("kind")] = kinds.first().toString();
            row[QStringLiteral("kinds")] = kinds;
            row[QStringLiteral("detail")] = detail;
            row[QStringLiteral("summary")] = ix.summary;
            row[QStringLiteral("accepted")] = ix.accepted;
            row[QStringLiteral("red")] = ix.red;
            row[QStringLiteral("epoch_ms")] = double(ix.epoch_ms);
            row[QStringLiteral("protocol")]
                = protocol_name_of(ix.protocol);
            rows.append(row);
        }
        ++total;
    }
    QJsonObject out;
    out[QStringLiteral("total")] = total;
    out[QStringLiteral("offset")] = offset;
    out[QStringLiteral("limit")] = limit;
    out[QStringLiteral("rows")] = rows;
    return out;
}

QJsonObject McpServer::tool_analyze_capture(const McpSession& session,
                                            const QJsonObject& args,
                                            QString& error) {
    if (!session.capture) {
        error = QStringLiteral("no capture opened in this handle; "
                               "call open_capture first");
        return QJsonObject();
    }
    const ParsedCapture& capture = *session.capture;
    const int frame_total = capture.frame_count();
    // sections:缺省全出;未知段名报错
    QSet<QString> sections;
    const QJsonArray want = args.value(QStringLiteral("sections")).toArray();
    if (want.isEmpty()) {
        sections = {QStringLiteral("statistics"),
                    QStringLiteral("conflicts"),
                    QStringLiteral("path")};
    } else {
        for (const QJsonValue& v : want) {
            const QString s = v.toString();
            if (s != QLatin1String("statistics")
                && s != QLatin1String("conflicts")
                && s != QLatin1String("path")) {
                error = QStringLiteral(
                    "sections entries must be statistics/conflicts/path");
                return QJsonObject();
            }
            sections.insert(s);
        }
    }
    const int bucket_seconds = qBound(
        1, args.value(QStringLiteral("bucket_seconds")).toInt(60), 86400);
    const int limit = qBound(1, args.value(QStringLiteral("limit")).toInt(50),
                             500);
    const QSet<int> retrans = retransmission_indices(capture);

    QJsonObject out;
    out[QStringLiteral("capture_path")] = capture.path;
    out[QStringLiteral("protocol")] = capture.protocol_name;
    out[QStringLiteral("frame_count")] = frame_total;

    // ---------- statistics ----------
    if (sections.contains(QStringLiteral("statistics"))) {
        int accepted = 0, red = 0, ok = 0;
        struct Agg { int frames = 0, ok = 0, red = 0, rejected = 0; };
        QHash<QString, Agg> by_type;
        QHash<int, Agg> by_tei;
        QHash<int, int> ack_rx_res;
        int ack_total = 0, ack_fail = 0;
        QVector<qint64> bc_epochs, beacon_epochs;
        QVector<int> bc_indices, beacon_indices;
        QHash<int, int> bc_send_types;
        for (int i = 0; i < capture.index.size(); ++i) {
            const FrameIndex& ix = capture.index[i];
            const bool good = ix.accepted && !ix.red;
            if (ix.accepted) ++accepted;
            if (ix.red) ++red;
            if (good) ++ok;
            Agg& t = by_type[ix.accepted
                                 ? frame_type_name_of(ix.frame_type)
                                 : QStringLiteral("REJECTED")];
            ++t.frames; t.ok += good; t.red += ix.red;
            t.rejected += !ix.accepted;
            if (ix.src_tei != 0) {
                Agg& s = by_tei[int(ix.src_tei)];
                ++s.frames; s.ok += good; s.red += ix.red;
                s.rejected += !ix.accepted;
            }
            if (ix.accepted && ix.frame_type == quint8(MpduFrameType::Ack)) {
                ++ack_total;
                ack_rx_res[int(ix.ack_rx_res)]++;
                if (ix.ack_rx_res != quint8(AckRxRes::AllOk)) ++ack_fail;
            }
            if (is_broadcast_frame(ix)) {
                bc_epochs.append(ix.epoch_ms);
                bc_indices.append(i + 1);
                if (ix.msdu_present && ix.msdu_send_type > int(MsduSendType::Unicast))
                    bc_send_types[ix.msdu_send_type]++;
                if (ix.frame_type == quint8(MpduFrameType::Beacon)) {
                    beacon_epochs.append(ix.epoch_ms);
                    beacon_indices.append(i + 1);
                }
            }
        }
        QJsonObject stats;
        stats[QStringLiteral("frames")] = frame_total;
        stats[QStringLiteral("accepted")] = accepted;
        stats[QStringLiteral("rejected")] = frame_total - accepted;
        stats[QStringLiteral("red_frames")] = red;
        stats[QStringLiteral("success_rate")] = rate_of(ok, frame_total);
        stats[QStringLiteral("success_definition")] = QStringLiteral(
            "accepted and not red (frame_crc_red)");
        QJsonObject types;
        for (auto it = by_type.constBegin(); it != by_type.constEnd(); ++it) {
            QJsonObject o;
            o[QStringLiteral("frames")] = it->frames;
            o[QStringLiteral("success_rate")] = rate_of(it->ok, it->frames);
            o[QStringLiteral("red")] = it->red;
            o[QStringLiteral("rejected")] = it->rejected;
            types[it.key()] = o;
        }
        stats[QStringLiteral("by_frame_type")] = types;
        QJsonObject ack;
        ack[QStringLiteral("total")] = ack_total;
        ack[QStringLiteral("rx_fail")] = ack_fail;
        ack[QStringLiteral("rx_success_rate")]
            = rate_of(ack_total - ack_fail, ack_total);
        QJsonObject rx;
        for (auto it = ack_rx_res.constBegin(); it != ack_rx_res.constEnd();
             ++it)
            rx[QString::number(it.key())] = it.value();
        ack[QStringLiteral("rx_res_distribution")] = rx;
        stats[QStringLiteral("ack")] = ack;
        // 按源 TEI:帧量降序 top limit
        QList<int> teis = by_tei.keys();
        std::sort(teis.begin(), teis.end(), [&](int a, int b) {
            return by_tei[a].frames > by_tei[b].frames;
        });
        QJsonArray stations;
        for (int tei : teis.mid(0, limit)) {
            const Agg& s = by_tei[tei];
            QJsonObject o;
            o[QStringLiteral("tei")] = tei;
            o[QStringLiteral("frames")] = s.frames;
            o[QStringLiteral("success_rate")] = rate_of(s.ok, s.frames);
            o[QStringLiteral("red")] = s.red;
            o[QStringLiteral("rejected")] = s.rejected;
            stations.append(o);
        }
        stats[QStringLiteral("stations_total")] = teis.size();
        stats[QStringLiteral("stations_top")] = stations;
        // 广播:总数/周期 + 信标单列
        QJsonObject bc = period_stats_json(bc_epochs, bc_indices);
        QJsonObject send_types;
        for (auto it = bc_send_types.constBegin();
             it != bc_send_types.constEnd(); ++it)
            send_types[QString::number(it.key())] = it.value();
        bc[QStringLiteral("msdu_send_types")] = send_types;
        bc[QStringLiteral("beacon")]
            = period_stats_json(beacon_epochs, beacon_indices);
        stats[QStringLiteral("broadcast")] = bc;
        // 拓扑派生:层级分布 + 邻居数(回放结果解析期已缓存)
        const auto states_ptr = capture.topology_states();
        const QHash<quint32, TopoState>& states = *states_ptr;
        QJsonArray topo_nets;
        QList<quint32> nids = states.keys();
        std::sort(nids.begin(), nids.end());
        for (quint32 nid : nids) {
            const TopoState& ts = states[nid];
            if (!ts.has_topology_content()) continue;
            const QHash<quint16, int> levels = ts.compute_levels();
            QHash<int, int> level_nodes, level_online;
            struct Nb { int tei; int count; };
            QVector<Nb> nbs;
            QHash<int, int> nb_dist;
            for (auto it = ts.nodes.constBegin(); it != ts.nodes.constEnd();
                 ++it) {
                const int lv = levels.value(it.key(), -1);
                level_nodes[lv]++;
                if (it->online()) level_online[lv]++;
                const int c = ts.neighbors.value(it.key()).size();
                nbs.append({int(it.key()), c});
                nb_dist[c]++;
            }
            std::sort(nbs.begin(), nbs.end(),
                      [](const Nb& a, const Nb& b) {
                          return a.count > b.count;
                      });
            QJsonArray level_rows;
            QList<int> lvs = level_nodes.keys();
            std::sort(lvs.begin(), lvs.end());
            for (int lv : lvs) {
                QJsonObject o;
                o[QStringLiteral("level")] = lv;
                o[QStringLiteral("nodes")] = level_nodes[lv];
                o[QStringLiteral("online")] = level_online.value(lv, 0);
                level_rows.append(o);
            }
            QJsonObject dist;
            for (auto it = nb_dist.constBegin(); it != nb_dist.constEnd();
                 ++it)
                dist[QString::number(it.key())] = it.value();
            QJsonArray top_nb;
            for (const Nb& n : nbs.mid(0, limit)) {
                QJsonObject o;
                o[QStringLiteral("tei")] = n.tei;
                o[QStringLiteral("neighbor_count")] = n.count;
                top_nb.append(o);
            }
            QJsonObject net;
            net[QStringLiteral("nid")] = double(nid);
            net[QStringLiteral("nodes_total")] = ts.nodes.size();
            net[QStringLiteral("levels")] = level_rows;
            net[QStringLiteral("neighbor_count_distribution")] = dist;
            net[QStringLiteral("top_neighbor_nodes")] = top_nb;
            topo_nets.append(net);
        }
        stats[QStringLiteral("topology")] = topo_nets;
        // 时间桶
        const QHash<int, BucketAgg> buckets
            = bucketize(capture, bucket_seconds, retrans);
        QList<int> bkeys = buckets.keys();
        std::sort(bkeys.begin(), bkeys.end());
        QJsonArray bucket_rows;
        for (int b : bkeys.mid(0, 1000)) {
            const BucketAgg& a = buckets[b];
            QJsonObject o;
            o[QStringLiteral("bucket")] = b;
            o[QStringLiteral("start_epoch_ms")]
                = double(capture.first_epoch_ms
                         + qint64(b) * bucket_seconds * 1000);
            o[QStringLiteral("frames")] = a.frames;
            o[QStringLiteral("accepted")] = a.accepted;
            o[QStringLiteral("red")] = a.red;
            o[QStringLiteral("success_rate")] = rate_of(a.ok, a.frames);
            bucket_rows.append(o);
        }
        stats[QStringLiteral("bucket_seconds")] = bucket_seconds;
        stats[QStringLiteral("time_buckets")] = bucket_rows;
        stats[QStringLiteral("time_buckets_total")] = bkeys.size();
        stats[QStringLiteral("time_buckets_truncated")]
            = bkeys.size() > bucket_rows.size();
        out[QStringLiteral("statistics")] = stats;
    }

    // ---------- conflicts(推断) ----------
    if (sections.contains(QStringLiteral("conflicts"))) {
        const QHash<int, BucketAgg> buckets
            = bucketize(capture, bucket_seconds, retrans);
        QList<int> bkeys = buckets.keys();
        std::sort(bkeys.begin(), bkeys.end());
        // 嫌疑阈值:坏帧率(拒收+标红)/帧数 >=10% 且帧数>=5,
        // 或 ACK 失败率>=20%(ACK>=5),或重传率>=10%
        const auto is_suspect = [](const BucketAgg& a) {
            return (a.frames >= 5
                    && rate_of(a.frames - a.ok, a.frames) >= 0.10)
                || (a.ack_total >= 5
                    && rate_of(a.ack_fail, a.ack_total) >= 0.20)
                || (a.frames >= 5
                    && rate_of(a.retrans, a.frames) >= 0.10);
        };
        QJsonArray suspects;
        int suspect_frames = 0;
        for (int b : bkeys) {
            const BucketAgg& a = buckets[b];
            const double bad_rate
                = rate_of(a.frames - a.ok, a.frames);
            const double ack_fail_rate = rate_of(a.ack_fail, a.ack_total);
            const double retrans_rate = rate_of(a.retrans, a.frames);
            if (!is_suspect(a)) continue;
            suspect_frames += a.frames;
            if (suspects.size() >= limit) continue;
            QJsonObject o;
            o[QStringLiteral("bucket")] = b;
            o[QStringLiteral("start_epoch_ms")]
                = double(capture.first_epoch_ms
                         + qint64(b) * bucket_seconds * 1000);
            o[QStringLiteral("end_epoch_ms")]
                = double(capture.first_epoch_ms
                         + qint64(b + 1) * bucket_seconds * 1000);
            o[QStringLiteral("frames")] = a.frames;
            o[QStringLiteral("bad_rate")] = bad_rate;
            o[QStringLiteral("red")] = a.red;
            o[QStringLiteral("rejected")] = a.frames - a.accepted;
            o[QStringLiteral("ack_total")] = a.ack_total;
            o[QStringLiteral("ack_fail_rate")] = ack_fail_rate;
            o[QStringLiteral("retransmissions_est")] = a.retrans;
            o[QStringLiteral("retrans_rate")] = retrans_rate;
            QJsonArray ev;
            for (int idx : a.evidence) ev.append(idx);
            o[QStringLiteral("evidence_indices")] = ev;
            suspects.append(o);
        }
        QJsonObject conf;
        conf[QStringLiteral("inferred")] = true;
        conf[QStringLiteral("note")] = QStringLiteral(
            "Conflict is inferred from bad-frame density, ACK failure rate "
            "and retransmission estimate per time bucket; captures carry "
            "no direct collision measurement. Retransmission estimate: "
            "SOF re-send flag, or same src TEI + MSDU seq + summary "
            "repeated within 10 s.");
        conf[QStringLiteral("bucket_seconds")] = bucket_seconds;
        conf[QStringLiteral("buckets_total")] = bkeys.size();
        conf[QStringLiteral("suspect_buckets")] = suspects;
        conf[QStringLiteral("suspect_bucket_count")]
            = int(std::count_if(bkeys.begin(), bkeys.end(), [&](int b) {
                  return is_suspect(buckets[b]);
              }));
        conf[QStringLiteral("retransmissions_est_total")] = retrans.size();
        conf[QStringLiteral("frames_in_suspect_buckets")] = suspect_frames;
        out[QStringLiteral("conflicts")] = conf;
    }

    // ---------- path(源→目的耗时) ----------
    if (sections.contains(QStringLiteral("path"))) {
        // 同指纹先按时刻排序,再拆段:同内容周期报文(抄表等)指纹
        // 相同,不拆会并成一条上万跳、跨数小时的假 trace。拆段条件
        // 任一命中即在该跳前断开:相邻间隔 >30 秒;单段总时长 >5 秒
        // (3.5 秒一条的周期报文靠此拆);源 TEI 在段内非连续地再次
        // 出现(新一轮转发);route_hops_left 较前一跳回升(新一轮)。
        // 单条 trace 返回跳数封顶 64(首尾各 32,中间省略计数),
        // 防撑爆 agent 上下文;end_to_end_ms 按全段首末跳计;
        // 截断时 complete_evidence=false(证据不全)。
        constexpr qint64 kTraceGapSplitMs = 30000;
        constexpr qint64 kTraceMaxDurationMs = 5000;
        constexpr int kMaxHopsPerTrace = 64;
        // 指纹分组全读索引(哈希/TEI/序号解析期预存),不解压溢出块
        QHash<FingerprintKey, QVector<HopRef>> by_fp;
        for (int i = 0; i < capture.index.size(); ++i) {
            const FrameIndex& ix = capture.index[i];
            if (ix.msdu_fingerprint_hash == 0) continue;
            by_fp[fingerprint_of(ix)].append(
                HopRef{i + 1, ix.epoch_ms, ix.src_tei,
                       ix.route_hops_left});
        }
        struct Trace {
            FingerprintKey fp;
            QVector<HopRef> hops;
        };
        QVector<Trace> traces_all;
        for (auto it = by_fp.constBegin(); it != by_fp.constEnd(); ++it) {
            QVector<HopRef> hops = it.value();
            std::sort(hops.begin(), hops.end(),
                      [](const HopRef& a, const HopRef& b) {
                          if (a.epoch_ms != b.epoch_ms)
                              return a.epoch_ms < b.epoch_ms;
                          return a.index < b.index;
                      });
            Trace cur{it.key(), {}};
            QSet<quint16> cur_src_teis;
            for (const HopRef& e : hops) {
                bool split = false;
                if (!cur.hops.isEmpty()) {
                    const HopRef& prev = cur.hops.last();
                    split = e.epoch_ms - prev.epoch_ms > kTraceGapSplitMs
                        || e.epoch_ms - cur.hops.first().epoch_ms
                               > kTraceMaxDurationMs
                        || (e.src_tei != prev.src_tei
                            && cur_src_teis.contains(e.src_tei))
                        || (e.route_hops_left != kRouteHopsUnknown
                            && prev.route_hops_left != kRouteHopsUnknown
                            && e.route_hops_left > prev.route_hops_left);
                }
                if (split) {
                    traces_all.append(cur);
                    cur = Trace{it.key(), {}};
                    cur_src_teis.clear();
                }
                cur.hops.append(e);
                cur_src_teis.insert(e.src_tei);
            }
            if (!cur.hops.isEmpty()) traces_all.append(cur);
        }
        auto trace_json = [kMaxHopsPerTrace, &capture](
                              const QVector<HopRef>& hops) {
            QJsonObject t;
            QJsonArray rows;
            // 截断时首尾各留一半:既看出发端也看到达目的端的跳
            const int total = hops.size();
            const int head = qMin(total, kMaxHopsPerTrace / 2);
            const int tail = qMin(total - head, kMaxHopsPerTrace / 2);
            const int omitted = total - head - tail;
            qint64 prev = -1;
            for (int i = 0; i < head; ++i) {
                rows.append(hop_json(capture, hops[i], prev));
                prev = hops[i].epoch_ms;
            }
            if (omitted > 0) prev = -1;  // 尾段首跳不给跨省略区的 delta
            for (int i = total - tail; i < total; ++i) {
                rows.append(hop_json(capture, hops[i], prev));
                prev = hops[i].epoch_ms;
            }
            t[QStringLiteral("hops")] = rows;
            t[QStringLiteral("hop_count")] = total;
            t[QStringLiteral("hops_total")] = total;
            t[QStringLiteral("hops_truncated")] = omitted > 0;
            t[QStringLiteral("hops_omitted")] = omitted;
            t[QStringLiteral("end_to_end_ms")]
                = hops.size() > 1
                      ? double(hops.last().epoch_ms
                               - hops.first().epoch_ms)
                      : 0.0;
            t[QStringLiteral("complete_evidence")]
                = hops.size() > 1 && omitted == 0;
            if (hops.size() <= 1)
                t[QStringLiteral("note")] = QStringLiteral(
                    "only one hop carrying this MSDU was captured; "
                    "end-to-end duration cannot be established from "
                    "this capture point");
            else if (omitted > 0)
                t[QStringLiteral("note")] = QStringLiteral(
                    "hops truncated to first/last %1 with %2 omitted "
                    "in the middle; evidence is incomplete")
                    .arg(kMaxHopsPerTrace / 2).arg(omitted);
            return t;
        };
        QJsonObject path;
        path[QStringLiteral("matching_rule")] = QStringLiteral(
            "same MSDU fingerprint = SHA1(msdu_body) + orig src/dst TEI "
            "+ MSDU seq; hops sorted by capture time; traces split on "
            "a gap over 30 s, a segment duration over 5 s, a source "
            "TEI reappearing after a different hop, or route_hops_left "
            "rising, so identical periodic payloads do not merge into "
            "one trace. At most 64 hops are returned per trace (first "
            "and last 32; hops_total/hops_truncated/hops_omitted "
            "report the rest, complete_evidence=false when truncated); "
            "end_to_end_ms spans the full trace. Read hop TEIs and "
            "route_hops_left together with the timestamps.");
        const int index = args.value(QStringLiteral("index")).toInt(0);
        const bool has_src = args.contains(QStringLiteral("src_tei"));
        const bool has_dst = args.contains(QStringLiteral("dst_tei"));
        // src_tei/dst_tei 须为 0..65535 整数,非数字不得静默当 0
        const auto parse_tei = [&args, &error](const char* name,
                                               bool present, int& out) {
            if (!present) return true;
            const QJsonValue v = args.value(QLatin1String(name));
            const double d = v.toDouble(-1);
            if (!v.isDouble() || d < 0 || d > 65535
                || d != std::floor(d)) {
                error = QStringLiteral(
                    "%1 must be an integer in 0..65535").arg(
                        QLatin1String(name));
                return false;
            }
            out = int(d);
            return true;
        };
        int src_tei = -1, dst_tei = -1;
        if (!parse_tei("src_tei", has_src, src_tei)
            || !parse_tei("dst_tei", has_dst, dst_tei))
            return QJsonObject();
        if (index > 0) {
            if (index > frame_total) {
                error = QStringLiteral("index out of range (1..%1)")
                            .arg(frame_total);
                return QJsonObject();
            }
            const FrameIndex& target_ix = capture.index[index - 1];
            const FingerprintKey fp = fingerprint_of(target_ix);
            if (fp.hash == 0) {
                error = QStringLiteral(
                    "frame %1 carries no complete MSDU to trace").arg(index);
                return QJsonObject();
            }
            // 返回该帧所在的那一段(同指纹拆段后),不是全指纹组
            QVector<HopRef> segment;
            for (const Trace& tr : traces_all) {
                if (tr.fp != fp) continue;
                for (const HopRef& hop : tr.hops)
                    if (hop.index == index) segment = tr.hops;
                if (!segment.isEmpty()) break;
            }
            path[QStringLiteral("mode")] = QStringLiteral("by_index");
            path[QStringLiteral("trace")] = trace_json(segment);
        } else if (has_src || has_dst) {
            // 收集匹配段,按首跳时刻(再首帧号、指纹)排序后截断,
            // 保证 limit 结果可复现
            QVector<Trace> matched;
            for (const Trace& tr : traces_all) {
                const FrameIndex& first_ix
                    = capture.index[tr.hops.first().index - 1];
                if (has_src && first_ix.msdu_src_tei != src_tei)
                    continue;
                if (has_dst && first_ix.msdu_dst_tei != dst_tei)
                    continue;
                matched.append(tr);
            }
            std::sort(matched.begin(), matched.end(),
                      [](const Trace& a, const Trace& b) {
                          const HopRef& fa = a.hops.first();
                          const HopRef& fb = b.hops.first();
                          if (fa.epoch_ms != fb.epoch_ms)
                              return fa.epoch_ms < fb.epoch_ms;
                          if (fa.index != fb.index)
                              return fa.index < fb.index;
                          return a.fp < b.fp;
                      });
            QJsonArray traces;
            for (const Trace& tr : matched.mid(0, limit))
                traces.append(trace_json(tr.hops));
            path[QStringLiteral("mode")] = QStringLiteral("by_tei_pair");
            path[QStringLiteral("traces_total")] = matched.size();
            path[QStringLiteral("traces_truncated")]
                = matched.size() > traces.size();
            path[QStringLiteral("traces")] = traces;
        } else {
            // 缺省:最近的多跳 trace(按末跳时刻降序)
            QVector<Trace> multi;
            for (const Trace& tr : traces_all)
                if (tr.hops.size() > 1) multi.append(tr);
            std::sort(multi.begin(), multi.end(),
                      [](const Trace& a, const Trace& b) {
                          if (a.hops.last().epoch_ms
                              != b.hops.last().epoch_ms)
                              return a.hops.last().epoch_ms
                                  > b.hops.last().epoch_ms;
                          return a.hops.first().index
                              < b.hops.first().index;
                      });
            QJsonArray traces;
            for (const Trace& tr : multi.mid(0, limit))
                traces.append(trace_json(tr.hops));
            path[QStringLiteral("mode")]
                = QStringLiteral("recent_multi_hop");
            path[QStringLiteral("multi_hop_traces_total")] = multi.size();
            path[QStringLiteral("traces_truncated")]
                = multi.size() > traces.size();
            path[QStringLiteral("traces")] = traces;
        }
        out[QStringLiteral("path")] = path;
    }
    return out;
}

QJsonObject McpServer::tool_search_protocol_docs(const QJsonObject& args,
                                                 QString& error) {
    const QString query = args.value(QStringLiteral("query")).toString().trimmed();
    if (query.size() < 2) {
        error = QStringLiteral("query must be at least 2 characters");
        return QJsonObject();
    }
    const int limit = qBound(1, args.value(QStringLiteral("limit")).toInt(20),
                             100);
    // 协议文档不随包:仅当用户自行配置 docs_dir 指向自备
    // 文档目录时有内容;未配置/目录不存在不报错,返回空命中加说明,
    // 不做任何路径探测
    const auto empty_result = [&query](const QString& note) {
        QJsonObject out;
        out[QStringLiteral("query")] = query;
        out[QStringLiteral("docs_dir")] = QString();
        out[QStringLiteral("files_scanned")] = 0;
        out[QStringLiteral("hits")] = QJsonArray();
        out[QStringLiteral("truncated")] = false;
        out[QStringLiteral("note")] = note;
        return out;
    };
    if (m_cfg.docs_dir.isEmpty()) {
        return empty_result(QStringLiteral(
            "no protocol documents are bundled with this tool; "
            "configure docs_dir in the server config to point at your "
            "own directory of protocol documents (md files) to search "
            "them"));
    }
    const QString docs_dir = QFileInfo(m_cfg.docs_dir).canonicalFilePath();
    if (docs_dir.isEmpty() || !QFileInfo(docs_dir).isDir()) {
        return empty_result(QStringLiteral(
            "configured docs_dir does not exist: %1; no protocol "
            "documents are bundled, point docs_dir at your own "
            "directory of protocol documents (md files)")
                                .arg(m_cfg.docs_dir));
    }
    // 只搜 docs_dir 内的 md 文档(递归,符号链接不跟随出目录)
    QStringList files;
    QDirIterator it(docs_dir, {QStringLiteral("*.md")}, QDir::Files,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        const QString path = it.next();
        const QString canon = QFileInfo(path).canonicalFilePath();
        if (!canon.isEmpty()
            && canon.startsWith(docs_dir + QLatin1Char('/')))
            files.append(canon);
    }
    std::sort(files.begin(), files.end());

    QJsonArray hits;
    int scanned = 0;
    for (const QString& path : files) {
        if (hits.size() >= limit) break;
        QFile f(path);
        if (f.size() > 8 * 1024 * 1024) continue;
        if (!f.open(QIODevice::ReadOnly)) continue;
        ++scanned;
        const QString text = QString::fromUtf8(f.readAll());
        const QStringList lines = text.split(QLatin1Char('\n'));
        for (int i = 0; i < lines.size() && hits.size() < limit; ++i) {
            if (!lines[i].contains(query, Qt::CaseInsensitive)) continue;
            QString excerpt = lines[i].trimmed();
            if (excerpt.size() > 300) excerpt = excerpt.left(300) + QStringLiteral("...");
            QJsonObject hit;
            hit[QStringLiteral("doc")] = path.mid(docs_dir.size() + 1);
            hit[QStringLiteral("line")] = i + 1;
            hit[QStringLiteral("excerpt")] = excerpt;
            hits.append(hit);
        }
    }
    QJsonObject out;
    out[QStringLiteral("query")] = query;
    out[QStringLiteral("docs_dir")] = docs_dir;
    out[QStringLiteral("files_scanned")] = scanned;
    out[QStringLiteral("hits")] = hits;
    out[QStringLiteral("truncated")] = hits.size() >= limit;
    return out;
}

bool McpServer::path_allowed(const QString& path, QString& canonical,
                             QString& error) const {
    if (path.isEmpty()) {
        error = QStringLiteral("path is required");
        return false;
    }
    const QFileInfo info(path);
    canonical = info.canonicalFilePath();
    if (canonical.isEmpty() || !info.isFile()) {
        error = QStringLiteral("capture file not found: %1").arg(path);
        return false;
    }
    for (const QString& dir : m_cfg.allowed_dirs) {
        const QString canon_dir = QFileInfo(dir).canonicalFilePath();
        if (canon_dir.isEmpty()) continue;
        if (canonical == canon_dir
            || canonical.startsWith(canon_dir + QLatin1Char('/')))
            return true;
    }
    error = QStringLiteral(
        "path is outside the server allowed directories");
    return false;
}

bool McpServer::login_fail_locked(LoginFail& fail, qint64 now_ms) {
    if (fail.locked_until_ms > now_ms) return true;
    const qint64 decay_ms
        = qint64(qMax(1, m_cfg.login_lockout_sec)) * 1000;
    if (fail.locked_until_ms > 0
        || (fail.last_fail_ms > 0 && now_ms - fail.last_fail_ms > decay_ms)) {
        // 锁定已到期,或距上次失败超过锁定窗口:计数衰减清零
        fail.count = 0;
        fail.locked_until_ms = 0;
        fail.last_fail_ms = 0;
    }
    return false;
}

void McpServer::note_login_failure(LoginFail& fail, qint64 now_ms) {
    fail.last_fail_ms = now_ms;
    if (++fail.count >= qMax(1, m_cfg.login_max_failures)) {
        fail.locked_until_ms
            = now_ms + qint64(m_cfg.login_lockout_sec) * 1000;
        fail.count = 0;
    }
}

void McpServer::sweep_sessions() {
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    // 连接空闲超时:120s 无字节即断开(异步解析中的连接不算空闲)
    for (QTcpSocket* socket : m_conns.keys()) {
        auto it = m_conns.find(socket);
        if (it != m_conns.end() && !it.value()->busy
            && now_ms - it.value()->last_activity_ms
                   > kConnectionIdleMs)
            socket->abort();
    }
    {
        // 已登录走 session_idle_timeout_sec,未登录走更短的
        // unauth_session_idle_timeout_sec(默认 60s):未登录会话
        // 不占已登录名额,也不能无限滞留
        const qint64 idle_limit
            = qint64(m_cfg.session_idle_timeout_sec) * 1000;
        const qint64 unauth_idle_limit
            = qint64(m_cfg.unauth_session_idle_timeout_sec) * 1000;
        for (auto it = m_sessions.begin(); it != m_sessions.end();) {
            const qint64 limit = it.value()->logged_in ? idle_limit
                                                       : unauth_idle_limit;
            if (limit > 0 && now_ms - it.value()->last_active_ms > limit)
                it = m_sessions.erase(it);
            else
                ++it;
        }
    }
    for (auto it = m_admin_sessions.begin(); it != m_admin_sessions.end();) {
        if (now_ms - it.value().last_active_ms > 1800 * 1000)
            it = m_admin_sessions.erase(it);
        else
            ++it;
    }
    // 登录失败条目清理:锁定到期、计数衰减窗口已过、空条目一并删,
    // 防按 IP 条目无限累积(用户登录与管理登录/票据两表同口径)
    const qint64 decay_ms
        = qint64(qMax(1, m_cfg.login_lockout_sec)) * 1000;
    auto clean_fails = [&](QHash<QString, LoginFail>& table) {
        for (auto it = table.begin(); it != table.end();) {
            const LoginFail& f = it.value();
            const bool expired
                = (f.locked_until_ms > 0 && f.locked_until_ms <= now_ms)
                || (f.locked_until_ms == 0
                    && (f.last_fail_ms == 0
                        || now_ms - f.last_fail_ms > decay_ms));
            it = expired ? table.erase(it) : std::next(it);
        }
    };
    clean_fails(m_login_fails);
    clean_fails(m_admin_login_fails);
}

// =====================================================================
// 管理网页:/admin 页面 + /admin/api/* JSON(独立管理密码)
// 安全:HttpOnly+SameSite=Strict cookie;变更须 X-Admin-Request 头;
// 登录限流同用户登录;永不回传密码哈希;一次性票据 5 分钟单次兑换。
// =====================================================================

namespace {
QString random_token() {
    QByteArray bytes(32, Qt::Uninitialized);
    QRandomGenerator::system()->fillRange(
        reinterpret_cast<quint32*>(bytes.data()),
        qsizetype(bytes.size() / sizeof(quint32)));
    return QString::fromLatin1(bytes.toHex());
}

QStringList clean_entries(const QJsonArray& arr) {
    QStringList out;
    for (const QJsonValue& v : arr) {
        const QString e = v.toString().trimmed();
        if (!e.isEmpty() && e.size() <= 128 && !out.contains(e))
            out.append(e);
    }
    return out;
}

QJsonArray string_list_json(const QStringList& list) {
    QJsonArray arr;
    for (const QString& v : list) arr.append(v);
    return arr;
}

/// @brief Host 头解析:主机名/IPv4/[IPv6] + 可选端口,无空白与控制符
/// @details 主机名归一为小写并去掉尾点;IPv6 归一为 QHostAddress 形式
struct HostParts {
    QString hostname;
    int port = -1;   // -1=未写端口
};

bool parse_port_text(const QString& text, int& port) {
    if (text.isEmpty() || text.size() > 5) return false;
    for (const QChar c : text)
        if (!c.isDigit()) return false;
    port = text.toInt();
    return port >= 1 && port <= 65535;
}

bool parse_host_header(const QString& host, HostParts& out) {
    if (host.isEmpty() || host.size() > 255) return false;
    QString name = host;
    out.port = -1;
    if (host.startsWith(QLatin1Char('['))) {
        const int close = host.indexOf(QLatin1Char(']'));
        if (close <= 1) return false;
        name = host.mid(1, close - 1);
        const QString rest = host.mid(close + 1);
        if (!rest.isEmpty()) {
            if (!rest.startsWith(QLatin1Char(':'))
                || !parse_port_text(rest.mid(1), out.port))
                return false;
        }
        const QHostAddress addr(name);
        if (addr.protocol() != QAbstractSocket::IPv6Protocol) return false;
        out.hostname = addr.toString().toLower();
        return true;
    }
    if (host.count(QLatin1Char(':')) > 1) return false;   // 裸 IPv6 不合
    const int colon = host.indexOf(QLatin1Char(':'));
    if (colon >= 0) {
        if (!parse_port_text(host.mid(colon + 1), out.port)) return false;
        name = host.left(colon);
    }
    if (name.endsWith(QLatin1Char('.'))) name.chop(1);
    if (name.isEmpty()) return false;
    for (const QString& label : name.split(QLatin1Char('.'))) {
        if (label.isEmpty() || label.startsWith(QLatin1Char('-'))
            || label.endsWith(QLatin1Char('-')))
            return false;
        for (const QChar c : label)
            if (!(c.isLetterOrNumber() || c == QLatin1Char('-')
                  || c == QLatin1Char('_')))
                return false;
    }
    out.hostname = name.toLower();
    return true;
}

bool is_loopback_hostname(const QString& hostname) {
    return hostname == QLatin1String("localhost")
        || hostname == QLatin1String("127.0.0.1")
        || hostname == QLatin1String("::1");
}

/// @brief allowed_hosts 条目是否命中 Host:条目为主机名/IP,可带
///        :端口(IPv6 用 [::1] 或 [::1]:端口,裸 ::1 亦可)。
///        主机名归一同 Host(小写、去尾点、IPv6 归一);条目带
///        端口时 Host 端口(未写则按监听端口)须相等。
bool allowed_host_matches(const QStringList& allowed, const HostParts& host,
                          int listen_port) {
    for (const QString& raw_entry : allowed) {
        QString entry = raw_entry.trimmed();
        if (entry.isEmpty()) continue;
        // 裸 IPv6 条目(多个冒号且无括号)补括号走同一解析
        if (!entry.startsWith(QLatin1Char('['))
            && entry.count(QLatin1Char(':')) > 1)
            entry = QLatin1Char('[') + entry + QLatin1Char(']');
        HostParts want;
        if (!parse_host_header(entry, want)) continue;
        if (want.hostname != host.hostname) continue;
        if (want.port >= 0) {
            const int host_port = host.port >= 0 ? host.port : listen_port;
            if (want.port != host_port) continue;
        }
        return true;
    }
    return false;
}

/// @brief Origin/Referer 解析:scheme 须 http/https,无 userinfo;
///        Origin 不带路径(Referer 允许)。主机名归一同 Host。
bool parse_origin_header(const QString& raw, bool allow_path,
                         QString& scheme, HostParts& out) {
    if (raw.isEmpty() || raw.size() > 2048) return false;
    for (const QChar c : raw)
        if (c.unicode() <= 0x20 || c.unicode() == 0x7f
            || c == QLatin1Char('\\'))
            return false;
    const QUrl url(raw);
    scheme = url.scheme().toLower();
    if (!url.isValid() || url.host().isEmpty()
        || (scheme != QLatin1String("http")
            && scheme != QLatin1String("https"))
        || !url.userInfo().isEmpty() || !url.fragment().isEmpty())
        return false;
    if (!allow_path && !url.path().isEmpty()
        && url.path() != QLatin1String("/"))
        return false;
    out.port = url.port(-1);
    if (out.port == 0 || out.port > 65535) return false;
    QString name = url.host().toLower();
    if (name.endsWith(QLatin1Char('.'))) name.chop(1);
    if (name.contains(QLatin1Char(':'))) {   // IPv6
        const QHostAddress addr(name);
        if (addr.protocol() != QAbstractSocket::IPv6Protocol) return false;
        name = addr.toString().toLower();
    }
    if (name.isEmpty()) return false;
    out.hostname = name;
    return true;
}
}  // namespace

bool McpServer::host_origin_ok(const QHash<QString, QString>& headers,
                               const QString& http_version,
                               bool check_referer) const {
    const bool loopback_listen = m_cfg.listen_is_loopback();
    const int listen_port = server_port();
    // 校验一个 Origin/Referer 值(host 可为空=HTTP/1.0 缺 Host)
    auto origin_ok = [&](const QString& raw, bool allow_path,
                         const HostParts* host) {
        if (raw.isEmpty()) return true;   // 非浏览器客户端可不带
        QString scheme;
        HostParts origin;
        if (!parse_origin_header(raw, allow_path, scheme, origin))
            return false;
        if (loopback_listen) {
            return is_loopback_hostname(origin.hostname)
                && (origin.port < 0 || origin.port == listen_port);
        }
        if (!host) return false;   // 非回环无 Host 无从判同源
        const int default_port
            = scheme == QLatin1String("https") ? 443 : 80;
        const int origin_port
            = origin.port < 0 ? default_port : origin.port;
        const int host_port = host->port < 0 ? default_port : host->port;
        return origin.hostname == host->hostname
            && origin_port == host_port;
    };

    const QString host_raw = headers.value(QStringLiteral("host"));
    const QString origin_raw = headers.value(QStringLiteral("origin"));
    const QString referer_raw = check_referer
        ? headers.value(QStringLiteral("referer")) : QString();
    if (host_raw.isEmpty()) {
        // HTTP/1.1 必须带 Host;HTTP/1.0(或无版本)放行缺失,
        // 但 Origin/Referer 存在仍须校验。配置了 allowed_hosts
        // 时缺 Host 一律拒绝(无从命中白名单)。
        if (!m_cfg.allowed_hosts.isEmpty()) return false;
        if (!http_version.isEmpty()
            && http_version != QLatin1String("HTTP/1.0"))
            return false;
        return origin_ok(origin_raw, false, nullptr)
            && origin_ok(referer_raw, true, nullptr);
    }
    HostParts host;
    if (!parse_host_header(host_raw, host)) return false;
    // allowed_hosts 白名单:所有监听模式下 Host 必须命中
    // (与回环规则叠加,回环监听时仍只认回环 Host)
    if (!m_cfg.allowed_hosts.isEmpty()
        && !allowed_host_matches(m_cfg.allowed_hosts, host, listen_port))
        return false;
    if (loopback_listen
        && (!is_loopback_hostname(host.hostname)
            || (host.port >= 0 && host.port != listen_port)))
        return false;
    return origin_ok(origin_raw, false, &host)
        && origin_ok(referer_raw, true, &host);
}

QString McpServer::make_admin_cookie_header(const QString& token) const {
    QString cookie = QStringLiteral(
        "hplc_admin=%1; HttpOnly; SameSite=Strict; Path=/admin; Max-Age=1800")
        .arg(token);
    if (m_cfg.tls_enabled()) cookie += QStringLiteral("; Secure");
    return cookie;
}

QString McpServer::admin_token_of(const QHash<QString, QString>& headers) {
    const QString cookie_header = headers.value(QStringLiteral("cookie"));
    for (const QString& part : cookie_header.split(QLatin1Char(';'))) {
        const QString p = part.trimmed();
        if (!p.startsWith(QLatin1String("hplc_admin="))) continue;
        const QString token = p.mid(11);
        auto it = m_admin_sessions.find(token);
        if (it == m_admin_sessions.end()) return QString();
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        if (now_ms - it.value().last_active_ms > 1800 * 1000) {
            m_admin_sessions.erase(it);
            return QString();
        }
        it.value().last_active_ms = now_ms;
        return token;
    }
    return QString();
}

bool McpServer::persist_config() {
    if (m_cfg.config_path.isEmpty()) return false;
    QString error;
    if (!save_server_config(m_cfg.config_path, m_cfg, error)) {
        qWarning().noquote()
            << QStringLiteral("[mcp] admin: config persist failed: %1").arg(error);
        return false;
    }
    return true;
}

int McpServer::kick_sessions(const QStringList& blacklist_entries,
                             bool whitelist_enforce) {
    int kicked = 0;
    for (auto it = m_sessions.begin(); it != m_sessions.end();) {
        const McpSession& s = *it.value();
        bool drop = false;
        if (!blacklist_entries.isEmpty()
            && ServerConfig::list_matches(blacklist_entries, s.username, s.ip))
            drop = true;
        if (whitelist_enforce && m_cfg.whitelist_enabled
            && !ServerConfig::list_matches(m_cfg.whitelist, s.username, s.ip))
            drop = true;
        if (drop) {
            qInfo().noquote()
                << QStringLiteral("[mcp] admin kick user=%1 ip=%2 handle=%3")
                       .arg(s.username, s.ip, s.id);
            it = m_sessions.erase(it);
            ++kicked;
        } else {
            ++it;
        }
    }
    return kicked;
}

void McpServer::handle_admin(Connection& conn, const QString& method,
                             const QString& path, const QString& query,
                             const QHash<QString, QString>& headers,
                             const QByteArray& body, bool close_after) {
    QTcpSocket* socket = conn.socket;
    const QString peer_ip = socket->peerAddress().toString();
    auto send_json = [&](HttpStatus status, const QJsonObject& obj,
                         const QVector<QPair<QString, QString>>& extra = {}) {
        send_response(socket, status,
                      QJsonDocument(obj).toJson(QJsonDocument::Compact),
                      QString(), close_after,
                      QStringLiteral("application/json; charset=utf-8"), extra);
    };
    auto send_error = [&](HttpStatus status, const QString& message) {
        QJsonObject obj;
        obj[QStringLiteral("error")] = message;
        send_json(status, obj);
    };

    if (m_cfg.admin_password_hash.isEmpty()) {
        send_error(HttpStatus::ServiceUnavailable, QStringLiteral(
            "admin page disabled: set admin_password_hash in the server config"));
        return;
    }

    // 一次性票据兑换(主程序拉起):GET /admin?ticket=... → cookie + 跳转
    if (method == QLatin1String("GET") && path == QLatin1String("/admin")
        && query.contains(QLatin1String("ticket="))) {
        QString ticket;
        for (const QString& part : query.split(QLatin1Char('&'))) {
            if (part.startsWith(QLatin1String("ticket=")))
                ticket = QUrl::fromPercentEncoding(part.mid(7).toLatin1());
        }
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        // 票据尝试与管理登录共用失败限流;错票不失效,仅成功消费,
        // 防他人抢先用错票把正主的票据作废
        LoginFail& fail = m_admin_login_fails[peer_ip];
        if (login_fail_locked(fail, now_ms)) {
            // 锁定同样是浏览器直达场景:跳回登录页,不甩 JSON 错误
            qWarning().noquote()
                << QStringLiteral("[mcp] admin ticket rejected (locked) ip=%1")
                       .arg(peer_ip);
            send_response(socket, HttpStatus::Found, QByteArray(), QString(), close_after,
                          QString(),
                          {{QStringLiteral("Location"),
                            QStringLiteral("/admin")}});
            return;
        }
        const bool ok = !m_cfg.admin_ticket.isEmpty()
            && now_ms <= m_admin_ticket_expiry_ms
            && hash_equals(ticket, m_cfg.admin_ticket);
        if (!ok) {
            note_login_failure(fail, now_ms);
            qWarning().noquote()
                << QStringLiteral("[mcp] admin ticket rejected ip=%1").arg(peer_ip);
            // 浏览器直达场景(票据已消费/过期/刷新旧链接):跳回登录页
            // 输管理密码,而不是把 JSON 错误甩给用户;限流与审计不变
            send_response(socket, HttpStatus::Found, QByteArray(), QString(), close_after,
                          QString(),
                          {{QStringLiteral("Location"),
                            QStringLiteral("/admin")}});
            return;
        }
        m_cfg.admin_ticket.clear();   // 成功才消费
        m_admin_ticket_expiry_ms = 0;
        m_admin_login_fails.remove(peer_ip);
        const QString token = random_token();
        m_admin_sessions[token] = {now_ms, now_ms, peer_ip};
        qInfo().noquote()
            << QStringLiteral("[mcp] admin login via ticket ip=%1").arg(peer_ip);
        send_response(socket, HttpStatus::Found, QByteArray(), QString(), close_after,
                      QString(),
                      {{QStringLiteral("Location"), QStringLiteral("/admin")},
                       {QStringLiteral("Set-Cookie"),
                        make_admin_cookie_header(token)}});
        return;
    }

    if (method == QLatin1String("GET") && path == QLatin1String("/admin")) {
        send_response(socket, HttpStatus::Ok, admin_page_html(m_cfg.language), QString(),
                      close_after,
                      QStringLiteral("text/html; charset=utf-8"));
        return;
    }
    if (!path.startsWith(QLatin1String("/admin/api/"))) {
        send_error(HttpStatus::NotFound, QStringLiteral("unknown admin path"));
        return;
    }
    const QString api = path.mid(11);   // login/logout/state/kick/...

    // 变更类请求须带自定义头(跨站表单无法伪造,配合 SameSite=Strict);
    // Host/Origin/Referer 已在 handle_request 统一校验
    if (method == QLatin1String("POST")
        && headers.value(QStringLiteral("x-admin-request")).isEmpty()) {
        send_error(HttpStatus::Forbidden, QStringLiteral("missing X-Admin-Request header"));
        return;
    }
    const QJsonObject req = QJsonDocument::fromJson(body).object();

    if (api == QLatin1String("login") && method == QLatin1String("POST")) {
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        LoginFail& fail = m_admin_login_fails[peer_ip];
        if (login_fail_locked(fail, now_ms)) {
            // 管理页 fetch 调用:必须回 429 JSON,302 会被 fetch 跟随成
            // 登录页 200 HTML,页面误判登录成功且无提示
            qWarning().noquote()
                << QStringLiteral("[mcp] admin login rejected (locked) ip=%1")
                       .arg(peer_ip);
            send_error(HttpStatus::TooManyRequests, QStringLiteral(
                "too many login attempts; retry later"));
            return;
        }
        const QString password
            = req.value(QStringLiteral("password")).toString();
        const QString stored = m_cfg.admin_password_hash;
        // 慢哈希校验异步(缓存命中同步),旧哈希升级的新哈希同在
        // 工作线程算,不阻塞事件循环
        verify_password_async(
            conn, password, stored, password_hash_is_legacy(stored), password,
            [this, peer_ip, stored, close_after](
                Connection& c, bool ok, bool busy,
                const QString& upgraded_hash) {
                auto reply_error = [&](HttpStatus status, const QString& message) {
                    QJsonObject obj;
                    obj[QStringLiteral("error")] = message;
                    send_response(
                        c.socket, status,
                        QJsonDocument(obj).toJson(QJsonDocument::Compact),
                        QString(), close_after,
                        QStringLiteral("application/json; charset=utf-8"));
                };
                if (busy) {
                    reply_error(HttpStatus::TooManyRequests, QStringLiteral(
                        "too many concurrent login attempts; retry later"));
                    return;
                }
                if (!ok || m_cfg.admin_password_hash != stored) {
                    note_login_failure(m_admin_login_fails[peer_ip],
                                       QDateTime::currentMSecsSinceEpoch());
                    qWarning().noquote()
                        << QStringLiteral("[mcp] admin login failed ip=%1")
                               .arg(peer_ip);
                    reply_error(HttpStatus::Unauthorized, QStringLiteral("login failed"));
                    return;
                }
                m_admin_login_fails.remove(peer_ip);
                if (!upgraded_hash.isEmpty()) {
                    // 旧格式哈希登录成功即升级为带盐哈希并回写配置
                    m_cfg.admin_password_hash = upgraded_hash;
                    persist_config();
                }
                const qint64 done_ms = QDateTime::currentMSecsSinceEpoch();
                const QString token = random_token();
                m_admin_sessions[token] = {done_ms, done_ms, peer_ip};
                qInfo().noquote()
                    << QStringLiteral("[mcp] admin login ok ip=%1")
                           .arg(peer_ip);
                QJsonObject obj;
                obj[QStringLiteral("ok")] = true;
                send_response(
                    c.socket, HttpStatus::Ok,
                    QJsonDocument(obj).toJson(QJsonDocument::Compact),
                    QString(), close_after,
                    QStringLiteral("application/json; charset=utf-8"),
                    {{QStringLiteral("Set-Cookie"),
                      make_admin_cookie_header(token)}});
            });
        return;
    }

    const QString token = admin_token_of(headers);
    if (token.isEmpty()) {
        send_error(HttpStatus::Unauthorized, QStringLiteral("admin login required"));
        return;
    }

    if (api == QLatin1String("logout") && method == QLatin1String("POST")) {
        m_admin_sessions.remove(token);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        send_json(HttpStatus::Ok, obj,
                  {{QStringLiteral("Set-Cookie"),
                    QStringLiteral("hplc_admin=; HttpOnly; SameSite=Strict; "
                                   "Path=/admin; Max-Age=0")}});
        return;
    }
    if (api == QLatin1String("state") && method == QLatin1String("GET")) {
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        QJsonArray sessions;
        QList<std::shared_ptr<McpSession>> list = m_sessions.values();
        std::sort(list.begin(), list.end(),
                  [](const std::shared_ptr<McpSession>& a,
                     const std::shared_ptr<McpSession>& b) {
                      return a->created_ms < b->created_ms;
                  });
        for (const auto& s : list) {
            QJsonObject item;
            item[QStringLiteral("handle")] = s->id;
            item[QStringLiteral("username")] = s->username;
            item[QStringLiteral("ip")] = s->ip;
            item[QStringLiteral("logged_in")] = s->logged_in;
            item[QStringLiteral("status")]
                = now_ms - s->last_active_ms > 60 * 1000
                      ? QStringLiteral("idle") : QStringLiteral("active");
            item[QStringLiteral("created_ms")] = double(s->created_ms);
            item[QStringLiteral("last_active_ms")] = double(s->last_active_ms);
            item[QStringLiteral("capture_path")]
                = s->capture ? QJsonValue(s->capture->path) : QJsonValue();
            item[QStringLiteral("capture_protocol")]
                = s->capture ? QJsonValue(s->capture->protocol_name)
                             : QJsonValue();
            sessions.append(item);
        }
        QJsonObject obj;
        obj[QStringLiteral("sessions")] = sessions;
        obj[QStringLiteral("blacklist")] = string_list_json(m_cfg.blacklist);
        obj[QStringLiteral("whitelist_enabled")] = m_cfg.whitelist_enabled;
        obj[QStringLiteral("whitelist")] = string_list_json(m_cfg.whitelist);
        obj[QStringLiteral("persisted")] = !m_cfg.config_path.isEmpty();
        obj[QStringLiteral("listen")]
            = QStringLiteral("%1://%2:%3")
                  .arg(m_cfg.tls_enabled() ? QStringLiteral("https")
                                           : QStringLiteral("http"),
                       server_address())
                  .arg(server_port());
        send_json(HttpStatus::Ok, obj);
        return;
    }
    if (method != QLatin1String("POST")) {
        send_error(HttpStatus::MethodNotAllowed, QStringLiteral("method not allowed"));
        return;
    }
    if (api == QLatin1String("kick")) {
        const QString handle = req.value(QStringLiteral("handle")).toString();
        const bool removed = m_sessions.remove(handle) > 0;
        qInfo().noquote()
            << QStringLiteral("[mcp] admin kick handle=%1 removed=%2")
                   .arg(handle).arg(removed);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        obj[QStringLiteral("kicked")] = removed ? 1 : 0;
        send_json(HttpStatus::Ok, obj);
        return;
    }
    if (api == QLatin1String("password")
        || api == QLatin1String("admin-password")) {
        const bool is_conn = api == QLatin1String("password");
        // 改密码须验当前密码(old_password,对应被改的那一个),
        // 防管理 cookie 被盗后直接改密锁死正主
        const QString old_password
            = req.value(QStringLiteral("old_password")).toString();
        const QString new_password
            = req.value(QStringLiteral("new_password")).toString();
        if (new_password.size() < 6) {
            send_error(HttpStatus::BadRequest, QStringLiteral("password must be at least 6 characters"));
            return;
        }
        const QString stored = is_conn ? m_cfg.password_hash
                                       : m_cfg.admin_password_hash;
        // 验旧密码与算新哈希两次慢哈希都在工作线程,不阻塞事件循环
        verify_password_async(
            conn, old_password, stored, true, new_password,
            [this, api, is_conn, peer_ip, stored, token, close_after](
                Connection& c, bool ok, bool busy,
                const QString& new_hash) {
                auto reply = [&](HttpStatus status, const QJsonObject& obj) {
                    send_response(
                        c.socket, status,
                        QJsonDocument(obj).toJson(QJsonDocument::Compact),
                        QString(), close_after,
                        QStringLiteral("application/json; charset=utf-8"));
                };
                auto reply_error = [&](HttpStatus status, const QString& message) {
                    QJsonObject obj;
                    obj[QStringLiteral("error")] = message;
                    reply(status, obj);
                };
                if (busy) {
                    reply_error(HttpStatus::TooManyRequests, QStringLiteral(
                        "too many concurrent login attempts; retry later"));
                    return;
                }
                const QString& current = is_conn ? m_cfg.password_hash
                                                 : m_cfg.admin_password_hash;
                if (!ok || current != stored) {
                    qWarning().noquote()
                        << QStringLiteral("[mcp] admin change %1 password "
                                          "rejected: old_password "
                                          "mismatch ip=%2")
                               .arg(api, peer_ip);
                    reply_error(HttpStatus::Forbidden,
                                QStringLiteral("old_password is incorrect"));
                    return;
                }
                QJsonObject obj;
                obj[QStringLiteral("ok")] = true;
                if (is_conn) {
                    m_cfg.password_hash = new_hash;
                    // 连接密码变更:现存 MCP 会话全部断开,须以新密码重登
                    const int disconnected = m_sessions.size();
                    m_sessions.clear();
                    obj[QStringLiteral("sessions_disconnected")]
                        = disconnected;
                } else {
                    m_cfg.admin_password_hash = new_hash;
                    // 管理密码变更:其他管理 cookie 失效,当前会话保留
                    int invalidated = 0;
                    for (auto it = m_admin_sessions.begin();
                         it != m_admin_sessions.end();) {
                        if (it.key() != token) {
                            it = m_admin_sessions.erase(it);
                            ++invalidated;
                        } else {
                            ++it;
                        }
                    }
                    obj[QStringLiteral("admin_sessions_invalidated")]
                        = invalidated;
                }
                obj[QStringLiteral("persisted")] = persist_config();
                qInfo().noquote()
                    << QStringLiteral("[mcp] admin changed %1 password")
                           .arg(api);
                reply(HttpStatus::Ok, obj);
            });
        return;
    }
    if (api == QLatin1String("blacklist")) {
        m_cfg.blacklist = clean_entries(req.value(QStringLiteral("entries")).toArray());
        const int kicked = kick_sessions(m_cfg.blacklist, false);
        const bool persisted = persist_config();
        qInfo().noquote()
            << QStringLiteral("[mcp] admin blacklist updated entries=%1 kicked=%2")
                   .arg(m_cfg.blacklist.size()).arg(kicked);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        obj[QStringLiteral("kicked")] = kicked;
        obj[QStringLiteral("persisted")] = persisted;
        send_json(HttpStatus::Ok, obj);
        return;
    }
    if (api == QLatin1String("whitelist")) {
        m_cfg.whitelist_enabled
            = req.value(QStringLiteral("enabled")).toBool();
        m_cfg.whitelist = clean_entries(req.value(QStringLiteral("entries")).toArray());
        // 白名单启用/更新后,不在名单内的现存会话一并断开(与黑名单同口径)
        const int kicked = m_cfg.whitelist_enabled
            ? kick_sessions(QStringList(), true) : 0;
        const bool persisted = persist_config();
        qInfo().noquote()
            << QStringLiteral("[mcp] admin whitelist enabled=%1 entries=%2 kicked=%3")
                   .arg(m_cfg.whitelist_enabled).arg(m_cfg.whitelist.size())
                   .arg(kicked);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        obj[QStringLiteral("kicked")] = kicked;
        obj[QStringLiteral("persisted")] = persisted;
        send_json(HttpStatus::Ok, obj);
        return;
    }
    send_error(HttpStatus::NotFound, QStringLiteral("unknown admin api"));
}
