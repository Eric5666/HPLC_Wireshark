/// @file mcp_server.cpp
/// @brief MCP Streamable HTTP 服务器实现
/// @details 传输:MCP Streamable HTTP(官方,兼容优先)。POST /mcp 承载
///          JSON-RPC 2.0;initialize 时发 Mcp-Session-Id,后续请求须带此头;
///          GET /mcp 本期无服务器推送流,返回 405;DELETE /mcp 终止会话。
///          登录门控:initialize/ping/tools/list 与 login 工具可在登录前调用,
///          其余工具须先 login 成功(句柄隔离见 McpSession)。
#include "mcp_server.h"

#include "admin_page.h"

#include "common/msdu_crc_state.h"   // frame_crc_red 整行标红唯一判据
#include "packet_filter.h"           // 显示过滤引擎(与 UI 共用)
#include "topo_input.h"              // 帧 → 拓扑回放输入(纯 QtCore)
#include "topo_state.h"              // 拓扑状态模型(纯 QtCore,无 QtSql)

#include <QCoreApplication>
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
#include <thread>

namespace {

constexpr int kMaxHeaderBytes = 64 * 1024;
constexpr int kMaxBodyBytes = 16 * 1024 * 1024;
constexpr int kMaxTreeNodes = 5000;   ///< 单帧字段树节点上限(防灌满 agent 上下文)
const char* kServerName = "hplc-wireshark-mcp";
const char* kServerVersion = "0.1.0";
const char* kLatestProtocol = "2025-06-18";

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
    switch (entry_protocol & 0x7F) {
        case kProtocolGw2022: return QStringLiteral("GW_2022");
        case kProtocolNw2021: return QStringLiteral("NW_2021");
        case kProtocolGw2026: return QStringLiteral("GW_2026");
        case kProtocolNw2026: return QStringLiteral("NW_2026");
        default: return QStringLiteral("UNKNOWN");
    }
}

/// @brief 帧摘要文本(与列表 Info 口径接近:拒收行出原因,其余出 MSDU/信标摘要)
QString frame_summary(const PacketEntry& e) {
    if (!e.accepted) return e.reason;
    if (!e.msdu.summary.isEmpty()) return e.msdu.summary;
    if (!e.beacon.summary.isEmpty()) return e.beacon.summary;
    return e.mpdu.frame_type_name();
}

QJsonObject frame_row_json(const PacketEntry& e) {
    QJsonObject row;
    row[QStringLiteral("index")] = e.index;
    row[QStringLiteral("epoch_ms")] = double(e.epoch_ms);
    row[QStringLiteral("delta_us")] = double(e.delta_us);
    row[QStringLiteral("protocol")] = protocol_name_of(e.protocol);
    row[QStringLiteral("frame_type")] = e.mpdu.frame_type_name();
    row[QStringLiteral("summary")] = frame_summary(e);
    row[QStringLiteral("accepted")] = e.accepted;
    if (!e.accepted) row[QStringLiteral("reason")] = e.reason;
    row[QStringLiteral("red")] = frame_crc_red(e);
    row[QStringLiteral("src_tei")] = int(e.mpdu.src_tei);
    row[QStringLiteral("dst_tei")] = int(e.mpdu.dst_tei);
    row[QStringLiteral("net_id")] = double(e.mpdu.net_id);
    row[QStringLiteral("length")] = e.raw_bytes.size();
    row[QStringLiteral("is_rf")] = e.meta.is_rf;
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
    for (const PacketEntry& e : capture.entries) {
        if (e.accepted) {
            ++accepted;
            frame_types[e.mpdu.frame_type_name()]++;
            protocols[protocol_name_of(e.protocol)]++;
            if (e.msdu.present) ++msdu_present;
        } else {
            reject_reasons[e.reason]++;
        }
        if (frame_crc_red(e)) ++red;
    }
    QJsonObject obj;
    obj[QStringLiteral("path")] = capture.path;
    obj[QStringLiteral("protocol")] = capture.protocol_name;
    obj[QStringLiteral("frame_count")] = capture.entries.size();
    obj[QStringLiteral("accepted")] = accepted;
    obj[QStringLiteral("rejected")] = capture.entries.size() - accepted;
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
        if (node.severity >= 2) {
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

/// @brief 逐帧拓扑回放(复刻 TopoReplayWorker::apply_frame 的内存段,
///        去掉 SQLite 持久化):事件 apply + 信道信息 + 介质/双模/重启采样。
///        TEI-MAC 学习只来自解析器已编码的 TopoEvent,不新增学习点。
void replay_topology(const ParsedCapture& capture,
                     QHash<quint32, TopoState>& states) {
    for (const PacketEntry& e : capture.entries) {
        if (!e.accepted) continue;
        const TopoFrameInput f = make_topo_frame_input(e);
        if (f.net_id == 0) continue;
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
        if (it == states.end()) continue;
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
}

const char* http_status_text(int status) {
    switch (status) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        default: return "Status";
    }
}

}  // namespace

struct McpServer::Connection {
    QTcpSocket* socket = nullptr;
    QByteArray buffer;             ///< 未消费的入站字节
    bool busy = false;             ///< 异步工具处理中(同连接请求排队)
    struct QueuedRequest {
        QString method;
        QString path;
        QString query;
        QHash<QString, QString> headers;
        QByteArray body;
    };
    QVector<QueuedRequest> queue;
};

McpServer::McpServer(ServerConfig cfg, QObject* parent)
    : QObject(parent), m_cfg(std::move(cfg)) {
    connect(&m_sweep_timer, &QTimer::timeout, this, &McpServer::sweep_sessions);
    m_sweep_timer.start(60 * 1000);
}

McpServer::~McpServer() = default;

bool McpServer::start(QString& error) {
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
        if (cert.isNull() || key.isNull()) {
            error = QStringLiteral("invalid TLS cert/key (PEM expected, RSA key)");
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
        auto conn = std::make_shared<Connection>();
        conn->socket = socket;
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
        QString query;
        const int query_pos = path.indexOf(QLatin1Char('?'));
        if (query_pos >= 0) {
            query = path.mid(query_pos + 1);
            path = path.left(query_pos);
        }
        QHash<QString, QString> headers;
        for (int i = 1; i < lines.size(); ++i) {
            const int colon = lines[i].indexOf(QLatin1Char(':'));
            if (colon > 0)
                headers[lines[i].left(colon).trimmed().toLower()]
                    = lines[i].mid(colon + 1).trimmed();
        }
        if (headers.value(QStringLiteral("expect")).toLower()
                == QLatin1String("100-continue"))
            socket->write("HTTP/1.1 100 Continue\r\n\r\n");

        const int body_start = header_end + 4;
        QByteArray body;
        int consumed = 0;
        if (headers.value(QStringLiteral("transfer-encoding")).toLower()
                .contains(QLatin1String("chunked"))) {
            int pos = body_start;
            bool complete = false;
            while (true) {
                const int line_end = conn.buffer.indexOf("\r\n", pos);
                if (line_end < 0) break;
                bool ok = false;
                const int chunk_size = conn.buffer.mid(pos, line_end - pos)
                                           .trimmed().toInt(&ok, 16);
                if (!ok || chunk_size < 0) { socket->abort(); return; }
                if (chunk_size == 0) {
                    // 尾部 trailer 以空行结束
                    const int tail_end = conn.buffer.indexOf("\r\n\r\n", pos);
                    if (tail_end < 0) {
                        if (conn.buffer.size() - pos > kMaxHeaderBytes)
                            socket->abort();
                        break;
                    }
                    consumed = tail_end + 4;
                    complete = true;
                    break;
                }
                if (conn.buffer.size() < line_end + 2 + chunk_size + 2) break;
                body += conn.buffer.mid(line_end + 2, chunk_size);
                if (body.size() > kMaxBodyBytes) {
                    send_response(socket, 413, QByteArray());
                    socket->disconnectFromHost();
                    return;
                }
                pos = line_end + 2 + chunk_size + 2;
            }
            if (!complete) return;   // 等更多数据
        } else {
            const int content_length
                = headers.value(QStringLiteral("content-length")).toInt();
            if (content_length < 0 || content_length > kMaxBodyBytes) {
                send_response(socket, 413, QByteArray());
                socket->disconnectFromHost();
                return;
            }
            if (conn.buffer.size() < body_start + content_length) return;
            body = conn.buffer.mid(body_start, content_length);
            consumed = body_start + content_length;
        }
        conn.buffer.remove(0, consumed);
        if (conn.busy) {
            conn.queue.append({method, path, query, headers, body});
        } else {
            handle_request(conn, method, path, query, headers, body);
            // handle_request 可能已断开连接
            if (!m_conns.contains(socket)) return;
        }
    }
}

void McpServer::send_response(QTcpSocket* socket, int status,
                              const QByteArray& body,
                              const QString& session_id, bool close_after,
                              const QString& content_type,
                              const QVector<QPair<QString, QString>>& extra_headers) {
    if (!socket || socket->state() == QAbstractSocket::UnconnectedState) return;
    QByteArray head = QStringLiteral("HTTP/1.1 %1 %2\r\n")
                          .arg(status).arg(http_status_text(status)).toLatin1();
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

void McpServer::send_jsonrpc(QTcpSocket* socket, int status,
                             const QJsonObject& obj,
                             const QString& session_id, bool close_after) {
    send_response(socket, status,
                  QJsonDocument(obj).toJson(QJsonDocument::Compact),
                  session_id, close_after);
}

QJsonObject McpServer::rpc_error(const QJsonValue& id, int code,
                                 const QString& message) {
    QJsonObject err;
    err[QStringLiteral("code")] = code;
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
                               const QByteArray& body) {
    QTcpSocket* socket = conn.socket;
    const bool close_after = headers.value(QStringLiteral("connection")).toLower()
        == QLatin1String("close");
    if (path == QLatin1String("/admin")
        || path.startsWith(QLatin1String("/admin/"))) {
        handle_admin(conn, method, path, query, headers, body, close_after);
        return;
    }
    if (path != QLatin1String("/mcp")) {
        send_jsonrpc(socket, 404,
                     rpc_error(QJsonValue(), -32601,
                               QStringLiteral("unknown path (MCP endpoint is /mcp)")),
                     QString(), close_after);
        return;
    }
    const QString session_header
        = headers.value(QStringLiteral("mcp-session-id"));
    if (method == QLatin1String("GET")) {
        // v1 无服务器发起的 SSE 流
        send_jsonrpc(socket, 405,
                     rpc_error(QJsonValue(), -32601,
                               QStringLiteral("GET stream not supported in v1")),
                     QString(), close_after);
        return;
    }
    if (method == QLatin1String("DELETE")) {
        if (!session_header.isEmpty()) m_sessions.remove(session_header);
        send_response(socket, 200, QByteArray(), QString(), close_after);
        return;
    }
    if (method != QLatin1String("POST")) {
        send_jsonrpc(socket, 405,
                     rpc_error(QJsonValue(), -32601,
                               QStringLiteral("method not allowed")),
                     QString(), close_after);
        return;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    if (doc.isNull()) {
        send_jsonrpc(socket, 400,
                     rpc_error(QJsonValue(), -32700,
                               QStringLiteral("parse error: body is not JSON")),
                     QString(), close_after);
        return;
    }
    if (doc.isArray()) {
        // 批请求已从 MCP 2025-06-18 移除;v1 明确报错而非半支持
        send_jsonrpc(socket, 400,
                     rpc_error(QJsonValue(), -32600,
                               QStringLiteral("batch requests not supported")),
                     QString(), close_after);
        return;
    }
    if (!doc.isObject()) {
        send_jsonrpc(socket, 400,
                     rpc_error(QJsonValue(), -32600,
                               QStringLiteral("invalid request: expected JSON object")),
                     QString(), close_after);
        return;
    }
    dispatch_rpc(conn, doc.object(), session_header);
}

bool McpServer::dispatch_rpc(Connection& conn, const QJsonObject& req,
                             const QString& session_header) {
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
        m_sessions[session->id] = session;
        const QString wanted
            = params.value(QStringLiteral("protocolVersion")).toString();
        static const QStringList kSupported = {
            QStringLiteral("2025-06-18"), QStringLiteral("2025-03-26"),
            QStringLiteral("2024-11-05")};
        QJsonObject server_info;
        server_info[QStringLiteral("name")] = QString::fromLatin1(kServerName);
        server_info[QStringLiteral("version")]
            = QString::fromLatin1(kServerVersion);
        QJsonObject tools_cap;
        tools_cap[QStringLiteral("listChanged")] = false;
        QJsonObject caps;
        caps[QStringLiteral("tools")] = tools_cap;
        QJsonObject result;
        result[QStringLiteral("protocolVersion")]
            = kSupported.contains(wanted) ? wanted
                                          : QString::fromLatin1(kLatestProtocol);
        result[QStringLiteral("capabilities")] = caps;
        result[QStringLiteral("serverInfo")] = server_info;
        result[QStringLiteral("instructions")] = QStringLiteral(
            "Password login required: call the login tool with username and "
            "password before other tools. Each session is an isolated handle. "
            "All tools are read-only; frame references use 1-based index.");
        send_jsonrpc(socket, 200, rpc_result(id, result), session->id);
        return true;
    }

    // initialize 之外必须带有效会话
    auto session_it = m_sessions.find(session_header);
    if (session_header.isEmpty() || session_it == m_sessions.end()) {
        if (!is_notification)
            send_jsonrpc(socket, 404,
                         rpc_error(id, -32001,
                                   QStringLiteral("unknown or missing "
                                                  "Mcp-Session-Id; call "
                                                  "initialize first")));
        else
            send_response(socket, 202, QByteArray());
        return true;
    }
    std::shared_ptr<McpSession> session = *session_it;
    session->last_active_ms = now_ms;

    if (is_notification) {
        // notifications/initialized 等通知:确认收到即可
        send_response(socket, 202, QByteArray(), session->id);
        return true;
    }
    if (method == QLatin1String("ping")) {
        send_jsonrpc(socket, 200, rpc_result(id, QJsonObject()), session->id);
        return true;
    }
    if (method == QLatin1String("tools/list")) {
        send_jsonrpc(socket, 200, rpc_result(id, tools_list_result()),
                     session->id);
        return true;
    }
    if (method == QLatin1String("tools/call")) {
        const QString name = params.value(QStringLiteral("name")).toString();
        const QJsonObject args
            = params.value(QStringLiteral("arguments")).toObject();
        return call_tool(conn, id, session->id, name, args);
    }
    send_jsonrpc(socket, 200,
                 rpc_error(id, -32601,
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
                                "password. Required before any other tool. "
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
                   QStringLiteral("Case-insensitive substring to search in the "
                                  "shipped protocol document extracts (md)"));
        props[QStringLiteral("limit")]
            = prop(QStringLiteral("integer"), QStringLiteral("Max hits (default 20, max 100)"));
        add_tool(QStringLiteral("search_protocol_docs"),
                 QStringLiteral("Search protocol document extracts; returns "
                                "document path, line number and excerpt per hit."),
                 schema(props, {QStringLiteral("query")}));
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
        send_jsonrpc(socket, 404,
                     rpc_error(id, -32001, QStringLiteral("session gone")));
        return true;
    }
    std::shared_ptr<McpSession> session = *session_it;

    if (name == QLatin1String("login")) {
        QString error;
        const QJsonObject out = tool_login(*session, args, error);
        send_jsonrpc(socket, 200,
                     error.isEmpty() ? tool_result(id, out)
                                     : tool_error(id, error),
                     session_id);
        return true;
    }
    if (!session->logged_in) {
        send_jsonrpc(socket, 200,
                     tool_error(id, QStringLiteral(
                         "not logged in: call the login tool first")),
                     session_id);
        return true;
    }
    qInfo().noquote() << QStringLiteral("[mcp] user=%1 ip=%2 tool=%3")
                             .arg(session->username, session->ip, name);

    if (name == QLatin1String("logout")) {
        session->logged_in = false;
        session->username.clear();
        session->capture.reset();
        QJsonObject out;
        out[QStringLiteral("logged_out")] = true;
        send_jsonrpc(socket, 200, tool_result(id, out), session_id);
        return true;
    }
    if (name == QLatin1String("open_capture")) {
        const QString path = args.value(QStringLiteral("path")).toString();
        const QString protocol_name
            = args.value(QStringLiteral("protocol")).toString();
        ProtocolVariant protocol;
        if (!protocol_variant_of(protocol_name, protocol)) {
            send_jsonrpc(socket, 200,
                         tool_error(id, QStringLiteral(
                             "protocol must be one of GW_2022/GW_2026/"
                             "NW_2021/NW_2026")),
                         session_id);
            return true;
        }
        QString canonical, error;
        if (!path_allowed(path, canonical, error)) {
            send_jsonrpc(socket, 200, tool_error(id, error), session_id);
            return true;
        }
        if (auto cached = m_cache.find(canonical, protocol)) {
            send_jsonrpc(socket, 200,
                         tool_result(id, tool_open_capture_done(*session, cached)),
                         session_id);
            return true;
        }
        // 解析放工作线程,完成前同连接请求排队(响应保序),其他连接不受影响
        conn.busy = true;
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        QPointer<QTcpSocket> socket_guard(socket);
        std::thread([this, socket_guard, id, session_id, canonical, protocol,
                     protocol_name, now_ms] {
            QString parse_error;
            auto parsed = parse_capture_file(canonical, protocol,
                                             protocol_name, now_ms,
                                             parse_error);
            QMetaObject::invokeMethod(this, [this, socket_guard, id,
                                             session_id, parsed,
                                             parse_error] {
                QTcpSocket* sock = socket_guard.data();
                auto sess_it = m_sessions.find(session_id);
                if (sock && sess_it != m_sessions.end()) {
                    std::shared_ptr<McpSession> sess = *sess_it;
                    if (!parsed) {
                        send_jsonrpc(sock, 200,
                                     tool_error(id, QStringLiteral(
                                         "open_capture failed: %1")
                                         .arg(parse_error)),
                                     session_id);
                    } else {
                        auto shared = m_cache.insert(parsed);
                        send_jsonrpc(sock, 200,
                                     tool_result(id, tool_open_capture_done(
                                                         *sess, shared)),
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
                                       next.headers, next.body);
                        if (!m_conns.contains(sock)) break;
                    }
                }
            }, Qt::QueuedConnection);
        }).detach();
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
    else if (name == QLatin1String("search_protocol_docs"))
        out = tool_search_protocol_docs(args, error);
    else
        error = QStringLiteral("unknown tool: %1").arg(name);
    send_jsonrpc(socket, 200,
                 error.isEmpty() ? tool_result(id, out) : tool_error(id, error),
                 session_id);
    return true;
}

QJsonObject McpServer::tool_login(McpSession& session, const QJsonObject& args,
                                  QString& error) {
    const QString username = args.value(QStringLiteral("username")).toString();
    const QString password = args.value(QStringLiteral("password")).toString();
    if (username.isEmpty()) {
        error = QStringLiteral("username is required");
        return QJsonObject();
    }
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    LoginFail& fail = m_login_fails[session.ip];
    if (fail.locked_until_ms > now_ms) {
        error = QStringLiteral("too many failed logins from this address; "
                               "retry after %1 s")
                    .arg((fail.locked_until_ms - now_ms + 999) / 1000);
        return QJsonObject();
    }
    QString deny_reason;
    const bool allowed = m_cfg.login_allowed(username, session.ip, &deny_reason);
    const bool password_ok
        = hash_equals(password_hash_of(password), m_cfg.password_hash);
    if (!allowed || !password_ok) {
        if (++fail.count >= qMax(1, m_cfg.login_max_failures)) {
            fail.locked_until_ms = now_ms + qint64(m_cfg.login_lockout_sec) * 1000;
            fail.count = 0;
        }
        qWarning().noquote()
            << QStringLiteral("[mcp] login failed user=%1 ip=%2 reason=%3")
                   .arg(username, session.ip,
                        allowed ? QStringLiteral("bad password") : deny_reason);
        // 不区分密码错与名单拒绝,避免给探测者反馈
        error = QStringLiteral("login failed");
        return QJsonObject();
    }
    m_login_fails.remove(session.ip);
    session.username = username;
    session.logged_in = true;
    session.capture.reset();   // 换用户登录:旧句柄状态不带入
    qInfo().noquote() << QStringLiteral("[mcp] login ok user=%1 ip=%2")
                             .arg(username, session.ip);
    QJsonObject out;
    out[QStringLiteral("logged_in")] = true;
    out[QStringLiteral("username")] = username;
    out[QStringLiteral("handle")] = session.id;
    return out;
}

QJsonObject McpServer::tool_open_capture_done(
    McpSession& session, std::shared_ptr<const ParsedCapture> capture) {
    session.capture = capture;
    qInfo().noquote() << QStringLiteral("[mcp] user=%1 open %2 (%3, %4 frames)")
                             .arg(session.username, capture->path,
                                  capture->protocol_name)
                             .arg(capture->entries.size());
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
    QJsonArray rows;
    int matched = 0;
    for (const PacketEntry& e : session.capture->entries) {
        QVector<quint16> o_src, o_dst;
        packet_filter::entry_orig_teis(e, o_src, o_dst);
        if (!packet_filter::prepared_match(
                prepared, e.mpdu.frame_type, e.mpdu.src_tei, e.mpdu.dst_tei,
                e.msdu.msdu_src_tei, e.msdu.msdu_dst_tei, o_src, o_dst,
                e.search_text))
            continue;
        if (matched >= offset && rows.size() < limit)
            rows.append(frame_row_json(e));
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
    const QVector<PacketEntry>& entries = session.capture->entries;
    if (index < 1 || index > entries.size()) {
        error = QStringLiteral("frame index %1 out of range 1..%2")
                    .arg(index).arg(entries.size());
        return QJsonObject();
    }
    const PacketEntry& e = entries[index - 1];
    QJsonObject out = frame_row_json(e);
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
    const QVector<PacketEntry>& entries = session.capture->entries;
    const int index = args.value(QStringLiteral("index")).toInt(0);
    if (index < 1 || index > entries.size()) {
        error = QStringLiteral("frame index %1 out of range 1..%2")
                    .arg(index).arg(entries.size());
        return QJsonObject();
    }
    const int before = qBound(0, args.value(QStringLiteral("before")).toInt(5), 500);
    const int after = qBound(0, args.value(QStringLiteral("after")).toInt(5), 500);
    const int first = qMax(1, index - before);
    const int last = qMin(int(entries.size()), index + after);
    QJsonArray rows;
    for (int i = first; i <= last; ++i)
        rows.append(frame_row_json(entries[i - 1]));
    QJsonObject out;
    out[QStringLiteral("center_index")] = index;
    out[QStringLiteral("first_index")] = first;
    out[QStringLiteral("last_index")] = last;
    out[QStringLiteral("frame_count")] = entries.size();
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
    QHash<quint32, TopoState> states;
    replay_topology(*session.capture, states);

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
    out[QStringLiteral("frame_count")] = session.capture->entries.size();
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
    QJsonArray rows;
    int total = 0;
    for (const PacketEntry& e : session.capture->entries) {
        const bool red = frame_crc_red(e);
        QString severe_name, severe_value;
        int severe_level = 0;
        const bool severe
            = first_severe_node(e.msdu.tree, severe_name, severe_value,
                                severe_level)
              || first_severe_node(e.beacon.tree, severe_name, severe_value,
                                   severe_level);
        if (e.accepted && !red && !severe) continue;
        if (total >= offset && rows.size() < limit) {
            QJsonArray kinds;
            if (!e.accepted) kinds.append(QStringLiteral("rejected"));
            if (red) kinds.append(QStringLiteral("red"));
            if (severe) kinds.append(QStringLiteral("severity"));
            QJsonObject row;
            row[QStringLiteral("index")] = e.index;
            row[QStringLiteral("kind")] = kinds.first().toString();
            row[QStringLiteral("kinds")] = kinds;
            row[QStringLiteral("detail")]
                = !e.accepted ? e.reason
                  : severe ? QStringLiteral("%1: %2 (severity %3)")
                                 .arg(severe_name, severe_value)
                                 .arg(severe_level)
                           : frame_summary(e);
            row[QStringLiteral("summary")] = frame_summary(e);
            row[QStringLiteral("accepted")] = e.accepted;
            row[QStringLiteral("red")] = red;
            row[QStringLiteral("epoch_ms")] = double(e.epoch_ms);
            row[QStringLiteral("protocol")] = protocol_name_of(e.protocol);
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

QJsonObject McpServer::tool_search_protocol_docs(const QJsonObject& args,
                                                 QString& error) {
    const QString query = args.value(QStringLiteral("query")).toString().trimmed();
    if (query.size() < 2) {
        error = QStringLiteral("query must be at least 2 characters");
        return QJsonObject();
    }
    const int limit = qBound(1, args.value(QStringLiteral("limit")).toInt(20),
                             100);
    // 文档目录:配置优先;未配置按打包布局/exe 相对位置探测
    QString docs_dir = m_cfg.docs_dir;
    if (!docs_dir.isEmpty()) {
        const QString canon = QFileInfo(docs_dir).canonicalFilePath();
        if (canon.isEmpty() || !QFileInfo(canon).isDir()) {
            error = QStringLiteral(
                "configured docs_dir does not exist: %1").arg(docs_dir);
            return QJsonObject();
        }
        docs_dir = canon;
    } else {
        const QString exe_dir = QCoreApplication::applicationDirPath();
        const QStringList candidates = {
            exe_dir + QStringLiteral("/docs/protocol_doc"),
            exe_dir + QStringLiteral("/../share/bplc_sta_monitor/protocol_doc"),
            exe_dir + QStringLiteral("/../../docs/protocol_doc"),
            QDir::currentPath() + QStringLiteral("/docs/protocol_doc"),
        };
        for (const QString& cand : candidates) {
            const QString canon = QFileInfo(cand).canonicalFilePath();
            if (!canon.isEmpty() && QFileInfo(canon).isDir()) {
                docs_dir = canon;
                break;
            }
        }
        if (docs_dir.isEmpty()) {
            error = QStringLiteral(
                "protocol docs not found; set docs_dir in the server config "
                "to the shipped protocol_doc directory");
            return QJsonObject();
        }
    }
    // 只搜 docs_dir 内的 md 提取件(递归,符号链接不跟随出目录)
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

void McpServer::sweep_sessions() {
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    if (m_cfg.session_idle_timeout_sec > 0) {
        const qint64 idle_limit
            = qint64(m_cfg.session_idle_timeout_sec) * 1000;
        for (auto it = m_sessions.begin(); it != m_sessions.end();) {
            if (now_ms - it.value()->last_active_ms > idle_limit)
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
    for (auto it = m_login_fails.begin(); it != m_login_fails.end();) {
        if (it.value().locked_until_ms > 0
            && it.value().locked_until_ms <= now_ms)
            it = m_login_fails.erase(it);
        else
            ++it;
    }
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
}  // namespace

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
    auto send_json = [&](int status, const QJsonObject& obj,
                         const QVector<QPair<QString, QString>>& extra = {}) {
        send_response(socket, status,
                      QJsonDocument(obj).toJson(QJsonDocument::Compact),
                      QString(), close_after,
                      QStringLiteral("application/json; charset=utf-8"), extra);
    };
    auto send_error = [&](int status, const QString& message) {
        QJsonObject obj;
        obj[QStringLiteral("error")] = message;
        send_json(status, obj);
    };

    if (m_cfg.admin_password_hash.isEmpty()) {
        send_error(503, QStringLiteral(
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
        const bool ok = !m_cfg.admin_ticket.isEmpty()
            && now_ms <= m_admin_ticket_expiry_ms
            && hash_equals(password_hash_of(ticket),
                           password_hash_of(m_cfg.admin_ticket));
        m_cfg.admin_ticket.clear();   // 单次:无论成败即失效
        m_admin_ticket_expiry_ms = 0;
        if (!ok) {
            qWarning().noquote()
                << QStringLiteral("[mcp] admin ticket rejected ip=%1").arg(peer_ip);
            send_error(401, QStringLiteral("invalid or expired ticket"));
            return;
        }
        const QString token = random_token();
        m_admin_sessions[token] = {now_ms, now_ms, peer_ip};
        qInfo().noquote()
            << QStringLiteral("[mcp] admin login via ticket ip=%1").arg(peer_ip);
        send_response(socket, 302, QByteArray(), QString(), close_after,
                      QString(),
                      {{QStringLiteral("Location"), QStringLiteral("/admin")},
                       {QStringLiteral("Set-Cookie"),
                        make_admin_cookie_header(token)}});
        return;
    }

    if (method == QLatin1String("GET") && path == QLatin1String("/admin")) {
        send_response(socket, 200, admin_page_html(m_cfg.language), QString(),
                      close_after,
                      QStringLiteral("text/html; charset=utf-8"));
        return;
    }
    if (!path.startsWith(QLatin1String("/admin/api/"))) {
        send_error(404, QStringLiteral("unknown admin path"));
        return;
    }
    const QString api = path.mid(11);   // login/logout/state/kick/...

    // 变更类请求须带自定义头(跨站表单无法伪造,配合 SameSite=Strict)
    if (method == QLatin1String("POST")
        && headers.value(QStringLiteral("x-admin-request")).isEmpty()) {
        send_error(403, QStringLiteral("missing X-Admin-Request header"));
        return;
    }
    const QJsonObject req = QJsonDocument::fromJson(body).object();

    if (api == QLatin1String("login") && method == QLatin1String("POST")) {
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        LoginFail& fail = m_admin_login_fails[peer_ip];
        if (fail.locked_until_ms > now_ms) {
            send_error(429, QStringLiteral("too many failed admin logins"));
            return;
        }
        const QString password
            = req.value(QStringLiteral("password")).toString();
        if (!hash_equals(password_hash_of(password),
                         m_cfg.admin_password_hash)) {
            if (++fail.count >= qMax(1, m_cfg.login_max_failures)) {
                fail.locked_until_ms
                    = now_ms + qint64(m_cfg.login_lockout_sec) * 1000;
                fail.count = 0;
            }
            qWarning().noquote()
                << QStringLiteral("[mcp] admin login failed ip=%1").arg(peer_ip);
            send_error(401, QStringLiteral("login failed"));
            return;
        }
        m_admin_login_fails.remove(peer_ip);
        const QString token = random_token();
        m_admin_sessions[token] = {now_ms, now_ms, peer_ip};
        qInfo().noquote()
            << QStringLiteral("[mcp] admin login ok ip=%1").arg(peer_ip);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        send_json(200, obj,
                  {{QStringLiteral("Set-Cookie"),
                    make_admin_cookie_header(token)}});
        return;
    }

    const QString token = admin_token_of(headers);
    if (token.isEmpty()) {
        send_error(401, QStringLiteral("admin login required"));
        return;
    }

    if (api == QLatin1String("logout") && method == QLatin1String("POST")) {
        m_admin_sessions.remove(token);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        send_json(200, obj,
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
        send_json(200, obj);
        return;
    }
    if (method != QLatin1String("POST")) {
        send_error(405, QStringLiteral("method not allowed"));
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
        send_json(200, obj);
        return;
    }
    if (api == QLatin1String("password")
        || api == QLatin1String("admin-password")) {
        const QString new_password
            = req.value(QStringLiteral("new_password")).toString();
        if (new_password.size() < 6) {
            send_error(400, QStringLiteral("password must be at least 6 characters"));
            return;
        }
        if (api == QLatin1String("password"))
            m_cfg.password_hash = password_hash_of(new_password);
        else
            m_cfg.admin_password_hash = password_hash_of(new_password);
        const bool persisted = persist_config();
        qInfo().noquote() << QStringLiteral("[mcp] admin changed %1 password")
                                 .arg(api);
        QJsonObject obj;
        obj[QStringLiteral("ok")] = true;
        obj[QStringLiteral("persisted")] = persisted;
        send_json(200, obj);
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
        send_json(200, obj);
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
        send_json(200, obj);
        return;
    }
    send_error(404, QStringLiteral("unknown admin api"));
}
