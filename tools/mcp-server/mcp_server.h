/// @file mcp_server.h
/// @brief MCP Streamable HTTP 服务器(手写 HTTP/1.1 于 QTcpServer/QSslSocket)
/// @details 形态:独立小工具即 MCP 服务器;连接须
///          用户名+统一密码登录(login 工具),每登录者一个隔离句柄实例
///          (MCP 会话),多用户并发互不影响;工具全部只读。
///          管理网页见 /admin(第二期);黑白名单/密码可经管理页维护并回写配置。
#ifndef BPLC_MCP_SERVER_H
#define BPLC_MCP_SERVER_H

#include "capture_store.h"
#include "server_config.h"
#include <QHash>
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QPointer>
#include <QSemaphore>
#include <QTcpServer>
#include <QTimer>
#include <atomic>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

class QTcpSocket;
class QSslSocket;

/// @brief HTTP 状态码(RFC 9110 §15;状态码判断/应答一律用本枚举,禁止裸数字)
enum class HttpStatus : int {
    Ok = 200,
    Accepted = 202,
    Found = 302,
    BadRequest = 400,
    Unauthorized = 401,
    Forbidden = 403,
    NotFound = 404,
    MethodNotAllowed = 405,
    PayloadTooLarge = 413,
    TooManyRequests = 429,
    InternalServerError = 500,
    ServiceUnavailable = 503,
};

/// @brief JSON-RPC 错误码(JSON-RPC 2.0 §5.1 预定义码 + 本服务 -32001 会话/鉴权类)
enum class JsonRpcErrorCode : int {
    ParseError = -32700,
    InvalidRequest = -32600,
    MethodNotFound = -32601,
    ServerError = -32000,       ///< 服务端错误(保留段 -32099..-32000)
    SessionOrAuth = -32001,     ///< 本服务约定:会话无效/鉴权冲突
};

/// @brief 单个登录句柄(MCP 会话):登录态 + 本句柄打开的抓包,句柄间隔离
struct McpSession {
    QString id;                                   ///< Mcp-Session-Id
    QString ip;                                   ///< 对端 IP
    QString username;                             ///< 登录用户名(未登录为空)
    bool logged_in = false;
    quint64 generation = 0;   ///< 登录代次:login/logout/换用户时递增,异步完成据此判废
    std::shared_ptr<const ParsedCapture> capture; ///< 本句柄当前打开的抓包
    qint64 created_ms = 0;
    qint64 last_active_ms = 0;
};

/// @brief MCP 服务器:HTTP 传输 + JSON-RPC 分发 + 工具实现
class McpServer : public QObject {
    Q_OBJECT
public:
    explicit McpServer(ServerConfig cfg, QObject* parent = nullptr);
    ~McpServer() override;

    /// @brief 开始监听;失败返回 false 并填 error(明文对外等安全拒绝也在此)
    bool start(QString& error);
    /// @brief 停止监听、断开连接并等待在途抓包解析线程结束(析构亦调用)
    void stop();
    quint16 server_port() const;
    QString server_address() const;

private:
    struct Connection;  // 单条 TCP 连接的 HTTP 解析状态(mcp_server.cpp 内定义)

    void on_new_connection();
    void on_ready_read(QTcpSocket* socket);
    void on_disconnected(QTcpSocket* socket);
    /// @brief 处理一个完整 HTTP 请求;异步工具(open_capture 解析)完成前
    ///        同连接后续请求排队,保证响应顺序
    void handle_request(Connection& conn, const QString& method,
                        const QString& path, const QString& query,
                        const QHash<QString, QString>& headers,
                        const QByteArray& body,
                        const QString& http_version);
    /// @brief DNS rebinding 防护:/mcp 与 /admin* 的 Host/Origin 校验
    ///        (回环监听只认回环 Host/Origin 且端口须合监听端口;
    ///        非回环要求 Origin 与 Host 同主机同端口;HTTP/1.1 缺
    ///        Host 拒绝,HTTP/1.0 放行缺失)。check_referer 时
    ///        Referer 存在亦须同口径(管理页写请求)。
    bool host_origin_ok(const QHash<QString, QString>& headers,
                        const QString& http_version,
                        bool check_referer) const;
    void send_response(QTcpSocket* socket, HttpStatus status,
                       const QByteArray& body,
                       const QString& session_id = QString(),
                       bool close_after = false,
                       const QString& content_type = QString(),
                       const QVector<QPair<QString, QString>>& extra_headers
                           = {});
    void send_jsonrpc(QTcpSocket* socket, HttpStatus status, const QJsonObject& obj,
                      const QString& session_id = QString(),
                      bool close_after = false);

    /// @brief JSON-RPC 分发;返回 true 表示已同步应答,false 表示异步待应答
    bool dispatch_rpc(Connection& conn, const QJsonObject& req,
                      const QString& session_header,
                      const QHash<QString, QString>& headers);
    /// @brief dispatch_rpc 的后半段(会话已定位、请求头自动登录已
    ///        处理):通知/ping/tools 分发;异步校验完成后续跑亦走此路
    bool dispatch_rpc_session(Connection& conn, const QJsonObject& req,
                              std::shared_ptr<McpSession> session);
    /// @brief 共用登录校验(login 工具与请求头自动登录同一口径):
    ///        限流、黑白名单、常数时间哈希比对;成功绑定用户到句柄。
    ///        via 仅入审计日志(tool/header),密码永不入日志。
    ///        PBKDF2 慢哈希不在事件循环跑:缓存命中同步完成,未命中
    ///        在工作线程校验,完成回调在事件循环执行;等待期间同
    ///        连接请求排队保序。done(conn,ok,error,http_status)。
    void authenticate_async(
        Connection& conn, std::shared_ptr<McpSession> session,
        const QString& username, const QString& password,
        const QString& via,
        std::function<void(Connection&, bool, const QString&, HttpStatus)> done);
    /// @brief 请求头自动登录(magpie 统一入口):Authorization Bearer 或
    ///        X-Hplc-Password 带连接密码、X-Hplc-User 带用户名(缺省
    ///        magpie)。无密码头同步回调 proceed=true;有头校验成功
    ///        回调 proceed=true,失败已应答 401/429 并回调 false。
    ///        仅 TLS 或回环对端接受请求头密码。
    void try_header_auth_async(
        Connection& conn, std::shared_ptr<McpSession> session,
        const QHash<QString, QString>& headers, const QJsonValue& id,
        std::function<void(Connection&, bool)> done);
    /// @brief 异步密码校验/哈希:缓存命中同步回调;未命中在工作
    ///        线程跑 PBKDF2(并发上限,超出回调 busy=true 由调用方
    ///        应答 429),完成在事件循环回调。upgrade_hash 非空时
    ///        校验成功顺带算新格式哈希(旧哈希升级/改密码新哈希,
    ///        亦不在事件循环算),结果经 new_hash 回传。
    ///        done(conn, ok, busy, new_hash);等待期间同连接请求排队。
    void verify_password_async(
        Connection& conn, const QString& password, const QString& stored,
        bool compute_new_hash, const QString& new_password,
        std::function<void(Connection&, bool, bool, const QString&)> done);
    /// @brief 已登录会话数(max_sessions 只数已登录,未登录另有
    ///        per-IP 上限与短空闲超时,不占已登录名额)
    int authenticated_session_count() const;
    int unauthenticated_session_count(const QString& ip) const;
    /// @brief 异步应答完成后解除连接排队并继续处理积压请求
    void release_connection_queue(QTcpSocket* socket);
    QJsonObject rpc_error(const QJsonValue& id, JsonRpcErrorCode code, const QString& message);
    QJsonObject rpc_result(const QJsonValue& id, const QJsonObject& result);
    /// @brief 工具结果封装:structuredContent + 文本内容(同内容 JSON 串)
    QJsonObject tool_result(const QJsonValue& id, const QJsonObject& structured,
                            bool is_error = false);
    QJsonObject tool_error(const QJsonValue& id, const QString& message);

    QJsonObject tools_list_result() const;
    /// @brief tools/call;异步 open_capture 返回 false(完成时自行应答)
    bool call_tool(Connection& conn, const QJsonValue& id,
                   const QString& session_id, const QString& name,
                   const QJsonObject& args);

    // ---- 工具实现(同步部分;open_capture 解析段在工作线程) ----
    QJsonObject tool_login_result(const McpSession& session);
    QJsonObject tool_open_capture_done(McpSession& session,
                                       std::shared_ptr<const ParsedCapture> capture);
    QJsonObject tool_capture_summary(const McpSession& session, QString& error);
    QJsonObject tool_query_frames(const McpSession& session,
                                  const QJsonObject& args, QString& error);
    QJsonObject tool_get_frame_tree(const McpSession& session,
                                    const QJsonObject& args, QString& error);
    QJsonObject tool_get_context_frames(const McpSession& session,
                                        const QJsonObject& args, QString& error);
    QJsonObject tool_get_topology(const McpSession& session, QString& error);
    QJsonObject tool_list_anomalies(const McpSession& session,
                                    const QJsonObject& args, QString& error);
    QJsonObject tool_analyze_capture(const McpSession& session,
                                     const QJsonObject& args, QString& error);
    QJsonObject tool_search_protocol_docs(const QJsonObject& args,
                                          QString& error);

    // ---- 管理网页(/admin + /admin/api/*,独立管理密码) ----
    void handle_admin(Connection& conn, const QString& method,
                      const QString& path, const QString& query,
                      const QHash<QString, QString>& headers,
                      const QByteArray& body, bool close_after);
    /// @brief 校验管理 cookie;有效返回 token 并刷新活动时间
    QString admin_token_of(const QHash<QString, QString>& headers);
    QString make_admin_cookie_header(const QString& token) const;
    /// @brief 管理改动回写配置(无 config_path 时仅内存,返回 false)
    bool persist_config();
    /// @brief 剔除命中名单/指定句柄的会话,返回剔除数
    int kick_sessions(const QStringList& blacklist_entries,
                      bool whitelist_enforce);

    /// @brief 路径准入:规范化后必须位于 allowed_dirs 之一内
    bool path_allowed(const QString& path, QString& canonical,
                      QString& error) const;
    void sweep_sessions();

    ServerConfig m_cfg;
    QTcpServer* m_tcp = nullptr;   ///< 明文或 TLS 监听(子类在 cpp 内)
    QHash<QTcpSocket*, std::shared_ptr<Connection>> m_conns;
    QHash<QString, std::shared_ptr<McpSession>> m_sessions;
    struct LoginFail { int count = 0; qint64 locked_until_ms = 0; qint64 last_fail_ms = 0; };
    QHash<QString, LoginFail> m_login_fails;   ///< 按 IP 的登录失败限流
    struct AdminSession { qint64 created_ms = 0; qint64 last_active_ms = 0; QString ip; };
    QHash<QString, AdminSession> m_admin_sessions;  ///< 管理 cookie token → 会话
    QHash<QString, LoginFail> m_admin_login_fails;  ///< 管理登录限流(按 IP,票据尝试共用)
    /// @brief 限流判定:锁定未到期返回 true;锁定到期或距上次失败超过
    ///        锁定窗口则计数衰减清零后返回 false
    bool login_fail_locked(LoginFail& fail, qint64 now_ms);
    /// @brief 记一次登录失败:达阈值锁定 login_lockout_sec
    void note_login_failure(LoginFail& fail, qint64 now_ms);
    qint64 m_admin_ticket_expiry_ms = 0;  ///< 一次性票据过期时刻(启动+5 分钟)
    CaptureCache m_cache;
    QString m_spill_dir;   ///< 已解析的溢出目录(start 时备好;关落盘为空)
    /// @brief 全局共享解析内存预算(并发解析+驻留抓包合计,见配置
    ///        max_total_capture_memory_bytes);构造时按配置定额
    std::shared_ptr<CaptureMemoryBudget> m_memory_budget
        = std::make_shared<CaptureMemoryBudget>();
    QTimer m_sweep_timer;
    /// @brief 在途解析任务:线程对象由服务器持有,stop()/析构时 join,
    ///        绝不 detach(防回调访问已释放的 this)
    struct ParseTask {
        std::thread thread;
        std::atomic<bool> done{false};
    };
    std::vector<std::shared_ptr<ParseTask>> m_parse_tasks;
    /// @brief 并发解析上限(超出直接 isError 拒绝,不排队无限堆积)
    static constexpr int kMaxConcurrentParses = 4;
    QSemaphore m_parse_slots{kMaxConcurrentParses};
    /// @brief 并发慢哈希校验上限(超出应答 429,不在事件循环跑
    ///        PBKDF2 也不无限起线程;线程对象同 m_parse_tasks 持有,
    ///        stop()/析构统一 join)
    static constexpr int kMaxConcurrentAuth = 4;
    QSemaphore m_auth_slots{kMaxConcurrentAuth};
    bool m_shutting_down = false;
    /// @brief 回收已结束的解析线程(join 后移除)
    void prune_parse_tasks();
};

#endif  // BPLC_MCP_SERVER_H
