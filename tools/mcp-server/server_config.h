/// @file server_config.h
/// @brief MCP 服务器配置(JSON 文件 + CLI 覆盖)
/// @details 安全口径:连接须用户名+统一密码登录;
///          黑名单默认空,白名单默认关;对外开放须 TLS,明文仅限回环绑定。
#ifndef BPLC_MCP_SERVER_CONFIG_H
#define BPLC_MCP_SERVER_CONFIG_H

#include <QString>
#include <QStringList>

/// @brief 服务器配置(字段与 JSON 配置文件一一对应,见 config.example.json)
struct ServerConfig {
    QString listen_address = QStringLiteral("127.0.0.1");  ///< 监听地址
    quint16 port = 9477;                                   ///< 监听端口(0=系统分配)
    QString password_hash;        ///< 连接密码哈希:pbkdf2-sha256$<迭代>$<盐hex>$<哈希hex>(兼容旧 64 位 SHA-256 hex);空=未设密码,拒绝启动
    QString admin_password_hash;  ///< 管理页密码哈希(格式同 password_hash);空=管理页禁用
    QString docs_dir;             ///< 用户自备协议文档目录(search_protocol_docs,md);空=未配置,工具返回空命中加说明(文档不随包)
    QString admin_ticket;         ///< 一次性管理票据(经环境变量/票据文件/配置传入;不落盘,5 分钟有效)
    QString config_path;          ///< 本配置来源文件(管理页改动回写;空=仅内存)
    QString tls_cert_path;        ///< TLS 证书 PEM 路径(与 tls_key_path 同时给才启用 TLS)
    QString tls_key_path;         ///< TLS 私钥 PEM 路径
    bool allow_plain_external = false;  ///< 显式放行非回环明文监听(不安全,仅内网调试)
    QStringList allowed_dirs;     ///< open_capture 允许访问的目录清单(绝对路径)
    QStringList allowed_hosts;    ///< Host 头白名单(主机名/IP,可带 :端口;空=不额外限制)。非空时所有监听模式下 Host 必须命中;明文对外监听时强烈建议配置
    QStringList blacklist;        ///< 黑名单条目(用户名或 IP,精确匹配);默认空
    bool whitelist_enabled = false;     ///< 白名单开关;默认关
    QStringList whitelist;        ///< 白名单条目(用户名或 IP,精确匹配)
    QString language = QStringLiteral("en");  ///< 解析文案语言:en/zh(进程级,启动时定)
    int session_idle_timeout_sec = 1800;      ///< MCP 会话空闲超时(秒);<=0 不超时
    int login_max_failures = 5;               ///< 同 IP 登录失败锁定阈值
    int login_lockout_sec = 60;               ///< 登录失败锁定时长(秒)
    qint64 max_capture_bytes = 512LL * 1024 * 1024;  ///< open_capture 单文件大小上限(字节);<=0 不限。默认 512 MiB(落盘模式下大文件可开;关落盘时大文件全驻内存,宜调小)
    int max_capture_frames = 2000000;                ///< open_capture 单抓包帧数上限;<=0 不限。默认 200 万(落盘模式索引约 100 B/帧+文本)
    qint64 max_capture_memory_bytes = 1024LL * 1024 * 1024;  ///< 单抓包驻内存估算预算(字节);<=0 不限。落盘时只计帧索引+搜索文本,关落盘时计全部条目
    qint64 max_total_capture_memory_bytes = 2LL * 1024 * 1024 * 1024;  ///< 全局共享解析内存预算(字节):并发解析与驻留抓包合计估算上限(落盘时为索引口径);<=0 不限
    bool spill_to_disk = true;        ///< 解析重数据落盘(紧凑索引驻内存,字段树等 256 帧一块压缩写临时溢出文件);false=旧全内存路径
    QString spill_dir;                ///< 溢出目录;空=缓存目录下 hplc-mcp-spill(见 resolve_spill_dir),新建时权限 0700,文件 0600
    qint64 max_spill_bytes = 8LL * 1024 * 1024 * 1024;  ///< 单抓包溢出文件配额(字节);<=0 不限,超限 open_capture 报错
    int max_connections = 128;                ///< 同时连接数上限
    int max_sessions = 256;                   ///< 已登录 MCP 会话数上限(未登录不计)
    int unauth_session_idle_timeout_sec = 60; ///< 未登录会话空闲超时(秒);<=0 不超时
    int max_unauth_sessions_per_ip = 16;      ///< 单 IP 未登录会话数上限;<=0 不限

    bool tls_enabled() const {
        return !tls_cert_path.isEmpty() && !tls_key_path.isEmpty();
    }
    /// @brief 监听地址是否为回环(127.0.0.0/8、::1、localhost)
    bool listen_is_loopback() const;
    /// @brief 用户名/IP 是否命中名单(精确匹配,IP 另比对去 IPv4-mapped 前缀形式)
    static bool list_matches(const QStringList& list, const QString& username,
                             const QString& ip);
    /// @brief 登录准入:黑名单命中拒绝;白名单开时未命中拒绝
    bool login_allowed(const QString& username, const QString& ip,
                       QString* reason) const;
};

/// @brief 从 JSON 文件加载配置(文件不存在/解析失败返回 false 并填 error)
bool load_server_config(const QString& path, ServerConfig& cfg, QString& error);

/// @brief 把配置原子回写 JSON 文件(管理页改动持久化;保留未知键,
///        绝不写明文密码与一次性票据)
bool save_server_config(const QString& path, const ServerConfig& cfg,
                        QString& error);

/// @brief 明文密码 → 带盐哈希串 pbkdf2-sha256$<迭代>$<盐hex>$<哈希hex>
/// @details PBKDF2-HMAC-SHA256,随机 16 字节盐;每次调用结果不同,
///          不可拿两次返回值互比,校验须用 password_matches。
QString password_hash_of(const QString& password);

/// @brief 校验明文密码与已存哈希串(新 pbkdf2-sha256 格式与旧 64 位
///        SHA-256 十六进制均可,定长比较;格式非法/为空返回 false)
/// @details 校验成功的结果进进程内缓存(以已存哈希串为键,缓存
///          SHA-256(明文) 摘要):同一密码重复校验只做一次 SHA-256
///          加定长比较,不再跑 PBKDF2,使请求头自动登录的重复
///          initialize 不被慢哈希拖住。缓存仅存内存、条数有界,
///          改密码后键随已存串变化自动失效。线程安全,可在工作
///          线程调用(事件循环外校验)。
bool password_matches(const QString& password, const QString& stored);

/// @brief 只查校验缓存:命中时 hit=true 并返回校验结果(定长比较
///        缓存摘要);未命中 hit=false,调用方应走异步完整校验,
///        避免在事件循环里跑 PBKDF2。线程安全。
bool password_matches_cached(const QString& password, const QString& stored,
                             bool& hit);

/// @brief 已存哈希是否为旧格式(64 位 SHA-256 十六进制,大小写不敏感)
bool password_hash_is_legacy(const QString& stored);

/// @brief 定长比较两个等长字符串(避免逐字早退泄露匹配长度)
bool hash_equals(const QString& a, const QString& b);

#endif  // BPLC_MCP_SERVER_CONFIG_H
