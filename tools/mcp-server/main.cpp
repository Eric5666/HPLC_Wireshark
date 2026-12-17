/// @file main.cpp
/// @brief HPLC_Wireshark MCP 服务器独立小工具入口
/// @details 独立控制台进程:可由主程序拉起,也可独立启动;agent 经
///          MCP Streamable HTTP 连接,用户名+密码登录后一人一柄调用
///          只读抓包分析工具。管理网页在 /admin(独立管理密码)。
///          日志只写 stderr(QsLog 调试目的地),stdout 保持干净。
#include "i18n.h"
#include "mcp_server.h"
#include "server_config.h"

#include "QsLog.h"
#include "QsLogDest.h"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <cstdio>
#include <csignal>
#ifndef Q_OS_WIN
#include <QSocketNotifier>
#include <unistd.h>
#endif

namespace {
/// @brief 信号优雅退出:SIGTERM/SIGINT 经事件循环退出,
///        使 McpServer 析构等待在途解析线程而非被默认动作直接杀死
#ifndef Q_OS_WIN
int g_signal_pipe[2] = {-1, -1};
void on_signal(int) {
    const char byte = 1;
    const ssize_t ignored = ::write(g_signal_pipe[1], &byte, 1);
    (void)ignored;
}
#else
void on_signal(int) { QCoreApplication::quit(); }
#endif
}  // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName(QStringLiteral("hplc_mcp_server"));
    QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    QCommandLineParser parser;
    parser.setApplicationDescription(QStringLiteral(
        "HPLC_Wireshark MCP server: read-only capture analysis tools over "
        "MCP Streamable HTTP. Login with username + shared password; each "
        "session is an isolated handle."));
    parser.addHelpOption();
    parser.addVersionOption();
    const QCommandLineOption opt_config(
        QStringLiteral("config"),
        QStringLiteral("JSON config file path."), QStringLiteral("path"));
    const QCommandLineOption opt_listen(
        QStringLiteral("listen"),
        QStringLiteral("Listen address (default 127.0.0.1)."),
        QStringLiteral("address"));
    const QCommandLineOption opt_port(
        QStringLiteral("port"),
        QStringLiteral("Listen port (default 9477, 0 = auto)."),
        QStringLiteral("port"));
    const QCommandLineOption opt_password(
        QStringLiteral("password"),
        QStringLiteral("Connection password (dev use; prefer password_hash "
                       "in config)."),
        QStringLiteral("password"));
    const QCommandLineOption opt_hash_password(
        QStringLiteral("hash-password"),
        QStringLiteral("Print SHA-256 hash of the given password and exit."),
        QStringLiteral("password"));
    const QCommandLineOption opt_tls_cert(
        QStringLiteral("tls-cert"),
        QStringLiteral("TLS certificate PEM path."), QStringLiteral("path"));
    const QCommandLineOption opt_tls_key(
        QStringLiteral("tls-key"),
        QStringLiteral("TLS private key PEM path (RSA)."),
        QStringLiteral("path"));
    const QCommandLineOption opt_allow_dir(
        QStringLiteral("allow-dir"),
        QStringLiteral("Directory open_capture may read (repeatable)."),
        QStringLiteral("dir"));
    const QCommandLineOption opt_admin_password(
        QStringLiteral("admin-password"),
        QStringLiteral("Admin page password (dev use; prefer "
                       "admin_password_hash in config)."),
        QStringLiteral("password"));
    const QCommandLineOption opt_admin_ticket(
        QStringLiteral("admin-ticket"),
        QStringLiteral("One-time admin ticket for /admin?ticket=... "
                       "(single use, 5 minutes; used by the main program)."),
        QStringLiteral("ticket"));
    const QCommandLineOption opt_docs_dir(
        QStringLiteral("docs-dir"),
        QStringLiteral("Directory of your own protocol documents (md) "
                       "for search_protocol_docs; none are shipped."),
        QStringLiteral("dir"));
    const QCommandLineOption opt_language(
        QStringLiteral("language"),
        QStringLiteral("Parser message language: en (default) or zh."),
        QStringLiteral("lang"));
    const QCommandLineOption opt_insecure(
        QStringLiteral("insecure-allow-plain-external"),
        QStringLiteral("Allow plain HTTP on a non-loopback address "
                       "(insecure; trusted LAN debugging only)."));
    parser.addOptions({opt_config, opt_listen, opt_port, opt_password,
                       opt_hash_password, opt_tls_cert, opt_tls_key,
                       opt_allow_dir, opt_admin_password, opt_admin_ticket,
                       opt_docs_dir, opt_language, opt_insecure});
    parser.process(app);

    if (parser.isSet(opt_hash_password)) {
        std::printf("%s\n",
                    qPrintable(password_hash_of(parser.value(opt_hash_password))));
        return 0;
    }

    // 日志:只挂 stderr 调试目的地,绝不写 stdout
    QsLogging::Logger& logger = QsLogging::Logger::instance();
    logger.setLoggingLevel(QsLogging::InfoLevel);
    logger.addDestination(
        QsLogging::DestinationFactory::MakeDebugOutputDestination());

    ServerConfig cfg;
    if (parser.isSet(opt_config)) {
        QString error;
        if (!load_server_config(parser.value(opt_config), cfg, error)) {
            std::fprintf(stderr, "config error: %s\n", qPrintable(error));
            return 2;
        }
    }
    if (parser.isSet(opt_listen)) cfg.listen_address = parser.value(opt_listen);
    if (parser.isSet(opt_port)) {
        bool ok = false;
        const int port = parser.value(opt_port).toInt(&ok);
        if (!ok || port < 0 || port > 65535) {
            std::fprintf(stderr, "invalid --port value\n");
            return 2;
        }
        cfg.port = quint16(port);
    }
    if (parser.isSet(opt_password))
        cfg.password_hash = password_hash_of(parser.value(opt_password));
    if (parser.isSet(opt_tls_cert)) cfg.tls_cert_path = parser.value(opt_tls_cert);
    if (parser.isSet(opt_tls_key)) cfg.tls_key_path = parser.value(opt_tls_key);
    if (parser.isSet(opt_allow_dir))
        cfg.allowed_dirs = parser.values(opt_allow_dir);
    if (parser.isSet(opt_admin_password))
        cfg.admin_password_hash = password_hash_of(parser.value(opt_admin_password));
    if (parser.isSet(opt_admin_ticket))
        cfg.admin_ticket = parser.value(opt_admin_ticket);
    if (parser.isSet(opt_docs_dir)) cfg.docs_dir = parser.value(opt_docs_dir);
    if (parser.isSet(opt_language)) cfg.language = parser.value(opt_language);
    if (parser.isSet(opt_insecure)) cfg.allow_plain_external = true;
    if (cfg.allowed_dirs.isEmpty())
        cfg.allowed_dirs.append(QDir::currentPath());

    // 解析文案语言:进程级,启动时定(解析器 register_en 静态注册)
    trl::set_enabled(cfg.language != QLatin1String("zh"));

    McpServer server(cfg);
    QString error;
    if (!server.start(error)) {
        std::fprintf(stderr, "start failed: %s\n", qPrintable(error));
        return 1;
    }
    std::fprintf(stderr,
                 "[mcp] hplc_mcp_server listening on %s://%s:%u/mcp "
                 "(allowed dirs: %s)\n",
                 cfg.tls_enabled() ? "https" : "http",
                 qPrintable(server.server_address()),
                 unsigned(server.server_port()),
                 qPrintable(cfg.allowed_dirs.join(QStringLiteral(", "))));
#ifndef Q_OS_WIN
    if (::pipe(g_signal_pipe) == 0) {
        auto* notifier = new QSocketNotifier(g_signal_pipe[0],
                                             QSocketNotifier::Read, &app);
        QObject::connect(notifier, &QSocketNotifier::activated, &app,
                         [] { QCoreApplication::quit(); });
        std::signal(SIGTERM, on_signal);
        std::signal(SIGINT, on_signal);
    }
#else
    std::signal(SIGTERM, on_signal);
    std::signal(SIGINT, on_signal);
#endif
    const int rc = app.exec();
    server.stop();   // 等在途解析线程结束后再析构
    return rc;
}
