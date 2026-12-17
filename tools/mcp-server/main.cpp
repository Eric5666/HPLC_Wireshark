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
#include <QFile>
#include <cstdio>
#include <csignal>
#ifndef Q_OS_WIN
#include <QSocketNotifier>
#include <unistd.h>
#else
#include <qt_windows.h>
#endif

namespace {
/// @brief 信号优雅退出:SIGTERM/SIGINT(Windows 另含控制台事件)经
///        事件循环退出,使 McpServer 析构等待在途解析线程而非被
///        默认动作直接杀死
#ifndef Q_OS_WIN
int g_signal_pipe[2] = {-1, -1};
void on_signal(int) {
    const char byte = 1;
    const ssize_t ignored = ::write(g_signal_pipe[1], &byte, 1);
    (void)ignored;
}
#else
void on_signal(int) {
    // SIGBREAK/SIGTERM/SIGINT:投递到事件循环退出,不在信号上下文
    // 直接做清理(清理在 exec 返回后由 server.stop() 完成)
    QMetaObject::invokeMethod(QCoreApplication::instance(),
                              &QCoreApplication::quit,
                              Qt::QueuedConnection);
}

/// @brief CTRL_CLOSE 完成事件:main 在 server.stop() join 完在途
///        解析后置位,控制台回调等它再返回
HANDLE g_stop_done_event = nullptr;

/// @brief Windows 控制台事件:主程序停止时向本进程组发 CTRL_BREAK,
///        它对应 SIGBREAK 而非 SIGTERM/SIGINT,无此处理会被默认
///        动作直接终止、在途解析线程来不及 join。本回调在系统
///        新建的线程上运行,投递退出请求到事件循环并返回 TRUE
///        阻止默认终止。CTRL_CLOSE 不同:回调一返回系统就终止
///        进程(宽限约 5 秒),投递 quit 等不到 join,故在此阻塞
///        等 main 置位完成事件(上限 4.5 秒,留余量给系统宽限)。
///        注销/关机事件不拦截,交系统默认处理。
BOOL WINAPI on_console_ctrl(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT
        && event != CTRL_CLOSE_EVENT)
        return FALSE;
    QMetaObject::invokeMethod(QCoreApplication::instance(),
                              &QCoreApplication::quit,
                              Qt::QueuedConnection);
    if (event == CTRL_CLOSE_EVENT && g_stop_done_event)
        WaitForSingleObject(g_stop_done_event, 4500);
    return TRUE;
}
#endif

/// @brief 从环境变量取一次性管理票据(避免票据出现在进程命令行中)
/// @details 优先 HPLC_MCP_ADMIN_TICKET_FILE 指向的票据文件(预期权限
///          0600,读后即删,无论读成与否都尝试删除);文件缺失/为空时
///          再看 HPLC_MCP_ADMIN_TICKET。两者皆无返回空串。
QString admin_ticket_from_environment() {
    const QString ticket_file =
        qEnvironmentVariable("HPLC_MCP_ADMIN_TICKET_FILE");
    if (!ticket_file.isEmpty()) {
        QString ticket;
        QFile f(ticket_file);
        if (f.open(QIODevice::ReadOnly)) {
#ifndef Q_OS_WIN
            const QFileDevice::Permissions perms = f.permissions();
            if (perms & (QFileDevice::ReadGroup | QFileDevice::WriteGroup
                         | QFileDevice::ExeGroup | QFileDevice::ReadOther
                         | QFileDevice::WriteOther | QFileDevice::ExeOther)) {
                std::fprintf(stderr,
                             "warning: admin ticket file %s is accessible "
                             "by group/other (expected 0600)\n",
                             qPrintable(ticket_file));
            }
#endif
            ticket = QString::fromUtf8(f.readAll()).trimmed();
            f.close();
        } else {
            std::fprintf(stderr, "warning: cannot read admin ticket file "
                                 "%s: %s\n",
                         qPrintable(ticket_file),
                         qPrintable(f.errorString()));
        }
        if (!QFile::remove(ticket_file)) {
            std::fprintf(stderr,
                         "warning: cannot delete admin ticket file %s\n",
                         qPrintable(ticket_file));
        }
        if (!ticket.isEmpty()) return ticket;
    }
    return qEnvironmentVariable("HPLC_MCP_ADMIN_TICKET").trimmed();
}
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
        QStringLiteral("Print salted PBKDF2-HMAC-SHA256 hash "
                       "(pbkdf2-sha256$iterations$salt$hash) of the given "
                       "password and exit."),
        QStringLiteral("password"));
    const QCommandLineOption opt_tls_cert(
        QStringLiteral("tls-cert"),
        QStringLiteral("TLS certificate PEM path."), QStringLiteral("path"));
    const QCommandLineOption opt_tls_key(
        QStringLiteral("tls-key"),
        QStringLiteral("TLS private key PEM path (RSA or EC)."),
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
        QStringLiteral("Deprecated: one-time admin ticket for "
                       "/admin?ticket=... (single use, 5 minutes). "
                       "Command-line values are visible in the process "
                       "list; prefer the HPLC_MCP_ADMIN_TICKET_FILE "
                       "environment variable (0600 file, deleted after "
                       "reading) or HPLC_MCP_ADMIN_TICKET."),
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
    // 一次性管理票据优先级:--admin-ticket(已弃用,下行覆盖)>
    // HPLC_MCP_ADMIN_TICKET_FILE > HPLC_MCP_ADMIN_TICKET > 配置 admin_ticket
    const QString env_ticket = admin_ticket_from_environment();
    if (!env_ticket.isEmpty()) cfg.admin_ticket = env_ticket;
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
    std::signal(SIGBREAK, on_signal);
    g_stop_done_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!SetConsoleCtrlHandler(on_console_ctrl, TRUE))
        std::fprintf(stderr,
                     "warning: SetConsoleCtrlHandler failed (%lu); "
                     "console stop events may terminate abruptly\n",
                     static_cast<unsigned long>(GetLastError()));
#endif
    const int rc = app.exec();
    server.stop();   // 等在途解析线程结束后再析构
#ifdef Q_OS_WIN
    // 放行可能在等 CTRL_CLOSE 宽限的控制台回调
    if (g_stop_done_event) SetEvent(g_stop_done_event);
#endif
    return rc;
}
