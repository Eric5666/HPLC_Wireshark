/// @file mcp_launcher.cpp
/// @brief MCP 小工具启动器实现
#include "mcp_launcher.h"

#include "appconfig.h"
#include "i18n.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRandomGenerator>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTcpSocket>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

namespace {

struct I18nRegMcpLauncher {
    I18nRegMcpLauncher() {
        trl::register_en("工具(&T)", "Tools(&T)");
        trl::register_en("启动 MCP 服务器", "Start MCP Server");
        trl::register_en("停止 MCP 服务器", "Stop MCP Server");
        trl::register_en("打开 MCP 管理页", "Open MCP Admin Page");
        trl::register_en("复制 Agent 配置提示词", "Copy Agent Setup Prompt");
        trl::register_en("把下面这段提示词复制后粘贴给你的 Agent(Claude/Codex/Copilot/Orca 等),它会自行添加并连接 MCP 服务。",
                         "Copy the prompt below and paste it to your agent (Claude/Codex/Copilot/Orca, etc.); it will add and connect to the MCP service by itself.");
        trl::register_en("复制提示词", "Copy Prompt");
        trl::register_en("服务器IP", "Server IP");
        trl::register_en("<填你设定的连接密码>",
                         "<fill in the connection password you set>");
        trl::register_en("   (地址里的占位符换成运行该服务的机器的实际 IP。)\n",
                         "   (Replace the placeholder in the URL with the actual IP of the machine running the service.)\n");
        trl::register_en(
            "请接入我的 HPLC Wireshark MCP 服务,用它做抓包分析。\n\n1. 添加一个 MCP 服务器,名称 hplc-wireshark,传输类型流式 HTTP(streamable HTTP),地址:%1\n%3   如果你能改自己的 MCP 配置,就自己添加并重连;不能的话,把需要我添加的配置原文告诉我。\n2. 调用任何其他工具前,先调用 login 工具登录:用户名填你的 agent 名称,密码填 %2\n3. 使用规则:\n   - open_capture 必须给服务器机器上的文件路径加协议,四选一:GW_2022、GW_2026、NW_2021、NW_2026。只能打开服务器允许目录下的文件。\n   - 所有结论必须引用帧号和字段值作证据,没有证据不要下结论。\n   - 工具共十一个:login、logout、open_capture、capture_summary、query_frames(显示过滤语法)、get_frame_tree、get_context_frames、get_topology、list_anomalies、analyze_capture(成功率/广播周期/层级邻居/冲突推断/源到目的耗时)、search_protocol_docs。\n4. 登录成功后确认连接可用,然后等我的分析需求。\n\nmagpie 统一入口(可选):若你经 magpie 资源库/路由接入,在资源库添加 URL 型服务器 hplc-wireshark(地址同上),请求头加 X-Hplc-Password: %2 与 X-Hplc-User: <你的 agent 名称>(资源库勿用 Authorization 头,实测 Codex 握手失败),勾选各 agent 后连接即自动登录,无需再调用 login。",
            "Please connect to my HPLC Wireshark MCP service and use it for capture analysis.\n\n1. Add an MCP server named hplc-wireshark, transport streamable HTTP, URL: %1\n%3   If you can edit your own MCP configuration, add it yourself and reconnect; otherwise tell me the exact configuration entry to add.\n2. Before any other tool, call the login tool first: username = your agent name, password = %2\n3. Usage rules:\n   - open_capture requires a file path on the server machine plus a protocol: GW_2022, GW_2026, NW_2021 or NW_2026. Only files under the server's allowed directories can be opened.\n   - Every conclusion must cite the frame index and field values as evidence; do not conclude without evidence.\n   - Tools: login, logout, open_capture, capture_summary, query_frames (display-filter syntax), get_frame_tree, get_context_frames, get_topology, list_anomalies, analyze_capture (success rates, broadcast period, levels/neighbors, conflict inference, source-to-destination latency), search_protocol_docs.\n4. After logging in, confirm the connection works, then wait for my analysis request.\n\nmagpie unified entry (optional): if you connect through magpie Library/router, add a URL server hplc-wireshark (same URL) in the Library with headers X-Hplc-Password: %2 and X-Hplc-User: <your agent name> (do not use an Authorization header in the Library; it breaks the Codex handshake), tick the agents, and you connect already logged in with no login call needed.");
        trl::register_en("MCP 服务器", "MCP Server");
        trl::register_en("未找到 MCP 服务器小工具(hplc_mcp_server),请确认它与主程序在同一目录。",
                         "MCP server tool (hplc_mcp_server) not found next to the main program.");
        trl::register_en("MCP 服务器已在运行(外部启动),直接打开管理页;停止请在启动它的终端操作。",
                         "MCP server is already running (started externally); opening the admin page. Stop it from its own terminal.");
        trl::register_en("MCP 服务器启动失败:%1", "Failed to start MCP server: %1");
        trl::register_en("MCP 服务器已停止。", "MCP server stopped.");
        trl::register_en("MCP 服务器未运行。", "MCP server is not running.");
        trl::register_en("首次生成 MCP 配置", "MCP configuration created");
        trl::register_en("连接密码与管理密码首次均为默认 admin,请尽快修改(连接密码在管理页改,管理密码也在管理页改)。配置文件只保存哈希:%1",
                         "Both the connection and admin passwords default to \"admin\" on first run; change them soon on the admin page. The config file stores hashes only: %1");
        trl::register_en("连接密码(agent 登录用)", "Connection password (agent login)");
        trl::register_en("管理密码(管理页登录用)", "Admin password (admin page login)");
        trl::register_en("复制", "Copy");
        trl::register_en("关闭", "Close");
        trl::register_en("写入 MCP 配置失败:%1", "Failed to write MCP config: %1");
        trl::register_en("MCP 配置文件损坏,请检查或删除后重试:%1",
                         "MCP config file is invalid; check or delete it and retry: %1");
    }
};
const I18nRegMcpLauncher g_i18n_reg_mcp_launcher;

QString sha256_hex(const QString& text) {
    return QString::fromLatin1(QCryptographicHash::hash(
        text.toUtf8(), QCryptographicHash::Sha256).toHex());
}

QString random_ticket() {
    QByteArray bytes(24, Qt::Uninitialized);
    QRandomGenerator::system()->fillRange(
        reinterpret_cast<quint32*>(bytes.data()),
        qsizetype(bytes.size() / sizeof(quint32)));
    return QString::fromLatin1(bytes.toHex());
}

}  // namespace

McpLauncher::McpLauncher(QObject* parent) : QObject(parent) {}

McpLauncher::~McpLauncher() {
    if (m_process && m_process->state() != QProcess::NotRunning) {
        m_process->terminate();
        if (!m_process->waitForFinished(3000))
            m_process->kill();
    }
}

QMenu* McpLauncher::setup_menu(QMenuBar* menu_bar, QWidget* window) {
    m_window = window;
    QMenu* menu = menu_bar->addMenu(trl::L("工具(&T)"));
    m_act_start = menu->addAction(trl::L("启动 MCP 服务器"));
    connect(m_act_start, &QAction::triggered, this, &McpLauncher::on_start);
    m_act_stop = menu->addAction(trl::L("停止 MCP 服务器"));
    connect(m_act_stop, &QAction::triggered, this, &McpLauncher::on_stop);
    menu->addSeparator();
    m_act_admin = menu->addAction(trl::L("打开 MCP 管理页"));
    connect(m_act_admin, &QAction::triggered, this,
            &McpLauncher::on_open_admin);
    m_act_prompt = menu->addAction(trl::L("复制 Agent 配置提示词"));
    connect(m_act_prompt, &QAction::triggered, this,
            &McpLauncher::on_show_agent_prompt);
    connect(menu, &QMenu::aboutToShow, this, &McpLauncher::refresh_actions);
    refresh_actions();
    return menu;
}

QString McpLauncher::tool_path() const {
#ifdef Q_OS_WIN
    const QString name = QStringLiteral("hplc_mcp_server.exe");
#else
    const QString name = QStringLiteral("hplc_mcp_server");
#endif
    return QCoreApplication::applicationDirPath() + QLatin1Char('/') + name;
}

QString McpLauncher::config_path() const {
    return appcfg::writable_config_dir()
        + QStringLiteral("/mcp_server.json");
}

bool McpLauncher::probe_running() const {
    QTcpSocket socket;
    socket.connectToHost(QStringLiteral("127.0.0.1"), quint16(m_port));
    if (!socket.waitForConnected(400)) return false;
    socket.write("GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                 "Connection: close\r\n\r\n");
    if (!socket.waitForReadyRead(800)) return false;
    const QByteArray resp = socket.readAll();
    // 管理页 HTML 或管理禁用提示都说明是本工具在监听
    return resp.contains("HPLC MCP") || resp.contains("admin page disabled");
}

bool McpLauncher::ensure_config() {
    const QString path = config_path();
    QJsonObject cfg;
    if (QFileInfo::exists(path)) {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) return false;
        const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
        if (!doc.isObject()) {
            QMessageBox::warning(m_window, trl::L("MCP 服务器"),
                                 trl::L("MCP 配置文件损坏,请检查或删除后重试:%1")
                                     .arg(path));
            return false;
        }
        cfg = doc.object();
        if (cfg.contains(QStringLiteral("port")))
            m_port = cfg.value(QStringLiteral("port")).toInt(m_port);
        if (cfg.contains(QStringLiteral("listen_address")))
            m_listen = cfg.value(QStringLiteral("listen_address")).toString(
                m_listen);
    }
    const bool need_conn
        = cfg.value(QStringLiteral("password_hash")).toString().isEmpty();
    const bool need_admin
        = cfg.value(QStringLiteral("admin_password_hash")).toString().isEmpty();
    if (!need_conn && !need_admin && QFileInfo::exists(path)) return true;

    QString conn_password, admin_password;
    if (need_conn) {
        // 用户定规(2026-12-16):首次默认连接密码固定 admin,
        // 弹框明示并提示修改;删哈希重置同样回到默认。
        conn_password = QStringLiteral("admin");
        cfg[QStringLiteral("password_hash")] = sha256_hex(conn_password);
    }
    if (need_admin) {
        // 用户定规(2026-12-16):首次默认管理密码固定 admin,
        // 弹框明示并提示到管理页修改;删哈希重置同样回到默认。
        admin_password = QStringLiteral("admin");
        cfg[QStringLiteral("admin_password_hash")] = sha256_hex(admin_password);
    }
    if (!cfg.contains(QStringLiteral("listen_address")))
        cfg[QStringLiteral("listen_address")] = QStringLiteral("127.0.0.1");
    if (!cfg.contains(QStringLiteral("port")))
        cfg[QStringLiteral("port")] = m_port;
    if (!cfg.contains(QStringLiteral("allowed_dirs"))) {
        QString docs = QStandardPaths::writableLocation(
            QStandardPaths::DocumentsLocation);
        if (docs.isEmpty()) docs = QDir::homePath();
        cfg[QStringLiteral("allowed_dirs")] = QJsonArray{docs};
    }
    if (!cfg.contains(QStringLiteral("docs_dir")))
        // 协议文档不随包:docs_dir 缺省空,用户自备文档时自行填写
        cfg[QStringLiteral("docs_dir")] = QString();
    if (!cfg.contains(QStringLiteral("language")))
        cfg[QStringLiteral("language")]
            = trl::enabled() ? QStringLiteral("en") : QStringLiteral("zh");
    if (!cfg.contains(QStringLiteral("blacklist")))
        cfg[QStringLiteral("blacklist")] = QJsonArray();
    if (!cfg.contains(QStringLiteral("whitelist_enabled")))
        cfg[QStringLiteral("whitelist_enabled")] = false;
    if (!cfg.contains(QStringLiteral("whitelist")))
        cfg[QStringLiteral("whitelist")] = QJsonArray();

    QDir().mkpath(QFileInfo(path).absolutePath());
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)
        || f.write(QJsonDocument(cfg).toJson(QJsonDocument::Indented)) < 0
        || !f.commit()) {
        QMessageBox::warning(m_window, trl::L("MCP 服务器"),
                             trl::L("写入 MCP 配置失败:%1").arg(f.errorString()));
        return false;
    }
    show_passwords_once(conn_password, admin_password);
    // 本次刚生成的连接密码保留在内存,供启动成功后的提示词嵌入
    if (!conn_password.isEmpty())
        m_generated_conn_password = conn_password;
    return true;
}

void McpLauncher::show_passwords_once(const QString& conn_password,
                                      const QString& admin_password) {
    QDialog dlg(m_window);
    dlg.setWindowTitle(trl::L("首次生成 MCP 配置"));
    auto* layout = new QVBoxLayout(&dlg);
    auto* note = new QLabel(
        trl::L("连接密码与管理密码首次均为默认 admin,请尽快修改(连接密码在管理页改,管理密码也在管理页改)。配置文件只保存哈希:%1")
            .arg(config_path()),
        &dlg);
    note->setWordWrap(true);
    layout->addWidget(note);
    auto add_row = [&](const QString& label, const QString& password) {
        if (password.isEmpty()) return;
        auto* row = new QHBoxLayout();
        row->addWidget(new QLabel(label, &dlg));
        auto* edit = new QLineEdit(password, &dlg);
        edit->setReadOnly(true);
        row->addWidget(edit, 1);
        auto* copy = new QPushButton(trl::L("复制"), &dlg);
        connect(copy, &QPushButton::clicked, &dlg, [password] {
            QApplication::clipboard()->setText(password);
        });
        row->addWidget(copy);
        layout->addLayout(row);
    };
    add_row(trl::L("连接密码(agent 登录用)"), conn_password);
    add_row(trl::L("管理密码(管理页登录用)"), admin_password);
    auto* close = new QPushButton(trl::L("关闭"), &dlg);
    connect(close, &QPushButton::clicked, &dlg, &QDialog::accept);
    layout->addWidget(close);
    dlg.exec();
}

void McpLauncher::peek_config_endpoint() {
    QFile f(config_path());
    if (!f.open(QIODevice::ReadOnly)) return;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) return;
    const QJsonObject cfg = doc.object();
    if (cfg.contains(QStringLiteral("port")))
        m_port = cfg.value(QStringLiteral("port")).toInt(m_port);
    if (cfg.contains(QStringLiteral("listen_address")))
        m_listen = cfg.value(QStringLiteral("listen_address")).toString(
            m_listen);
}

QString McpLauncher::build_agent_prompt(const QString& password) const {
    const bool any_addr = m_listen == QLatin1String("0.0.0.0")
        || m_listen == QLatin1String("::");
    const bool loopback = m_listen == QLatin1String("127.0.0.1")
        || m_listen == QLatin1String("localhost")
        || m_listen == QLatin1String("::1");
    QString url;
    if (any_addr)
        url = QStringLiteral("http://<%1>:%2/mcp")
                  .arg(trl::L("服务器IP")).arg(m_port);
    else if (loopback)
        url = QStringLiteral("http://127.0.0.1:%1/mcp").arg(m_port);
    else
        url = QStringLiteral("http://%1:%2/mcp").arg(m_listen).arg(m_port);
    const QString pw = password.isEmpty()
        ? trl::L("<填你设定的连接密码>") : password;
    const QString ip_note = any_addr
        ? trl::L("   (地址里的占位符换成运行该服务的机器的实际 IP。)\n")
        : QString();
    return trl::L(
        "请接入我的 HPLC Wireshark MCP 服务,用它做抓包分析。\n\n1. 添加一个 MCP 服务器,名称 hplc-wireshark,传输类型流式 HTTP(streamable HTTP),地址:%1\n%3   如果你能改自己的 MCP 配置,就自己添加并重连;不能的话,把需要我添加的配置原文告诉我。\n2. 调用任何其他工具前,先调用 login 工具登录:用户名填你的 agent 名称,密码填 %2\n3. 使用规则:\n   - open_capture 必须给服务器机器上的文件路径加协议,四选一:GW_2022、GW_2026、NW_2021、NW_2026。只能打开服务器允许目录下的文件。\n   - 所有结论必须引用帧号和字段值作证据,没有证据不要下结论。\n   - 工具共十一个:login、logout、open_capture、capture_summary、query_frames(显示过滤语法)、get_frame_tree、get_context_frames、get_topology、list_anomalies、analyze_capture(成功率/广播周期/层级邻居/冲突推断/源到目的耗时)、search_protocol_docs。\n4. 登录成功后确认连接可用,然后等我的分析需求。\n\nmagpie 统一入口(可选):若你经 magpie 资源库/路由接入,在资源库添加 URL 型服务器 hplc-wireshark(地址同上),请求头加 X-Hplc-Password: %2 与 X-Hplc-User: <你的 agent 名称>(资源库勿用 Authorization 头,实测 Codex 握手失败),勾选各 agent 后连接即自动登录,无需再调用 login。")
        .arg(url, pw, ip_note);
}

void McpLauncher::show_agent_prompt_dialog() {
    peek_config_endpoint();
    QDialog dlg(m_window);
    dlg.setWindowTitle(trl::L("复制 Agent 配置提示词"));
    dlg.resize(640, 480);
    auto* layout = new QVBoxLayout(&dlg);
    auto* note = new QLabel(
        trl::L("把下面这段提示词复制后粘贴给你的 Agent(Claude/Codex/Copilot/Orca 等),它会自行添加并连接 MCP 服务。"),
        &dlg);
    note->setWordWrap(true);
    layout->addWidget(note);
    auto* edit = new QPlainTextEdit(
        build_agent_prompt(m_generated_conn_password), &dlg);
    edit->setReadOnly(true);
    layout->addWidget(edit, 1);
    auto* row = new QHBoxLayout();
    auto* copy = new QPushButton(trl::L("复制提示词"), &dlg);
    connect(copy, &QPushButton::clicked, &dlg, [edit] {
        QApplication::clipboard()->setText(edit->toPlainText());
    });
    row->addWidget(copy);
    row->addStretch(1);
    auto* close = new QPushButton(trl::L("关闭"), &dlg);
    connect(close, &QPushButton::clicked, &dlg, &QDialog::accept);
    row->addWidget(close);
    layout->addLayout(row);
    dlg.exec();
}

void McpLauncher::on_show_agent_prompt() {
    show_agent_prompt_dialog();
}

void McpLauncher::launch_with_ticket() {
    if (!QFileInfo::exists(tool_path())) {
        QMessageBox::warning(
            m_window, trl::L("MCP 服务器"),
            trl::L("未找到 MCP 服务器小工具(hplc_mcp_server),请确认它与主程序在同一目录。"));
        return;
    }
    if (!ensure_config()) return;
    const QString ticket = random_ticket();
    m_process = new QProcess(this);
    m_process->setProcessChannelMode(QProcess::MergedChannels);
    connect(m_process, &QProcess::stateChanged, this,
            [this](QProcess::ProcessState) { refresh_actions(); });
    m_process->start(tool_path(),
                     {QStringLiteral("--config"), config_path(),
                      QStringLiteral("--admin-ticket"), ticket});
    if (!m_process->waitForStarted(5000)) {
        QMessageBox::warning(m_window, trl::L("MCP 服务器"),
                             trl::L("MCP 服务器启动失败:%1")
                                 .arg(m_process->errorString()));
        m_process->deleteLater();
        m_process = nullptr;
        return;
    }
    // 轮询端口就绪后带票据打开管理页(票据 5 分钟单次有效)
    auto* timer = new QTimer(this);
    auto* attempts = new int(0);
    connect(timer, &QTimer::timeout, this, [this, timer, attempts, ticket] {
        ++*attempts;
        if (probe_running()) {
            timer->stop();
            timer->deleteLater();
            delete attempts;
            open_admin_url(ticket);
            if (m_window)
                m_window->setToolTip(QString());
            refresh_actions();
            // 弹出规范提示词,用户复制给 agent 自行配置接入
            show_agent_prompt_dialog();
            return;
        }
        if (!m_process || m_process->state() == QProcess::NotRunning
            || *attempts > 50) {
            timer->stop();
            timer->deleteLater();
            delete attempts;
            const QString output = m_process
                ? QString::fromUtf8(m_process->readAll()) : QString();
            QMessageBox::warning(m_window, trl::L("MCP 服务器"),
                                 trl::L("MCP 服务器启动失败:%1").arg(output));
            refresh_actions();
        }
    });
    timer->start(200);
    refresh_actions();
}

void McpLauncher::open_admin_url(const QString& ticket) {
    QString url = QStringLiteral("http://127.0.0.1:%1/admin").arg(m_port);
    if (!ticket.isEmpty())
        url += QStringLiteral("?ticket=")
            + QString::fromLatin1(QUrl::toPercentEncoding(ticket));
    QDesktopServices::openUrl(QUrl(url));
}

void McpLauncher::on_start() {
    if (m_process && m_process->state() != QProcess::NotRunning) {
        open_admin_url(QString());
        return;
    }
    // 配置里端口可能被改过:先读一遍再探测
    ensure_config();
    if (probe_running()) {
        QMessageBox::information(
            m_window, trl::L("MCP 服务器"),
            trl::L("MCP 服务器已在运行(外部启动),直接打开管理页;停止请在启动它的终端操作。"));
        open_admin_url(QString());
        refresh_actions();
        show_agent_prompt_dialog();
        return;
    }
    launch_with_ticket();
}

void McpLauncher::on_open_admin() {
    if ((m_process && m_process->state() != QProcess::NotRunning)
        || probe_running()) {
        open_admin_url(QString());
        return;
    }
    on_start();
}

void McpLauncher::on_stop() {
    if (!m_process || m_process->state() == QProcess::NotRunning) {
        QMessageBox::information(m_window, trl::L("MCP 服务器"),
                                 trl::L("MCP 服务器未运行。"));
        refresh_actions();
        return;
    }
    m_process->terminate();
    if (!m_process->waitForFinished(3000))
        m_process->kill();
    m_process->deleteLater();
    m_process = nullptr;
    QMessageBox::information(m_window, trl::L("MCP 服务器"),
                             trl::L("MCP 服务器已停止。"));
    refresh_actions();
}

void McpLauncher::refresh_actions() {
    const bool ours = m_process
        && m_process->state() != QProcess::NotRunning;
    if (m_act_start) m_act_start->setEnabled(!ours);
    if (m_act_stop) m_act_stop->setEnabled(ours);
    if (m_act_admin) m_act_admin->setEnabled(true);
}
