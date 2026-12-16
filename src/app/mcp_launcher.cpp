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
        trl::register_en("MCP 服务器", "MCP Server");
        trl::register_en("未找到 MCP 服务器小工具(hplc_mcp_server),请确认它与主程序在同一目录。",
                         "MCP server tool (hplc_mcp_server) not found next to the main program.");
        trl::register_en("MCP 服务器已在运行(外部启动),直接打开管理页;停止请在启动它的终端操作。",
                         "MCP server is already running (started externally); opening the admin page. Stop it from its own terminal.");
        trl::register_en("MCP 服务器已启动,管理页已在浏览器打开。agent 连接地址:%1",
                         "MCP server started; admin page opened in the browser. Agent endpoint: %1");
        trl::register_en("MCP 服务器启动失败:%1", "Failed to start MCP server: %1");
        trl::register_en("MCP 服务器已停止。", "MCP server stopped.");
        trl::register_en("MCP 服务器未运行。", "MCP server is not running.");
        trl::register_en("首次生成 MCP 配置", "MCP configuration created");
        trl::register_en("已生成连接密码与管理密码,只显示这一次,请妥善保存。配置文件只保存哈希:%1",
                         "Connection and admin passwords were generated and are shown only once. The config file stores hashes only: %1");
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

/// @brief 随机密码:16 位,避开易混字符(0/O/1/l/I)
QString random_password() {
    static const char kAlphabet[]
        = "ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
    QString out;
    for (int i = 0; i < 16; ++i)
        out.append(QLatin1Char(kAlphabet[QRandomGenerator::system()->bounded(
            int(sizeof(kAlphabet) - 1))]));
    return out;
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

void McpLauncher::setup_menu(QMenuBar* menu_bar, QWidget* window) {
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
    connect(menu, &QMenu::aboutToShow, this, &McpLauncher::refresh_actions);
    refresh_actions();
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
    }
    const bool need_conn
        = cfg.value(QStringLiteral("password_hash")).toString().isEmpty();
    const bool need_admin
        = cfg.value(QStringLiteral("admin_password_hash")).toString().isEmpty();
    if (!need_conn && !need_admin && QFileInfo::exists(path)) return true;

    QString conn_password, admin_password;
    if (need_conn) {
        conn_password = random_password();
        cfg[QStringLiteral("password_hash")] = sha256_hex(conn_password);
    }
    if (need_admin) {
        admin_password = random_password();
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
    if (!cfg.contains(QStringLiteral("docs_dir"))) {
        // 打包布局:Windows exe 同目录 docs/protocol_doc;
        // Linux usr/bin 旁 ../share/bplc_sta_monitor/protocol_doc
        const QString exe_dir = QCoreApplication::applicationDirPath();
        for (const QString& cand : {
                 exe_dir + QStringLiteral("/docs/protocol_doc"),
                 exe_dir + QStringLiteral(
                     "/../share/bplc_sta_monitor/protocol_doc")}) {
            const QString canon = QFileInfo(cand).canonicalFilePath();
            if (!canon.isEmpty()) {
                cfg[QStringLiteral("docs_dir")] = canon;
                break;
            }
        }
    }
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
    return true;
}

void McpLauncher::show_passwords_once(const QString& conn_password,
                                      const QString& admin_password) {
    QDialog dlg(m_window);
    dlg.setWindowTitle(trl::L("首次生成 MCP 配置"));
    auto* layout = new QVBoxLayout(&dlg);
    auto* note = new QLabel(
        trl::L("已生成连接密码与管理密码,只显示这一次,请妥善保存。配置文件只保存哈希:%1")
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
            QMessageBox::information(
                m_window, trl::L("MCP 服务器"),
                trl::L("MCP 服务器已启动,管理页已在浏览器打开。agent 连接地址:%1")
                    .arg(QStringLiteral("http://127.0.0.1:%1/mcp").arg(m_port)));
            refresh_actions();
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
