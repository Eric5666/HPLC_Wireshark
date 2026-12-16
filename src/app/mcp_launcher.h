/// @file mcp_launcher.h
/// @brief 主程序拉起 MCP 服务器小工具:菜单/配置生成/进程管理/打开管理页
/// @details 小工具为独立进程(hplc_mcp_server,须与主程序同目录),可随
///          主程序启动也可独立启动;主程序只负责拉起与打开其管理网页,
///          登录者管理在小工具自带网页完成(独立性口径,用户 2026-12-16 定)。
#ifndef BPLC_MCP_LAUNCHER_H
#define BPLC_MCP_LAUNCHER_H

#include <QObject>
#include <QString>

class QAction;
class QMenuBar;
class QProcess;
class QWidget;

/// @brief MCP 小工具启动器(主窗口持有;析构时停掉自己拉起的进程)
class McpLauncher : public QObject {
    Q_OBJECT
public:
    explicit McpLauncher(QObject* parent = nullptr);
    ~McpLauncher() override;

    /// @brief 在菜单栏建「工具」菜单:启动/停止 MCP 服务器、打开管理页
    void setup_menu(QMenuBar* menu_bar, QWidget* window);

private:
    void on_start();
    void on_stop();
    void on_open_admin();
    void refresh_actions();

    QString tool_path() const;
    QString config_path() const;
    /// @brief 配置不存在(或缺密码哈希)时生成:随机连接/管理密码只
    ///        展示一次,配置只存哈希。返回 false 表示用户取消或写失败。
    bool ensure_config();
    /// @brief 探测本机端口上是否已有 MCP 工具在跑(GET /admin 识别)
    bool probe_running() const;
    void launch_with_ticket();
    void open_admin_url(const QString& ticket);
    void show_passwords_once(const QString& conn_password,
                             const QString& admin_password);

    QWidget* m_window = nullptr;
    QProcess* m_process = nullptr;   ///< 本主程序拉起的工具进程(外部启动为 nullptr)
    QAction* m_act_start = nullptr;
    QAction* m_act_stop = nullptr;
    QAction* m_act_admin = nullptr;
    int m_port = 9477;               ///< 与小工具默认端口一致(配置可改)
};

#endif  // BPLC_MCP_LAUNCHER_H
