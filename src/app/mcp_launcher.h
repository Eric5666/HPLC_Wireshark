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
class QMenu;
class QMenuBar;
class QProcess;
class QWidget;

/// @brief MCP 小工具启动器(主窗口持有;析构时停掉自己拉起的进程)
class McpLauncher : public QObject {
    Q_OBJECT
public:
    explicit McpLauncher(QObject* parent = nullptr);
    ~McpLauncher() override;

    /// @brief 在菜单栏建「工具」菜单:启动/停止 MCP 服务器、打开管理页。
    ///        返回菜单指针,供其他工具入口(如报文封装)继续添加
    QMenu* setup_menu(QMenuBar* menu_bar, QWidget* window);

private:
    void on_start();
    void on_stop();
    void on_open_admin();
    void on_show_agent_prompt();
    void refresh_actions();

    QString tool_path() const;
    QString config_path() const;
    /// @brief 只读窥视配置里的监听地址与端口(不生成配置/密码)
    void peek_config_endpoint();
    /// @brief 生成可直接粘贴给 agent 的规范配置提示词。
    ///        password 非空时嵌入(仅本次启动刚生成的连接密码);
    ///        为空时写占位符,提醒用户填自己设定的密码。
    QString build_agent_prompt(const QString& password) const;
    /// @brief 弹出提示词对话框(只读文本区 + 复制按钮)
    void show_agent_prompt_dialog();
    /// @brief 配置不存在(或缺密码哈希)时生成:连接/管理密码首次
    ///        均默认 admin(用户定规,弹框明示并提示修改);
    ///        配置只存哈希。返回 false 表示用户取消或写失败。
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
    QAction* m_act_prompt = nullptr;
    int m_port = 9477;               ///< 与小工具默认端口一致(配置可改)
    QString m_listen = QStringLiteral("127.0.0.1");  ///< 配置监听地址
    /// 本次启动刚生成的连接密码(仅内存,供提示词嵌入;不落盘)
    QString m_generated_conn_password;
};

#endif  // BPLC_MCP_LAUNCHER_H
