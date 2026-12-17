/// @file mcp_launcher.h
/// @brief 主程序拉起 MCP 服务器小工具:菜单/配置生成/进程管理/打开管理页
/// @details 小工具为独立进程(hplc_mcp_server,须与主程序同目录),可随
///          主程序启动也可独立启动;主程序只负责拉起与打开其管理网页,
///          登录者管理在小工具自带网页完成。
#ifndef BPLC_MCP_LAUNCHER_H
#define BPLC_MCP_LAUNCHER_H

#include <QByteArray>
#include <QObject>
#include <QString>

class QAction;
class QJsonObject;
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
    /// @brief 只读窥视配置里的监听地址/端口/TLS(不生成配置/密码)
    void peek_config_endpoint();
    /// @brief 把配置 JSON 的监听端点(listen_address/port/
    ///        tls_cert_path/tls_key_path)同步到成员;缺键用小工具默认值,
    ///        TLS 须证书与私钥同时非空才算启用(与小工具同口径)
    void apply_config_endpoint(const QJsonObject& cfg);
    /// @brief 配置端点的 URL(https 当 TLS 启用);prompt 为真时
    ///        通配监听地址写服务器 IP 占位符,否则探活/打开用 127.0.0.1;
    ///        具体 IP/主机名原样使用,IPv6 加方括号
    QString endpoint_url(const QString& path, bool prompt) const;
    /// @brief 生成可直接粘贴给 agent 的规范配置提示词。
    ///        password 非空时嵌入(仅本次启动刚生成的连接密码);
    ///        为空时写占位符,提醒用户填自己设定的密码。
    QString build_agent_prompt(const QString& password) const;
    /// @brief 弹出提示词对话框(只读文本区 + 复制按钮)
    void show_agent_prompt_dialog();
    /// @brief 配置不存在(或缺密码哈希)时生成:连接/管理密码首次
    ///        均默认 admin(弹框明示并提示修改);
    ///        配置只存哈希。返回 false 表示用户取消或写失败。
    bool ensure_config();
    /// @brief 探测本机端口上是否已有 MCP 工具在跑(GET /admin 识别)
    bool probe_running() const;
    /// @brief 优雅停止自己拉起的进程:Windows 发控制台 CTRL_BREAK
    ///        事件(子进程独立进程组+隐藏控制台),其余平台 terminate;
    ///        等待超时再 kill 并等其退出
    void stop_process();
    /// @brief 排空子进程合并输出到有界缓冲(只留最后 64KB)
    void drain_child_output();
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
    bool m_tls = false;              ///< 配置 TLS 是否启用(证书+私钥齐全)
    QByteArray m_child_output;       ///< 子进程输出尾部(上限 64KB)
    QString m_ticket_file;           ///< 本次票据文件路径(服务端读后删)
    /// 本次启动刚生成的连接密码(仅内存,供提示词嵌入;不落盘)
    QString m_generated_conn_password;
};

#endif  // BPLC_MCP_LAUNCHER_H
