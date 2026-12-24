/// @file market_dialog.h
/// @brief 插件市场对话框:VS Code 扩展视图式布局
/// @details 左侧:搜索框 + 过滤器 + 插件卡片列表(分"已安装"/"市场"分组);
///          右侧:选中插件的详情面板(描述/版本/安装/更新/卸载/启用)。
///          全部用户可见文本经 trl::L() 做中英切换。
#ifndef BPLC_MARKET_DIALOG_H
#define BPLC_MARKET_DIALOG_H

#include <QDialog>
#include <QList>
#include <QMap>
#include <functional>

#include "market_discovery.h"
#include "plugin_market.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QPushButton;
class QScrollArea;
class QTabWidget;
class QTableWidget;
class QTextBrowser;
class QWidget;

/// @brief 市场对话框
class PluginMarketDialog : public QDialog {
    Q_OBJECT
public:
    explicit PluginMarketDialog(QWidget* parent = nullptr);
    ~PluginMarketDialog() override;

    /// @brief 注入「卸载插件」回调(删除旧目录前调用,同步释放 native DLL)
    void set_unload_cb(std::function<void()> cb);
    /// @brief 注入「重新加载插件」回调(卸载后部署/删除失败时调用)
    void set_reload_cb(std::function<void()> cb);

private slots:
    /// @brief MarketLoader 加载完成:官方 + 社区条目,记录数据来源层级供状态栏展示
    void on_market_loaded(const MarketLoadResult& result);
    void on_text_ready(const QString& url, const QString& text);
    void on_text_error(const QString& url, const QString& error);
    /// @brief README 里的链接点击:只放行 http/https,且先弹确认(L7)
    void on_readme_anchor_clicked(const QUrl& url);
    void on_install_progress(const QString& text);
    void on_install_finished(bool ok, const QString& error,
                             const QString& name);
    void rebuild_list();
    void on_selection_changed();
    void on_search_changed(const QString& text);
    void on_filter_changed(int index);
    void on_refresh();
    void on_install_from_file();
    void on_install_clicked();
    void on_uninstall_clicked();
    void on_restart_clicked();
    void on_enabled_toggled(bool on);
    void on_settings_save();

private:
    struct RowEntry {
        bool        is_installed_group;  ///< true=已安装分组,false=市场分组
        QString     name;                ///< 插件 name
        QString     key;                 ///< 行唯一键:已安装 "installed#<name>";市场 entry_key(社区同名按 owner/repo 并列)
        int         feed_index = -1;     ///< feed 下标(市场分组)
        int         installed_index = -1;///< installed 下标(已安装分组)
    };

    void setup_ui();
    /// @brief 加载市场数据(force_remote=true:「刷新」,社区结果忽略缓存 TTL)
    void start_load(bool force_remote);
    /// @brief 社区(未审核)插件安装前确认;native 插件提示更高风险。返回 true=继续
    bool confirm_unofficial_install(const MarketPlugin& p,
                                    const MarketVersion& v);
    /// @brief 安装会替换另一来源的同名已装插件时确认。返回 true=继续
    bool confirm_replace(const MarketPlugin& p, const InstalledPlugin& old);
    void refresh_installed();
    QString category_name(const QString& cat) const;
    QString source_label(const QString& source) const;
    bool    row_matches(const RowEntry& e) const;
    void    update_detail();
    /// @brief 刷新顶部重加载按钮可用状态:有已安装插件且不在重加载中时可点
    void    update_restart_button();
    void    update_readme_tab(const InstalledPlugin* ip,
                              const MarketPlugin* mp);
    void    rebuild_settings_tab(const InstalledPlugin* ip);
    void    rebuild_env_tab(const InstalledPlugin* ip);
    QWidget* make_setting_widget(const PluginSetting& s, const QVariant& cur);

    PluginMarket* m_market = nullptr;
    MarketLoader* m_loader = nullptr;
    /// @brief 状态栏附注:数据来自缓存/内置副本、社区发现限流等
    QString m_status_note;
    QList<MarketPlugin>    m_feed;
    QList<InstalledPlugin> m_installed;
    QList<RowEntry>        m_rows;
    /// @brief 已安装插件的状态徽标(plugin name / protocol_id → QLabel)
    /// @details 状态变化时只改这个 label 的文字,不重建整个列表。
    QMap<QString, QLabel*> m_badge_labels;
    QString                m_current_name;
    /// @brief 当前选中的市场条目下标(m_feed);已安装行 / 未选中为 -1
    int                    m_current_feed_index = -1;

    QLineEdit*   m_search = nullptr;
    QComboBox*   m_filter = nullptr;
    QListWidget* m_list = nullptr;
    QLabel*      m_status = nullptr;
    // detail
    QLabel*      m_d_icon = nullptr;
    QLabel*      m_d_name = nullptr;
    QLabel*      m_d_meta = nullptr;
    /// @brief 社区条目:「未审核」提示 + 来源仓库链接(点击经确认后打开)
    QLabel*      m_d_repo = nullptr;
    QLabel*      m_d_versions = nullptr;
    /// @brief 设置版本提示文本,为空时隐藏标签(不在布局留空白行)
    void set_versions_text(const QString& t);
    QPushButton* m_btn_install = nullptr;
    QPushButton* m_btn_uninstall = nullptr;
    /// @brief 列表顶部重加载按钮:一键重加载全部已安装插件
    QPushButton* m_btn_restart = nullptr;
    /// @brief 重加载进行中(防重复点击:串行重建阻塞 GUI 线程期间的点击会排队)
    bool m_restarting = false;
    QCheckBox*   m_chk_enabled = nullptr;
    // detail tabs: README / 设置 / 环境变量
    QTabWidget*   m_tabs = nullptr;
    QTextBrowser* m_readme = nullptr;
    QScrollArea*  m_settings_scroll = nullptr;
    QTableWidget* m_env_table = nullptr;
    QMap<QString, QString> m_readme_cache;  ///< url -> markdown
    QString m_readme_pending_url;            ///< 正在拉取的 README url
    QMap<QString, QWidget*> m_setting_widgets;  ///< key -> 编辑控件
    QList<PluginSetting> m_setting_schema;      ///< 当前设置页的 schema
    QString m_settings_dir;  ///< 当前设置页对应的插件目录(未安装为空)
};

#endif // BPLC_MARKET_DIALOG_H
