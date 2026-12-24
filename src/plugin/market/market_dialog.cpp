/// @file market_dialog.cpp
/// @brief 插件市场对话框实现(VS Code 扩展视图式布局)
#include "market_dialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QDoubleSpinBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTabWidget>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>

#include <climits>

#include "../../common/i18n.h"
#include "../manager/plugin_manager.h"
#include "../common/plugin_env.h"

namespace {
// 中→英注册(文件级)
struct I18nRegMarket {
    I18nRegMarket() {
        trl::register_en("插件市场", "Plugin Marketplace");
        trl::register_en("搜索插件", "Search plugins");
        trl::register_en("%1 个插件", "%1 plugins");
        trl::register_en("全部", "All");
        trl::register_en("已安装", "Installed");
        trl::register_en("未安装", "Not installed");
        trl::register_en("已禁用", "Disabled");
        trl::register_en("已安装分组", "INSTALLED");
        trl::register_en("市场分组", "MARKETPLACE");
        trl::register_en("安装", "Install");
        trl::register_en("更新", "Update");
        trl::register_en("卸载", "Uninstall");
        trl::register_en("重加载", "Reload");
        trl::register_en("插件需要重启", "Plugin Needs Restart");
        trl::register_en("未加载", "Not Loaded");
        trl::register_en("重加载全部已安装插件",
                         "Reload All Installed Plugins");
        trl::register_en("插件已重启", "Plugin Restarted");
        trl::register_en("插件重启失败", "Failed to Restart Plugin");
        trl::register_en("部分插件重启失败", "Some Plugins Failed to Restart");
        trl::register_en("已跳过 %1 个已禁用插件", "Skipped %1 Disabled Plugins");
        trl::register_en("，已跳过 %1 个已禁用插件", ", Skipped %1 Disabled Plugins");
        trl::register_en("已禁用，下次重加载时将停止并保持禁用。",
                         "Disabled. It will stop and stay disabled on the next reload.");
        trl::register_en("已启用，下次重加载时将重新启动。",
                         "Enabled. It will restart on the next reload.");
        trl::register_en("启用", "Enabled");
        trl::register_en("从文件安装...", "Install from file...");
        trl::register_en("刷新", "Refresh");
        trl::register_en("关闭", "Close");
        trl::register_en("版本", "Version");
        trl::register_en("作者", "Author");
        trl::register_en("分类", "Category");
        trl::register_en("平台", "Platforms");
        trl::register_en("全平台", "All platforms");
        trl::register_en("当前平台不支持", "Not supported on this platform");
        trl::register_en("ABI 不兼容", "ABI incompatible");
        trl::register_en("已安装版本", "Installed version");
        trl::register_en("可更新到", "Update available");
        trl::register_en("诊断", "Diagnostics");
        trl::register_en("报表", "Report");
        trl::register_en("图形", "Graphics");
        trl::register_en("协议解析", "Protocol");
        trl::register_en("正在加载市场...", "Loading marketplace...");
        trl::register_en("请选择插件包 (*.zip)", "Select plugin package (*.zip)");
        trl::register_en("插件包", "Plugin packages");
        trl::register_en("安装成功", "Installed successfully");
        trl::register_en("安装失败", "Install failed");
        trl::register_en("确定卸载该插件吗?", "Uninstall this plugin?");
        trl::register_en("未选择插件", "No plugin selected");
        trl::register_en("更新时间", "Updated");
        trl::register_en("来源", "Source");
        trl::register_en("官方市场", "Official marketplace");
        trl::register_en("本地文件", "Local file");
        trl::register_en("未知", "Unknown");
        trl::register_en("README", "README");
        trl::register_en("设置", "Settings");
        trl::register_en("环境变量", "Environment");
        trl::register_en("正在加载 README...", "Loading README...");
        trl::register_en("README 加载失败", "README load failed");
        trl::register_en("暂无 README", "No README available");
        trl::register_en("打开外部链接", "Open External Link");
        trl::register_en("是否在浏览器中打开以下链接？\n%1",
                         "Open the Following Link in the Browser?\n%1");
        trl::register_en("安装后可配置该插件的独立设置。", "Install the plugin to configure its settings.");
        trl::register_en("该插件没有可配置项。", "This plugin has no configurable settings.");
        trl::register_en("保存", "Save");
        trl::register_en("设置已保存", "Settings saved");
        trl::register_en("设置保存失败", "Failed to save settings");
        trl::register_en("变量", "Variable");
        trl::register_en("值", "Value");
        trl::register_en("说明", "Description");
        trl::register_en("未审核：%1", "Unreviewed: %1");
        trl::register_en("社区插件（未审核），来源仓库：%1",
                         "Community Plugin (Unreviewed), Source Repository: %1");
        trl::register_en("名称与简介为包自述，未经审阅",
                         "Name and Description Are the Package's Own Words and Have Not Been Reviewed");
        trl::register_en("安装未审核插件", "Install Unreviewed Plugin");
        trl::register_en("「%1」来自社区仓库 %2，未经官方审核，可能包含恶意代码。\n仅在信任作者时安装。",
                         "\"%1\" Comes from the Community Repository %2 and Has Not Been Reviewed; It May Contain Malicious Code.\nInstall Only If You Trust the Author.");
        trl::register_en("这是原生（C++）插件：将以主程序同等权限运行，不受脚本沙箱限制，风险更高。",
                         "This Is a Native (C++) Plugin: It Runs with the Same Privileges as the App, Outside the Script Sandbox, and Carries a Higher Risk.");
        trl::register_en("是否继续安装？", "Continue Installing?");
        trl::register_en("官方列表：离线缓存", "Official List: Offline Cache");
        trl::register_en("官方列表：内置副本", "Official List: Built-In Copy");
        trl::register_en("官方列表：加载失败", "Official List: Load Failed");
        trl::register_en("社区插件：缓存", "Community Plugins: Cache");
        trl::register_en("社区插件：GitHub 限流，显示缓存", "Community Plugins: GitHub Rate Limited, Showing Cache");
        trl::register_en("社区插件：加载失败", "Community Plugins: Load Failed");
        trl::register_en("社区插件：聚合目录", "Community Plugins: Aggregated Catalog");
        trl::register_en("社区插件：GitHub 实时搜索", "Community Plugins: Live GitHub Search");
        trl::register_en("替换已安装插件", "Replace Installed Plugin");
        trl::register_en("将替换已安装的 %1（来源 %2）。\n是否继续？",
                         "This Will Replace the Installed %1 (Source %2).\nContinue?");
    }
};
static I18nRegMarket g_i18n_reg;

/// @brief 按名字哈希生成分类色块图标(首字母)
QPixmap letter_icon(const QString& name, int size) {
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);
    uint h = qHash(name);
    const QColor bg = QColor::fromHsv(int(h % 360), 90, 200);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setBrush(bg);
    p.setPen(Qt::NoPen);
    p.drawRoundedRect(0, 0, size, size, 6, 6);
    p.setPen(Qt::white);
    QFont f = p.font();
    f.setBold(true);
    f.setPointSize(size * 2 / 5);
    p.setFont(f);
    const QString ch = name.isEmpty() ? QStringLiteral("?")
                                      : name.left(1).toUpper();
    p.drawText(pm.rect(), Qt::AlignCenter, ch);
    return pm;
}

QString elide_one_line(const QString& s, int max_chars = 60) {
    const QString t = s.simplified();
    if (t.length() <= max_chars) return t;
    return t.left(max_chars - 1) + QChar(0x2026);
}

/// @brief 更新时间展示格式:ISO "2026-10-01T22:57:43Z" -> "2026-10-01 22:57"
QString format_updated_at(const QString& iso) {
    QString s = iso.trimmed();
    if (s.endsWith(QLatin1Char('Z'))) s.chop(1);
    s.replace(QLatin1Char('T'), QLatin1Char(' '));
    if (s.size() > 16 && s[16] == QLatin1Char(':')) s = s.left(16);
    return s;
}

/// @brief 剥离 markdown 里的远程图片(http/https 及协议相对 //),只留替代文本。
/// @details 远端 README(含插件自带 README.md)渲染时会拉取图片,等于向任意
///          URL 发请求(追踪像素);本地相对路径图片不动。
///          覆盖 markdown 图片 `![alt](url)` 与内联 HTML `<img src=url>`。
QString strip_remote_images(const QString& markdown) {
    QString out = markdown;
    // markdown 图片:只替换 URL 以 http(s):// 或 // 开头的,替代文本保留
    static const QRegularExpression kMdImg(
        QStringLiteral("!\\[([^\\]]*)\\]\\(\\s*(?:https?:)?//[^)\\s]*\\)"),
        QRegularExpression::CaseInsensitiveOption);
    out.replace(kMdImg, QStringLiteral("\\1"));
    // 内联 HTML 图片:整段去掉,只留 alt 属性文本(无 alt 则整段去掉)
    static const QRegularExpression kHtmlImg(
        QStringLiteral("<img\\b[^>]*\\bsrc\\s*=\\s*[\"']?(?:https?:)?//[^\"'\\s>]+[^>]*>"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression kAlt(
        QStringLiteral("alt\\s*=\\s*\"([^\"]*)\"|alt\\s*=\\s*'([^']*)'"),
        QRegularExpression::CaseInsensitiveOption);
    QString stripped;
    stripped.reserve(out.size());
    int pos = 0;
    QRegularExpressionMatchIterator it = kHtmlImg.globalMatch(out);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        stripped += out.mid(pos, m.capturedStart() - pos);
        const QRegularExpressionMatch alt = kAlt.match(m.captured(0));
        if (alt.hasMatch())
            stripped += alt.captured(1).isEmpty() ? alt.captured(2) : alt.captured(1);
        pos = m.capturedEnd();
    }
    stripped += out.mid(pos);
    return stripped;
}

}  // namespace

PluginMarketDialog::PluginMarketDialog(QWidget* parent)
    : QDialog(parent) {
    setup_ui();
    m_market = new PluginMarket(this);
    m_loader = new MarketLoader(this);
    connect(m_loader, &MarketLoader::loaded, this,
            &PluginMarketDialog::on_market_loaded);
    connect(m_market, &PluginMarket::text_ready, this,
            &PluginMarketDialog::on_text_ready);
    connect(m_market, &PluginMarket::text_error, this,
            &PluginMarketDialog::on_text_error);
    connect(m_market, &PluginMarket::install_progress, this,
            &PluginMarketDialog::on_install_progress);
    connect(m_market, &PluginMarket::install_finished, this,
            &PluginMarketDialog::on_install_finished);
    // 插件运行状态变化(就绪/禁用)只更新该行的状态徽标,不重建列表。
    // rebuild_list() 第一句就是 m_list->clear(),会销毁并重建全部卡片:
    // 心跳/崩溃/就绪事件可能很频繁,重建会丢选中行与滚动位置并明显闪烁。
    connect(&PluginManager::instance(),
            &PluginManager::plugin_status_changed, this,
            [this](const QString& plugin_id, const QString& status) {
                QLabel* lbl = m_badge_labels.value(plugin_id, nullptr);
                if (!lbl) {
                    // 该行当前没有徽标(之前是就绪态):需要新增一个,
                    // 只能走一次重建;之后的状态变化都走上面的快路径。
                    refresh_installed();
                    rebuild_list();
                    return;
                }
                // 崩溃/超时属未加载(用户 2026-12-19 定),与协议错误等
                // “插件需要重启”区分;判定查 manager 集合,不解析状态串。
                if (status == QLatin1String(plugin_ipc::kStatusReady)) {
                    lbl->setText(QString());
                    lbl->setVisible(false);
                } else if (PluginManager::instance().plugin_not_loaded(
                               plugin_id)) {
                    lbl->setText(trl::L("未加载"));
                    lbl->setVisible(true);
                } else {
                    lbl->setText(trl::L("插件需要重启"));
                    lbl->setVisible(true);
                }
            });
    refresh_installed();
    start_load(false);   // 打开对话框:社区结果在缓存 TTL 内直接用缓存
    rebuild_list();
}

void PluginMarketDialog::set_unload_cb(std::function<void()> cb) {
    if (m_market) m_market->unload_cb = std::move(cb);
}

void PluginMarketDialog::set_reload_cb(std::function<void()> cb) {
    if (m_market) m_market->reload_cb = std::move(cb);
}

void PluginMarketDialog::set_versions_text(const QString& t) {
    m_d_versions->setText(t);
    m_d_versions->setVisible(!t.isEmpty());
}

PluginMarketDialog::~PluginMarketDialog() = default;

void PluginMarketDialog::setup_ui() {
    setWindowTitle(trl::L("插件市场"));
    resize(1020, 640);

    auto* root = new QVBoxLayout(this);

    // 顶栏:搜索 + 过滤
    auto* top = new QHBoxLayout();
    m_search = new QLineEdit(this);
    m_search->setPlaceholderText(trl::L("搜索插件"));
    m_search->setClearButtonEnabled(true);
    connect(m_search, &QLineEdit::textChanged, this,
            &PluginMarketDialog::on_search_changed);
    m_filter = new QComboBox(this);
    m_filter->addItem(trl::L("全部"), 0);
    m_filter->addItem(trl::L("已安装"), 1);
    m_filter->addItem(trl::L("未安装"), 2);
    // 保证下拉框宽度能完整显示最长选项(参考 commconfigdialog 的做法),
    // 避免主题样式下文字被裁剪显示不全
    m_filter->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    m_filter->setMinimumContentsLength(8);
    connect(m_filter, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &PluginMarketDialog::on_filter_changed);
    top->addWidget(m_search, 1);
    top->addWidget(m_filter);
    root->addLayout(top);

    // 主体:左列表(顶部重加载按钮 + 列表) + 右详情
    auto* split = new QSplitter(Qt::Horizontal, this);
    auto* left = new QWidget(split);
    auto* lv = new QVBoxLayout(left);
    lv->setContentsMargins(0, 0, 0, 0);
    lv->setSpacing(4);
    {
        auto* row_top = new QHBoxLayout();
        m_btn_restart = new QPushButton(trl::L("重加载"), left);
        m_btn_restart->setToolTip(trl::L("重加载全部已安装插件"));
        m_btn_restart->setEnabled(false);   // 无已安装插件时置灰(不依赖选中行)
        connect(m_btn_restart, &QPushButton::clicked, this,
                &PluginMarketDialog::on_restart_clicked);
        row_top->addWidget(m_btn_restart);
        row_top->addStretch(1);
        lv->addLayout(row_top);
    }
    m_list = new QListWidget(left);
    m_list->setUniformItemSizes(false);
    m_list->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    connect(m_list, &QListWidget::currentItemChanged, this,
            [this](QListWidgetItem*, QListWidgetItem*) {
                on_selection_changed();
            });
    lv->addWidget(m_list, 1);
    split->addWidget(left);

    auto* detail = new QWidget(split);
    auto* dl = new QVBoxLayout(detail);
    auto* head = new QHBoxLayout();
    m_d_icon = new QLabel(detail);
    m_d_icon->setFixedSize(56, 56);
    m_d_name = new QLabel(detail);
    {
        QFont f = m_d_name->font();
        f.setPointSize(f.pointSize() + 4);
        f.setBold(true);
        m_d_name->setFont(f);
    }
    m_d_name->setWordWrap(true);
    // 名称/元信息/版本文本来自市场 feed 或插件清单(不可信):按纯文本显示,
    // 不解析 HTML,也就不会出现可点击链接
    m_d_name->setTextFormat(Qt::PlainText);
    m_d_name->setOpenExternalLinks(false);
    head->addWidget(m_d_icon);
    head->addWidget(m_d_name, 1);
    dl->addLayout(head);
    m_d_meta = new QLabel(detail);
    m_d_meta->setWordWrap(true);
    m_d_meta->setTextFormat(Qt::PlainText);
    m_d_meta->setOpenExternalLinks(false);
    dl->addWidget(m_d_meta);
    // 社区条目来源仓库:链接由 owner/repo 校验后拼接(非 feed 原文),点击仍走确认
    m_d_repo = new QLabel(detail);
    m_d_repo->setWordWrap(true);
    m_d_repo->setTextFormat(Qt::RichText);
    m_d_repo->setOpenExternalLinks(false);
    m_d_repo->setTextInteractionFlags(Qt::LinksAccessibleByMouse);
    m_d_repo->setVisible(false);
    connect(m_d_repo, &QLabel::linkActivated, this,
            [this](const QString& link) { on_readme_anchor_clicked(QUrl(link)); });
    dl->addWidget(m_d_repo);
    auto* btns = new QHBoxLayout();
    m_btn_install = new QPushButton(trl::L("安装"), detail);
    m_btn_uninstall = new QPushButton(trl::L("卸载"), detail);
    m_chk_enabled = new QCheckBox(trl::L("启用"), detail);
    connect(m_btn_install, &QPushButton::clicked, this,
            &PluginMarketDialog::on_install_clicked);
    connect(m_btn_uninstall, &QPushButton::clicked, this,
            &PluginMarketDialog::on_uninstall_clicked);
    connect(m_chk_enabled, &QCheckBox::toggled, this,
            &PluginMarketDialog::on_enabled_toggled);
    btns->addWidget(m_btn_install);
    btns->addWidget(m_btn_uninstall);
    btns->addWidget(m_chk_enabled);
    btns->addStretch(1);
    dl->addLayout(btns);
    // 详情 tab: README(md) / 设置 / 环境变量
    m_tabs = new QTabWidget(detail);
    m_readme = new QTextBrowser(m_tabs);
    // L7:README 来自市场/插件包,不可信。setOpenExternalLinks(false) 只管外部协议;
    // openLinks 默认 true 时,file:、qrc:、相对路径等链接会被 QTextBrowser 自己 setSource
    // 导航进来(可把本地任意文件读进视图)。两者都关掉,所有点击只发 anchorClicked,
    // 由 on_readme_anchor_clicked 处理(只放行带主机名的 http/https,且弹确认)。
    m_readme->setOpenLinks(false);
    m_readme->setOpenExternalLinks(false);
    connect(m_readme, &QTextBrowser::anchorClicked, this,
            &PluginMarketDialog::on_readme_anchor_clicked);
    m_tabs->addTab(m_readme, trl::L("README"));
    m_settings_scroll = new QScrollArea(m_tabs);
    m_settings_scroll->setWidgetResizable(true);
    m_tabs->addTab(m_settings_scroll, trl::L("设置"));
    m_env_table = new QTableWidget(m_tabs);
    m_env_table->setColumnCount(3);
    m_env_table->setHorizontalHeaderLabels(
        {trl::L("变量"), trl::L("值"), trl::L("说明")});
    m_env_table->horizontalHeader()->setSectionResizeMode(
        2, QHeaderView::Stretch);
    m_env_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_env_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_tabs->addTab(m_env_table, trl::L("环境变量"));
    dl->addWidget(m_tabs, 1);
    m_d_versions = new QLabel(detail);
    m_d_versions->setWordWrap(true);
    m_d_versions->setTextFormat(Qt::PlainText);
    m_d_versions->setOpenExternalLinks(false);
    m_d_versions->setVisible(false);  // 为空时隐藏,不在布局里留空白行
    dl->addWidget(m_d_versions);
    split->addWidget(detail);
    split->setStretchFactor(0, 4);
    split->setStretchFactor(1, 6);
    root->addWidget(split, 1);

    m_status = new QLabel(this);
    root->addWidget(m_status);

    auto* bottom = new QHBoxLayout();
    auto* btn_file = new QPushButton(trl::L("从文件安装..."), this);
    auto* btn_refresh = new QPushButton(trl::L("刷新"), this);
    auto* btn_close = new QPushButton(trl::L("关闭"), this);
    connect(btn_file, &QPushButton::clicked, this,
            &PluginMarketDialog::on_install_from_file);
    connect(btn_refresh, &QPushButton::clicked, this,
            &PluginMarketDialog::on_refresh);
    connect(btn_close, &QPushButton::clicked, this, &QDialog::accept);
    bottom->addWidget(btn_file);
    bottom->addWidget(btn_refresh);
    bottom->addStretch(1);
    bottom->addWidget(btn_close);
    root->addLayout(bottom);
}

void PluginMarketDialog::refresh_installed() {
    m_installed = m_market->installed_plugins();
}

QString PluginMarketDialog::category_name(const QString& cat) const {
    if (cat == QStringLiteral("diagnosis")) return trl::L("诊断");
    if (cat == QStringLiteral("report")) return trl::L("报表");
    if (cat == QStringLiteral("graphics")) return trl::L("图形");
    if (cat == QStringLiteral("protocol")) return trl::L("协议解析");
    return cat;
}

void PluginMarketDialog::on_market_loaded(const MarketLoadResult& r) {
    QStringList notes;
    switch (r.official_tier) {
    case MarketTier::Cache:    notes << trl::L("官方列表：离线缓存"); break;
    case MarketTier::Embedded: notes << trl::L("官方列表：内置副本"); break;
    case MarketTier::None:
        notes << trl::L("官方列表：加载失败") +
                     (r.official_error.isEmpty() ? QString()
                                                 : QStringLiteral(" (") + r.official_error + QLatin1Char(')'));
        break;
    default: break;
    }
    // 社区条目来源:聚合目录 / 实时搜索 / 缓存(限流时注明)/ 加载失败
    if (r.topic_rate_limited)
        notes << trl::L("社区插件：GitHub 限流，显示缓存");
    else if (r.topic_source == MarketTopicSource::Catalog)
        notes << trl::L("社区插件：聚合目录");
    else if (r.topic_source == MarketTopicSource::Live)
        notes << trl::L("社区插件：GitHub 实时搜索");
    else if (r.topic_tier == MarketTier::Cache)
        notes << trl::L("社区插件：缓存");
    else if (r.topic_tier == MarketTier::None && !r.topic_error.isEmpty())
        notes << trl::L("社区插件：加载失败");
    m_status_note = notes.isEmpty() ? QString()
                                    : QStringLiteral("  ·  ") + notes.join(QStringLiteral("  ·  "));
    m_feed = r.plugins;
    rebuild_list();
}

void PluginMarketDialog::on_install_progress(const QString& text) {
    m_status->setText(text);
}

void PluginMarketDialog::on_install_finished(bool ok, const QString& error,
                                             const QString& name) {
    Q_UNUSED(name);
    if (ok) {
        m_status->setText(trl::L("安装成功"));
        refresh_installed();
        rebuild_list();
    } else {
        m_status->setText(trl::L("安装失败") + QStringLiteral(": ") + error);
        QMessageBox::warning(this, trl::L("安装失败"), error);
    }
}

bool PluginMarketDialog::row_matches(const RowEntry& e) const {
    const int f = m_filter->currentData().toInt();
    if (f == 1 && !e.is_installed_group) return false;
    if (f == 2 && e.is_installed_group) return false;
    const QString q = m_search->text().trimmed().toLower();
    if (q.isEmpty()) return true;
    if (e.is_installed_group) {
        const InstalledPlugin& ip = m_installed[e.installed_index];
        return ip.manifest.name.toLower().contains(q) ||
               ip.manifest.display_name.toLower().contains(q) ||
               ip.manifest.display_name_en.toLower().contains(q) ||
               ip.manifest.author.toLower().contains(q);
    }
    const MarketPlugin& p = m_feed[e.feed_index];
    return p.name.toLower().contains(q) ||
           p.display_name.toLower().contains(q) ||
           p.display_name_en.toLower().contains(q) ||
           p.author.toLower().contains(q);
}

/// @brief 列表卡片:图标 + 名称/作者/描述 + 右侧状态徽标/更新按钮
QWidget* make_card(const QString& icon_key, const QString& title,
                   const QString& sub, const QString& desc,
                   const QString& badge, bool badge_update = false,
                   QPushButton** update_btn_out = nullptr,
                   QLabel** badge_out = nullptr,
                   const QString& badge_bg = QStringLiteral("#6a6a6a")) {
    auto* w = new QWidget();
    auto* h = new QHBoxLayout(w);
    h->setContentsMargins(6, 6, 6, 6);
    h->setSpacing(8);
    auto* icon = new QLabel(w);
    icon->setPixmap(letter_icon(icon_key, 40));
    icon->setFixedSize(40, 40);
    h->addWidget(icon, 0, Qt::AlignTop);
    auto* v = new QVBoxLayout();
    v->setSpacing(2);
    // 文本列:可收缩(Ignored),保证右侧按钮始终可见
    auto* t = new QLabel(QStringLiteral("<b>%1</b>").arg(title.toHtmlEscaped()), w);
    t->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    v->addWidget(t);
    auto* s = new QLabel(sub.toHtmlEscaped(), w);
    s->setEnabled(false);
    s->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    v->addWidget(s);
    auto* d = new QLabel(elide_one_line(desc).toHtmlEscaped(), w);
    d->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    v->addWidget(d);
    h->addLayout(v, 1);
    // 状态/更新:固定在卡片最右侧,不被长文本挤出
    if (badge_update && update_btn_out) {
        auto* btn = new QPushButton(trl::L("更新"), w);
        btn->setStyleSheet(QStringLiteral(
            "QPushButton { background-color: #1a72bb; color: #ffffff; "
            "border: none; border-radius: 3px; padding: 3px 14px; "
            "font-weight: bold; }"
            "QPushButton:hover { background-color: #259ae9; }"
            "QPushButton:pressed { background-color: #0f5a99; }"));
        btn->setCursor(Qt::PointingHandCursor);
        btn->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
        h->addWidget(btn, 0, Qt::AlignVCenter);
        *update_btn_out = btn;
    } else if (!badge.isEmpty()) {
        auto* b = new QLabel(badge.toHtmlEscaped(), w);
        b->setStyleSheet(QStringLiteral(
            "QLabel { background-color: %1; color: #ffffff; "
            "border-radius: 9px; padding: 2px 8px; "
            "font-weight: bold; font-size: 11px; }").arg(badge_bg));
        h->addWidget(b, 0, Qt::AlignVCenter);
        if (badge_out) *badge_out = b;
    }
    return w;
}

void PluginMarketDialog::rebuild_list() {
    m_list->clear();
    m_rows.clear();
    m_badge_labels.clear();
    const bool en = trl::enabled();

    auto add_header = [this](const QString& text) {
        auto* it = new QListWidgetItem(text, m_list);
        it->setFlags(Qt::NoItemFlags);
        QFont f = it->font();
        f.setBold(true);
        it->setFont(f);
        it->setBackground(QColor(0, 0, 0, 18));
    };

    // 已安装分组
    QList<RowEntry> inst_rows;
    for (int i = 0; i < m_installed.size(); ++i) {
        RowEntry e;
        e.is_installed_group = true;
        e.installed_index = i;
        e.name = m_installed[i].manifest.name;
        e.key = QStringLiteral("installed#") + e.name;
        if (row_matches(e)) inst_rows.append(e);
    }
    if (!inst_rows.isEmpty()) {
        add_header(trl::L("已安装分组"));
        for (const RowEntry& e : inst_rows) {
            const InstalledPlugin& ip = m_installed[e.installed_index];
            const MarketVersion* upd =
                PluginMarket::update_for(ip, m_feed);
            bool badge_update = false;
            QString badge;
            if (upd) {
                badge_update = true;  // 左侧直接显示「更新」按钮
            } else if (!ip.enabled) {
                badge = trl::L("已禁用");
            } else if (PluginManager::instance().plugin_not_loaded(
                           ip.manifest.protocol_id)) {
                badge = trl::L("未加载");  // 崩溃/超时后(用户 2026-12-19 定)
            } else if (PluginManager::instance().plugin_needs_restart(
                           ip.manifest.protocol_id)) {
                badge = trl::L("插件需要重启");
            }
            QPushButton* upd_btn = nullptr;
            QLabel* badge_lbl = nullptr;
            auto* card = make_card(
                ip.manifest.name,
                plugin_display_name(ip.manifest, en),
                trl::L("作者") + ": " + ip.manifest.author + "  " +
                    trl::L("版本") + ": " + ip.manifest.version,
                plugin_description(ip.manifest, en), badge, badge_update,
                &upd_btn, &badge_lbl);
            if (badge_lbl) {
                // 同时按 name 与 protocol_id 登记:plugin_status_changed 发的是
                // protocol_id,而列表行以 manifest.name 为键。
                m_badge_labels.insert(ip.manifest.name, badge_lbl);
                if (!ip.manifest.protocol_id.isEmpty())
                    m_badge_labels.insert(ip.manifest.protocol_id, badge_lbl);
            }
            if (upd_btn) {
                const QString name = ip.manifest.name;
                connect(upd_btn, &QPushButton::clicked, this,
                        [this, name]() {
                            m_current_name = name;
                            m_current_feed_index = -1;   // 更新:按已装插件找同来源条目
                            on_install_clicked();
                        });
            }
            auto* it = new QListWidgetItem(m_list);
            QSize _sh = card->sizeHint();
            _sh.setWidth(qMax(240, m_list->viewport()->width() - 4));
            it->setSizeHint(_sh);
            m_list->setItemWidget(it, card);
            m_rows.append(e);
            it->setData(Qt::UserRole, m_rows.size() - 1);
        }
    }

    // 市场分组:排除已装的同名同来源条目(已在已安装分组);另一来源的同名条目照常列出,
    // 安装时确认替换(安装目录按插件名)
    QList<RowEntry> mkt_rows;
    for (int i = 0; i < m_feed.size(); ++i) {
        bool installed_same = false;
        for (const InstalledPlugin& ip : m_installed)
            if (ip.manifest.name == m_feed[i].name &&
                PluginMarket::same_source(ip, m_feed[i])) {
                installed_same = true;
                break;
            }
        if (installed_same) continue;
        // 平台过滤:当前运行平台无可用版本的插件不在市场中展示
        if (!m_feed[i].latest_compatible()) continue;
        RowEntry e;
        e.is_installed_group = false;
        e.feed_index = i;
        e.name = m_feed[i].name;
        e.key = market_discovery::entry_key(m_feed[i]);
        if (row_matches(e)) mkt_rows.append(e);
    }
    if (!mkt_rows.isEmpty()) {
        add_header(trl::L("市场分组"));
        for (const RowEntry& e : mkt_rows) {
            const MarketPlugin& p = m_feed[e.feed_index];
            const MarketVersion* lat = p.latest_compatible();
            auto* card = make_card(
                p.name, p.localized_name(en),
                trl::L("作者") + ": " + p.author + "  " +
                    trl::L("版本") + ": " +
                    (lat ? lat->version : QStringLiteral("-")) + "  " +
                    trl::L("分类") + ": " + category_name(p.category),
                p.localized_desc(en),
                // 社区条目:橙色「未审核：owner/repo」徽标(同名社区插件靠它区分)
                p.origin == MarketOrigin::Unofficial
                    ? trl::L("未审核：%1").arg(PluginMarket::origin_repo_of(p))
                    : QString(),
                false, nullptr, nullptr, QStringLiteral("#c26a00"));
            auto* it = new QListWidgetItem(m_list);
            QSize _sh = card->sizeHint();
            _sh.setWidth(qMax(240, m_list->viewport()->width() - 4));
            it->setSizeHint(_sh);
            m_list->setItemWidget(it, card);
            m_rows.append(e);
            it->setData(Qt::UserRole, m_rows.size() - 1);
        }
    }
    if (m_list->count() > 0) {
        // 选中第一个可选行
        for (int i = 0; i < m_list->count(); ++i) {
            if (m_list->item(i)->flags() & Qt::ItemIsSelectable) {
                m_list->setCurrentRow(i);
                break;
            }
        }
    }
    m_status->setText(trl::L("%1 个插件").arg(m_rows.size()) + m_status_note);
    update_detail();
}

void PluginMarketDialog::on_selection_changed() {
    update_detail();
}

void PluginMarketDialog::on_search_changed(const QString&) { rebuild_list(); }
void PluginMarketDialog::on_filter_changed(int) { rebuild_list(); }

void PluginMarketDialog::on_refresh() {
    start_load(true);   // 「刷新」:社区结果忽略缓存 TTL,强制走远端
    rebuild_list();
}

void PluginMarketDialog::start_load(bool force_remote) {
    m_status->setText(trl::L("正在加载市场..."));
    refresh_installed();
    m_loader->load(PluginMarket::default_feed_url(), force_remote);
}

void PluginMarketDialog::on_install_from_file() {
    const QString zip = QFileDialog::getOpenFileName(
        this, trl::L("请选择插件包 (*.zip)"), QString(),
        trl::L("插件包") + QStringLiteral(" (*.zip)"));
    if (zip.isEmpty()) return;
    m_status->setText(trl::L("安装") + QStringLiteral("..."));
    m_market->install_from_file(zip);
}

QString PluginMarketDialog::source_label(const QString& source) const {
    if (source.isEmpty()) return trl::L("未知");
    if (source == QStringLiteral("file")) return trl::L("本地文件");
    // 官方市场:固定前缀(不用 default_feed_url(),它会被 BPLC_MARKET_FEED_URL 覆盖)
    if (source.startsWith(QStringLiteral(
            "https://raw.githubusercontent.com/aron566/BPLC_Plugin_Market/")))
        return trl::L("官方市场");
    // 社区仓库(topic 发现):source 为 raw.githubusercontent.com/<owner>/<repo>/...
    const QString raw_prefix = QStringLiteral("https://raw.githubusercontent.com/");
    if (source.startsWith(raw_prefix)) {
        const QStringList seg = source.mid(raw_prefix.size()).split(QLatin1Char('/'));
        if (seg.size() >= 2)
            return trl::L("未审核：%1").arg(seg[0] + QLatin1Char('/') + seg[1]);
    }
    return source;
}

void PluginMarketDialog::on_text_ready(const QString& url,
                                       const QString& text) {
    m_readme_cache[url] = text;
    if (url == m_readme_pending_url && !m_readme_pending_url.isEmpty()) {
        m_readme_pending_url.clear();
        m_readme->setMarkdown(strip_remote_images(text));
    }
}

/// @brief README 里的链接点击:只放行带主机名的 http/https,且先弹确认;
///        file:/qrc:/相对路径/锚点等其他链接一律忽略(openLinks 已关,视图不会自行导航)。
void PluginMarketDialog::on_readme_anchor_clicked(const QUrl& url) {
    if (!url.isValid() || url.isRelative() || url.host().isEmpty())
        return;
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http") && scheme != QStringLiteral("https"))
        return;
    if (QMessageBox::question(
            this, trl::L("打开外部链接"),
            trl::L("是否在浏览器中打开以下链接？\n%1").arg(url.toString())) !=
        QMessageBox::Yes)
        return;
    QDesktopServices::openUrl(url);
}

void PluginMarketDialog::on_text_error(const QString& url,
                                      const QString& error) {
    Q_UNUSED(error);
    if (url == m_readme_pending_url && !m_readme_pending_url.isEmpty()) {
        m_readme_pending_url.clear();
        m_readme->setPlainText(trl::L("README 加载失败"));
    }
}

/// @brief README 解析链:已安装插件目录 README.md → feed readme_url → 描述
void PluginMarketDialog::update_readme_tab(const InstalledPlugin* ip,
                                           const MarketPlugin* mp) {
    m_readme_pending_url.clear();
    if (ip) {
        for (const char* fn : {"README.md", "readme.md"}) {
            QFile f(QDir(ip->dir).filePath(QString::fromLatin1(fn)));
            if (f.open(QIODevice::ReadOnly)) {
                m_readme->setMarkdown(strip_remote_images(QString::fromUtf8(f.readAll())));
                return;
            }
        }
    }
    // 已装插件只借用同来源条目的 README(同名不同源不算同一插件)
    const MarketPlugin* fmp = mp;
    if (!fmp && ip) fmp = PluginMarket::feed_entry_for(*ip, m_feed);
    if (fmp && !fmp->readme_url.isEmpty()) {
        const QString url = fmp->readme_url;
        if (m_readme_cache.contains(url)) {
            m_readme->setMarkdown(strip_remote_images(m_readme_cache.value(url)));
        } else {
            m_readme->setPlainText(trl::L("正在加载 README..."));
            m_readme_pending_url = url;
            m_market->fetch_text(url, fmp->mirror_prefix);
        }
        return;
    }
    QString desc;
    if (ip)
        desc = plugin_description(ip->manifest, trl::enabled());
    else if (mp)
        desc = mp->localized_desc(trl::enabled());
    m_readme->setPlainText(
        desc.isEmpty() ? trl::L("暂无 README") : desc);
}

QWidget* PluginMarketDialog::make_setting_widget(const PluginSetting& s,
                                                const QVariant& cur) {
    if (s.type == QStringLiteral("boolean")) {
        auto* c = new QCheckBox();
        c->setChecked(cur.toBool());
        return c;
    }
    if (!s.enum_options.isEmpty()) {
        auto* cb = new QComboBox();
        cb->addItems(s.enum_options);
        const int idx = cb->findText(cur.toString());
        cb->setCurrentIndex(idx < 0 ? 0 : idx);
        return cb;
    }
    if (s.type == QStringLiteral("integer")) {
        auto* sp = new QSpinBox();
        sp->setMinimum(s.has_minimum ? int(s.minimum) : INT_MIN);
        sp->setMaximum(s.has_maximum ? int(s.maximum) : INT_MAX);
        sp->setValue(cur.toInt());
        return sp;
    }
    if (s.type == QStringLiteral("number")) {
        auto* sp = new QDoubleSpinBox();
        sp->setMinimum(s.has_minimum ? s.minimum : -1e12);
        sp->setMaximum(s.has_maximum ? s.maximum : 1e12);
        sp->setValue(cur.toDouble());
        return sp;
    }
    auto* le = new QLineEdit();
    le->setText(cur.toString());
    return le;
}

/// @brief 设置页:按 manifest settings schema 生成表单,值落盘 settings.json
void PluginMarketDialog::rebuild_settings_tab(const InstalledPlugin* ip) {
    m_setting_widgets.clear();
    m_setting_schema.clear();
    m_settings_dir.clear();
    delete m_settings_scroll->takeWidget();

    auto* page = new QWidget();
    auto* vl = new QVBoxLayout(page);
    if (!ip) {
        vl->addWidget(
            new QLabel(trl::L("安装后可配置该插件的独立设置。"), page));
        vl->addStretch(1);
    } else if (ip->manifest.settings.isEmpty()) {
        vl->addWidget(new QLabel(trl::L("该插件没有可配置项。"), page));
        vl->addStretch(1);
    } else {
        m_settings_dir = ip->dir;
        m_setting_schema = ip->manifest.settings;
        QVariantMap cur;
        QFile f(QDir(ip->dir).filePath(QStringLiteral("settings.json")));
        if (f.open(QIODevice::ReadOnly)) {
            const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
            if (doc.isObject()) cur = doc.object().toVariantMap();
        }
        const bool en = trl::enabled();
        auto* form = new QFormLayout();
        for (const PluginSetting& s : m_setting_schema) {
            QWidget* w =
                make_setting_widget(s, cur.value(s.key, s.default_value));
            w->setToolTip(s.localized_desc(en));
            auto* lab = new QLabel(s.localized_title(en), page);
            lab->setToolTip(s.localized_desc(en));
            form->addRow(lab, w);
            m_setting_widgets[s.key] = w;
        }
        vl->addLayout(form);
        auto* btn_row = new QHBoxLayout();
        auto* save = new QPushButton(trl::L("保存"), page);
        connect(save, &QPushButton::clicked, this,
                &PluginMarketDialog::on_settings_save);
        btn_row->addStretch(1);
        btn_row->addWidget(save);
        vl->addLayout(btn_row);
        vl->addStretch(1);
    }
    m_settings_scroll->setWidget(page);
}

void PluginMarketDialog::on_settings_save() {
    if (m_settings_dir.isEmpty()) return;
    QVariantMap values;
    for (auto it = m_setting_widgets.constBegin();
         it != m_setting_widgets.constEnd(); ++it) {
        QWidget* w = it.value();
        if (auto* c = qobject_cast<QCheckBox*>(w))
            values[it.key()] = c->isChecked();
        else if (auto* cb = qobject_cast<QComboBox*>(w))
            values[it.key()] = cb->currentText();
        else if (auto* sp = qobject_cast<QSpinBox*>(w))
            values[it.key()] = sp->value();
        else if (auto* dsp = qobject_cast<QDoubleSpinBox*>(w))
            values[it.key()] = dsp->value();
        else if (auto* le = qobject_cast<QLineEdit*>(w))
            values[it.key()] = le->text();
    }
    QString err;
    if (plugin_write_settings(m_settings_dir, values, &err)) {
        m_status->setText(trl::L("设置已保存"));
    } else {
        m_status->setText(trl::L("设置保存失败") + QStringLiteral(": ") + err);
    }
}

/// @brief 环境变量页:宿主提供的公共环境变量一览
void PluginMarketDialog::rebuild_env_tab(const InstalledPlugin* ip) {
    const bool en = trl::enabled();
    const QList<PluginEnvVar> vars = plugin_common_env_vars();
    m_env_table->setRowCount(vars.size());
    const QString dir = ip ? ip->dir : QString();
    for (int i = 0; i < vars.size(); ++i) {
        const PluginEnvVar& v = vars[i];
        QString val = plugin_env_value(v.name, dir, en);
        if (v.name == QStringLiteral("BPLC_PLUGIN_DIR") && dir.isEmpty())
            val = trl::L("未安装");
        m_env_table->setItem(i, 0, new QTableWidgetItem(v.name));
        m_env_table->setItem(i, 1, new QTableWidgetItem(val));
        auto* d = new QTableWidgetItem(v.localized_desc(en));
        d->setToolTip(v.localized_title(en));
        m_env_table->setItem(i, 2, d);
    }
    m_env_table->resizeColumnsToContents();
}

void PluginMarketDialog::update_detail() {
    update_restart_button();
    const bool en = trl::enabled();
    QListWidgetItem* cur = m_list->currentItem();
    const bool has_sel =
        cur && (cur->flags() & Qt::ItemIsSelectable) &&
        cur->data(Qt::UserRole).isValid();
    if (!has_sel) {
        m_current_name.clear();
        m_current_feed_index = -1;
        m_d_icon->clear();
        m_d_name->setText(trl::L("未选择插件"));
        m_d_meta->clear();
        m_d_repo->setVisible(false);
        set_versions_text(QString());
        m_readme->clear();
        rebuild_settings_tab(nullptr);
        rebuild_env_tab(nullptr);
        m_btn_install->setEnabled(false);
        m_btn_uninstall->setEnabled(false);
        m_chk_enabled->setEnabled(false);
        return;
    }
    const RowEntry& e = m_rows[cur->data(Qt::UserRole).toInt()];
    m_current_name = e.name;
    m_current_feed_index = e.is_installed_group ? -1 : e.feed_index;
    m_d_icon->setPixmap(letter_icon(e.name, 56));

    const InstalledPlugin* ip = nullptr;
    const MarketPlugin* mp = nullptr;
    m_d_repo->setVisible(false);
    if (e.is_installed_group) {
        ip = &m_installed[e.installed_index];
        const InstalledPlugin& p = *ip;
        m_d_name->setText(plugin_display_name(p.manifest, en));
        const QString upd =
            p.updated_at.isEmpty() ? p.installed_at : p.updated_at;
        m_d_meta->setText(
            trl::L("作者") + ": " + p.manifest.author + "\n" +
            trl::L("已安装版本") + ": " + p.manifest.version + "\n" +
            trl::L("更新时间") + ": " +
                (upd.isEmpty() ? trl::L("未知") : format_updated_at(upd)) + "\n" +
            trl::L("来源") + ": " + source_label(p.source));
        const MarketVersion* upd_v = PluginMarket::update_for(p, m_feed);
        if (upd_v) {
            set_versions_text(trl::L("可更新到") + ": " + upd_v->version);
            m_btn_install->setText(trl::L("更新"));
            m_btn_install->setEnabled(true);
        } else {
            set_versions_text(QString());
            m_btn_install->setEnabled(false);
            m_btn_install->setText(trl::L("安装"));
        }
        m_btn_uninstall->setEnabled(true);
        m_chk_enabled->setEnabled(true);
        m_chk_enabled->blockSignals(true);
        m_chk_enabled->setChecked(p.enabled);
        m_chk_enabled->blockSignals(false);
    } else {
        mp = &m_feed[e.feed_index];
        const MarketPlugin& p = *mp;
        const MarketVersion* lat = p.latest_compatible();
        m_d_name->setText(p.localized_name(en));
        // 区分「平台不支持」与「native ABI 不兼容」的提示
        const MarketVersion* lat_platform = nullptr;
        for (int i = p.versions.size() - 1; i >= 0; --i)
            if (PluginMarket::version_platform_ok(p.versions[i])) {
                lat_platform = &p.versions[i];
                break;
            }
        const QString plat_txt =
            lat ? (lat->platforms.isEmpty() ? trl::L("全平台")
                                            : lat->platforms.join(", "))
                : (lat_platform ? trl::L("ABI 不兼容")
                                : trl::L("当前平台不支持"));
        m_d_meta->setText(
            trl::L("作者") + ": " + p.author + "\n" +
            trl::L("版本") + ": " + (lat ? lat->version : "-") + "\n" +
            trl::L("更新时间") + ": " +
                ((lat && !lat->updated_at.isEmpty())
                     ? format_updated_at(lat->updated_at)
                     : trl::L("未知")) +
            "\n" + trl::L("分类") + ": " + category_name(p.category) + "\n" +
            trl::L("平台") + ": " + plat_txt + "\n" +
            trl::L("来源") + ": " + source_label(p.source));
        if (p.origin == MarketOrigin::Unofficial && !p.repo_url.isEmpty()) {
            const QString full = p.repo_url.mid(QStringLiteral("https://github.com/").size());
            m_d_repo->setText(
                QStringLiteral("<span style=\"color:#c26a00;font-weight:bold\">%1</span>")
                    .arg(trl::L("社区插件（未审核），来源仓库：%1")
                             .arg(QStringLiteral("<a href=\"%1\">%2</a>")
                                      .arg(p.repo_url.toHtmlEscaped(),
                                           full.toHtmlEscaped()))) +
                QStringLiteral("<br><span style=\"color:#c26a00\">%1</span>")
                    .arg(trl::L("名称与简介为包自述，未经审阅")));
            m_d_repo->setVisible(true);
        }
        // 历史版本不展示:最新版本已在上面「版本」字段显示
        set_versions_text(QString());
        m_btn_install->setText(trl::L("安装"));
        m_btn_install->setEnabled(lat && PluginMarket::app_version_ok(
                                              lat->min_app_version));
        m_btn_uninstall->setEnabled(false);
        m_chk_enabled->setEnabled(false);
    }
    update_readme_tab(ip, mp);
    rebuild_settings_tab(ip);
    rebuild_env_tab(ip);
}

void PluginMarketDialog::on_install_clicked() {
    if (m_current_name.isEmpty()) return;
    // 市场行 → 装该条目(按 entry_key 选中,同名社区插件各自一行);
    // 已安装行「更新」→ 只装同来源条目(身份即来源),无同来源条目则不动
    const MarketPlugin* src = nullptr;
    if (m_current_feed_index >= 0 && m_current_feed_index < m_feed.size()) {
        src = &m_feed[m_current_feed_index];
    } else {
        for (const InstalledPlugin& ip : m_installed)
            if (ip.manifest.name == m_current_name) {
                src = PluginMarket::feed_entry_for(ip, m_feed);
                break;
            }
    }
    if (!src) return;
    const MarketPlugin& p = *src;
    const MarketVersion* lat = p.latest_compatible();
    if (!lat) return;
    int idx = -1;
    for (int i = 0; i < p.versions.size(); ++i) {
        if (p.versions[i].version == lat->version) { idx = i; break; }
    }
    if (idx < 0) return;
    if (p.origin == MarketOrigin::Unofficial &&
        !confirm_unofficial_install(p, p.versions[idx]))
        return;
    // 同名不同来源:装上会顶替已装插件(安装目录按插件名),先确认
    if (const InstalledPlugin* old = PluginMarket::replace_target(p, m_installed))
        if (!confirm_replace(p, *old)) return;
    m_market->install_market_plugin(p, idx);
}

bool PluginMarketDialog::confirm_replace(const MarketPlugin& p,
                                         const InstalledPlugin& old) {
    const QString text = trl::L("将替换已安装的 %1（来源 %2）。\n是否继续？")
                             .arg(p.name, source_label(old.source));
    QMessageBox box(QMessageBox::Warning, trl::L("替换已安装插件"), text,
                    QMessageBox::Yes | QMessageBox::No, this);
    box.setDefaultButton(QMessageBox::No);
    return box.exec() == QMessageBox::Yes;
}

bool PluginMarketDialog::confirm_unofficial_install(const MarketPlugin& p,
                                                    const MarketVersion& v) {
    const bool en = trl::enabled();
    const QString repo = p.repo_url.isEmpty()
                             ? p.source
                             : p.repo_url.mid(QStringLiteral("https://github.com/").size());
    QString text = trl::L("「%1」来自社区仓库 %2，未经官方审核，可能包含恶意代码。\n仅在信任作者时安装。")
                       .arg(p.localized_name(en), repo);
    // native 插件(带 abi / 平台标注的二进制包)不受脚本沙箱约束,单独加重提示
    const bool native = !v.abi.isEmpty() || !v.platforms.isEmpty();
    if (native) text += QStringLiteral("\n\n") + trl::L("这是原生（C++）插件：将以主程序同等权限运行，不受脚本沙箱限制，风险更高。");
    text += QStringLiteral("\n\n") + trl::L("是否继续安装？");
    QMessageBox box(native ? QMessageBox::Critical : QMessageBox::Warning,
                    trl::L("安装未审核插件"), text,
                    QMessageBox::Yes | QMessageBox::No, this);
    box.setDefaultButton(QMessageBox::No);
    return box.exec() == QMessageBox::Yes;
}

void PluginMarketDialog::on_uninstall_clicked() {
    if (m_current_name.isEmpty()) return;
    if (QMessageBox::question(this, trl::L("卸载"),
                              trl::L("确定卸载该插件吗?")) !=
        QMessageBox::Yes)
        return;
    if (m_market->uninstall(m_current_name)) {
        m_status->setText(trl::L("安装成功"));
        refresh_installed();
        rebuild_list();
    }
}

void PluginMarketDialog::update_restart_button() {
    // 一键重加载全部已安装插件:不依赖选中行;没有已安装插件时置灰。
    if (m_btn_restart)
        m_btn_restart->setEnabled(!m_restarting && !m_installed.isEmpty());
}

void PluginMarketDialog::on_restart_clicked() {
    if (m_restarting || m_installed.isEmpty()) return;
    // 串行重建阻塞 GUI 线程期间用户的再次点击会排队进来,光靠按钮置灰拦不住,
    // 用标志位兜底;做完再刷新列表与状态。
    m_restarting = true;
    update_restart_button();
    const PluginRestartAllResult r = PluginManager::instance().restart_all();
    m_restarting = false;
    refresh_installed();
    rebuild_list();
    // 三档只按尝试重启的启用插件计(attempted):全部成功 / 部分失败 / 全部失败。
    // 已禁用插件只跳过、不算失败,有跳过时追加提示;全部已禁用(attempted==0)
    // 时只报跳过数。
    QString msg;
    if (r.attempted == 0) {
        msg = r.skipped_disabled > 0
                  ? trl::L("已跳过 %1 个已禁用插件").arg(r.skipped_disabled)
                  : trl::L("插件重启失败");
    } else if (r.ok >= r.attempted) {
        msg = trl::L("插件已重启");
    } else if (r.ok > 0) {
        msg = trl::L("部分插件重启失败");
    } else {
        msg = trl::L("插件重启失败");
    }
    if (r.attempted > 0 && r.skipped_disabled > 0)
        msg += trl::L("，已跳过 %1 个已禁用插件").arg(r.skipped_disabled);
    m_status->setText(msg);
}

void PluginMarketDialog::on_enabled_toggled(bool on) {
    if (m_current_name.isEmpty()) return;
    if (m_market->set_enabled(m_current_name, on)) {
        // 只写 meta.json,不立即停掉已运行实例:开关在下次重加载时生效
        // (禁用 → 停止并保持禁用;启用 → 重新启动)。
        m_status->setText(on ? trl::L("已启用，下次重加载时将重新启动。")
                             : trl::L("已禁用，下次重加载时将停止并保持禁用。"));
        refresh_installed();
        rebuild_list();
    }
}
