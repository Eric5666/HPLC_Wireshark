/// @file plugin_market.h
/// @brief 插件市场后端:远端 feed 拉取、下载安装、离线安装、启停、卸载
/// @details
///   Feed 格式见 BPLC_Plugin_Market/market.json:
///     { "version": 1, "updated": "...",
///       "plugins": [ { "name", "display_name", "display_name_en",
///                       "description", "description_en", "category",
///                       "author", "readme_url",
///                       "versions": [
///                         { "version", "url", "sha256", "size",
///                           "min_app_version", "min_api_version",
///                           "min_wire_version", "updated_at" } ] } ] }
///   插件包为 zip,内含 plugin.json(清单,见 common/plugin_manifest.h)
///   与入口脚本。安装目录(插件包总目录):
///     <主程序安装目录>/plugins/<name>/
///   每个已安装插件目录下有 meta.json: { "enabled": bool, "installed_at",
///   "source", "updated_at" }。README 优先读插件目录下 README.md,
///   其次拉取 feed 的 readme_url。
///   校验链(当前):feed 必须提供 sha256(缺失/格式错拒装)并校验下载包 + 清单合法性 +
///   min_app_version/min_api_version/min_wire_version 最小版本兼容性
///   (feed 预检 + 安装包内 plugin.json 同名字段复检)。Ed25519 官方签名
///   为后续步骤,见 docs/MARKET.md。
#ifndef BPLC_PLUGIN_MARKET_H
#define BPLC_PLUGIN_MARKET_H

#include <QList>
#include <QNetworkAccessManager>
#include <QObject>
#include <QString>
#include <functional>

#include "../common/plugin_manifest.h"

/// @brief 市场 feed 中的单个版本
struct MarketVersion {
    QString version;
    QString url;
    QString sha256;          ///< 包 sha256 hex(小写)
    qint64  size = 0;
    QString min_app_version; ///< 要求最低主程序版本(空=不声明)
    int     min_api_version = 0;  ///< 要求最低宿主 api(0=不声明;plugin.json api_version 同口径)
    int     min_wire_version = 0; ///< 要求最低宿主 wire(0=不声明)
    QString updated_at;      ///< 版本更新时间(ISO 日期,可空)
    QStringList platforms;   ///< 适用平台(如 linux-x86_64);空=全平台(脚本插件)
    QString abi;             ///< native 插件 ABI(如 qt6.10.1-mingw-x64);脚本插件为空
};

/// @brief 市场条目来源:官方 feed / GitHub topic 发现的社区仓库(未审核)
enum class MarketOrigin { Official, Unofficial };

/// @brief 市场 feed 中的一个插件
struct MarketPlugin {
    QString name;
    QString display_name;
    QString display_name_en;
    QString description;
    QString description_en;
    QString category;        ///< diagnosis | report | graphics | protocol ...
    QString author;
    QString readme_url;      ///< README markdown 地址(可空)
    QString source;          ///< feed 来源 URL(解析时填充,保留原始地址)
    QString mirror_prefix;   ///< feed 探活选中的镜像前缀,用于 README/插件包链接
    MarketOrigin origin = MarketOrigin::Official; ///< 来源(见 market_discovery.h)
    QString repo_url;        ///< 社区条目的来源仓库主页(https://github.com/<owner>/<repo>)
    QList<MarketVersion> versions;

    const MarketVersion* latest() const {
        return versions.isEmpty() ? nullptr : &versions.last();
    }
    /// @brief 最新且当前平台可安装的版本(无则 nullptr)
    const MarketVersion* latest_compatible() const;
    QString localized_name(bool english) const {
        if (english && !display_name_en.isEmpty()) return display_name_en;
        return display_name.isEmpty() ? name : display_name;
    }
    QString localized_desc(bool english) const {
        if (english && !description_en.isEmpty()) return description_en;
        return description;
    }
};

/// @brief 本地已安装插件
struct InstalledPlugin {
    PluginManifest manifest;
    bool    enabled = true;
    QString dir;             ///< 插件目录绝对路径
    QString source;          ///< 安装来源:feed URL | offline | file
    QString origin_repo;     ///< 社区安装的来源仓库 owner/repo(meta.json origin_repo;空=官方/离线)
    QString installed_at;    ///< 安装时间(ISO)
    QString updated_at;      ///< 所装版本的更新时间(ISO,可空)
};

/// @brief 插件市场后端(网络/文件 IO 均在本类,GUI 线程使用)
class PluginMarket : public QObject {
    Q_OBJECT
public:
    explicit PluginMarket(QObject* parent = nullptr);
    ~PluginMarket() override;

    /// @brief 用户插件安装根目录
    static QString default_install_dir();
    /// @brief 默认远端 feed 地址(BPLC_Plugin_Market/market.json)
    static QString default_feed_url();

    /// @brief 解析 feed JSON(静态,便于测试)
    /// @param source_url feed 来源 URL,写入各 MarketPlugin::source
    static QList<MarketPlugin> parse_feed(const QByteArray& json, QString* err,
                                          const QString& source_url = QString(),
                                          const QString& mirror_prefix = QString());
    /// @brief 将市场资源 URL 按 feed 选中的代理前缀改写(已改写/非 HTTP URL 保持不变)
    static QString resolve_market_url(const QString& url,
                                      const QString& mirror_prefix);
    /// @brief 文本拉取允许的 URL 方案(M3):只放行 http/https;file:// 仅在调试构建
    ///        或环境变量 BPLC_ALLOW_FILE_FEED=1 时放行(本地联调用)
    static bool is_allowed_text_url(const QString& url);
    /// @brief 拉取任意文本(如 README markdown,异步)
    void fetch_text(const QString& url,
                    const QString& mirror_prefix = QString());

    /// @brief 从市场安装指定版本(异步,经 install_* 信号回传)
    void install_market_plugin(const MarketPlugin& plugin, int version_index);
    /// @brief 离线安装本地 zip 包(异步,经 install_* 信号回传)
    void install_from_file(const QString& zip_path);

    /// @brief 部署/卸载前卸载插件的回调(删除旧目录前调用,需同步等待
    ///        native DLL 释放文件锁;由主界面注入 unload_all_sync)
    std::function<void()> unload_cb;
    /// @brief unload_cb 之后部署失败时调用:重新加载插件,避免用户插件停在卸载状态
    std::function<void()> reload_cb;

    /// @brief 扫描安装目录,返回已安装插件
    QList<InstalledPlugin> installed_plugins() const;
    /// @brief 启用/禁用(写 meta.json,下次加载生效)
    bool set_enabled(const QString& name, bool enabled);
    /// @brief 卸载(删除插件目录)
    bool uninstall(const QString& name);
    /// @brief 社区条目的来源仓库 owner/repo(取自 repo_url;官方条目为空)
    static QString origin_repo_of(const MarketPlugin& p);
    /// @brief 已装插件在 feed 中对应的条目:同名且同来源(身份即来源)
    /// @details 官方条目只对应官方/离线安装(origin_repo 为空);社区条目只对应
    ///          从同一仓库安装的插件(owner/repo 不区分大小写)。来源不同的同名条目
    ///          不算同一插件,既不提示更新也不借用其 README。无则 nullptr。
    static const MarketPlugin* feed_entry_for(const InstalledPlugin& inst,
                                              const QList<MarketPlugin>& feed);
    /// @brief 已装插件与市场条目是否同一来源(官方 ↔ 官方/离线;社区 ↔ 同一 owner/repo,不区分大小写)
    static bool same_source(const InstalledPlugin& inst, const MarketPlugin& p);
    /// @brief 安装 p 会替换的已装插件:同名但来源不同(安装目录按插件名,装上即顶替)
    /// @details 同名同来源 = 正常更新,返回 nullptr;未装同名插件也返回 nullptr。
    ///          界面据此弹「将替换已安装的 X(来源 …)」确认后再装。
    static const InstalledPlugin* replace_target(const MarketPlugin& p,
                                                 const QList<InstalledPlugin>& installed);
    /// @brief 该插件在 feed 中是否有更新(只看 feed_entry_for 的同来源条目;无则 nullptr)
    static const MarketVersion* update_for(const InstalledPlugin& inst,
                                           const QList<MarketPlugin>& feed);

    // ---- 静态工具(可独立测试) ----
    /// @brief 安装根目录 base 下插件 name 的目录路径(路径穿越防护,三处入口共用)
    /// @return 合法时返回规范化绝对路径;name 不合白名单、不是 base 的一级子目录、
    ///         或已存在目录(含符号链接)解析后落在 base 之外时返回空串
    static QString plugin_dir_path(const QString& base_dir, const QString& name);
    /// @brief 是否为 64 位十六进制 SHA-256 摘要(市场安装的必要条件)
    static bool is_sha256_hex(const QString& s);
    static bool verify_sha256(const QString& file_path,
                              const QString& expected_hex);
    /// @brief 暂存目录内容摘要(提权部署前算、提权脚本内重算比对)。
    /// @details 覆盖目录/文件/符号链接:每条目一行 "<相对路径>\0<内容 sha256 hex |
    ///          link:<目标>|(目录)>\n",相对路径 "./" 开头、按字节序排;算法须与
    ///          pkexec_deploy 内嵌脚本逐字节一致。读失败返回空串(调用方拒装)。
    static QString staged_dir_digest(const QString& staged_dir);
    /// @brief 提权部署脚本正文(Linux 下 pkexec sh -c 执行;$0=base $1=dest $2=staged $3=digest)。
    /// @details 以执行者身份复制暂存(cp -RP,不保留源属主)、去 suid/组他写、拒设备节点、
    ///          断言副本全归执行者(否则退 4)、重算摘要比对(不符退 2)后 mv 到 dest。
    ///          公开仅为探针可直接以当前用户跑同一脚本。
    static QString privileged_deploy_script();
    /// @brief 递归复制目录:复制后保持源文件和目录权限位;符号链接不跟随复制,直接拒装。
    /// @return 成功 true;失败时 err 置错误信息
    static bool copy_dir_recursive(const QString& src, const QString& dst,
                                   QString* err);
    /// @brief 解包到 dest_dir:拒绝不安全条目名(见 safe_extract_path),
    ///        限制单条目 64 MB / 总量 256 MB / 条目数 4096
    static bool unzip_to_dir(const QString& zip_path, const QString& dest_dir,
                             QString* err);
    /// @brief unzip_to_dir 累计调用次数(仅探针用:验证离线安装只解包一次)
    static int unzip_call_count();
    /// @brief 复位 unzip_call_count(仅探针用)
    static void reset_unzip_call_count();
    /// @brief zip 条目在 dest_dir 下的落盘路径;绝对路径、盘符、UNC、反斜杠、
    ///        ".." 组件或规范化后不在 dest_dir 内时返回空串
    static QString safe_extract_path(const QString& dest_dir,
                                     const QString& entry_name);
    /// @brief 语义化版本比较: <0(a<b) 0(==) >0(a>b)
    static int compare_version(const QString& a, const QString& b);
    /// @brief 当前宿主版本是否满足 min_app_version
    static bool app_version_ok(const QString& min_app_version);
    /// @brief 当前运行平台标识,如 linux-x86_64 / linux-arm64 / windows-x86_64 / windows-arm64(见 plugin_host_platform())
    static QString current_platform();
    /// @brief 该版本是否可在当前平台安装(platforms 为空=全平台)
    static bool version_platform_ok(const MarketVersion& v);
    /// @brief native 版本 ABI 是否与主程序匹配(abi 空=脚本插件,恒 true)
    static bool version_abi_ok(const MarketVersion& v);
    /// @brief 插件目录是否被禁用(meta.json enabled==false)
    static bool plugin_dir_enabled(const QString& plugin_dir);

signals:
    void text_ready(const QString& url, const QString& text);
    void text_error(const QString& url, const QString& error);
    void install_progress(const QString& text);
    void install_finished(bool ok, const QString& error, const QString& name);

private:
    /// @brief 一次安装的上下文(按值随请求传递;并发安装互不串扰)
    struct InstallContext {
        QString name;        ///< 期望的插件名(离线安装解包后才知道)
        QString sha256;      ///< 期望的 sha256(离线安装为空)
        QString source;      ///< 来源(feed URL / file)
        QString origin_repo; ///< 社区安装的来源仓库 owner/repo(官方/离线为空)
        QString updated_at;  ///< 版本更新时间(可空)
    };
    /// @brief 完成一次安装:先校验 sha256(市场安装),再解包、读清单、比对名称、部署
    /// @param staged_dir 调用方已解包的目录(离线安装复用 install_from_file
    ///        已解好的目录):非空时跳过新建临时目录与二次解包;空=自行解包
    void finish_install_from_zip(const QString& zip_path, const InstallContext& ctx,
                                 const QString& staged_dir = QString());
    bool deploy_staged(const QString& staged_dir, const QString& plugin_name,
                       const InstallContext& ctx, QString* err);
    /// 写插件目录下的 meta.json(默认启用,记录来源与版本更新时间)
    static bool write_meta_json(const QString& plugin_dir, const InstallContext& ctx,
                                QString* err);

    QNetworkAccessManager* m_nam = nullptr;
};

#endif // BPLC_PLUGIN_MARKET_H
