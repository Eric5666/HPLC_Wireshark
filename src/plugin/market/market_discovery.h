/// @file market_discovery.h
/// @brief 插件市场数据源:官方 feed + GitHub topic 社区插件发现,三级回落(远端 → 磁盘缓存 → 内置副本)
/// @details
///   官方 feed(BPLC_Plugin_Market/market.json)之外,按 GitHub topic(默认 bplc-plugin)
///   发现公开仓库里的社区插件,读取各仓库根目录的 market.json(与官方 feed 同一格式,复用
///   PluginMarket::parse_feed),标为「未审核」(MarketOrigin::Unofficial)并入市场列表。
///   - 社区来源顺序(参照 magpie):
///     1. 聚合目录:官方市场仓库 dist 分支的 community.json(仓库内工作流每 30 min 做一次
///        topic 搜索 + 读各仓库 market.json 后写出;格式见 parse_catalog)。
///        version 必须为 1、plugins 非空、generated 不早于 48 h;每个条目按与实时发现
///        完全相同的规则复核。环境变量 BPLC_MARKET_CATALOG 可前插一个地址,设为 off 强制走实时搜索。
///     2. 实时 GitHub 搜索(聚合目录不可用时):
///        https://api.github.com/search/repositories?q=topic:<topic>&sort=stars&order=desc&per_page=100
///        (匿名,10 次/分钟;fork / 归档 / 禁用仓库与官方仓库不陈列;TTL 6 h 内先用磁盘缓存)
///        每个仓库:https://raw.githubusercontent.com/<owner>/<repo>/<default_branch>/market.json
///        (最多 kTopicMaxRepos 个仓库,单文件 ≤ 1 MiB,并发 ≤ kTopicMaxConcurrent)
///     3. 磁盘缓存 market-cache/topic.json(不论新旧)→ 本会话上次结果 → 无。
///   - 镜像:社区来源(仓库 raw market.json、社区插件包与 README)一律不走镜像,只走官方地址;
///     镜像只用于官方 feed 与官方仓库的聚合目录(与 mirror_mode/mirror_list 一致)。
///   - 社区条目:只保留 sha256 合法且 url 为 https 的版本;author 一律为仓库 owner
///     (包自述的 author 不采信);source = 该 raw 地址;与官方同名时丢弃社区条目
///     (官方优先,日志记录)。
///   - 同名社区插件并列陈列:列表键为 entry_key(owner/repo#name),徽标显示 owner/repo,
///     按仓库 stars 降序;同一仓库内重名只留第一条。
///   - 身份即来源:安装时 meta.json 记 origin_repo(owner/repo),更新只对同一来源提示
///     (PluginMarket::feed_entry_for / update_for)。安装目录按插件名,装另一来源的同名插件
///     会替换已装插件(PluginMarket::replace_target 判定,界面先确认)。
///   - 官方 feed 回落:远端失败 → market-cache/official.json → 编译进来的内置副本
///     (:/market/market.json)。
///   - 缓存目录:BPLC_DATA_DIR/market-cache/(QSaveFile 临时文件 + 原子改名写入)
///   - 配置:环境变量 BPLC_MARKET_TOPIC(设为空串 = 关闭社区发现)优先于
///     config.ini [plugin] market_topic(留空 = 关闭);BPLC_MARKET_CACHE_DIR 覆盖缓存目录。
#ifndef BPLC_MARKET_DISCOVERY_H
#define BPLC_MARKET_DISCOVERY_H

#include <QByteArray>
#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <functional>
#include <memory>

#include "plugin_market.h"

class QJsonArray;
class QNetworkAccessManager;

/// @brief 一次文本拉取的结果(注入式 fetcher 回传,便于测试不联网)
struct MarketFetchResult {
    bool       ok = false;          ///< 拉取成功(HTTP 2xx / file:// 读到内容)
    int        http_status = 0;     ///< HTTP 状态码(非 HTTP 为 0)
    QByteArray body;                ///< 响应体
    QString    error;               ///< 失败原因(ok=false 时)
    bool       rate_limited = false;///< GitHub 限流(403 + remaining 0 / 429)
    QString    rate_reset;          ///< 限流解除时间(x-ratelimit-reset,Unix 秒;可空)
    QString    mirror_prefix;       ///< 官方 feed:镜像探活选中的前缀(空=原生)
};

/// @brief 拉取函数:url → 异步回调(可同步调用 done)
using MarketFetchFn = std::function<void(
    const QString& url, std::function<void(const MarketFetchResult&)> done)>;

/// @brief topic 搜索结果中的一个仓库
struct MarketTopicRepo {
    QString owner;
    QString name;
    QString full_name;       ///< owner/name
    QString default_branch;
    QString html_url;        ///< https://github.com/owner/name
    int     stars = 0;       ///< stargazers_count(排序用)
    QString pushed;          ///< 最近推送时间(聚合目录 pushed,可空;仅展示/记录)
};

/// @brief 数据来源层级(状态栏展示)
enum class MarketTier { None, Remote, Cache, Embedded, Disabled };

/// @brief 社区条目的实际来源(状态栏展示)
enum class MarketTopicSource { None, Catalog, Live, Cache, Session };

/// @brief 一次加载的汇总结果
struct MarketLoadResult {
    QList<MarketPlugin> plugins;        ///< 官方在前、社区在后(已去重)
    MarketTier  official_tier = MarketTier::None;
    MarketTier  topic_tier = MarketTier::None;
    QString     official_error;         ///< 官方远端失败原因(回落时)
    QString     topic_error;            ///< topic 远端失败原因(回落时)
    MarketTopicSource topic_source = MarketTopicSource::None; ///< 社区条目来自哪里
    QString     catalog_url;            ///< 聚合目录命中时的地址(未命中为空)
    QString     catalog_error;          ///< 聚合目录不可用的原因(off / 拉取 / 校验失败)
    bool        topic_rate_limited = false;
    QString     topic;                  ///< 本次使用的 topic(空=已关闭)
    int         topic_repo_count = 0;   ///< 读到 market.json 的仓库数
    QStringList dropped;                ///< 被丢弃的社区条目(name@owner/repo:原因)
};

namespace market_discovery {

constexpr int    kTopicMaxRepos = 50;          ///< 最多处理的仓库数
constexpr int    kTopicMaxConcurrent = 4;      ///< raw market.json 并发上限
constexpr int    kTopicPerPage = 100;
constexpr qint64 kTopicCacheTtlSecs = 6 * 3600;///< topic 缓存有效期
constexpr qint64 kMaxRepoFeedBytes = 1024 * 1024; ///< 单个仓库 market.json 上限(1 MiB)
constexpr qint64 kMaxCatalogBytes = 8 * 1024 * 1024; ///< 聚合目录 community.json 上限(8 MiB)
constexpr qint64 kCatalogMaxAgeSecs = 48 * 3600; ///< 聚合目录 generated 最长有效期(48 h)
constexpr qint64 kCatalogMaxSkewSecs = 3600;     ///< generated 允许超前本机时钟的余量(1 h)
constexpr int    kCatalogFormat = 1;             ///< 聚合目录 version

/// @brief 默认 topic:BPLC_MARKET_TOPIC(已设置即生效,空串=关闭)> config [plugin] market_topic
QString default_topic();
/// @brief topic 名是否合法(GitHub 规则:小写字母/数字/连字符,≤ 50)
bool is_valid_topic(const QString& topic);
/// @brief GitHub 搜索 API 地址
QString search_url(const QString& topic);
/// @brief 解析 GitHub 搜索 JSON;跳过 owner/name/branch 不合法、fork/归档/禁用及官方仓库;
///        按 stars 降序(同星数保持原序),最多 cap 个
QList<MarketTopicRepo> parse_search(const QByteArray& json, QString* err,
                                    int cap = kTopicMaxRepos);
/// @brief 仓库根目录 market.json 的 raw 地址
QString raw_market_url(const MarketTopicRepo& repo);
/// @brief 是否为 GitHub 限流响应(403 + remaining 0 / 403 + "rate limit" 正文 / 429)
bool is_rate_limited(int http_status, const QByteArray& remaining_header,
                     const QByteArray& body);
/// @brief 解析某仓库 market.json 并标为社区条目
/// @details 版本只留 sha256 合法、url 为 https 的;无可用版本/名称不安全的整条丢弃
///          (原因写入 dropped)。author = owner,readme 仅 https,source = raw_url,
///          repo_url = html_url。社区来源不走镜像:mirror_prefix 恒为空。
QList<MarketPlugin> parse_unofficial(const QByteArray& json,
                                     const MarketTopicRepo& repo,
                                     const QString& raw_url,
                                     QStringList* dropped);
/// @brief 市场条目的唯一键:官方 "official#<name>",社区 "<owner>/<repo>#<name>"(小写)
/// @details 与插件名不同:同名社区插件按来源仓库各占一行。
QString entry_key(const MarketPlugin& p);
/// @brief 合并:官方全收;社区与官方同名则丢弃(官方优先);社区之间同名并列保留,
///        仅同一仓库内 entry_key 重复的丢弃(写入 dropped)
QList<MarketPlugin> merge(const QList<MarketPlugin>& official,
                          const QList<MarketPlugin>& unofficial,
                          QStringList* dropped);

/// @brief 官方聚合目录默认地址(官方市场仓库 dist 分支 community.json)
QString default_catalog_url();
/// @brief 本次要依次尝试的聚合目录地址:BPLC_MARKET_CATALOG(非空且非 off)前插,
///        再接默认地址;BPLC_MARKET_CATALOG=off(不区分大小写)返回空 = 强制实时搜索
QStringList catalog_urls();
/// @brief 是否为官方聚合目录地址(只有它可按官方镜像前缀改写)
bool is_official_catalog_url(const QString& url);
/// @brief 解析并校验聚合目录 community.json
/// @details 格式:{ "version": 1, "generated": "<RFC3339>", "topic": "bplc-plugin",
///            "plugins": [ { "repo": "owner/name", "owner": "owner", "default_branch": "main",
///                           "stars": 3, "pushed": "<RFC3339>",
///                           "source": "https://raw.githubusercontent.com/owner/name/main/market.json",
///                           "entries": [ <与 market.json plugins 同格式> ] } ] }
///          整体拒收:非对象 / version != 1 / topic 不符 / generated 缺失·无法解析·早于
///          now-48 h·超前 now+1 h / plugins 为空。逐条复核:repo 须为合法 owner/name 且
///          owner 字段一致、default_branch 合法、官方仓库与重复仓库跳过、source 必须等于由
///          repo 推出的 raw 地址;entries 交给 parse_unofficial(与实时发现同一规则)。
///          通过的仓库按 stars 降序(同星数保持原序),最多 kTopicMaxRepos 个。
/// @param repos  输出:通过的仓库
/// @param feeds  输出:与 repos 一一对应的 {"version":1,"plugins":entries} JSON
/// @return 整体可用(至少一个仓库通过)时 true;否则 false 且 err 说明原因
bool parse_catalog(const QByteArray& json, const QString& topic, qint64 now_secs,
                   QList<MarketTopicRepo>* repos, QList<QByteArray>* feeds,
                   QString* err);

/// @brief 缓存目录:BPLC_MARKET_CACHE_DIR > BPLC_DATA_DIR(AppDataLocation)/market-cache
QString cache_dir();
/// @brief 原子写缓存(QSaveFile:临时文件 + 改名)
bool write_cache(const QString& dir, const QString& file_name,
                 const QByteArray& data, QString* err);
/// @brief 读缓存;不存在/读失败返回空
QByteArray read_cache(const QString& dir, const QString& file_name);
/// @brief 内置官方 feed 副本(qrc :/market/market.json)
QByteArray embedded_feed();

}  // namespace market_discovery

/// @brief 市场数据加载器:官方 feed + topic 社区插件,三级回落
/// @details GUI 线程使用。fetcher / official_fetcher 可注入(测试用,不联网);fetcher 同时
///          用于聚合目录、搜索与仓库 market.json;
///          默认 official_fetcher 走 UpdateMirrorResolver(与应用更新同一镜像策略),
///          默认 fetcher 走 QNetworkAccessManager + 1 MiB 上限。
class MarketLoader : public QObject {
    Q_OBJECT
public:
    explicit MarketLoader(QObject* parent = nullptr);
    ~MarketLoader() override;

    /// @brief 开始加载(异步,结束发 loaded 恰好一次;重入时作废上一轮)
    /// @param force_remote true=「刷新」:topic 忽略 TTL 强制走远端
    void load(const QString& feed_url, bool force_remote);

    MarketFetchFn fetcher;           ///< topic 搜索与仓库 market.json
    MarketFetchFn official_fetcher;  ///< 官方 feed(带镜像解析)
    QString cache_dir_override;      ///< 非空时代替 market_discovery::cache_dir()
    bool    topic_overridden = false;///< true 时用 topic_override 代替 default_topic()
    QString topic_override;
    qint64  topic_ttl_secs = market_discovery::kTopicCacheTtlSecs;

    /// @brief 本轮 raw market.json 的最大并发数(测试观测)
    int max_in_flight() const { return m_max_in_flight; }

signals:
    void loaded(const MarketLoadResult& result);

private:
    struct Run;
    void load_official(const std::shared_ptr<Run>& run);
    void load_topic(const std::shared_ptr<Run>& run);
    void try_catalog(const std::shared_ptr<Run>& run, int index);
    void load_topic_live(const std::shared_ptr<Run>& run);
    void write_topic_cache(const std::shared_ptr<Run>& run, const QJsonArray& entries,
                           const QString& via);
    void topic_from_cache_or_keep(const std::shared_ptr<Run>& run,
                                  const QString& reason, bool rate_limited);
    void fetch_repos(const std::shared_ptr<Run>& run);
    void pump_repos(const std::shared_ptr<Run>& run);
    void finish_topic_remote(const std::shared_ptr<Run>& run);
    void finish(const std::shared_ptr<Run>& run);
    QString effective_cache_dir() const;
    MarketFetchFn default_fetcher();
    MarketFetchFn default_official_fetcher();

    QNetworkAccessManager* m_nam = nullptr;
    quint64 m_generation = 0;
    int     m_max_in_flight = 0;
    QList<MarketPlugin> m_last_topic;   ///< 本会话上次成功的社区条目(无缓存时兜底)
};

Q_DECLARE_METATYPE(MarketLoadResult)

#endif  // BPLC_MARKET_DISCOVERY_H
