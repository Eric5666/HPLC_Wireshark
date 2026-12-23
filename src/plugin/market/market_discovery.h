/// @file market_discovery.h
/// @brief 插件市场数据源:官方 feed + GitHub topic 社区插件发现,三级回落(远端 → 磁盘缓存 → 内置副本)
/// @details
///   官方 feed(BPLC_Plugin_Market/market.json)之外,按 GitHub topic(默认 bplc-plugin)
///   搜索公开仓库,读取各仓库根目录的 market.json(与官方 feed 同一格式,复用
///   PluginMarket::parse_feed),标为「未审核」(MarketOrigin::Unofficial)并入市场列表。
///   - 搜索:https://api.github.com/search/repositories?q=topic:<topic>&sort=stars&order=desc&per_page=100
///     (按 stars 降序;fork / 归档 / 禁用仓库与官方仓库不陈列)
///     (匿名调用,10 次/分钟;403+x-ratelimit-remaining:0 或 429 视为限流,保留上次结果)
///   - 每个仓库:https://raw.githubusercontent.com/<owner>/<repo>/<default_branch>/market.json
///     (最多 kTopicMaxRepos 个仓库,单文件 ≤ 1 MiB,并发 ≤ kTopicMaxConcurrent;
///     raw 地址按官方 feed 选中的镜像前缀改写,与 mirror_mode/mirror_list 一致)
///   - 社区条目:只保留 sha256 合法且 url 为 https 的版本;author 一律为仓库 owner
///     (包自述的 author 不采信);source = 该 raw 地址;与官方同名时丢弃社区条目
///     (官方优先,日志记录);社区之间同名取 stars 多者。
///   - 身份即来源:安装时 meta.json 记 origin_repo(owner/repo),更新只对同一仓库
///     提示(PluginMarket::feed_entry_for / update_for),同名不同源不顶替。
///   - 回落:官方 feed 远端失败 → market-cache/official.json → 编译进来的内置副本
///     (:/market/market.json);topic 结果在 TTL(默认 6 h)内直接用缓存,
///     「刷新」强制走远端,远端失败/限流 → 缓存(不论新旧)→ 本次会话上次结果。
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
};

/// @brief 数据来源层级(状态栏展示)
enum class MarketTier { None, Remote, Cache, Embedded, Disabled };

/// @brief 一次加载的汇总结果
struct MarketLoadResult {
    QList<MarketPlugin> plugins;        ///< 官方在前、社区在后(已去重)
    MarketTier  official_tier = MarketTier::None;
    MarketTier  topic_tier = MarketTier::None;
    QString     official_error;         ///< 官方远端失败原因(回落时)
    QString     topic_error;            ///< topic 远端失败原因(回落时)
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
///          repo_url = html_url。
QList<MarketPlugin> parse_unofficial(const QByteArray& json,
                                     const MarketTopicRepo& repo,
                                     const QString& raw_url,
                                     const QString& mirror_prefix,
                                     QStringList* dropped);
/// @brief 合并:官方全收;社区与官方同名或与先出现的社区同名则丢弃(写入 dropped)
QList<MarketPlugin> merge(const QList<MarketPlugin>& official,
                          const QList<MarketPlugin>& unofficial,
                          QStringList* dropped);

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
/// @details GUI 线程使用。fetcher / official_fetcher 可注入(测试用,不联网);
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
