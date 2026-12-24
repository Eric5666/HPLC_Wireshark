/// @file market_discovery.cpp
/// @brief 插件市场数据源实现:官方 feed + 社区插件(聚合目录 → 实时 topic 搜索 → 缓存),见 market_discovery.h
#include "market_discovery.h"

#include <algorithm>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPointer>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QUrl>
#include <QVector>

#include "appconfig.h"
#include "i18n.h"
#include "net_size_cap.h"
#include "updatemirror.h"

namespace {
// 中→英注册(文件级)
struct I18nRegMarketDiscovery {
    I18nRegMarketDiscovery() {
        trl::register_en("不支持的链接类型", "Unsupported Link Type");
        trl::register_en("文本超出大小上限", "Text Exceeds the Size Limit");
        trl::register_en("插件列表格式无效", "Invalid Plugin Feed Format");
        trl::register_en("GitHub 搜索结果解析错误：%1", "GitHub Search Result Parse Error: %1");
        trl::register_en("GitHub 接口限流", "GitHub API Rate Limited");
        trl::register_en("无效的 topic：%1", "Invalid Topic: %1");
        trl::register_en("聚合目录无效：%1", "Invalid Community Catalog: %1");
    }
};
const I18nRegMarketDiscovery g_i18n_reg_market_discovery;

constexpr int kCacheFormat = 1;
const char kOfficialCacheFile[] = "official.json";
const char kTopicCacheFile[] = "topic.json";
const char kEmbeddedFeed[] = ":/market/market.json";
const char kOfficialCatalog[] =
    "https://raw.githubusercontent.com/aron566/BPLC_Plugin_Market/dist/community.json";

/// GitHub 登录名:字母数字与连字符,≤ 39
bool valid_owner(const QString& s) {
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$"));
    return re.match(s).hasMatch();
}
/// 仓库名:字母数字 . _ -,不得为 . / ..
bool valid_repo_name(const QString& s) {
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._-]{1,100}$"));
    return re.match(s).hasMatch() && s != QStringLiteral(".") &&
           s != QStringLiteral("..");
}
/// 分支名:字母数字 . _ - /,不含 ..、不以 / 开头或结尾
bool valid_branch(const QString& s) {
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._/-]{1,255}$"));
    return re.match(s).hasMatch() && !s.contains(QStringLiteral("..")) &&
           !s.startsWith(QLatin1Char('/')) && !s.endsWith(QLatin1Char('/')) &&
           !s.contains(QStringLiteral("//"));
}

/// 社区条目只认 https(官方 feed 不受此限)
bool is_https_url(const QString& url) {
    const QUrl u(url);
    return u.scheme().toLower() == QStringLiteral("https") && !u.host().isEmpty();
}

/// 官方仓库:不进 topic 社区列表(官方条目只从官方 feed 陈列,不重复)
bool is_official_repo(const QString& full_name) {
    static const char* const kOfficial[] = {"aron566/BPLC_Plugin_Market",
                                            "aron566/HPLC_Wireshark"};
    for (const char* o : kOfficial)
        if (full_name.compare(QLatin1String(o), Qt::CaseInsensitive) == 0) return true;
    return false;
}

/// feed 至少是含 plugins 数组的对象(与镜像探活 looks_like_manifest 一致)
bool looks_like_feed(const QByteArray& body) {
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    return doc.isObject() && doc.object().value(QStringLiteral("plugins")).isArray();
}

QJsonObject read_cache_object(const QString& dir, const char* name) {
    const QByteArray raw = market_discovery::read_cache(dir, QString::fromLatin1(name));
    if (raw.isEmpty()) return {};
    const QJsonDocument doc = QJsonDocument::fromJson(raw);
    if (!doc.isObject()) return {};
    const QJsonObject o = doc.object();
    if (o.value(QStringLiteral("format")).toInt() != kCacheFormat) return {};
    return o;
}
}  // namespace

// ============================== 静态工具 ==============================

QString market_discovery::default_topic() {
    // 环境变量只要设置了就生效(空串=关闭),便于离线站点/测试一键关掉
    if (qEnvironmentVariableIsSet("BPLC_MARKET_TOPIC"))
        return qEnvironmentVariable("BPLC_MARKET_TOPIC").trimmed();
    return appcfg::plugin_market_topic();
}

bool market_discovery::is_valid_topic(const QString& topic) {
    static const QRegularExpression re(QStringLiteral("^[a-z0-9][a-z0-9-]{0,49}$"));
    return re.match(topic).hasMatch();
}

QString market_discovery::search_url(const QString& topic) {
    return QStringLiteral("https://api.github.com/search/repositories?q=topic:%1"
                          "&sort=stars&order=desc&per_page=%2")
        .arg(topic)
        .arg(kTopicPerPage);
}

QList<MarketTopicRepo> market_discovery::parse_search(const QByteArray& json,
                                                      QString* err, int cap) {
    QList<MarketTopicRepo> out;
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (err) *err = trl::L("GitHub 搜索结果解析错误：%1").arg(pe.errorString());
        return out;
    }
    const QJsonObject root = doc.object();
    if (!root.value(QStringLiteral("items")).isArray()) {
        // 错误响应形如 {"message": "...", "documentation_url": ...}
        if (err)
            *err = trl::L("GitHub 搜索结果解析错误：%1")
                       .arg(root.value(QStringLiteral("message")).toString(
                           QStringLiteral("no items")));
        return out;
    }
    QSet<QString> seen;
    for (const QJsonValue& iv : root.value(QStringLiteral("items")).toArray()) {
        const QJsonObject o = iv.toObject();
        // fork / 归档 / 禁用仓库不陈列(fork 多为原仓的复制,易被用来抢注同名)
        if (o.value(QStringLiteral("archived")).toBool() ||
            o.value(QStringLiteral("disabled")).toBool() ||
            o.value(QStringLiteral("fork")).toBool())
            continue;
        MarketTopicRepo r;
        r.owner = o.value(QStringLiteral("owner")).toObject()
                      .value(QStringLiteral("login")).toString();
        r.name = o.value(QStringLiteral("name")).toString();
        r.default_branch = o.value(QStringLiteral("default_branch")).toString();
        if (!valid_owner(r.owner) || !valid_repo_name(r.name) ||
            !valid_branch(r.default_branch)) {
            qWarning("[market] topic: skip repo with unsafe owner/name/branch");
            continue;
        }
        r.full_name = r.owner + QLatin1Char('/') + r.name;
        if (is_official_repo(r.full_name)) continue;
        if (seen.contains(r.full_name.toLower())) continue;
        seen.insert(r.full_name.toLower());
        // 主页地址自行拼接(不信任响应里的 html_url)
        r.html_url = QStringLiteral("https://github.com/") + r.full_name;
        r.stars = qMax(0, o.value(QStringLiteral("stargazers_count")).toInt());
        out.append(r);
    }
    // stars 多者在前(同名社区条目按此顺序取舍);同星数保持响应顺序
    std::stable_sort(out.begin(), out.end(),
                     [](const MarketTopicRepo& a, const MarketTopicRepo& b) {
                         return a.stars > b.stars;
                     });
    if (out.size() > cap) out = out.mid(0, cap);
    return out;
}

QString market_discovery::raw_market_url(const MarketTopicRepo& repo) {
    return QStringLiteral("https://raw.githubusercontent.com/%1/%2/%3/market.json")
        .arg(repo.owner, repo.name, repo.default_branch);
}

bool market_discovery::is_rate_limited(int http_status,
                                       const QByteArray& remaining_header,
                                       const QByteArray& body) {
    if (http_status == 429) return true;
    if (http_status != 403) return false;
    if (remaining_header.trimmed() == "0") return true;
    return body.toLower().contains("rate limit");
}

QList<MarketPlugin> market_discovery::parse_unofficial(const QByteArray& json,
                                                       const MarketTopicRepo& repo,
                                                       const QString& raw_url,
                                                       QStringList* dropped) {
    QList<MarketPlugin> out;
    if (!looks_like_feed(json)) {
        if (dropped) *dropped << QStringLiteral("*@%1: invalid market.json").arg(repo.full_name);
        return out;
    }
    QString err;
    const QList<MarketPlugin> parsed =
        PluginMarket::parse_feed(json, &err, raw_url, QString());   // 社区来源不走镜像
    if (!err.isEmpty()) {
        if (dropped) *dropped << QStringLiteral("*@%1: %2").arg(repo.full_name, err);
        return out;
    }
    for (MarketPlugin p : parsed) {
        if (!plugin_name_is_safe(p.name)) {
            if (dropped)
                *dropped << QStringLiteral("%1@%2: unsafe name").arg(p.name, repo.full_name);
            continue;
        }
        // 社区条目:只留可校验的版本(sha256 合法 + https 包地址)
        QList<MarketVersion> kept;
        for (const MarketVersion& v : p.versions)
            if (PluginMarket::is_sha256_hex(v.sha256) && is_https_url(v.url))
                kept.append(v);
        if (kept.isEmpty()) {
            if (dropped)
                *dropped << QStringLiteral("%1@%2: no version with valid sha256 and https url")
                                .arg(p.name, repo.full_name);
            continue;
        }
        p.versions = kept;
        p.origin = MarketOrigin::Unofficial;
        p.repo_url = repo.html_url;
        // 署名一律为仓库 owner:包自述的 author 可冒充,不予采信
        p.author = repo.owner;
        if (!p.readme_url.isEmpty() && !is_https_url(p.readme_url)) p.readme_url.clear();
        out.append(p);
    }
    return out;
}

QString market_discovery::entry_key(const MarketPlugin& p) {
    const QString repo = PluginMarket::origin_repo_of(p);
    return (repo.isEmpty() ? QStringLiteral("official") : repo.toLower()) +
           QLatin1Char('#') + p.name;
}

QList<MarketPlugin> market_discovery::merge(const QList<MarketPlugin>& official,
                                            const QList<MarketPlugin>& unofficial,
                                            QStringList* dropped) {
    QList<MarketPlugin> out = official;
    QSet<QString> official_names;
    QSet<QString> keys;
    for (const MarketPlugin& p : official) {
        official_names.insert(p.name);
        keys.insert(entry_key(p));
    }
    for (const MarketPlugin& p : unofficial) {
        // 官方同名:隐藏社区条目(官方优先);社区之间同名按来源仓库并列(键不同)
        QString why;
        if (official_names.contains(p.name))
            why = QStringLiteral("shadowed by official feed");
        else if (keys.contains(entry_key(p)))
            why = QStringLiteral("duplicate name in the same repo");
        if (!why.isEmpty()) {
            const QString line = QStringLiteral("%1@%2: %3")
                                     .arg(p.name, PluginMarket::origin_repo_of(p), why);
            qInfo("[market] topic: drop %s", qPrintable(line));
            if (dropped) *dropped << line;
            continue;
        }
        keys.insert(entry_key(p));
        out.append(p);
    }
    return out;
}

QString market_discovery::default_catalog_url() {
    return QString::fromLatin1(kOfficialCatalog);
}

QStringList market_discovery::catalog_urls() {
    const QString env = qEnvironmentVariable("BPLC_MARKET_CATALOG").trimmed();
    if (env.compare(QStringLiteral("off"), Qt::CaseInsensitive) == 0) return {};
    QStringList out;
    if (!env.isEmpty()) out << env;
    if (!out.contains(default_catalog_url())) out << default_catalog_url();
    return out;
}

bool market_discovery::is_official_catalog_url(const QString& url) {
    return url == default_catalog_url();
}

bool market_discovery::parse_catalog(const QByteArray& json, const QString& topic,
                                     qint64 now_secs, QList<MarketTopicRepo>* repos,
                                     QList<QByteArray>* feeds, QString* err) {
    auto fail = [err](const QString& why) {
        if (err) *err = trl::L("聚合目录无效：%1").arg(why);
        return false;
    };
    QJsonParseError pe;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject())
        return fail(QStringLiteral("not a JSON object"));
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("version")).toInt(-1) != kCatalogFormat)
        return fail(QStringLiteral("unsupported version"));
    if (root.value(QStringLiteral("topic")).toString() != topic)
        return fail(QStringLiteral("topic mismatch"));
    const QDateTime gen = QDateTime::fromString(
        root.value(QStringLiteral("generated")).toString(), Qt::ISODate);
    if (!gen.isValid()) return fail(QStringLiteral("missing generated time"));
    const qint64 age = now_secs - gen.toSecsSinceEpoch();
    if (age > kCatalogMaxAgeSecs) return fail(QStringLiteral("stale (older than 48 h)"));
    if (age < -kCatalogMaxSkewSecs) return fail(QStringLiteral("generated in the future"));
    const QJsonArray items = root.value(QStringLiteral("plugins")).toArray();
    if (items.isEmpty()) return fail(QStringLiteral("empty"));

    struct Item { MarketTopicRepo repo; QByteArray feed; };
    QList<Item> ok;
    QSet<QString> seen;
    for (const QJsonValue& iv : items) {
        const QJsonObject o = iv.toObject();
        const QStringList seg = o.value(QStringLiteral("repo")).toString().split(QLatin1Char('/'));
        if (seg.size() != 2) continue;
        MarketTopicRepo r;
        r.owner = seg[0];
        r.name = seg[1];
        r.default_branch = o.value(QStringLiteral("default_branch")).toString();
        // 与实时发现同一规则:owner/name/branch 白名单,owner 字段须与 repo 一致
        if (!valid_owner(r.owner) || !valid_repo_name(r.name) ||
            !valid_branch(r.default_branch) ||
            o.value(QStringLiteral("owner")).toString().compare(r.owner, Qt::CaseInsensitive) != 0) {
            qWarning("[market] catalog: skip entry with unsafe repo/owner/branch");
            continue;
        }
        r.full_name = r.owner + QLatin1Char('/') + r.name;
        if (is_official_repo(r.full_name) || seen.contains(r.full_name.toLower())) continue;
        // 来源地址必须由 repo 推出,不采信目录里任意写的地址
        if (o.value(QStringLiteral("source")).toString() != raw_market_url(r)) {
            qWarning("[market] catalog: skip %s, source not derived from repo",
                     qPrintable(r.full_name));
            continue;
        }
        if (!o.value(QStringLiteral("entries")).isArray()) continue;
        seen.insert(r.full_name.toLower());
        r.html_url = QStringLiteral("https://github.com/") + r.full_name;
        r.stars = qMax(0, o.value(QStringLiteral("stars")).toInt());
        r.pushed = o.value(QStringLiteral("pushed")).toString();
        const QJsonObject feed{{QStringLiteral("version"), 1},
                               {QStringLiteral("plugins"), o.value(QStringLiteral("entries"))}};
        ok.append(Item{r, QJsonDocument(feed).toJson(QJsonDocument::Compact)});
    }
    if (ok.isEmpty()) return fail(QStringLiteral("no valid repository"));
    std::stable_sort(ok.begin(), ok.end(),
                     [](const Item& a, const Item& b) { return a.repo.stars > b.repo.stars; });
    if (ok.size() > kTopicMaxRepos) ok = ok.mid(0, kTopicMaxRepos);
    for (const Item& it : ok) {
        if (repos) repos->append(it.repo);
        if (feeds) feeds->append(it.feed);
    }
    return true;
}

QString market_discovery::cache_dir() {
    const QByteArray env = qgetenv("BPLC_MARKET_CACHE_DIR");
    if (!env.isEmpty()) return QString::fromLocal8Bit(env);
    // 与插件公共环境变量 BPLC_DATA_DIR 同一位置(见 common/plugin_env.h)
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) +
           QStringLiteral("/market-cache");
}

bool market_discovery::write_cache(const QString& dir, const QString& file_name,
                                   const QByteArray& data, QString* err) {
    if (!QDir().mkpath(dir)) {
        if (err) *err = QStringLiteral("cannot create %1").arg(dir);
        return false;
    }
    // QSaveFile:写临时文件,commit 时原子改名,中途崩溃不留半截缓存
    QSaveFile f(QDir(dir).filePath(file_name));
    if (!f.open(QIODevice::WriteOnly) || f.write(data) != data.size() || !f.commit()) {
        if (err) *err = f.errorString();
        return false;
    }
    return true;
}

QByteArray market_discovery::read_cache(const QString& dir, const QString& file_name) {
    QFile f(QDir(dir).filePath(file_name));
    if (!f.open(QIODevice::ReadOnly)) return {};
    // topic 缓存最多 kTopicMaxRepos 个 ≤1 MiB 的 feed;超出视为异常文件不读
    if (f.size() > (kTopicMaxRepos + 1) * kMaxRepoFeedBytes) return {};
    return f.readAll();
}

QByteArray market_discovery::embedded_feed() {
    QFile f(QString::fromLatin1(kEmbeddedFeed));
    if (!f.open(QIODevice::ReadOnly)) return {};
    return f.readAll();
}

// ============================== MarketLoader ==============================

/// 一轮加载的状态(按值共享给异步回调;generation 不符即作废)
struct MarketLoader::Run {
    quint64 gen = 0;
    QStringList catalogs;   ///< 依次尝试的聚合目录地址
    QString feed_url;
    bool    force = false;
    QString cache_dir;
    QString topic;
    QString mirror_prefix;
    MarketLoadResult result;
    QList<MarketPlugin> official;
    QList<MarketPlugin> unofficial;
    // topic 远端
    QList<MarketTopicRepo> repos;
    int next = 0;
    int in_flight = 0;
    int done = 0;
    QVector<QList<MarketPlugin>> per_repo;
    QVector<QJsonObject> cache_entries;
    QStringList dropped;
};

MarketLoader::MarketLoader(QObject* parent) : QObject(parent) {
    qRegisterMetaType<MarketLoadResult>("MarketLoadResult");
}

MarketLoader::~MarketLoader() = default;

QString MarketLoader::effective_cache_dir() const {
    return cache_dir_override.isEmpty() ? market_discovery::cache_dir()
                                        : cache_dir_override;
}

MarketFetchFn MarketLoader::default_fetcher() {
    if (!m_nam) m_nam = new QNetworkAccessManager(this);
    QPointer<MarketLoader> self(this);
    return [self](const QString& url,
                  std::function<void(const MarketFetchResult&)> done) {
        if (!self) return;
        if (!PluginMarket::is_allowed_text_url(url)) {
            QMetaObject::invokeMethod(self, [done]() {
                MarketFetchResult r;
                r.error = trl::L("不支持的链接类型");
                done(r);
            }, Qt::QueuedConnection);
            return;
        }
        QNetworkRequest req{QUrl(url)};
        req.setHeader(QNetworkRequest::UserAgentHeader,
                      QStringLiteral("BPLC_STA_Monitor/") +
                          QCoreApplication::applicationVersion());
        if (QUrl(url).host() == QStringLiteral("api.github.com")) {
            req.setRawHeader("Accept", "application/vnd.github+json");
            req.setRawHeader("X-GitHub-Api-Version", "2022-11-28");
        }
        req.setTransferTimeout(20000);
        QNetworkReply* rep = self->m_nam->get(req);
        // 聚合目录(最多 50 个仓库的 feed 合在一起)上限放宽到 8 MiB;其余 1 MiB
        const bool catalog = url.endsWith(QStringLiteral("/community.json")) ||
                             market_discovery::catalog_urls().contains(url);
        netcap::cap_reply_size(rep, catalog ? market_discovery::kMaxCatalogBytes
                                            : market_discovery::kMaxRepoFeedBytes);
        QObject::connect(rep, &QNetworkReply::finished, self, [rep, done]() {
            rep->deleteLater();
            MarketFetchResult r;
            r.http_status =
                rep->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (netcap::size_exceeded(rep)) {
                r.error = trl::L("文本超出大小上限");
                done(r);
                return;
            }
            r.body = rep->readAll();
            if (rep->error() != QNetworkReply::NoError) {
                r.error = rep->errorString();
                r.rate_limited = market_discovery::is_rate_limited(
                    r.http_status, rep->rawHeader("x-ratelimit-remaining"), r.body);
                r.rate_reset = QString::fromLatin1(rep->rawHeader("x-ratelimit-reset"));
                if (r.rate_limited) r.error = trl::L("GitHub 接口限流");
                done(r);
                return;
            }
            r.ok = true;
            done(r);
        });
    };
}

MarketFetchFn MarketLoader::default_official_fetcher() {
    MarketFetchFn plain = default_fetcher();
    QPointer<MarketLoader> self(this);
    return [self, plain](const QString& url,
                         std::function<void(const MarketFetchResult&)> done) {
        if (!self) return;
        // 与应用更新同一镜像策略(mirror_mode/mirror_list)
        auto* resolver = new UpdateMirrorResolver(self);
        QObject::connect(resolver, &UpdateMirrorResolver::resolved, self,
                         [resolver, plain, done](const QString& effective_url,
                                                 const QString& mirror_prefix) {
            resolver->deleteLater();
            plain(effective_url, [done, mirror_prefix](const MarketFetchResult& r0) {
                MarketFetchResult r = r0;
                r.mirror_prefix = mirror_prefix;
                done(r);
            });
        });
        resolver->resolve(url, QStringLiteral("plugins"));
    };
}

void MarketLoader::load(const QString& feed_url, bool force_remote) {
    if (!fetcher) fetcher = default_fetcher();
    if (!official_fetcher) official_fetcher = default_official_fetcher();
    auto run = std::make_shared<Run>();
    run->gen = ++m_generation;
    run->feed_url = feed_url;
    run->force = force_remote;
    run->cache_dir = effective_cache_dir();
    run->topic = topic_overridden ? topic_override.trimmed()
                                  : market_discovery::default_topic();
    run->result.topic = run->topic;
    m_max_in_flight = 0;
    load_official(run);
}

void MarketLoader::load_official(const std::shared_ptr<Run>& run) {
    QPointer<MarketLoader> self(this);
    official_fetcher(run->feed_url, [self, run](const MarketFetchResult& r) {
        if (!self || run->gen != self->m_generation) return;
        QString err = r.error;
        if (r.ok) {
            QString perr;
            QList<MarketPlugin> list;
            if (looks_like_feed(r.body))
                list = PluginMarket::parse_feed(r.body, &perr, run->feed_url,
                                                r.mirror_prefix);
            else
                perr = trl::L("插件列表格式无效");
            if (perr.isEmpty()) {
                run->official = list;
                run->mirror_prefix = r.mirror_prefix;
                run->result.official_tier = MarketTier::Remote;
                // 远端成功即刷新缓存(包一层元信息,feed 原样保存)
                const QJsonObject wrap{
                    {QStringLiteral("format"), kCacheFormat},
                    {QStringLiteral("fetched_at"),
                     double(QDateTime::currentSecsSinceEpoch())},
                    {QStringLiteral("source"), run->feed_url},
                    {QStringLiteral("mirror_prefix"), r.mirror_prefix},
                    {QStringLiteral("feed"), QJsonDocument::fromJson(r.body).object()}};
                QString werr;
                if (!market_discovery::write_cache(
                        run->cache_dir, QString::fromLatin1(kOfficialCacheFile),
                        QJsonDocument(wrap).toJson(QJsonDocument::Compact), &werr))
                    qWarning("[market] official cache write failed: %s", qPrintable(werr));
                self->load_topic(run);
                return;
            }
            err = perr;
        }
        run->result.official_error = err;
        qWarning("[market] official feed remote failed (%s), falling back",
                 qPrintable(err));
        // 回落 1:磁盘缓存
        const QJsonObject c = read_cache_object(run->cache_dir, kOfficialCacheFile);
        if (c.value(QStringLiteral("feed")).isObject()) {
            const QByteArray feed =
                QJsonDocument(c.value(QStringLiteral("feed")).toObject()).toJson();
            QString perr;
            // source 固定为本次请求的官方地址,不取缓存文件里的值(缓存可被本地改写)
            const QString src = run->feed_url;
            const QString mp = c.value(QStringLiteral("mirror_prefix")).toString();
            const QList<MarketPlugin> list = PluginMarket::parse_feed(feed, &perr, src, mp);
            if (perr.isEmpty() && looks_like_feed(feed)) {
                run->official = list;
                run->mirror_prefix = mp;
                run->result.official_tier = MarketTier::Cache;
                self->load_topic(run);
                return;
            }
        }
        // 回落 2:编译进来的内置副本(source 记为官方默认地址,来源标签仍显示官方市场)
        const QByteArray emb = market_discovery::embedded_feed();
        QString perr;
        const QList<MarketPlugin> list = PluginMarket::parse_feed(
            emb, &perr,
            QStringLiteral("https://raw.githubusercontent.com/aron566/"
                           "BPLC_Plugin_Market/main/market.json"));
        if (!emb.isEmpty() && perr.isEmpty()) {
            run->official = list;
            run->result.official_tier = MarketTier::Embedded;
        } else {
            run->result.official_tier = MarketTier::None;
        }
        self->load_topic(run);
    });
}

void MarketLoader::load_topic(const std::shared_ptr<Run>& run) {
    if (run->topic.isEmpty()) {
        run->result.topic_tier = MarketTier::Disabled;
        finish(run);
        return;
    }
    if (!market_discovery::is_valid_topic(run->topic)) {
        qWarning("[market] invalid topic \"%s\", community discovery disabled",
                 qPrintable(run->topic));
        run->result.topic_tier = MarketTier::Disabled;
        run->result.topic_error = trl::L("无效的 topic：%1").arg(run->topic);
        finish(run);
        return;
    }
    // 1. 聚合目录(官方仓库 dist/community.json);BPLC_MARKET_CATALOG=off 跳过
    run->catalogs = market_discovery::catalog_urls();
    if (run->catalogs.isEmpty()) run->result.catalog_error = QStringLiteral("off");
    try_catalog(run, 0);
}

void MarketLoader::try_catalog(const std::shared_ptr<Run>& run, int index) {
    if (index >= run->catalogs.size()) {
        load_topic_live(run);   // 2. 聚合目录都不可用 → 实时 GitHub 搜索
        return;
    }
    const QString url = run->catalogs[index];
    // 镜像只用于官方仓库的聚合目录(与官方 feed 同一前缀);自定义地址原样请求
    const QString fetch_url = market_discovery::is_official_catalog_url(url)
                                  ? PluginMarket::resolve_market_url(url, run->mirror_prefix)
                                  : url;
    QPointer<MarketLoader> self(this);
    fetcher(fetch_url, [self, run, index, url](const MarketFetchResult& r) {
        if (!self || run->gen != self->m_generation) return;
        QString err = r.error;
        QList<MarketTopicRepo> repos;
        QList<QByteArray> feeds;
        if (r.ok &&
            market_discovery::parse_catalog(r.body, run->topic,
                                            QDateTime::currentSecsSinceEpoch(), &repos,
                                            &feeds, &err)) {
            QJsonArray entries;
            for (int i = 0; i < repos.size(); ++i) {
                const MarketTopicRepo& repo = repos[i];
                run->unofficial += market_discovery::parse_unofficial(
                    feeds[i], repo, market_discovery::raw_market_url(repo), &run->dropped);
                entries.append(QJsonObject{
                    {QStringLiteral("owner"), repo.owner},
                    {QStringLiteral("name"), repo.name},
                    {QStringLiteral("default_branch"), repo.default_branch},
                    {QStringLiteral("stars"), repo.stars},
                    {QStringLiteral("feed"), QJsonDocument::fromJson(feeds[i]).object()}});
            }
            run->result.catalog_url = url;
            run->result.catalog_error.clear();
            run->result.topic_repo_count = repos.size();
            run->result.topic_tier = MarketTier::Remote;
            run->result.topic_source = MarketTopicSource::Catalog;
            self->m_last_topic = run->unofficial;
            self->write_topic_cache(run, entries, QStringLiteral("catalog"));
            self->finish(run);
            return;
        }
        if (err.isEmpty()) err = QStringLiteral("fetch failed");
        run->result.catalog_error = err;
        qWarning("[market] catalog %s unusable (%s), trying next source",
                 qPrintable(url), qPrintable(err));
        self->try_catalog(run, index + 1);
    });
}

void MarketLoader::load_topic_live(const std::shared_ptr<Run>& run) {
    // 未强制刷新且缓存在 TTL 内:直接用缓存,不打 GitHub API(匿名 10 次/分钟)
    if (!run->force) {
        const QJsonObject c = read_cache_object(run->cache_dir, kTopicCacheFile);
        const qint64 age = QDateTime::currentSecsSinceEpoch() -
                           qint64(c.value(QStringLiteral("fetched_at")).toDouble());
        if (!c.isEmpty() && c.value(QStringLiteral("topic")).toString() == run->topic &&
            age >= 0 && age < topic_ttl_secs) {
            topic_from_cache_or_keep(run, QString(), false);
            return;
        }
    }
    QPointer<MarketLoader> self(this);
    fetcher(market_discovery::search_url(run->topic),
            [self, run](const MarketFetchResult& r) {
        if (!self || run->gen != self->m_generation) return;
        if (!r.ok) {
            qWarning("[market] topic search failed (%s)%s", qPrintable(r.error),
                     r.rate_limited ? " [rate limited]" : "");
            self->topic_from_cache_or_keep(run, r.error, r.rate_limited);
            return;
        }
        QString err;
        run->repos = market_discovery::parse_search(r.body, &err);
        if (!err.isEmpty()) {
            self->topic_from_cache_or_keep(run, err, false);
            return;
        }
        self->fetch_repos(run);
    });
}

void MarketLoader::topic_from_cache_or_keep(const std::shared_ptr<Run>& run,
                                            const QString& reason,
                                            bool rate_limited) {
    run->result.topic_error = reason;
    run->result.topic_rate_limited = rate_limited;
    const QJsonObject c = read_cache_object(run->cache_dir, kTopicCacheFile);
    if (!c.isEmpty() && c.value(QStringLiteral("topic")).toString() == run->topic) {
        int repos = 0;
        for (const QJsonValue& ev : c.value(QStringLiteral("repos")).toArray()) {
            const QJsonObject e = ev.toObject();
            MarketTopicRepo repo;
            repo.owner = e.value(QStringLiteral("owner")).toString();
            repo.name = e.value(QStringLiteral("name")).toString();
            repo.default_branch = e.value(QStringLiteral("default_branch")).toString();
            // 缓存同样不可信(本地可被改写):按远端同一规则复核
            if (!valid_owner(repo.owner) || !valid_repo_name(repo.name) ||
                !valid_branch(repo.default_branch))
                continue;
            repo.full_name = repo.owner + QLatin1Char('/') + repo.name;
            repo.html_url = QStringLiteral("https://github.com/") + repo.full_name;
            const QByteArray feed =
                QJsonDocument(e.value(QStringLiteral("feed")).toObject()).toJson();
            run->unofficial += market_discovery::parse_unofficial(
                feed, repo, market_discovery::raw_market_url(repo), &run->dropped);
            ++repos;
        }
        run->result.topic_repo_count = repos;
        run->result.topic_tier = MarketTier::Cache;
        run->result.topic_source = MarketTopicSource::Cache;
        finish(run);
        return;
    }
    if (!m_last_topic.isEmpty()) {
        // 无磁盘缓存(如缓存目录不可写):保留本会话上次结果,不清空列表
        run->unofficial = m_last_topic;
        run->result.topic_tier = MarketTier::Cache;
        run->result.topic_source = MarketTopicSource::Session;
    } else {
        run->result.topic_tier = MarketTier::None;
    }
    finish(run);
}

void MarketLoader::fetch_repos(const std::shared_ptr<Run>& run) {
    run->per_repo.resize(run->repos.size());
    run->cache_entries.resize(run->repos.size());
    if (run->repos.isEmpty()) {
        finish_topic_remote(run);
        return;
    }
    pump_repos(run);
}

void MarketLoader::pump_repos(const std::shared_ptr<Run>& run) {
    while (run->in_flight < market_discovery::kTopicMaxConcurrent &&
           run->next < run->repos.size()) {
        const int idx = run->next++;
        ++run->in_flight;
        m_max_in_flight = qMax(m_max_in_flight, run->in_flight);
        const MarketTopicRepo repo = run->repos[idx];
        const QString raw = market_discovery::raw_market_url(repo);
        // 社区来源不走镜像:只请求官方 raw 地址(镜像可同改 feed 与 sha256)
        QPointer<MarketLoader> self(this);
        fetcher(raw, [self, run, idx, repo, raw](const MarketFetchResult& r) {
            if (!self || run->gen != self->m_generation) return;
            --run->in_flight;
            ++run->done;
            if (r.ok) {
                run->per_repo[idx] = market_discovery::parse_unofficial(
                    r.body, repo, raw, &run->dropped);
                if (looks_like_feed(r.body)) {
                    run->cache_entries[idx] = QJsonObject{
                        {QStringLiteral("owner"), repo.owner},
                        {QStringLiteral("name"), repo.name},
                        {QStringLiteral("default_branch"), repo.default_branch},
                        {QStringLiteral("stars"), repo.stars},
                        {QStringLiteral("feed"), QJsonDocument::fromJson(r.body).object()}};
                }
            } else {
                qInfo("[market] topic: %s has no usable market.json (%s)",
                      qPrintable(repo.full_name), qPrintable(r.error));
            }
            if (run->done >= run->repos.size())
                self->finish_topic_remote(run);
            else
                self->pump_repos(run);
        });
    }
}

void MarketLoader::finish_topic_remote(const std::shared_ptr<Run>& run) {
    QJsonArray entries;
    int repos = 0;
    for (int i = 0; i < run->repos.size(); ++i) {
        run->unofficial += run->per_repo[i];
        if (!run->cache_entries[i].isEmpty()) {
            entries.append(run->cache_entries[i]);
            ++repos;
        }
    }
    run->result.topic_repo_count = repos;
    run->result.topic_tier = MarketTier::Remote;
    run->result.topic_source = MarketTopicSource::Live;
    m_last_topic = run->unofficial;
    write_topic_cache(run, entries, QStringLiteral("search"));
    finish(run);
}

void MarketLoader::write_topic_cache(const std::shared_ptr<Run>& run,
                                     const QJsonArray& entries, const QString& via) {
    const QJsonObject wrap{
        {QStringLiteral("format"), kCacheFormat},
        {QStringLiteral("fetched_at"), double(QDateTime::currentSecsSinceEpoch())},
        {QStringLiteral("topic"), run->topic},
        {QStringLiteral("via"), via},
        {QStringLiteral("repos"), entries}};
    QString werr;
    if (!market_discovery::write_cache(run->cache_dir,
                                       QString::fromLatin1(kTopicCacheFile),
                                       QJsonDocument(wrap).toJson(QJsonDocument::Compact),
                                       &werr))
        qWarning("[market] topic cache write failed: %s", qPrintable(werr));
}

void MarketLoader::finish(const std::shared_ptr<Run>& run) {
    if (run->gen != m_generation) return;
    if (run->result.topic_tier == MarketTier::Cache && run->result.topic_error.isEmpty())
        m_last_topic = run->unofficial;
    run->result.plugins =
        market_discovery::merge(run->official, run->unofficial, &run->dropped);
    run->result.dropped = run->dropped;
    qInfo("[market] loaded: official=%d (tier %d), community=%d from %d repos (tier %d, source %d)",
          int(run->official.size()), int(run->result.official_tier),
          int(run->result.plugins.size() - run->official.size()),
          run->result.topic_repo_count, int(run->result.topic_tier),
          int(run->result.topic_source));
    emit loaded(run->result);
}
