/// @file server_config.cpp
/// @brief MCP 服务器配置加载与登录准入判定
#include "server_config.h"

#include <QCryptographicHash>
#include <QFile>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRandomGenerator>
#include <QSaveFile>

#include <cstring>

bool ServerConfig::listen_is_loopback() const {
    if (listen_address == QLatin1String("localhost")) return true;
    const QHostAddress addr(listen_address);
    return !addr.isNull() && addr.isLoopback();
}

namespace {
/// @brief IP 归一:去掉 IPv4-mapped IPv6 前缀,使名单条目与对端地址同形比对
QString normalize_ip(const QString& ip) {
    const QString prefix = QStringLiteral("::ffff:");
    return ip.startsWith(prefix) ? ip.mid(prefix.size()) : ip;
}

QStringList json_string_list(const QJsonObject& obj, const QString& key) {
    QStringList out;
    for (const QJsonValue& v : obj.value(key).toArray())
        if (v.isString() && !v.toString().isEmpty()) out.append(v.toString());
    return out;
}

// 带盐密码哈希:pbkdf2-sha256$<迭代次数>$<盐 hex>$<派生密钥 hex>。
// QPasswordDigestor 在 QtNetwork 而非 QtCore,此处以 QCryptographicHash
// 手工实现 HMAC-SHA256 与 PBKDF2。
constexpr int kPbkdf2Iterations = 210000;
constexpr int kPbkdf2MaxIterations = 10000000;  // 防已存串迭代数过大拖死登录
constexpr int kPbkdf2SaltBytes = 16;
constexpr int kPbkdf2HashBytes = 32;
constexpr int kSha256BlockBytes = 64;
constexpr int kSha256HashBytes = 32;

QByteArray sha256(const QByteArray& data) {
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

/// @brief HMAC-SHA256 的内外填充块(密钥固定时只算一次,供 PBKDF2 迭代复用)
void hmac_sha256_pads(const QByteArray& key, QByteArray& ipad, QByteArray& opad) {
    QByteArray k = key.size() > kSha256BlockBytes ? sha256(key) : key;
    k.resize(kSha256BlockBytes, char(0));  // 不足补零(单参 resize 不清零)
    ipad = QByteArray(kSha256BlockBytes, char(0x36));
    opad = QByteArray(kSha256BlockBytes, char(0x5c));
    for (int i = 0; i < kSha256BlockBytes; ++i) {
        ipad[i] = char(quint8(ipad[i]) ^ quint8(k[i]));
        opad[i] = char(quint8(opad[i]) ^ quint8(k[i]));
    }
}

QByteArray hmac_sha256(const QByteArray& ipad, const QByteArray& opad,
                       const QByteArray& message) {
    QCryptographicHash inner(QCryptographicHash::Sha256);
    inner.addData(ipad);
    inner.addData(message);
    QCryptographicHash outer(QCryptographicHash::Sha256);
    outer.addData(opad);
    outer.addData(inner.resultView());
    return QByteArray(outer.resultView());
}

QByteArray pbkdf2_hmac_sha256(const QByteArray& password, const QByteArray& salt,
                              int iterations, int dk_len) {
    QByteArray ipad;
    QByteArray opad;
    hmac_sha256_pads(password, ipad, opad);
    QByteArray derived;
    derived.reserve(dk_len);
    for (quint32 block = 1; derived.size() < dk_len; ++block) {
        QByteArray block_index(4, char(0));
        block_index[0] = char((block >> 24) & 0xff);
        block_index[1] = char((block >> 16) & 0xff);
        block_index[2] = char((block >> 8) & 0xff);
        block_index[3] = char(block & 0xff);
        QByteArray u = hmac_sha256(ipad, opad, salt + block_index);
        QByteArray t = u;
        for (int i = 1; i < iterations; ++i) {
            u = hmac_sha256(ipad, opad, u);
            for (int j = 0; j < kSha256HashBytes; ++j)
                t[j] = char(quint8(t[j]) ^ quint8(u[j]));
        }
        derived += t;
    }
    derived.truncate(dk_len);
    return derived;
}

/// @brief 定长比较(长度不同亦扫完较短者,不因首个不同字节早退)
bool constant_time_equals(const QByteArray& a, const QByteArray& b) {
    quint8 diff = a.size() == b.size() ? quint8(0) : quint8(1);
    const int n = qMin(a.size(), b.size());
    for (int i = 0; i < n; ++i)
        diff |= quint8(quint8(a[i]) ^ quint8(b[i]));
    return diff == 0;
}

bool is_hex_string(const QString& s) {
    if (s.isEmpty() || s.size() % 2 != 0) return false;
    for (const QChar c : s) {
        const bool digit = c >= QLatin1Char('0') && c <= QLatin1Char('9');
        const bool lower = c >= QLatin1Char('a') && c <= QLatin1Char('f');
        const bool upper = c >= QLatin1Char('A') && c <= QLatin1Char('F');
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

// 校验成功缓存:已存哈希串(含盐与迭代数) -> SHA-256(已验证明文)。
// 只缓存成功结果,错密码永远走完整 PBKDF2(配合限流与异步校验)。
// 摘要是密码等价物但仅存进程内存、不落盘不入日志;条数有界,
// 满时整体清空(连接密码+管理密码常态仅两条)。
constexpr int kPasswordCacheMaxEntries = 16;
QMutex g_password_cache_mutex;
QHash<QString, QByteArray> g_password_cache;

void password_cache_store(const QString& stored, const QString& password) {
    QMutexLocker lock(&g_password_cache_mutex);
    if (g_password_cache.size() >= kPasswordCacheMaxEntries
        && !g_password_cache.contains(stored))
        g_password_cache.clear();
    g_password_cache[stored] = sha256(password.toUtf8());
}
}  // namespace

bool password_matches_cached(const QString& password, const QString& stored,
                             bool& hit) {
    const QString s = stored.trimmed();
    QByteArray cached;
    {
        QMutexLocker lock(&g_password_cache_mutex);
        auto it = g_password_cache.find(s);
        hit = it != g_password_cache.end();
        if (hit) cached = it.value();
    }
    if (!hit) return false;
    return constant_time_equals(sha256(password.toUtf8()), cached);
}

bool ServerConfig::list_matches(const QStringList& list, const QString& username,
                                const QString& ip) {
    const QString nip = normalize_ip(ip);
    for (const QString& entry : list) {
        if (entry == username) return true;
        if (normalize_ip(entry) == nip) return true;
    }
    return false;
}

bool ServerConfig::login_allowed(const QString& username, const QString& ip,
                                 QString* reason) const {
    if (list_matches(blacklist, username, ip)) {
        if (reason) *reason = QStringLiteral("blacklisted");
        return false;
    }
    if (whitelist_enabled && !list_matches(whitelist, username, ip)) {
        if (reason) *reason = QStringLiteral("not in whitelist");
        return false;
    }
    return true;
}

bool load_server_config(const QString& path, ServerConfig& cfg, QString& error) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        error = QStringLiteral("cannot open config file: %1").arg(f.errorString());
        return false;
    }
    QJsonParseError parse_err;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &parse_err);
    if (doc.isNull() || !doc.isObject()) {
        error = QStringLiteral("config is not a JSON object: %1")
                    .arg(parse_err.errorString());
        return false;
    }
    const QJsonObject o = doc.object();
    if (o.contains(QStringLiteral("listen_address")))
        cfg.listen_address = o.value(QStringLiteral("listen_address")).toString();
    if (o.contains(QStringLiteral("port")))
        cfg.port = quint16(o.value(QStringLiteral("port")).toInt());
    if (o.contains(QStringLiteral("password_hash")))
        // 哈希串原样保留(仅去首尾空白):新格式含 $ 分隔与迭代数,不可盲目小写化
        cfg.password_hash = o.value(QStringLiteral("password_hash")).toString().trimmed();
    if (o.contains(QStringLiteral("password"))) {
        // 明文密码字段仅为本地调试方便,正式部署请用 password_hash
        cfg.password_hash = password_hash_of(o.value(QStringLiteral("password")).toString());
    }
    if (o.contains(QStringLiteral("admin_password_hash")))
        cfg.admin_password_hash = o.value(QStringLiteral("admin_password_hash")).toString().trimmed();
    if (o.contains(QStringLiteral("admin_password")))
        cfg.admin_password_hash = password_hash_of(o.value(QStringLiteral("admin_password")).toString());
    if (o.contains(QStringLiteral("docs_dir")))
        cfg.docs_dir = o.value(QStringLiteral("docs_dir")).toString();
    if (o.contains(QStringLiteral("admin_ticket")))
        cfg.admin_ticket = o.value(QStringLiteral("admin_ticket")).toString();
    if (o.contains(QStringLiteral("tls_cert_path")))
        cfg.tls_cert_path = o.value(QStringLiteral("tls_cert_path")).toString();
    if (o.contains(QStringLiteral("tls_key_path")))
        cfg.tls_key_path = o.value(QStringLiteral("tls_key_path")).toString();
    if (o.contains(QStringLiteral("allow_plain_external")))
        cfg.allow_plain_external = o.value(QStringLiteral("allow_plain_external")).toBool();
    if (o.contains(QStringLiteral("allowed_dirs")))
        cfg.allowed_dirs = json_string_list(o, QStringLiteral("allowed_dirs"));
    if (o.contains(QStringLiteral("allowed_hosts")))
        cfg.allowed_hosts = json_string_list(o, QStringLiteral("allowed_hosts"));
    if (o.contains(QStringLiteral("blacklist")))
        cfg.blacklist = json_string_list(o, QStringLiteral("blacklist"));
    if (o.contains(QStringLiteral("whitelist_enabled")))
        cfg.whitelist_enabled = o.value(QStringLiteral("whitelist_enabled")).toBool();
    if (o.contains(QStringLiteral("whitelist")))
        cfg.whitelist = json_string_list(o, QStringLiteral("whitelist"));
    if (o.contains(QStringLiteral("language")))
        cfg.language = o.value(QStringLiteral("language")).toString();
    if (o.contains(QStringLiteral("session_idle_timeout_sec")))
        cfg.session_idle_timeout_sec = o.value(QStringLiteral("session_idle_timeout_sec")).toInt();
    if (o.contains(QStringLiteral("login_max_failures")))
        cfg.login_max_failures = o.value(QStringLiteral("login_max_failures")).toInt();
    if (o.contains(QStringLiteral("login_lockout_sec")))
        cfg.login_lockout_sec = o.value(QStringLiteral("login_lockout_sec")).toInt();
    if (o.contains(QStringLiteral("max_capture_bytes")))
        cfg.max_capture_bytes = o.value(QStringLiteral("max_capture_bytes")).toInteger();
    if (o.contains(QStringLiteral("max_capture_frames")))
        cfg.max_capture_frames = o.value(QStringLiteral("max_capture_frames")).toInt();
    if (o.contains(QStringLiteral("max_capture_memory_bytes")))
        cfg.max_capture_memory_bytes
            = o.value(QStringLiteral("max_capture_memory_bytes")).toInteger();
    if (o.contains(QStringLiteral("max_total_capture_memory_bytes")))
        cfg.max_total_capture_memory_bytes
            = o.value(QStringLiteral("max_total_capture_memory_bytes"))
                  .toInteger();
    if (o.contains(QStringLiteral("spill_to_disk")))
        cfg.spill_to_disk = o.value(QStringLiteral("spill_to_disk")).toBool();
    if (o.contains(QStringLiteral("spill_dir")))
        cfg.spill_dir = o.value(QStringLiteral("spill_dir")).toString();
    if (o.contains(QStringLiteral("max_spill_bytes")))
        cfg.max_spill_bytes = o.value(QStringLiteral("max_spill_bytes")).toInteger();
    if (o.contains(QStringLiteral("max_connections")))
        cfg.max_connections = o.value(QStringLiteral("max_connections")).toInt();
    if (o.contains(QStringLiteral("max_sessions")))
        cfg.max_sessions = o.value(QStringLiteral("max_sessions")).toInt();
    if (o.contains(QStringLiteral("unauth_session_idle_timeout_sec")))
        cfg.unauth_session_idle_timeout_sec
            = o.value(QStringLiteral("unauth_session_idle_timeout_sec")).toInt();
    if (o.contains(QStringLiteral("max_unauth_sessions_per_ip")))
        cfg.max_unauth_sessions_per_ip
            = o.value(QStringLiteral("max_unauth_sessions_per_ip")).toInt();
    cfg.config_path = path;
    return true;
}

bool save_server_config(const QString& path, const ServerConfig& cfg,
                        QString& error) {
    // 保留未知键:先读旧文件对象,再覆盖已知键
    QJsonObject o;
    QFile old(path);
    if (old.open(QIODevice::ReadOnly)) {
        const QJsonDocument doc = QJsonDocument::fromJson(old.readAll());
        if (doc.isObject()) o = doc.object();
    }
    auto str_list = [](const QStringList& list) {
        QJsonArray arr;
        for (const QString& v : list) arr.append(v);
        return arr;
    };
    o[QStringLiteral("listen_address")] = cfg.listen_address;
    o[QStringLiteral("port")] = int(cfg.port);
    o[QStringLiteral("password_hash")] = cfg.password_hash;
    o[QStringLiteral("admin_password_hash")] = cfg.admin_password_hash;
    o[QStringLiteral("docs_dir")] = cfg.docs_dir;
    o[QStringLiteral("tls_cert_path")] = cfg.tls_cert_path;
    o[QStringLiteral("tls_key_path")] = cfg.tls_key_path;
    o[QStringLiteral("allow_plain_external")] = cfg.allow_plain_external;
    o[QStringLiteral("allowed_dirs")] = str_list(cfg.allowed_dirs);
    o[QStringLiteral("allowed_hosts")] = str_list(cfg.allowed_hosts);
    o[QStringLiteral("blacklist")] = str_list(cfg.blacklist);
    o[QStringLiteral("whitelist_enabled")] = cfg.whitelist_enabled;
    o[QStringLiteral("whitelist")] = str_list(cfg.whitelist);
    o[QStringLiteral("language")] = cfg.language;
    o[QStringLiteral("session_idle_timeout_sec")] = cfg.session_idle_timeout_sec;
    o[QStringLiteral("login_max_failures")] = cfg.login_max_failures;
    o[QStringLiteral("login_lockout_sec")] = cfg.login_lockout_sec;
    o[QStringLiteral("max_capture_bytes")] = cfg.max_capture_bytes;
    o[QStringLiteral("max_capture_frames")] = cfg.max_capture_frames;
    o[QStringLiteral("max_capture_memory_bytes")]
        = cfg.max_capture_memory_bytes;
    o[QStringLiteral("max_total_capture_memory_bytes")]
        = cfg.max_total_capture_memory_bytes;
    o[QStringLiteral("spill_to_disk")] = cfg.spill_to_disk;
    o[QStringLiteral("spill_dir")] = cfg.spill_dir;
    o[QStringLiteral("max_spill_bytes")] = cfg.max_spill_bytes;
    o[QStringLiteral("max_connections")] = cfg.max_connections;
    o[QStringLiteral("max_sessions")] = cfg.max_sessions;
    o[QStringLiteral("unauth_session_idle_timeout_sec")]
        = cfg.unauth_session_idle_timeout_sec;
    o[QStringLiteral("max_unauth_sessions_per_ip")]
        = cfg.max_unauth_sessions_per_ip;
    // 明文密码与一次性票据永不落盘
    o.remove(QStringLiteral("password"));
    o.remove(QStringLiteral("admin_password"));
    o.remove(QStringLiteral("admin_ticket"));
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly)) {
        error = QStringLiteral("cannot write config file: %1").arg(f.errorString());
        return false;
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    if (!f.commit()) {
        error = QStringLiteral("cannot commit config file: %1").arg(f.errorString());
        return false;
    }
    return true;
}

QString password_hash_of(const QString& password) {
    quint32 salt_words[kPbkdf2SaltBytes / 4];
    QRandomGenerator::system()->fillRange(salt_words);
    QByteArray salt(kPbkdf2SaltBytes, char(0));
    std::memcpy(salt.data(), salt_words, sizeof(salt_words));
    const QByteArray derived = pbkdf2_hmac_sha256(
        password.toUtf8(), salt, kPbkdf2Iterations, kPbkdf2HashBytes);
    const QString stored = QStringLiteral("pbkdf2-sha256$%1$%2$%3")
        .arg(kPbkdf2Iterations)
        .arg(QString::fromLatin1(salt.toHex()),
             QString::fromLatin1(derived.toHex()));
    // 新哈希的明文已知正确:预热缓存,改密后首次登录免跑 PBKDF2
    password_cache_store(stored, password);
    return stored;
}

bool password_hash_is_legacy(const QString& stored) {
    const QString s = stored.trimmed();
    return s.size() == 2 * kSha256HashBytes && is_hex_string(s);
}

bool password_matches(const QString& password, const QString& stored) {
    const QString s = stored.trimmed();
    if (s.isEmpty()) return false;
    bool cache_hit = false;
    if (password_matches_cached(password, s, cache_hit)) return true;
    if (cache_hit) return false;   // 缓存有该已存串的正确摘要,本次不符
    if (password_hash_is_legacy(s)) {
        // 旧格式:无盐 SHA-256 hex;已存串大小写不敏感
        const bool ok = constant_time_equals(sha256(password.toUtf8()).toHex(),
                                             s.toLower().toLatin1());
        if (ok) password_cache_store(s, password);
        return ok;
    }
    const QStringList parts = s.split(QLatin1Char('$'));
    if (parts.size() != 4 || parts.at(0) != QLatin1String("pbkdf2-sha256"))
        return false;
    for (const QChar c : parts.at(1))
        if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
    bool ok = false;
    const int iterations = parts.at(1).toInt(&ok);
    if (!ok || iterations < 1 || iterations > kPbkdf2MaxIterations)
        return false;
    if (!is_hex_string(parts.at(2)) || !is_hex_string(parts.at(3)))
        return false;
    const QByteArray salt = QByteArray::fromHex(parts.at(2).toLatin1());
    const QByteArray expected = QByteArray::fromHex(parts.at(3).toLatin1());
    if (salt.isEmpty() || salt.size() > 64 || expected.isEmpty()
        || expected.size() > 64)
        return false;
    const QByteArray derived = pbkdf2_hmac_sha256(
        password.toUtf8(), salt, iterations, int(expected.size()));
    const bool matches = constant_time_equals(derived, expected);
    if (matches) password_cache_store(s, password);
    return matches;
}

bool hash_equals(const QString& a, const QString& b) {
    if (a.isEmpty() || b.isEmpty()) return false;
    return constant_time_equals(a.toLatin1(), b.toLatin1());
}
