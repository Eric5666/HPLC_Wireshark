/// @file server_config.cpp
/// @brief MCP 服务器配置加载与登录准入判定
#include "server_config.h"

#include <QCryptographicHash>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>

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
}  // namespace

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
        cfg.password_hash = o.value(QStringLiteral("password_hash")).toString().trimmed().toLower();
    if (o.contains(QStringLiteral("password"))) {
        // 明文密码字段仅为本地调试方便,正式部署请用 password_hash
        cfg.password_hash = password_hash_of(o.value(QStringLiteral("password")).toString());
    }
    if (o.contains(QStringLiteral("admin_password_hash")))
        cfg.admin_password_hash = o.value(QStringLiteral("admin_password_hash")).toString().trimmed().toLower();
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
    o[QStringLiteral("blacklist")] = str_list(cfg.blacklist);
    o[QStringLiteral("whitelist_enabled")] = cfg.whitelist_enabled;
    o[QStringLiteral("whitelist")] = str_list(cfg.whitelist);
    o[QStringLiteral("language")] = cfg.language;
    o[QStringLiteral("session_idle_timeout_sec")] = cfg.session_idle_timeout_sec;
    o[QStringLiteral("login_max_failures")] = cfg.login_max_failures;
    o[QStringLiteral("login_lockout_sec")] = cfg.login_lockout_sec;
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
    return QString::fromLatin1(
        QCryptographicHash::hash(password.toUtf8(), QCryptographicHash::Sha256).toHex());
}

bool hash_equals(const QString& a, const QString& b) {
    if (a.size() != b.size() || a.isEmpty()) return false;
    quint8 diff = 0;
    const QByteArray ba = a.toLatin1();
    const QByteArray bb = b.toLatin1();
    for (int i = 0; i < ba.size(); ++i)
        diff |= quint8(ba[i] ^ bb[i]);
    return diff == 0;
}
