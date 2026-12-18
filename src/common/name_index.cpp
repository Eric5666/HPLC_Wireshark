/// @file name_index.cpp
/// @brief 名字集合索引实现(见 name_index.h)
#include "name_index.h"
#include "i18n.h"
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <algorithm>
#include <QRegularExpression>

namespace name_index {


/// @brief 名字归一化:剥变体后缀,使同字段不同帧落同一 name_id
/// @details 剥尾部 [N]/[Nb]/[NB]/[Nbit]/[N B] 等括号组(可多组)、
///          尾部 (第N...) 与 " : 值" 尾。搜 [0]/位宽因此不命中名字
///          (匹配对象是归一化名,说明文档须注明)。
QString normalize_name(QString name) {
    // 原始名 -> 归一化名线程本地缓存:同名字段每帧重复出现,
    // 正则只对新名字跑一次(十万帧解析吞吐靠它)
    thread_local QHash<QString, QString> cache;
    const auto cit = cache.constFind(name);
    if (cit != cache.constEnd()) return cit.value();
    const QString raw = name;
    name = name.trimmed();
    for (;;) {
        const QString before = name;
        // 尾部括号组:[...] 内容为数字/数字+b/B/bit/空格组合才剥
        if (name.endsWith(QLatin1Char(']'))) {
            const int open = name.lastIndexOf(QLatin1Char('['));
            if (open > 0) {
                const QString inner = name.mid(open + 1, name.size() - open - 2);
                bool variant = !inner.isEmpty();
                for (const QChar ch : inner) {
                    if (!(ch.isDigit() || ch == QLatin1Char('b')
                          || ch == QLatin1Char('B') || ch == QLatin1Char('i')
                          || ch == QLatin1Char('t') || ch == QLatin1Char(' ')
                          || ch == QLatin1Char('-') || ch == QLatin1Char('.')))
                        variant = false;
                }
                if (variant) name = name.left(open).trimmed();
            }
        }
        // 尾部 (第N...) 中文序号组
        if (name.endsWith(QLatin1Char(')'))) {
            const int open = name.lastIndexOf(QLatin1Char('('));
            if (open > 0 && name.mid(open + 1).startsWith(QStringLiteral("第")))
                name = name.left(open).trimmed();
        }
        // 尾部 " : 值"(冒号后为值文本;MMe: X 的冒号不在尾部,不受影响)
        const int colon = name.lastIndexOf(QStringLiteral(" : "));
        if (colon > 0) name = name.left(colon).trimmed();
        if (name == before) break;
    }
    // 中段变体:Neighbor[3] TEI=9 (bitmap byte 0 bit 2) -> Neighbor
    // InfoUnit[0] (0 - Station Attribute Info) -> InfoUnit (Station Attribute Info)
    static const QRegularExpression kIdxRe(QStringLiteral(R"(\[\d+\])"));
    name.remove(kIdxRe);
    static const QRegularExpression kTeiRe(QStringLiteral(R"(\s+TEI=\d+)"));
    name.remove(kTeiRe);
    static const QRegularExpression kBitmapRe(
        QStringLiteral(R"(\s*\(bitmap byte \d+ bit \d+\))"));
    name.remove(kBitmapRe);
    static const QRegularExpression kEnumRe(QStringLiteral(R"(\(\d+ - )"));
    name.replace(kEnumRe, QStringLiteral("("));
    name = name.simplified();
    // RSVn -> RSV(保留字段序号不入词表)
    if (name.startsWith(QLatin1String("RSV"))) {
        int i = 3;
        while (i < name.size() && name[i].isDigit()) ++i;
        if (i > 3) name = QStringLiteral("RSV") + name.mid(i);
    }
    // IE[n] 前缀 -> IE(其余部分保留)
    if (name.startsWith(QLatin1String("IE["))) {
        const int close = name.indexOf(QLatin1Char(']'));
        if (close > 0) name = QStringLiteral("IE") + name.mid(close + 1);
    }
    name = name.trimmed();
    if (cache.size() < 16384) cache.insert(raw, name);
    return name;
}

/// @brief 全局名字表 + 集合表(进程单例,只追加)
struct NameRegistry {
    QMutex mutex;
    QVector<QString> names;                 ///< name_id -> 归一化英文名
    QHash<QString, quint16> name_ids;       ///< 归一化名 -> name_id
    QVector<quint16> set_flat;              ///< 全部集合的 name_id 平铺
    QVector<quint32> set_offsets;           ///< set_id -> set_flat 起点(末尾哨兵)
    QHash<quint64, QVector<quint16>> set_by_fingerprint;  ///< 指纹 -> 候选 set_id
    quint64 dropped_names = 0;              ///< 词表超限未入表计数
    quint64 overflow_frames = 0;            ///< 集合超限未索引帧计数

    NameRegistry() { set_offsets.append(0); }
};

NameRegistry& registry() {
    static NameRegistry r;
    return r;
}

/// @brief 名字入表(已归一化);超限/空名返回 -1
int intern_name_locked(NameRegistry& r, const QString& normalized) {
    if (normalized.isEmpty()) return -1;
    const auto it = r.name_ids.constFind(normalized);
    if (it != r.name_ids.constEnd()) return it.value();
    if (r.names.size() >= kMaxNames) { ++r.dropped_names; return -1; }
    const quint16 id = quint16(r.names.size());
    r.names.append(normalized);
    r.name_ids.insert(normalized, id);
    return id;
}

quint64 set_fingerprint(const quint16* ids, int n) {
    quint64 h = 1469598103934665603ull ^ quint64(n);
    for (int i = 0; i < n; ++i) {
        h ^= quint64(ids[i]) + 0x9e3779b97f4a7c15ull;
        h *= 1099511628211ull;
    }
    return h;
}

/// @brief 排序去重后的 name_id 列表 -> set_id(hash-cons);超限返回 kUnindexed
quint16 intern_set_locked(NameRegistry& r, const quint16* ids, int n) {
    const quint64 fp = set_fingerprint(ids, n);
    const auto it = r.set_by_fingerprint.constFind(fp);
    if (it != r.set_by_fingerprint.constEnd()) {
        for (const quint16 sid : it.value()) {
            const quint32 begin = r.set_offsets[sid];
            const quint32 end = r.set_offsets[sid + 1];
            if (int(end - begin) == n
                && std::equal(ids, ids + n, r.set_flat.constBegin() + begin))
                return sid;
        }
    }
    if (r.set_offsets.size() - 1 >= kMaxSets) {
        ++r.overflow_frames;
        return kUnindexed;
    }
    const quint16 sid = quint16(r.set_offsets.size() - 1);
    for (int i = 0; i < n; ++i) r.set_flat.append(ids[i]);
    r.set_offsets.append(quint32(r.set_flat.size()));
    r.set_by_fingerprint[fp].append(sid);
    return sid;
}

namespace detail {
void collect_tree_names(const QVector<MsduFieldNode>& tree,
                               QVector<QString>& out) {
    for (const MsduFieldNode& node : tree) {
        out.append(node.tmpl ? QString::fromUtf8(node.tmpl) : node.name);
        collect_tree_names(node.children, out);
    }
}
void collect_dissect_names(const QVector<DissectField>& tree,
                                  QVector<QString>& out) {
    for (const DissectField& node : tree) {
        out.append(node.name);
        collect_dissect_names(node.children, out);
    }
}
}  // namespace detail

/// @brief 由条目字段树算 set_id(解析线程调用;树遍历 + 栈上小数组排序去重)
/// @details 名字来源:MSDU 树 + 信标树 + 插件字段树 + 帧型名(MMe/BID 名
///          已在树根/组名里)。线程本地缓存最近集合指纹,命中零加锁;
///          只有新名字/新集合才加锁追加。
quint16 set_id_for_entry(const PacketEntry& e) {
    QVector<QString> raw;
    detail::collect_tree_names(e.msdu.tree, raw);
    detail::collect_tree_names(e.beacon.tree, raw);
    detail::collect_dissect_names(e.dissect_fields, raw);
    raw.append(e.mpdu.frame_type_name());
    // 归一化 + 去重(名字数有界,线性去重足够)
    QStringList normalized;
    normalized.reserve(raw.size());
    for (const QString& n : raw) {
        const QString v = normalize_name(n);
        if (!v.isEmpty() && !normalized.contains(v)) normalized.append(v);
    }
    std::sort(normalized.begin(), normalized.end());
    // 线程本地缓存:归一化名列表 -> set_id(解析线程同型帧连串命中)
    thread_local QStringList cache_key;
    thread_local quint16 cache_value = kUnindexed;
    thread_local bool cache_valid = false;
    if (cache_valid && cache_key == normalized) return cache_value;
    quint16 ids[512];
    int n = 0;
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    for (const QString& v : normalized) {
        const int id = intern_name_locked(r, v);
        if (id >= 0 && n < 512) ids[n++] = quint16(id);
    }
    std::sort(ids, ids + n);
    n = int(std::unique(ids, ids + n) - ids);
    const quint16 sid = intern_set_locked(r, ids, n);
    cache_key = normalized;
    cache_value = sid;
    cache_valid = true;
    return sid;
}

/// @brief 条件词命中名字位集:英文名子串或中文反查名子串(均小写比对)
/// @details 中文反查:扫 trl 注册表,中文键含条件词则其英文值归一化后
///          对应的 name_id 命中。返回位集大小 = 当前词表大小。
QVector<char> match_name_ids(const QString& term_lower) {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    QVector<char> hit(r.names.size(), 0);
    if (term_lower.isEmpty()) return hit;
    for (int i = 0; i < r.names.size(); ++i) {
        if (r.names[i].toLower().contains(term_lower)) hit[i] = 1;
    }
    // 字面英文名无中文键的常用别名(邻居/万年历等)
    static const QPair<const char*, const char*> kAliases[] = {
        {"邻居", "neighbor"}, {"万年历", "calendar"}};
    for (const auto& a : kAliases) {
        if (!term_lower.contains(QString::fromUtf8(a.first))) continue;
        for (int i = 0; i < r.names.size(); ++i)
            if (r.names[i].toLower().contains(QLatin1String(a.second)))
                hit[i] = 1;
    }
    // 中文反查(与界面语言无关)
    const QHash<QString, QString> zh_en = trl::zh_en_snapshot();
    for (auto it = zh_en.constBegin(); it != zh_en.constEnd(); ++it) {
        if (!it.key().contains(term_lower)) continue;
        const QString en = normalize_name(it.value());
        const auto nit = r.name_ids.constFind(en);
        if (nit != r.name_ids.constEnd()) hit[nit.value()] = 1;
    }
    return hit;
}

/// @brief 由命中 name 位集算 hit[set_id] 表(预处理时一次)
QVector<char> hit_table(const QVector<char>& name_hit) {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    const int nsets = r.set_offsets.size() - 1;
    QVector<char> hit(nsets, 0);
    for (int sid = 0; sid < nsets; ++sid) {
        for (quint32 i = r.set_offsets[sid]; i < r.set_offsets[sid + 1]; ++i) {
            const quint16 nid = r.set_flat[i];
            if (nid < name_hit.size() && name_hit[nid]) { hit[sid] = 1; break; }
        }
    }
    return hit;
}

/// @brief 预处理后新出现的 set_id 补算(过滤进行中新帧带来新集合)
bool set_hits(const QVector<char>& name_hit, quint16 set_id) {
    if (set_id == kUnindexed) return false;
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    if (int(set_id) >= r.set_offsets.size() - 1) return false;
    for (quint32 i = r.set_offsets[set_id]; i < r.set_offsets[set_id + 1]; ++i) {
        const quint16 nid = r.set_flat[i];
        if (nid < name_hit.size() && name_hit[nid]) return true;
    }
    return false;
}

/// @brief 词表快照(门禁/落盘用)
QVector<QString> all_names() {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    return r.names;
}

/// @brief 集合内容快照(set_id -> name_id 列表;落盘本地表用)
QVector<quint16> set_names(quint16 set_id) {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    QVector<quint16> out;
    if (set_id == kUnindexed || int(set_id) >= r.set_offsets.size() - 1)
        return out;
    for (quint32 i = r.set_offsets[set_id]; i < r.set_offsets[set_id + 1]; ++i)
        out.append(r.set_flat[i]);
    return out;
}

/// @brief 由名字字符串列表入表并得 set_id(落盘本地表 -> 全局映射用)
quint16 intern_set_by_names(const QVector<QString>& names) {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    quint16 ids[512];
    int n = 0;
    for (const QString& v : names) {
        const int id = intern_name_locked(r, normalize_name(v));
        if (id >= 0 && n < 512) ids[n++] = quint16(id);
    }
    std::sort(ids, ids + n);
    n = int(std::unique(ids, ids + n) - ids);
    return intern_set_locked(r, ids, n);
}

int name_count() {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    return r.names.size();
}
int set_count() {
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    return r.set_offsets.size() - 1;
}

bool set_matches_term(const QString& term_lower, quint16 set_id) {
    if (set_id == kUnindexed || term_lower.isEmpty()) return false;
    const QVector<quint16> ids = set_names(set_id);
    const QVector<QString> names = all_names();
    for (const quint16 id : ids)
        if (id < names.size() && names[id].toLower().contains(term_lower))
            return true;
    const QHash<QString, QString> zh_en = trl::zh_en_snapshot();
    for (auto it = zh_en.constBegin(); it != zh_en.constEnd(); ++it) {
        if (!it.key().contains(term_lower)) continue;
        const QString en = normalize_name(it.value());
        for (const quint16 id : ids)
            if (id < names.size() && names[id] == en) return true;
    }
    return false;
}

}  // namespace name_index

