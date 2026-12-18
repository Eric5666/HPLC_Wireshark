/// @file name_index.h
/// @brief 字段/消息名字集合索引(显示过滤按名字命中,UI 与 MCP 共用)
/// @details v1 范围:MSDU/信标/插件字段树节点名 + 消息名(MMe/BID 摘要/
///          帧型);MPDU 头字段名 v2 再做。一帧名字集合由协议/帧型/消息
///          类型决定,全局名字表(归一化名 -> u16 name_id)+ 全局集合表
///          (排序 name_id hash-cons -> u16 set_id),每帧只存 quint16
///          name_set。消息名带 "msg:" 前缀入同一词表,f:/msg: 命名空间
///          据此区分。词表上限 4096、集合 65534,超限 0xFFFF 未索引,
///          过滤退回遍历字段树(热区直走,盘块解码后走)。
///          头文件内联实现:packet_filter.h/serialize 头被大量手写探针
///          脚本直接引用,单独 .cpp 会逐个探针漏链接;内联后零链接依赖
///          (仅 i18n.cpp,引用方本就链接)。
#ifndef BPLC_COMMON_NAME_INDEX_H
#define BPLC_COMMON_NAME_INDEX_H

#include "bplcframe.h"
#include "i18n.h"
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QString>
#include <QVector>
#include <algorithm>
#include <cstdint>
#include <functional>

namespace name_index {

inline constexpr quint16 kUnindexed = 0xFFFF;
inline constexpr int kMaxNames = 4096;
inline constexpr int kMaxSets = 65534;

/// @brief 名字命名空间:f: 只字段名,msg: 只消息名,f+: 两者皆可
enum class NameScope { Field, Msg, Any };

/// @brief 归一化:剥 [N]/[Nb]/[NB]/[%NB]、%N 参数、(第N...)、" : 值"、
///        RSVn->RSV、IE[n]->IE、中段 [N]/TEI=N/(bitmap byte N bit N)
/// @details register_en 英文值含 %1 占位(如 "Business Data Unit [%1B]"),
///          归一化须与树上实参名("Business Data Unit [8B]")落同一名,
///          中文反查才命中。搜 [0]/位宽因此不命中名字(匹配对象是归一化
///          名,说明文档须注明)。
inline QString normalize_name(QString name) {
    // 原始名 -> 归一化名线程本地缓存:同名字段每帧重复出现,
    // 正则只对新名字跑一次;满额整表清空(名字全集有界,重填便宜)
    thread_local QHash<QString, QString> cache;
    const auto cit = cache.constFind(name);
    if (cit != cache.constEnd()) return cit.value();
    const QString raw = name;
    name = name.trimmed();
    for (;;) {
        const QString before = name;
        // 尾部括号组:[...] 内容为数字/%N/数字+b/B/bit 组合才剥
        if (name.endsWith(QLatin1Char(']'))) {
            const int open = name.lastIndexOf(QLatin1Char('['));
            if (open > 0) {
                const QString inner = name.mid(open + 1, name.size() - open - 2);
                bool variant = !inner.isEmpty();
                for (const QChar ch : inner) {
                    if (!(ch.isDigit() || ch == QLatin1Char('b')
                          || ch == QLatin1Char('B') || ch == QLatin1Char('i')
                          || ch == QLatin1Char('t') || ch == QLatin1Char(' ')
                          || ch == QLatin1Char('-') || ch == QLatin1Char('.')
                          || ch == QLatin1Char('%')))
                        variant = false;
                }
                if (variant) name = name.left(open).trimmed();
            }
        }
        // 尾部 (第N...) 中文序号组
        if (name.endsWith(QLatin1Char(')'))) {
            const int open = name.lastIndexOf(QLatin1Char('('));
            if (open > 0 && name.mid(open + 1).startsWith(QChar(0x7B2C)))
                name = name.left(open).trimmed();
        }
        // 尾部 " : 值"(冒号后为值文本;MMe: X 的冒号不在尾部,不受影响;
        // msg: 前缀名冒号后无空格,亦不受影响)
        const int colon = name.lastIndexOf(QStringLiteral(" : "));
        if (colon > 0) name = name.left(colon).trimmed();
        if (name == before) break;
    }
    // %N 参数占位(register_en 模板值):整段去掉
    static const QRegularExpression kArgRe(QStringLiteral(R"(%\d+)"));
    name.remove(kArgRe);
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
    if (cache.size() >= 16384) cache.clear();
    cache.insert(raw, name);
    return name;
}

namespace detail {

/// @brief 全局名字表 + 集合表(进程单例,只追加)
struct NameRegistry {
    QMutex mutex;
    QVector<QString> names;                 ///< name_id -> 归一化名(msg: 前缀=消息名)
    QHash<QString, quint16> name_ids;       ///< 归一化名 -> name_id
    QVector<quint16> set_flat;              ///< 全部集合的 name_id 平铺
    QVector<quint32> set_offsets;           ///< set_id -> set_flat 起点(末尾哨兵)
    QHash<quint64, QVector<quint16>> set_by_fingerprint;  ///< 指纹 -> 候选 set_id
    quint64 dropped_names = 0;              ///< 词表超限未入表计数
    quint64 overflow_frames = 0;            ///< 集合超限未索引帧计数

    NameRegistry() { set_offsets.append(0); }
};

inline NameRegistry& registry() {
    static NameRegistry r;
    return r;
}

/// @brief 常用中文别名经 register_en 登记(非硬编码表):字面英文名
///        (Neighbor/Perpetual Calendar)无对应中文键,登记后中文反查
///        与普通字段名同路。登记一次,进程级。
inline void ensure_aliases() {
    static const bool once = [] {
        trl::register_en("邻居", "Neighbor");
        trl::register_en("万年历", "Calendar");
        return true;
    }();
    (void)once;
}

/// @brief 中文键->归一化英文值 对照表(缓存;注册表增长时重建)
inline const QVector<QPair<QString, QString>>& zh_en_pairs() {
    ensure_aliases();
    thread_local QVector<QPair<QString, QString>> pairs;
    thread_local int snapshot_size = -1;
    const QHash<QString, QString> snap = trl::zh_en_snapshot();
    if (snap.size() != snapshot_size) {
        snapshot_size = snap.size();
        pairs.clear();
        pairs.reserve(snap.size());
        for (auto it = snap.constBegin(); it != snap.constEnd(); ++it)
            pairs.append({it.key(), normalize_name(it.value())});
    }
    return pairs;
}

/// @brief 名字入表(已归一化);超限/空名返回 -1(调用方持锁)
inline int intern_name_locked(NameRegistry& r, const QString& normalized) {
    if (normalized.isEmpty()) return -1;
    const auto it = r.name_ids.constFind(normalized);
    if (it != r.name_ids.constEnd()) return it.value();
    if (r.names.size() >= kMaxNames) { ++r.dropped_names; return -1; }
    const quint16 id = quint16(r.names.size());
    r.names.append(normalized);
    r.name_ids.insert(normalized, id);
    return id;
}

inline quint64 set_fingerprint(const quint16* ids, int n) {
    quint64 h = 1469598103934665603ull ^ quint64(n);
    for (int i = 0; i < n; ++i) {
        h ^= quint64(ids[i]) + 0x9e3779b97f4a7c15ull;
        h *= 1099511628211ull;
    }
    return h;
}

/// @brief 排序去重 name_id 列表 -> set_id(hash-cons,指纹碰撞逐项比对);
///        超限返回 kUnindexed(调用方持锁)
inline quint16 intern_set_locked(NameRegistry& r, const quint16* ids, int n) {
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

/// @brief 归一化名 -> name_id(线程本地缓存;未命中才加锁入表)
inline int name_id_of(const QString& normalized) {
    thread_local QHash<QString, int> cache;
    const auto it = cache.constFind(normalized);
    if (it != cache.constEnd()) return it.value();
    NameRegistry& r = registry();
    QMutexLocker lock(&r.mutex);
    const int id = intern_name_locked(r, normalized);
    if (cache.size() >= 8192) cache.clear();
    cache.insert(normalized, id);
    return id;
}

/// @brief 原始节点名 -> name_id(线程本地缓存,归一化只对新名跑)
inline int name_id_of_raw(const QString& raw) {
    thread_local QHash<QString, int> cache;
    const auto it = cache.constFind(raw);
    if (it != cache.constEnd()) return it.value();
    const int id = name_id_of(normalize_name(raw));
    if (cache.size() >= 8192) cache.clear();
    cache.insert(raw, id);
    return id;
}

/// @brief 模板名字面量 -> name_id(指针键缓存,零 QString 分配)
inline int name_id_of_tmpl(const char* tmpl) {
    thread_local QHash<const char*, int> cache;
    const auto it = cache.constFind(tmpl);
    if (it != cache.constEnd()) return it.value();
    const int id = name_id_of(normalize_name(QString::fromUtf8(tmpl)));
    cache.insert(tmpl, id);
    return id;
}

/// @brief 收集条目全部 name_id 到栈数组(字段名 + msg: 消息名)
/// @return 写入个数;超 cap 返回 -1(调用方走堆回退)
inline int collect_entry_ids(const PacketEntry& e, quint16* out, int cap) {
    int n = 0;
    auto push = [&](int id) {
        if (id < 0) return true;
        if (n >= cap) return false;
        out[n++] = quint16(id);
        return true;
    };
    // 迭代遍历(显式栈,免递归函数开销);节点数有界
    const MsduFieldNode* stack[256];
    auto walk_tree = [&](const QVector<MsduFieldNode>& tree) {
        int sp = 0;
        for (const MsduFieldNode& node : tree) {
            if (sp >= 256) return false;
            stack[sp++] = &node;
        }
        while (sp > 0) {
            const MsduFieldNode* node = stack[--sp];
            const int id = node->tmpl ? name_id_of_tmpl(node->tmpl)
                                      : name_id_of_raw(node->name);
            if (!push(id)) return false;
            // MMe 根组名 "MMe: X" 另登记消息名 msg:X(原名->id 缓存,
            // 命中零拼接分配)
            if (node->name.startsWith(QLatin1String("MMe: "))) {
                thread_local QHash<QString, int> mme_cache;
                const auto mit = mme_cache.constFind(node->name);
                int mid;
                if (mit != mme_cache.constEnd()) mid = mit.value();
                else {
                    mid = name_id_of_raw(QStringLiteral("msg:")
                                         + node->name.mid(5));
                    if (mme_cache.size() >= 1024) mme_cache.clear();
                    mme_cache.insert(node->name, mid);
                }
                if (!push(mid)) return false;
            }
            for (const MsduFieldNode& child : node->children) {
                if (sp >= 256) return false;
                stack[sp++] = &child;
            }
        }
        return true;
    };
    if (!walk_tree(e.msdu.tree) || !walk_tree(e.beacon.tree)) return -1;
    // 插件字段树
    const DissectField* dstack[256];
    int dsp = 0;
    for (const DissectField& node : e.dissect_fields) {
        if (dsp >= 256) return -1;
        dstack[dsp++] = &node;
    }
    while (dsp > 0) {
        const DissectField* node = dstack[--dsp];
        if (!push(name_id_of_raw(node->name))) return -1;
        for (const DissectField& child : node->children) {
            if (dsp >= 256) return -1;
            dstack[dsp++] = &child;
        }
    }
    // 帧型消息名(字面量指针缓存)
    static const char* kFrameMsg[] = {"msg:BEACON", "msg:SOF", "msg:ACK",
                                      "msg:COORD", nullptr, "msg:SEARCH",
                                      "msg:SWITCH"};
    const int ft = e.mpdu.frame_type;
    if (!push(name_id_of_tmpl((ft >= 0 && ft < 7 && kFrameMsg[ft])
                                  ? kFrameMsg[ft] : "msg:UNKNOWN")))
        return -1;
    // MSDU 摘要消息名(MMe/BID 名;仅纯字母数字空格形态,防值文本入词表)
    const QString& sum = e.msdu.summary;
    if (!sum.isEmpty() && sum.size() <= 64) {
        bool plain = true;
        for (const QChar ch : sum) {
            if (!(ch.isLetterOrNumber() || ch == QLatin1Char(' ')
                  || ch == QLatin1Char('-') || ch == QLatin1Char('_')))
                plain = false;
        }
        if (plain) {
            thread_local QHash<QString, int> sum_cache;
            const auto sit = sum_cache.constFind(sum);
            int sid2;
            if (sit != sum_cache.constEnd()) sid2 = sit.value();
            else {
                sid2 = name_id_of_raw(QStringLiteral("msg:") + sum);
                if (sum_cache.size() >= 1024) sum_cache.clear();
                sum_cache.insert(sum, sid2);
            }
            if (!push(sid2)) return -1;
        }
    }
    return n;
}

/// @brief 条件词是否命中单个归一化名(预处理与懒补算共用唯一判据)
/// @details 英文子串(小写)或中文反查:中文键含条件词且其英文值与
///          名字互为子串(别名 Neighbor 命中 NeighborNetNum;带参数
///          模板值归一化后与树名相等)。命名空间先行过滤。
inline bool term_matches_name(
        const QString& term_lower, NameScope scope,
        const QString& normalized,
        const QVector<QPair<QString, QString>>& pairs) {
    const bool is_msg = normalized.startsWith(QLatin1String("msg:"));
    if (scope == NameScope::Field && is_msg) return false;
    if (scope == NameScope::Msg && !is_msg) return false;
    const QStringView name = is_msg ? QStringView(normalized).mid(4)
                                    : QStringView(normalized);
    if (name.toString().toLower().contains(term_lower)) return true;
    for (const auto& p : pairs) {
        if (!p.first.contains(term_lower)) continue;
        const QString en_lower = p.second.toLower();
        const QString name_lower = name.toString().toLower();
        if (name_lower.contains(en_lower)) return true;
        if (name_lower.size() >= 6 && en_lower.contains(name_lower))
            return true;
    }
    return false;
}

}  // namespace detail

/// @brief 由条目字段树算 set_id(解析线程调用)
/// @details 线程本地:名字->id 哈希 + 最近 64 集合(指纹+逐项比对)缓存,
///          信标/SOF/ACK 交替亦零加锁;只有新名字/新集合才加锁追加。
inline quint16 set_id_for_entry(const PacketEntry& e) {
    quint16 stack_ids[512];
    QVector<quint16> heap_ids;
    int n = detail::collect_entry_ids(e, stack_ids, 512);
    quint16* ids = stack_ids;
    if (n < 0) {  // 超大树回退:堆数组重收
        heap_ids.resize(8192);
        n = detail::collect_entry_ids(e, heap_ids.data(), 8192);
        if (n < 0) n = 8192;
        ids = heap_ids.data();
    }
    std::sort(ids, ids + n);
    n = int(std::unique(ids, ids + n) - ids);
    const quint64 fp = detail::set_fingerprint(ids, n);
    struct SetCacheEntry {
        quint64 fp = 0;
        quint16 sid = kUnindexed;
        QVector<quint16> ids;
    };
    thread_local QVector<SetCacheEntry> cache;
    for (int i = 0; i < cache.size(); ++i) {
        if (cache[i].fp == fp && cache[i].ids.size() == n
            && std::equal(ids, ids + n, cache[i].ids.constBegin())) {
            const quint16 sid = cache[i].sid;
            if (i > 0) std::swap(cache[0], cache[i]);  // 热集合置前
            return sid;
        }
    }
    detail::NameRegistry& r = detail::registry();
    quint16 sid;
    {
        QMutexLocker lock(&r.mutex);
        sid = detail::intern_set_locked(r, ids, n);
    }
    SetCacheEntry entry;
    entry.fp = fp;
    entry.sid = sid;
    entry.ids.assign(ids, ids + n);
    if (cache.size() >= 64) cache.removeLast();
    cache.prepend(std::move(entry));
    return sid;
}

/// @brief 条件词命中 name_id 位集(英文子串 + 中文反查,命名空间过滤)
inline QVector<char> match_name_ids(const QString& term_lower,
                                    NameScope scope = NameScope::Any) {
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    QVector<char> hit(r.names.size(), 0);
    if (term_lower.isEmpty()) return hit;
    const auto& pairs = detail::zh_en_pairs();
    for (int i = 0; i < r.names.size(); ++i)
        if (detail::term_matches_name(term_lower, scope, r.names[i], pairs))
            hit[i] = 1;
    return hit;
}

/// @brief 由命中 name 位集算 hit[set_id] 表(预处理时一次)
inline QVector<char> hit_table(const QVector<char>& name_hit) {
    detail::NameRegistry& r = detail::registry();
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

/// @brief 单集合按条件词直接判定(懒补算;与预处理共用 term_matches_name)
inline bool set_matches_term(const QString& term_lower, NameScope scope,
                             quint16 set_id) {
    if (set_id == kUnindexed || term_lower.isEmpty()) return false;
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    if (int(set_id) >= r.set_offsets.size() - 1) return false;
    const auto& pairs = detail::zh_en_pairs();
    for (quint32 i = r.set_offsets[set_id]; i < r.set_offsets[set_id + 1]; ++i)
        if (detail::term_matches_name(term_lower, scope,
                                      r.names[r.set_flat[i]], pairs))
            return true;
    return false;
}

/// @brief 未索引条目回退:直接遍历字段树按名字匹配(不算 set_id)
inline bool entry_matches_term(const QString& term_lower, NameScope scope,
                               const PacketEntry& e) {
    if (term_lower.isEmpty()) return false;
    const auto& pairs = detail::zh_en_pairs();
    auto walk_tree = [&](const QVector<MsduFieldNode>& tree, auto&& self) -> bool {
        for (const MsduFieldNode& node : tree) {
            const QString nm = normalize_name(
                node.tmpl ? QString::fromUtf8(node.tmpl) : node.name);
            if (detail::term_matches_name(term_lower, scope, nm, pairs)) return true;
            if (node.name.startsWith(QLatin1String("MMe: "))
                && detail::term_matches_name(
                       term_lower, scope,
                       normalize_name(QStringLiteral("msg:")
                                      + node.name.mid(5)), pairs))
                return true;
            if (self(node.children, self)) return true;
        }
        return false;
    };
    if (walk_tree(e.msdu.tree, walk_tree)
        || walk_tree(e.beacon.tree, walk_tree))
        return true;
    std::function<bool(const QVector<DissectField>&)> walk_d =
        [&](const QVector<DissectField>& tree) {
            for (const DissectField& node : tree) {
                if (detail::term_matches_name(term_lower, scope,
                                              normalize_name(node.name),
                                              pairs))
                    return true;
                if (walk_d(node.children)) return true;
            }
            return false;
        };
    if (walk_d(e.dissect_fields)) return true;
    // 帧型/摘要消息名(与 collect_entry_ids 同口径)
    if (detail::term_matches_name(
            term_lower, scope,
            QStringLiteral("msg:") + e.mpdu.frame_type_name(), pairs))
        return true;
    const QString& sum = e.msdu.summary;
    if (!sum.isEmpty() && sum.size() <= 64
        && detail::term_matches_name(term_lower, scope,
                                     normalize_name(QStringLiteral("msg:")
                                                    + sum), pairs))
        return true;
    return false;
}

/// @brief 词表快照(门禁/落盘用)
inline QVector<QString> all_names() {
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    return r.names;
}

/// @brief 集合内容快照(set_id -> name_id 列表;落盘本地表用)
inline QVector<quint16> set_names(quint16 set_id) {
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    QVector<quint16> out;
    if (set_id == kUnindexed || int(set_id) >= r.set_offsets.size() - 1)
        return out;
    for (quint32 i = r.set_offsets[set_id]; i < r.set_offsets[set_id + 1]; ++i)
        out.append(r.set_flat[i]);
    return out;
}

/// @brief 由名字字符串列表入表并得 set_id(落盘本地表 -> 全局映射用)
inline quint16 intern_set_by_names(const QVector<QString>& names) {
    quint16 ids[512];
    int n = 0;
    for (const QString& v : names) {
        const int id = detail::name_id_of(normalize_name(v));
        if (id >= 0 && n < 512) ids[n++] = quint16(id);
    }
    std::sort(ids, ids + n);
    n = int(std::unique(ids, ids + n) - ids);
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    return detail::intern_set_locked(r, ids, n);
}

inline int name_count() {
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    return r.names.size();
}
inline int set_count() {
    detail::NameRegistry& r = detail::registry();
    QMutexLocker lock(&r.mutex);
    return r.set_offsets.size() - 1;
}

}  // namespace name_index

#endif  // BPLC_COMMON_NAME_INDEX_H
