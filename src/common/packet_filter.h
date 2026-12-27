/// @file packet_filter.h
/// @brief 显示过滤表达式引擎(UI 帧列表与 MCP 工具共用唯一实现)
/// @details 表达式语法:'|' 分组(或),组内 '&' 合取(与);条件词分四类:
///          帧型关键词(beacon/sof/ack/coord/search/switch)按帧型字节比对,
///          sta-<纯数字> 为 TEI 等值谓词,MAC 模式(2~6 组十六进制冒号分隔)
///          经 MAC→TEI 映射表展开为 TEI 谓词的或,其余按 search_text 子串比对。
///          本头自 src/ui/packetlistmodel.cpp 匿名命名空间原样抽出(行为不变),
///          供无界面工具复用同一过滤语义,避免两处实现漂移。
#ifndef BPLC_COMMON_PACKET_FILTER_H
#define BPLC_COMMON_PACKET_FILTER_H

#include "bplcframe.h"
#include "name_index.h"
#include <QHash>
#include <QString>
#include <QStringList>
#include <QVector>
#include <algorithm>
#include <cstdint>
#include <optional>

/// @brief 过滤条件词(表达式预处理产物)
enum class PacketFilterKind { Substr, Type, Tei, Name, SubstrOrName, Never };

struct PacketFilterCond {
    PacketFilterKind kind = PacketFilterKind::Substr;
    QString term;          ///< 子串/名字条件词(已 trim+小写)
    MpduFrameType type_byte = MpduFrameType::Beacon;///< Type:帧型(仅 kind==Type 时有效)
    int     tei = -1;      ///< Tei:sta-<数字> 等值谓词
    // Name/SubstrOrName 懒命中三态:set_hit 取值见 name_index::NameHitState;
    // 未算(表外新集合或 resize 跳号)按 term 直接判定并回填
    // (mutable 缓存,过滤线程内使用)
    QVector<char> name_hit;
    mutable QVector<char> set_hit;
    name_index::NameScope scope = name_index::NameScope::Any;
};

/// @brief 预处理后的过滤表达式:'|' 分组、组内 '&' 合取
struct PacketPreparedFilter {
    QVector<QVector<PacketFilterCond>> groups;
    bool empty = true;     ///< 表达式为空 = 全部通过
};

namespace packet_filter {

/// @brief MAC 模式 token 解析:2~6 组两位十六进制,冒号分隔,如 03:02 或完整 6 组
/// @details 调用方已将 token 小写+trim;字节序与 format_mac/m_mac_tei 的 u64 约定一致:
///          首组=模式首字节,次组=次字节,依此类推;掩码覆盖组数对应的低位,
///          匹配时模式可在 MAC 任意字节偏移处出现(前缀/中间/后缀)。
///          非 MAC 格式(组数不足 2 或超 6、组长非 2、含非十六进制字符)返回 false,
///          调用方按旧语义走 search_text 子串;单组 "03" 等不成 MAC。
inline bool parse_mac_pattern(const QString& t, quint64& pattern_val, quint64& mask,
                       int& group_count) {
    const QStringList parts = t.split(':');
    if (parts.size() < 2 || parts.size() > 6) return false;
    quint64 v = 0;
    for (int i = 0; i < parts.size(); ++i) {
        const QString& p = parts[i];
        if (p.size() != 2) return false;
        for (const QChar ch : p) {
            if (!((ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
                  || (ch >= QLatin1Char('a') && ch <= QLatin1Char('f'))))
                return false;
        }
        bool ok = false;
        const uint byte = p.toUInt(&ok, 16);
        if (!ok) return false;
        v |= quint64(byte) << (8 * i);
    }
    pattern_val = v;
    mask = (quint64(1) << (8 * parts.size())) - 1;
    group_count = parts.size();
    return true;
}

/// @brief MAC 模式反查:映射表(m_mac_tei,全 NID)中模式在任意字节偏移处出现的全部 TEI,去重后升序
/// @details 偏移 0=前缀、中间偏移=中间匹配、末偏移=后缀;完整 6 组时仅偏移 0,即精确匹配。
///          匹配谓词本身不带 NID,与 sta-<数字> 的跨 NID 语义一致;返回空即无命中。
inline QVector<int> lookup_teis_by_mac_pattern(
        const QHash<quint32, QHash<quint64, quint16>>& mac_tei,
        quint64 pattern_val, quint64 mask, int group_count) {
    QVector<int> out;
    for (auto it = mac_tei.constBegin(); it != mac_tei.constEnd(); ++it) {
        for (auto mit = it->constBegin(); mit != it->constEnd(); ++mit) {
            const quint64 mac = mit.key();
            bool hit = false;
            for (int off = 0; off + group_count <= 6; ++off) {
                if (((mac >> (8 * off)) & mask) == pattern_val) { hit = true; break; }
            }
            if (hit) out.append(int(mit.value()));
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

/// @brief 过滤表达式预处理:split/trim/小写/关键词判定只做一次,逐条匹配零分配
/// @details 帧型关键词(beacon/sof/ack/coord/search/switch)按帧型字节比对;
///          sta-<纯数字> 解析为 TEI 等值谓词(比对 hop src/dst TEI 及
///          search_text 里的 sta- 词——后者除 hop TEI 外还含 Orig Src
///          (帧级源 + 聚合/多站点源)),整词比对,避免
///          sta-130 误命中 sta-1300;其余条件词仍按 search_text 子串比对,
///          空条件词永假。
///          MAC 格式 token 在准备时查映射表展开为命中 TEI 的或:模式可在
///          MAC 任意字节偏移处出现(前缀/中间/后缀),组内按 DNF 分配律扇出,
///          每组把 MAC token 换成一个 sta-<TEI> 等值谓词;
///          无命中则该组作废,整个表达式无组即永假(条件为空)。
inline PacketPreparedFilter prepare_filter(
        const QString& filter,
        const QHash<quint32, QHash<quint64, quint16>>& mac_tei) {
    PacketPreparedFilter pf;
    pf.empty = filter.isEmpty();
    if (pf.empty) return pf;
    auto type_byte_of = [](const QString& t) -> std::optional<MpduFrameType> {
        if (t == QLatin1String("beacon")) return MpduFrameType::Beacon;
        if (t == QLatin1String("sof"))    return MpduFrameType::Sof;
        if (t == QLatin1String("ack"))    return MpduFrameType::Ack;
        if (t == QLatin1String("coord"))  return MpduFrameType::Coord;
        if (t == QLatin1String("search")) return MpduFrameType::Search;
        if (t == QLatin1String("switch")) return MpduFrameType::Switch;
        return std::nullopt;
    };
    const QStringList or_groups = filter.split('|', Qt::SkipEmptyParts);
    for (const QString& g : or_groups) {
        // 组内展开用中间组:MAC token 命中多 TEI 时把本组扇出为多组,
        // 每组把 MAC token 换成一个 sta-<TEI> 等值谓词;无命中则整组作废。
        QVector<QVector<PacketFilterCond>> partials;
        partials.append(QVector<PacketFilterCond>());
        bool dead = false;
        for (const QString& c : g.split('&')) {
            const QString t = c.trimmed().toLower();
            PacketFilterCond cond;
            if (t.isEmpty()) {
                cond.kind = PacketFilterKind::Never;  // 空条件永假
            } else if (const auto tb = type_byte_of(t); tb.has_value()) {
                cond.kind = PacketFilterKind::Type;
                cond.type_byte = *tb;
            } else if (t.startsWith(QLatin1String("sta-")) && t.size() > 4
                       && std::all_of(t.begin() + 4, t.end(), [](QChar ch) {
                              return ch >= QLatin1Char('0')
                                  && ch <= QLatin1Char('9');
                          })) {
                // sta-<纯数字> → TEI 等值谓词;TEI 是 quint16,超出
                // UINT16_MAX(或数字溢出 qlonglong)即超出取值域,永假
                bool ok = false;
                const qlonglong v = t.mid(4).toLongLong(&ok);
                if (ok && v <= UINT16_MAX) {
                    cond.kind = PacketFilterKind::Tei;
                    cond.tei = int(v);
                } else cond.kind = PacketFilterKind::Never;
            } else if (t.startsWith(QLatin1String("f:"))
                       || t.startsWith(QLatin1String("msg:"))
                       || t.startsWith(QLatin1String("f+:"))) {
                // f:/msg: 只看名字集合;f+: 子串或名字(普通词默认不走名字)
                cond.kind = t.startsWith(QLatin1String("f+:"))
                                ? PacketFilterKind::SubstrOrName
                                : PacketFilterKind::Name;
                cond.scope = t.startsWith(QLatin1String("msg:"))
                                 ? name_index::NameScope::Msg
                                 : (t.startsWith(QLatin1String("f+:"))
                                        ? name_index::NameScope::Any
                                        : name_index::NameScope::Field);
                cond.term = t.mid(t.indexOf(QLatin1Char(':')) + 1);
                if (cond.term.isEmpty()) {
                    cond.kind = PacketFilterKind::Never;
                } else {
                    cond.name_hit = name_index::match_name_ids(cond.term, cond.scope);
                    cond.set_hit = name_index::hit_table(cond.name_hit);
                }
            } else {
                // MAC 模式 → 映射表反查 TEI(前缀/中间/后缀任一偏移命中),
                // 隐式展开为多 TEI 的或(DNF 扇出);不成 MAC 则走子串
                quint64 pattern_val = 0, mask = 0;
                int group_count = 0;
                if (parse_mac_pattern(t, pattern_val, mask, group_count)) {
                    const QVector<int> teis = lookup_teis_by_mac_pattern(
                        mac_tei, pattern_val, mask, group_count);
                    if (teis.isEmpty()) { dead = true; break; }  // 无命中:本组为空
                    QVector<QVector<PacketFilterCond>> next;
                    for (const auto& p : partials) {
                        for (const int tei : teis) {
                            QVector<PacketFilterCond> copy = p;
                            PacketFilterCond sc;
                            sc.kind = PacketFilterKind::Tei;
                            sc.tei = tei;
                            copy.append(sc);
                            next.append(copy);
                        }
                    }
                    partials = next;
                    continue;
                }
                cond.kind = PacketFilterKind::Substr;  // 普通词默认不走名字
                cond.term = t;
            }
            for (auto& p : partials) p.append(cond);
        }
        if (!dead) {
            for (const auto& p : partials) pf.groups.append(p);
        }
    }
    return pf;
}

/// @brief 预处理后的 DNF 匹配:帧型字节 + src/dst TEI + Orig Src sta- 词 + search_text 即可判定
inline bool prepared_match(const PacketPreparedFilter& pf, quint8 frame_type,
                    quint16 src_tei, quint16 dst_tei,
                    int msdu_src_tei, int msdu_dst_tei,
                    const QVector<quint16>& orig_src_teis,
                    const QVector<quint16>& orig_dst_teis,
                    const QString& haystack,
                    quint16 name_set_id = name_index::kUnindexed,
                    const PacketEntry* entry = nullptr) {
    if (pf.empty) return true;
    // sta- 条件纯 TEI 比对,不扫 search_text:命中集 = hop 源/目的
    // TEI ∪ (msdu 帧级 TEI>0 时取其值,否则取 orig 两列 TEI),与
    // make_search_text 的 sta- 词集合完全一致(含帧级有源时 orig 词
    // 缺席的前提条件,故 130/1300 边界与旧整词语义一致)。每条件只
    // 比对该行自身的 TEI 值(段数有界),与 search_text 长度无关;
    // 子串条件仍走 haystack.contains(固有 O(len))。orig 两列来自
    // 盘块索引 v20(盘块行)或条目字段(热区行),均已去重保序。
    auto has_tei = [&](int tei) {
        if (src_tei == tei || dst_tei == tei) return true;
        if (msdu_src_tei > 0) { if (msdu_src_tei == tei) return true; }
        else if (orig_src_teis.contains(quint16(tei))) return true;
        if (msdu_dst_tei > 0) { if (msdu_dst_tei == tei) return true; }
        else if (orig_dst_teis.contains(quint16(tei))) return true;
        return false;
    };
    for (const auto& conds : pf.groups) {
        bool all = true;
        for (const PacketFilterCond& c : conds) {
            auto name_hit = [&]() {
                if (name_set_id == name_index::kUnindexed) {
                    // 未索引回退遍历树(调用方传条目;盘块先解码)
                    return entry && name_index::entry_matches_term(
                                        c.term, c.scope, *entry);
                }
                if (name_set_id < c.set_hit.size()
                    && static_cast<name_index::NameHitState>(c.set_hit[name_set_id])
                           != name_index::NameHitState::Unknown)
                    return static_cast<name_index::NameHitState>(c.set_hit[name_set_id])
                           == name_index::NameHitState::Hit;
                // 懒三态:预处理后新集合/新名字,或 resize 跳号未算的
                // 中间集合(短路未触及),按词直接判定并回填表
                const bool v = name_index::set_matches_term(c.term, c.scope,
                                                            name_set_id);
                if (name_set_id >= c.set_hit.size())
                    c.set_hit.resize(name_set_id + 1, char(name_index::NameHitState::Unknown));
                c.set_hit[name_set_id] = char(v ? name_index::NameHitState::Hit
                                               : name_index::NameHitState::Miss);
                return v;
            };
            bool hit = false;
            switch (c.kind) {
            case PacketFilterKind::Tei:  hit = has_tei(c.tei); break;
            case PacketFilterKind::Type: hit = (static_cast<MpduFrameType>(frame_type) == c.type_byte); break;
            case PacketFilterKind::Name: hit = name_hit(); break;
            case PacketFilterKind::SubstrOrName:
                hit = haystack.contains(c.term) || name_hit(); break;
            case PacketFilterKind::Substr:
                hit = haystack.contains(c.term); break;
            case PacketFilterKind::Never: hit = false; break;
            }
            if (!hit) { all = false; break; }
        }
        if (all) return true;
    }
    return false;
}

/// @brief 表达式是否含名字条件(盘块未索引行据此决定是否解码回退)
inline bool has_name_cond(const PacketPreparedFilter& pf) {
    for (const auto& conds : pf.groups)
        for (const PacketFilterCond& c : conds)
            if (c.kind == PacketFilterKind::Name
                || c.kind == PacketFilterKind::SubstrOrName)
                return true;
    return false;
}

// 条目 orig 两列抽 TEI(去重保序,tei==0 不入集,与索引写入口径一致)
inline void entry_orig_teis(const PacketEntry& e,
                            QVector<quint16>& out_src,
                            QVector<quint16>& out_dst) {
    out_src.clear();
    out_dst.clear();
    for (const auto& p : e.msdu.orig_srcs)
        if (p.tei != 0 && !out_src.contains(p.tei)) out_src.append(p.tei);
    for (const auto& p : e.msdu.orig_dsts)
        if (p.tei != 0 && !out_dst.contains(p.tei)) out_dst.append(p.tei);
}

}  // namespace packet_filter

#endif  // BPLC_COMMON_PACKET_FILTER_H

