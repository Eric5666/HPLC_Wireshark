/// @file name_index.h
/// @brief 字段/消息名字集合索引(显示过滤按名字命中,UI 与 MCP 共用)
/// @details v1 范围:MSDU/信标/插件字段树节点名 + 消息名(MMe/BID/帧型);
///          MPDU 头字段名 v2 再做。一帧名字集合由协议/帧型/消息类型决定,
///          全局名字表(归一化名 -> u16 name_id)+ 全局集合表(排序
///          name_id hash-cons -> u16 set_id),每帧只存 quint16 name_set。
///          上限词表 4096、集合 65534,超限 0xFFFF 未索引退回遍历树。
#ifndef BPLC_COMMON_NAME_INDEX_H
#define BPLC_COMMON_NAME_INDEX_H

#include "bplcframe.h"
#include <QString>
#include <QVector>
#include <cstdint>

namespace name_index {

inline constexpr quint16 kUnindexed = 0xFFFF;
inline constexpr int kMaxNames = 4096;
inline constexpr int kMaxSets = 65534;

/// @brief 归一化:剥 [N]/[Nb]/[NB]、(第N...)、" : 值"、RSVn->RSV、IE[n]->IE
QString normalize_name(QString name);
/// @brief 条目字段树 -> set_id(解析线程;线程本地缓存,新集合才加锁)
quint16 set_id_for_entry(const PacketEntry& e);
/// @brief 条件词命中 name_id 位集(英文子串 + 中文反查子串)
QVector<char> match_name_ids(const QString& term_lower);
/// @brief 命中位集 -> hit[set_id] 表
QVector<char> hit_table(const QVector<char>& name_hit);
/// @brief 单集合是否命中(新集合补算)
bool set_hits(const QVector<char>& name_hit, quint16 set_id);
/// @brief 单集合按条件词直接判定(词表新增名字时懒补算)
bool set_matches_term(const QString& term_lower, quint16 set_id);
QVector<QString> all_names();
QVector<quint16> set_names(quint16 set_id);
quint16 intern_set_by_names(const QVector<QString>& names);
int name_count();
int set_count();

}  // namespace name_index

#endif  // BPLC_COMMON_NAME_INDEX_H
