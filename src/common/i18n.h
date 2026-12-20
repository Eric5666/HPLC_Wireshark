/// @file i18n.h
/// @brief 轻量中文/英文运行时翻译(免 .ts/.qm 工具链)
/// @details 源语言为中文(代码直写),显示前经 trl::L() 查英文表:
///          - zh:未启用英文时原样返回;
///          - en:命中内置/注册表返回英文,未命中回退中文(便于漏翻发现)。
///          语言由 main() 在启动时按系统语言 + QSettings("lang") 决定,
///          亦可运行中切换(动态文本立即生效,窗口 chrome 下一启动生效)。
#ifndef BPLC_I18N_H
#define BPLC_I18N_H

#include <QString>
#include <QHash>

namespace trl {

/// @brief 启用英文显示(默认 false = 中文)
void set_enabled(bool enabled);

/// @brief 当前是否为英文显示
bool enabled();

/// @brief 中文 → 英文翻译注册(文件级字典在匿名命名空间一次性注册)
void register_en(const char* zh, const char* en);

/// @brief 不覆盖注册:键已存在时不改现有译文(插件外置协议显示名用)
/// @details 外置协议中文名与内置相同时,register_en 会覆盖内置英文名且
///          卸载不撤销;外置条目改走本函数,先注册的内置译文优先。
void register_en_if_absent(const char* zh, const char* en);

/// @brief 翻译入口:中文原文 → 英文(未启用或未命中时返回中文原文)
QString L(const char* zh);

/// @brief 字段名专用:恒返回英文(与链路层英文 FieldSpec 名一致,不随界面语言)
/// @details 全部字段树节点名统一英文,中文原文留在调用处作注释/对照;
///          值、枚举含义、错误说明仍走 L() 双语。未命中注册表回退中文(便于漏翻发现)。
QString L_en(const char* zh);

/// @brief 注册表快照(中文键 -> 英文值);名字搜索中文反查用,与界面语言无关
QHash<QString, QString> zh_en_snapshot();
inline QString L(const QString& zh) { return L(zh.toUtf8().constData()); }

}  // namespace trl

#endif  // BPLC_I18N_H
