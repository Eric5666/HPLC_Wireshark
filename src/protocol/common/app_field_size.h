/// @file app_field_size.h
/// @brief 应用层字段树节点名的「比特位/字节数」标注(GW_2022 / GW_2026 / NW 应用层与内嵌电表帧共用)
/// @details 应用层字段树的字节大小标注规则(Lua 侧
///          packet-gw_2022.lua / packet-gw_2026.lua / hplc_nw_app.lua 的 size_annot 同口径):
///            1. 节点无字节映射(覆盖字节数 ≤ 0,如纯分组「电能表[1]」、「传输方向」)⇒ 不标;
///            2. 节点名已带大小标注「[Nb]」「[NB]」(如「报文序号 [16b]」「RSV0 [7b]」)⇒ 不变;
///            3. 变长字节串(var = true:尾部 hex「未解析数据/多余字节」、转发数据、事件数据、APDU、信息域等,
///               由调用方经 *_addv / Ops::addv / 尾部助手声明)、值为空的分组节点(第N帧、识别为 X)、
///               声明长度超过 8 字节的字段 ⇒「[NB]」,N = 实际覆盖(高亮)字节数;
///            4. 其余定长字段 ⇒「[Nb]」,N = 声明字节数 × 8(电能表地址 6B ⇒ [48b],1 字节字段 ⇒ [8b])。
///          整段载荷原文「Payload」「EventPacket Payload」与有高亮的说明节点「(回退为原文)」按变长字节串标「[NB]」
///          (annotate_raw)。
///          标注插在节点名已有的单位括号之前(「冻结时标 [BCD]」⇒「冻结时标 [48b] [BCD]」),否则追加在末尾。
///          标注在翻译之后拼接(trl::L 的中文键不变),英文界面同样生效。
/// @note 头文件常驻 inline,无 .cpp。
#ifndef BPLC_APP_FIELD_SIZE_H
#define BPLC_APP_FIELD_SIZE_H

#include "bplcframe.h"
#include <QString>
#include <QVector>

namespace app_field_size {

/// 节点名是否已带大小标注:「[<数字>b]」「[<数字>B]」
inline QString strip_size_suffix(const QString& name) {
    if (!name.endsWith(QLatin1Char(']'))) return name;
    const int start = int(name.lastIndexOf(QLatin1String(" [")));
    if (start < 0) return name;
    const int digit_start = start + 2;
    const int unit = int(name.size()) - 2;
    if (unit <= digit_start || (name[unit] != QLatin1Char('b') && name[unit] != QLatin1Char('B'))) return name;
    for (int i = digit_start; i < unit; ++i)
        if (!name[i].isDigit() || name[i].unicode() >= 128) return name;
    return name.left(start);
}

inline bool has_size(const QString& name) {
    const int n = int(name.size());
    for (int i = 0; i < n; ++i) {
        if (name[i] != QLatin1Char('[')) continue;
        int j = i + 1;
        const int d0 = j;
        while (j < n && name[j].isDigit() && name[j].unicode() < 128) ++j;
        if (j == d0) continue;
        if (j + 1 < n && (name[j] == QLatin1Char('b') || name[j] == QLatin1Char('B'))
            && name[j + 1] == QLatin1Char(']'))
            return true;
    }
    return false;
}

/// 按规则给节点名加大小标注。len = 声明字节数,covered = 实际覆盖(高亮)字节数,
/// value_empty = 节点值为空(分组节点),var = 调用方声明的变长字节串。
inline QString annotate(const QString& name, bool value_empty, int len, int covered, bool var) {
    if (covered <= 0 || has_size(name)) return name;
    const QString sfx = (var || value_empty || len > 8)
        ? QStringLiteral("[%1B]").arg(covered)
        : QStringLiteral("[%1b]").arg(len * 8);
    if (name.endsWith(QLatin1Char(']'))) {
        const int i = int(name.indexOf(QLatin1String(" [")));
        if (i >= 0) return name.left(i) + QLatin1Char(' ') + sfx + name.mid(i);
    }
    return name + QLatin1Char(' ') + sfx;
}

/// 整段载荷原文 / 回退说明节点:「Payload」「EventPacket Payload」「(回退为原文)」等 ⇒「[NB]」,
/// N = 实际覆盖(高亮)字节数;无高亮(0 字节载荷、无字节映射)不标。
inline void annotate_raw(MsduFieldNode& n) {
    if (n.rel_start >= 0) n.name = annotate(n.name, false, n.rel_len, n.rel_len, true);
}

/// 已建好的节点树补标注(GW 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8 原内联标注分支:节点手工构造、
/// 构造途中按名查找追加异常说明,故建完后统一补)。from = 起始下标;声明长度取节点高亮字节数(这些分支按
/// 实际长度守卫后才建节点)。名以「(」开头的说明节点(有高亮时,如「(回退为原文)」)与整段载荷原文
/// 「Payload」「EventPacket Payload」按变长字节串标「[NB]」(annotate_raw);变长字节串由构造处先行标注
/// (已带标注则跳过)。Lua 侧 packet-gw_2026.lua / packet-gw_2022.lua 的 size_tree 同口径。
inline void annotate_tree(QVector<MsduFieldNode>& nodes, int from = 0) {
    for (int i = qMax(0, from); i < nodes.size(); ++i) {
        MsduFieldNode& n = nodes[i];
        if (n.name.startsWith(QLatin1Char('(')) || n.name == QLatin1String("Payload")
            || n.name == QLatin1String("EventPacket Payload"))
            annotate_raw(n);
        else if (n.rel_start >= 0)
            n.name = annotate(n.name, n.value.isEmpty(), n.rel_len, n.rel_len, false);
        annotate_tree(n.children);
    }
}

}  // namespace app_field_size

#endif  // BPLC_APP_FIELD_SIZE_H
