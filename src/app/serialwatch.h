/// @file serialwatch.h
/// @brief 串口拔插检测纯逻辑:快照差集 + 防抖(无 QObject/无系统调用,可探针)
/// @details 轮询枚举在 SerialPortWatcher(serialportwatcher.h),本文件只做
///          纯函数判定:启动首个快照作基线不通知;其后快照与已确认集合
///          不同时,须连续两次枚举一致才确认上报,滤掉枚举瞬时抖动
///          (驱动加载中途口名先现后消、USB 复合设备枚举中间态等)。
#ifndef BPLC_SERIALWATCH_H
#define BPLC_SERIALWATCH_H

#include <QList>
#include <QMetaType>
#include <QString>
#include <algorithm>

/// @brief 一个串口的快照条目(口名 + 设备描述)
struct SerialPortEntry {
    QString name;         ///< 口名(COM3 / ttyUSB0)
    QString description;  ///< 设备描述(可为空)
    bool operator==(const SerialPortEntry& o) const {
        return name == o.name && description == o.description;
    }
    bool operator!=(const SerialPortEntry& o) const { return !(*this == o); }
};
Q_DECLARE_METATYPE(SerialPortEntry)

/// @brief 一次枚举的串口集合(按口名排序、去重后比较)
using SerialSnapshot = QList<SerialPortEntry>;
Q_DECLARE_METATYPE(SerialSnapshot)

namespace serial_watch {

/// @brief 规范化快照:按口名排序、同口名去重(保留首个非空描述)
inline SerialSnapshot normalized(SerialSnapshot snapshot) {
    std::sort(snapshot.begin(), snapshot.end(),
              [](const SerialPortEntry& a, const SerialPortEntry& b) {
                  return a.name < b.name;
              });
    SerialSnapshot out;
    for (const SerialPortEntry& e : snapshot) {
        if (e.name.isEmpty()) continue;
        if (!out.isEmpty() && out.last().name == e.name) {
            if (out.last().description.isEmpty())
                out.last().description = e.description;
            continue;
        }
        out.append(e);
    }
    return out;
}

/// @brief 两快照口名集合是否相同(描述变化不算拔插)
inline bool same_ports(const SerialSnapshot& a, const SerialSnapshot& b) {
    const SerialSnapshot na = normalized(a);
    const SerialSnapshot nb = normalized(b);
    if (na.size() != nb.size()) return false;
    for (int i = 0; i < na.size(); ++i)
        if (na[i].name != nb[i].name) return false;
    return true;
}

/// @brief 差集:added=after 有而 before 无,removed=before 有而 after 无
/// @details 按口名判定;added 条目取 after 的描述,removed 取 before 的描述
///          (拔出后已枚举不到,描述只能来自拔出前的快照)。
inline void diff(const SerialSnapshot& before, const SerialSnapshot& after,
                 SerialSnapshot* added, SerialSnapshot* removed) {
    const SerialSnapshot nb = normalized(before);
    const SerialSnapshot na = normalized(after);
    if (added) {
        added->clear();
        for (const SerialPortEntry& e : na) {
            const bool existed = std::any_of(
                nb.begin(), nb.end(),
                [&e](const SerialPortEntry& o) { return o.name == e.name; });
            if (!existed) added->append(e);
        }
    }
    if (removed) {
        removed->clear();
        for (const SerialPortEntry& e : nb) {
            const bool still = std::any_of(
                na.begin(), na.end(),
                [&e](const SerialPortEntry& o) { return o.name == e.name; });
            if (!still) removed->append(e);
        }
    }
}

/// @brief 拔插防抖器:喂入历次枚举快照,确认变化时给出差集
/// @details 状态机:无基线 → 首个快照作基线(不报);与已确认集合相同 →
///          清待确认;与待确认集合相同 → 计数+1,达 2 次确认上报;
///          其它 → 记为新的待确认(计数 1,不报)。
class SerialDebouncer {
public:
    struct Result {
        bool confirmed = false;      ///< 本次喂入确认了变化(added/removed 有效)
        SerialSnapshot added;        ///< 确认新增的口
        SerialSnapshot removed;      ///< 确认消失的口
    };

    /// @brief 以给定快照重置基线(启动/重启监视时用,不产生通知)
    void reset(const SerialSnapshot& baseline) {
        m_confirmed = normalized(baseline);
        m_has_baseline = true;
        m_pending.clear();
        m_pending_count = 0;
    }

    /// @brief 喂入一次枚举快照
    Result feed(const SerialSnapshot& snapshot) {
        Result result;
        const SerialSnapshot snap = normalized(snapshot);
        if (!m_has_baseline) {          // 启动快照:只作基线,不通知
            reset(snap);
            return result;
        }
        if (same_ports(snap, m_confirmed)) {
            m_confirmed = snap;         // 描述刷新跟随最新枚举
            m_pending.clear();
            m_pending_count = 0;
            return result;
        }
        if (m_pending_count > 0 && same_ports(snap, m_pending)) {
            ++m_pending_count;
            m_pending = snap;           // 描述以最新一次为准
        } else {
            m_pending = snap;
            m_pending_count = 1;
        }
        if (m_pending_count < 2) return result;  // 须连续两次一致才报
        diff(m_confirmed, m_pending, &result.added, &result.removed);
        m_confirmed = m_pending;
        m_pending.clear();
        m_pending_count = 0;
        result.confirmed = true;
        return result;
    }

    /// @brief 已确认的口集合(探针/诊断用)
    SerialSnapshot confirmed() const { return m_confirmed; }

private:
    bool m_has_baseline = false;
    SerialSnapshot m_confirmed;   ///< 已确认(已上报或基线)集合
    SerialSnapshot m_pending;     ///< 待确认集合
    int m_pending_count = 0;      ///< 待确认集合连续出现次数
};

}  // namespace serial_watch

#endif  // BPLC_SERIALWATCH_H
