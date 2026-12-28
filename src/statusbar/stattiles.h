/// @file stattiles.h
/// @brief 捕获状态采样与格式化:Band/MCS/Option、监听信道、捕获帧/s、采集完整度
/// @details 主界面不设方块条;同一组数值只进窗口标题栏后缀(任务栏按钮与
///          悬浮缩略图同源)与托盘图标悬浮明细。数值口径:
///          - Band/Option 与监听信道为物理参数,检测到即锁存:
///            异媒介帧与无此参数的帧不清掉已锁存值,只有捕获到新的
///            有效参数才覆盖(换硬件),清空一次重置后写新值;
///            MCS 逐帧可选,显示最近一个有效值(无 MCS 字段的帧不覆盖)
///            (Band:载波为频段号 meta.channel;MCS/Option:仅无线有;
///             信道:无线为信道索引、载波为频段号,两媒介分别锁存);
///          - 捕获帧/s 为模型总数差分平滑帧率(与流水线同一采样);
///          - 采集完整度 = 已捕获帧 / (已捕获帧 + 累计丢帧),无帧时显示 —,
///            不冒充 100%(丢帧只统计解析分发层丢弃,见 FrameStatistics)。
///          格式化为纯函数(stat_tiles 命名空间),可探针直测。
#ifndef BPLC_STATTILES_H
#define BPLC_STATTILES_H

#include <QString>
#include <QtGlobal>

#include "bplcframe.h"  // MpduFrameType:判帧型是否带 MCS 字段

namespace stat_tiles {

/// @brief 一次采样(MainWindow 周期喂入;未知项为 -1 / has_frame=false)
struct Sample {
    bool   has_frame = false;  ///< 是否已有帧(无帧时前两格显示 —)
    int    band = -1;          ///< 频段号(载波 meta.channel;无线 -1)
    int    mcs = -1;           ///< 无线 MCS(mpdu.mcs;载波 -1)
    int    option = -1;        ///< 无线 Option(meta.option;载波 -1)
    int    rf_channel = -1;    ///< 无线信道索引(meta.channel,锁存)
    double fps = 0.0;          ///< 捕获帧/s(平滑后)
    qint64 captured = 0;       ///< 已捕获帧数(模型总数)
    qint64 dropped = 0;        ///< 累计丢帧数
};

/// @brief 锁存一帧的物理参数:只写本媒介的有效值,不清异媒介已锁存值
/// @details Band/Option/信道固定不随帧变动,同媒介捕获到新有效值才覆盖
///          (换硬件);MCS 逐帧可选,显示最近一个有效值。mpdu.mcs 为
///          quint8 默认 0 且 0 是合法 MCS,只有无线信标与无线 SOF 带
///          MCS 字段(四协议解析器均只在这两类帧写 mpdu.mcs,国网无线
///          SOF 经 sof assemble 写同一 MpduInfo),ACK/COORD/搜索/切换
///          帧的 0 是默认值不得覆盖;Option 合法值 1-3,0 为采集头占位
///          不覆盖。清空由调用方重置整个 Sample。
inline void latch_physical(Sample& s, bool is_rf, MpduFrameType frame_type,
                           int channel, int mcs, int option) {
    s.has_frame = true;
    if (is_rf) {
        if (channel >= 0) s.rf_channel = channel;
        if ((frame_type == MpduFrameType::Beacon
             || frame_type == MpduFrameType::Sof) && mcs >= 0)
            s.mcs = mcs;
        if (option > 0) s.option = option;
    } else {
        if (channel >= 0) s.band = channel;
    }
}

/// @brief 帧率格式化:15200 → "15.2K",999 → "999",1500000 → "1.5M"
inline QString format_fps(double fps) {
    if (!(fps > 0.0)) return QStringLiteral("0");
    if (fps < 1000.0)
        return QString::number(qRound(fps));
    if (fps < 1000000.0)
        return QString::number(fps / 1000.0, 'f', 1) + QStringLiteral("K");
    return QString::number(fps / 1000000.0, 'f', 1) + QStringLiteral("M");
}

/// @brief 采集完整度百分比 [0,100];captured+dropped 为 0 时返回 -1(未知)
inline double completeness_percent(qint64 captured, qint64 dropped) {
    const qint64 total = captured + dropped;
    if (total <= 0) return -1.0;
    return 100.0 * double(captured) / double(total);
}

/// @brief 完整度格式化:99.83 → "99.8%",未知 → "—"
inline QString format_completeness(qint64 captured, qint64 dropped) {
    const double v = completeness_percent(captured, dropped);
    if (v < 0.0) return QStringLiteral("—");
    return QString::number(v, 'f', 1) + QStringLiteral("%");
}

/// @brief 单值格式化:未知(-1) → "—",否则十进制
inline QString format_value(int v) {
    return v < 0 ? QStringLiteral("—") : QString::number(v);
}

/// @brief 窗口标题栏紧凑后缀(任务栏按钮文字同源);无帧返回空串
/// @details 例:无线 "CH 12 · MCS 5 · Opt 1 · 15.2K fps · 99.8%",
///          载波 "PLC Band 3 · 1.2K fps · 100.0%"(载波信道即频段,不重复)
QString format_title_suffix(const Sample& s);

/// @brief 托盘图标悬浮提示多行明细(首行为应用名);无帧只回应用名
QString format_tray_tooltip(const QString& app_name, const Sample& s);

}  // namespace stat_tiles


#endif  // BPLC_STATTILES_H
