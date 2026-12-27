/// @file stattiles.h
/// @brief 主界面方块状态条:Band/MCS/Option、监听信道、捕获帧/s、采集完整度
/// @details 四格方块常驻主界面顶部(工具栏下方、示波器容器与帧列表上方),
///          与示波器显隐无关。数值口径:
///          - Band/MCS/Option 与监听信道取最近一帧的物理元信息
///            (Band:载波为频段号 meta.channel,无线无频段概念显示 —;
///             MCS/Option:仅无线有,载波为占位显示 —;信道:meta.channel,
///             无线为信道索引、载波为频段号,值前标媒介);
///          - 捕获帧/s 为模型总数差分平滑帧率(与流水线同一采样);
///          - 采集完整度 = 已捕获帧 / (已捕获帧 + 累计丢帧),无帧时显示 —,
///            不冒充 100%(丢帧只统计解析分发层丢弃,见 FrameStatistics)。
///          格式化为纯函数(stat_tiles 命名空间),可探针直测;控件只绘制。
#ifndef BPLC_STATTILES_H
#define BPLC_STATTILES_H

#include <QString>
#include <QWidget>
#include <QtGlobal>

namespace stat_tiles {

/// @brief 一次采样(MainWindow 周期喂入;未知项为 -1 / has_frame=false)
struct Sample {
    bool   has_frame = false;  ///< 是否已有帧(无帧时前两格显示 —)
    bool   is_rf = false;      ///< 最近一帧媒介(true=无线,false=载波)
    int    band = -1;          ///< 频段号(载波 meta.channel;无线 -1)
    int    mcs = -1;           ///< 无线 MCS(mpdu.mcs;载波 -1)
    int    option = -1;        ///< 无线 Option(meta.option;载波 -1)
    int    channel = -1;       ///< 监听信道/频段(meta.channel)
    double fps = 0.0;          ///< 捕获帧/s(平滑后)
    qint64 captured = 0;       ///< 已捕获帧数(模型总数)
    qint64 dropped = 0;        ///< 累计丢帧数
    bool   running = false;    ///< 采集/回放是否在跑(停时数值变灰)
};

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

/// @brief 方块状态条控件(四格,自绘圆角方块 + 彩色强调边)
class StatTilesWidget : public QWidget {
    Q_OBJECT
public:
    explicit StatTilesWidget(QWidget* parent = nullptr);

    /// @brief 喂入一次采样并重绘(值未变时 Qt 自行合并重绘,开销可忽略)
    void set_sample(const stat_tiles::Sample& s);
    const stat_tiles::Sample& sample() const { return m_sample; }
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    stat_tiles::Sample m_sample;
};

#endif  // BPLC_STATTILES_H
