/// @file channeltimeline.cpp
/// @brief 信道时间轴控件实现:ImPlot(OpenGL)绘制层 + QPainter 回退层
/// @details 两绘制层共用 Model::aggregate 像素列聚合;交互(滚轮/拖动/
///          悬浮/点击)在 ChannelTimeline 事件过滤器统一处理,与绘制层无关。
///          ImPlot 宿主:QOpenGLWidget 提供上下文,Dear ImGui OpenGL3 后端
///          渲染;ImPlot 只管坐标轴/刻度,帧矩形(实心 + 浅色预留尾)与
///          时隙分割线经其绘图列表按像素列批量画出。中文文本走 Qt 头部/悬浮提示,GL 内仅数字与 PLC/RF
///          等 ASCII 标签,另尝试加载系统 CJK 字体进 ImGui 字形图集。
#include "channeltimeline.h"

#include "i18n.h"
#include "frame_palette.h"
#include "mac_format.h"

#include <QDateTime>
#include <QEvent>
#include <QKeyEvent>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QPixmap>
#include <QToolButton>
#include <QToolTip>
#include <QSignalBlocker>
#include <QMouseEvent>
#include <QOpenGLContext>
#include <QOpenGLFunctions>
#include <QOpenGLWidget>
#include <QPainter>
#include <QPainterPath>
#include <QPointer>
#include <QPushButton>
#include <QThread>
#include <QTimer>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <imgui.h>
#include <backends/imgui_impl_opengl3.h>
#include <implot.h>

#include <QFileInfo>
#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

namespace {

const bool kRegistered = [] {
    trl::register_en("回到实时", "Back to Live");
    trl::register_en("实时", "Live");
    trl::register_en("时隙", "Slots");
    trl::register_en("按网络显示 CCO 信标周期时隙分割线(可多选)", "Show CCO beacon-period slot boundaries per network (multi-select)");
    trl::register_en("全选", "Select All");
    trl::register_en("全不选", "Select None");
    trl::register_en("无", "None");
    trl::register_en("未知", "Unknown");
    trl::register_en("未规划", "Unplanned");
    trl::register_en("+%1 起,时长 %2", "From +%1, Length %2");
    trl::register_en("区段 %1:%2", "Segment %1: %2");
    trl::register_en("信标周期 %1,起始 NTB 0x%2", "Beacon period %1, start NTB 0x%2");
    trl::register_en("信标时隙 %1 × 中央 %2 / 代理 %3 / 发现 %4", "Beacon slot %1 x central %2 / proxy %3 / discovery %4");
    trl::register_en("信标时隙 %1 × 中央 %2 / 非中央 %3(类型省略)", "Beacon slot %1 x central %2 / non-central %3 (types omitted)");
    trl::register_en("信标时隙 %1 × 中央 %2 / 代理 %3 / 发现 %4(已解 %5 / 声明 %6,截短)", "Beacon slot %1 x central %2 / proxy %3 / discovery %4 (decoded %5 of %6, truncated)");
    trl::register_en("TDMA 时隙 %1,CSMA 分片 %2", "TDMA slot %1, CSMA split %2");
    trl::register_en("CSMA:%1", "CSMA: %1");
    trl::register_en("绑定 CSMA:%1", "Binding CSMA: %1");
    trl::register_en("时隙分配条目截短,只画信标区", "Slot Allocation Entry Truncated, Beacon Region Only");
    trl::register_en("截短未画", "Truncated, Not Drawn");
    trl::register_en("占用 1s 载波 %1% 无线 %2% · 10s 载波 %3% 无线 %4%", "Occupancy 1s Carrier %1% Wireless %2% · 10s Carrier %3% Wireless %4%");
    trl::register_en("信标", "Beacon");
    trl::register_en("SOF帧", "SOF");
    trl::register_en("确认", "ACK");
    trl::register_en("协调", "Coord");
    trl::register_en("搜索", "Search");
    trl::register_en("切换", "Switch");
    trl::register_en("其他", "Other");
    trl::register_en("测量", "Measure");
    trl::register_en("适配全部", "Fit All");
    trl::register_en("时基 %1/格 总窗 %2 · 占用 1s 载波 %3% 无线 %4% · 10s 载波 %5% 无线 %6%",
                     "Timebase %1/div Span %2 · Occupancy 1s Carrier %3% Wireless %4% · 10s Carrier %5% Wireless %6%");
    trl::register_en(" · 起始 %1", " · Start %1");
    trl::register_en("A %1  B %2  Δt %3  区间帧 %4  占用 载波 %5% 无线 %6%",
                     "A %1  B %2  Δt %3  Frames %4  Occupancy Carrier %5% Wireless %6%");
    trl::register_en("测量:拖动 A/B 光标(靠近帧边吸附),Esc 或右键清除",
                     "Measure: drag cursors A/B (snap to frame edges), Esc or right-click clears");
    return true;
}();

// 画布布局(px):左轴标签、顶部时间刻度、右侧留白
constexpr int kAxisLeft = 44;
constexpr int kAxisTop = 18;
constexpr int kAxisRight = 8;
constexpr int kAxisBottom = 6;

using channel_timeline::Column;
using channel_timeline::FrameType;
using channel_timeline::Medium;

/// @brief 帧型颜色(固定多色,深浅底均成立;错误另加红边)
/// @brief 帧型颜色:与帧列表行色同一实现(common/frame_palette.h),
///        示波器色块与表格行一一对上
QColor frame_type_color(FrameType t) {
    switch (t) {
        case FrameType::Beacon: return frame_palette::frame_type(MpduFrameType::Beacon);
        case FrameType::Sof:    return frame_palette::frame_type(MpduFrameType::Sof);
        case FrameType::Ack:    return frame_palette::frame_type(MpduFrameType::Ack);
        case FrameType::Coord:  return frame_palette::frame_type(MpduFrameType::Coord);
        case FrameType::Search: return frame_palette::frame_type(MpduFrameType::Search);
        case FrameType::Switch: return frame_palette::frame_type(MpduFrameType::Switch);
        case FrameType::Other:  return frame_palette::other();
    }
    return frame_palette::other();
}

const char* frame_type_label(FrameType t) {
    switch (t) {
        case FrameType::Beacon: return "信标";
        case FrameType::Sof:    return "SOF帧";
        case FrameType::Ack:    return "确认";
        case FrameType::Coord:  return "协调";
        case FrameType::Search: return "搜索";
        case FrameType::Switch: return "切换";
        case FrameType::Other:  return "其他";
    }
    return "其他";
}

// 时基/测量/轴时刻格式化与标签密度在头文件 channel_timeline 命名空间
// 共用实现(探针直接断言):精度随档位细化/收粗,微秒档到微秒位
using channel_timeline::axis_label_every;
using channel_timeline::format_axis_time;
using channel_timeline::format_measure_dt;
using channel_timeline::format_timebase_span;
using channel_timeline::frame_height_frac;
/// @brief 预留尾透明度(0-255):浅色,与实心段区分
constexpr int kReserveAlpha = 70;

/// @brief 时隙分割纵线(两绘制层共用):周期起止与各区域首段为主线,区域内分割为细线
struct SlotMark {
    qint64 t = 0;          ///< 全局轴时刻
    QColor color;
    bool line = true;      ///< 画纵线(周期首段的线由周期起点画,只出标注)
    bool major = false;
    QString label;         ///< 区域标注(空=不标)
    qint64 label_end = 0;  ///< 标注可用到的时刻(区域止点)
    int row = 0;           ///< 标注行(多网络错行,避免叠字)
    quint32 nid = 0;       ///< 所属网络
    bool period_start = false;  ///< 周期起点线
};

static QString slot_label(const slot_plan::SlotSegment& seg) {
    QString l = QString::fromLatin1(slot_plan::kind_label(seg.kind));
    if ((seg.kind == slot_plan::SlotKind::Csma ||
         seg.kind == slot_plan::SlotKind::BindCsma) &&
        seg.line >= 1 && seg.line <= 3)
        { l += QLatin1Char(' '); l += QLatin1Char(char('A' + seg.line - 1)); }
    return l;
}

/// @brief 收集可见窗内选中网络的时隙线;px_per_us 用于稀疏化(间距不足 3px 的细线略去,
///        区域不足 40px 不标注)
/// @details 严格按像素封顶:标记总数(周期起止线 + 区段线/标注)不超过可见像素宽,
///          全部已选网络共享——周期起点占 1/2(按剩余网络动态均分,按实际画出扣减,
///          前面网络未画出的名额顺延给后面网络;网络数超过时靠后网络不画)、终点线 1/8、
///          区段 3/8,起点/终点用剩的预算回收给区段,区段生成而未画的名额退回。纵线按
///          像素列取并集:落在已占像素列或窗外的线不画、不扣预算(同列只留先到者)。
///          标记上限取可见像素宽,下限 16(极窄窗口仍留少量标记)。区段只生成与窗口相交的部分,短于 3px 的相邻
///          时隙并段(不论类型),CSMA 分片展开另有共享预算
std::vector<SlotMark> collect_slot_marks(const ChannelTimeline& tl,
                                         qint64 begin, qint64 end,
                                         double px_per_us) {
    std::vector<SlotMark> out;
    const auto& shown = tl.slot_networks_shown();
    if (shown.empty() || end <= begin || px_per_us <= 0.0) return out;
    const double min_gap_us = 3.0 / px_per_us;
    const double label_min_us = 40.0 / px_per_us;
    const std::size_t mark_cap = std::max<std::size_t>(
        16, std::size_t(std::max(1.0, double(end - begin) * px_per_us)));
    std::size_t start_budget = mark_cap / 2;
    std::size_t end_budget = mark_cap / 8;
    std::size_t seg_budget = mark_cap - start_budget - end_budget;
    std::size_t gen_budget = mark_cap * 8;
    const quint32 min_len = quint32(std::min(double(0xFFFFFFFFu), std::ceil(min_gap_us)));
    // 纵线像素列并集:同一像素列只画一条(先到者),窗外的线不画
    const std::size_t cols = std::size_t(std::max(1.0, std::ceil(double(end - begin) * px_per_us)));
    std::vector<bool> col_used(cols, false);
    const auto take_col = [&](qint64 t) -> bool {
        if (t < begin || t >= end) return false;
        const std::size_t c = std::min(cols - 1, std::size_t(double(t - begin) * px_per_us));
        if (col_used[c]) return false;
        col_used[c] = true;
        return true;
    };
    struct Visit { const channel_timeline::SlotPeriod* sp; bool starts_only; int row; QColor c; quint32 nid; };
    std::vector<Visit> visit;
    // 周期起点:逐网络按剩余网络均分剩余起点预算,按实际画出的线扣减——同列/窗外未画的
    // 名额先顺延给后面的网络,全部网络放完仍剩的再回收给区段
    std::size_t starts_drawn = 0;
    for (std::size_t ni = 0; ni < shown.size() && start_budget > 0; ++ni) {
        const quint32 nid = shown[ni];
        const std::size_t visit_cap =
            std::max<std::size_t>(1, start_budget / (shown.size() - ni));
        std::vector<const channel_timeline::SlotPeriod*> one;
        const auto smp = tl.model().for_each_slot_period_sampled(
            nid, begin, end, std::min(visit_cap, start_budget),
            [&](const channel_timeline::SlotPeriod& sp) { one.push_back(&sp); });
        const QColor c = tl.slot_network_color(nid);
        std::size_t drawn = 0;
        for (const auto* sp : one) {
            // 抽样网络(步长 > 1)一律只画起点;逐个访问时窄于 3px 的周期也只画起点
            const bool starts_only = smp.step > 1 ||
                double(sp->global_end - sp->global_start) < 2 * min_gap_us;
            visit.push_back({sp, starts_only, int(ni % 3), c, nid});
            if (take_col(sp->global_start)) {
                out.push_back({sp->global_start, c, true, true, QString(), sp->global_start, int(ni % 3), nid, true});
                ++drawn;
            }
        }
        start_budget -= std::min(start_budget, drawn);
        starts_drawn += drawn;
    }
    seg_budget += mark_cap / 2 - std::min(mark_cap / 2, starts_drawn);
    {   // 终点线只给逐个访问的周期用,多出的预算回收给区段
        std::size_t need = 0;
        for (const Visit& v : visit) need += v.starts_only ? 0 : 1;
        if (end_budget > need) { seg_budget += end_budget - need; end_budget = need; }
    }
    for (const Visit& v : visit) {
        if (v.starts_only) continue;
        const channel_timeline::SlotPeriod& sp = *v.sp;
        if (end_budget == 0 && seg_budget == 0) break;
        if (end_budget > 0) {
            --end_budget;
            if (take_col(sp.global_end))
                out.push_back({sp.global_end, v.c, true, true, QString(), sp.global_end, v.row, v.nid, false});
            else ++seg_budget;   // 同列/窗外未画:回收给区段
        }
        if (seg_budget == 0) continue;
        // 截短条目只画信标区(与悬停提示同一 drawable_plan)
        const BeaconSlotPlan plan = slot_plan::drawable_plan(sp.plan);
        slot_plan::SegmentWindow w;
        w.begin_us = quint32(std::clamp<qint64>(begin - sp.global_start, 0, 0xFFFFFFFFll));
        w.end_us = quint32(std::clamp<qint64>(end - sp.global_start, 0, 0xFFFFFFFFll));
        w.min_len_us = min_len;
        w.out_budget = &seg_budget;
        w.gen_budget = &gen_budget;
        const auto segs = slot_plan::slot_segments_window(plan, w);
        const std::size_t out_before = out.size();
        qint64 last = sp.global_start;
        for (std::size_t i = 0; i < segs.size(); ++i) {
            const auto& seg = segs[i];
            const qint64 t = sp.global_start + qint64(seg.begin_us);
            if (t >= end) break;
            const bool per_seg = !seg.merged &&
                                 (seg.kind == slot_plan::SlotKind::Csma ||
                                  seg.kind == slot_plan::SlotKind::BindCsma);
            qint64 lend = sp.global_start + qint64(seg.end_us);
            if (!per_seg && seg.region_start) {
                std::size_t j = i + 1;
                while (j < segs.size() && !segs[j].region_start &&
                       segs[j].kind == seg.kind) ++j;
                lend = sp.global_start + qint64(segs[j - 1].end_us);
            }
            if (lend <= begin) { last = t; continue; }
            // 主线只画区域首段;CSMA 分片(相线交替)为细线但逐段标相线;并段不标注
            const bool major = seg.region_start;
            QString label;
            if (!seg.merged && (major || per_seg) && seg.kind != slot_plan::SlotKind::Idle &&
                double(lend - t) >= label_min_us)
                label = slot_label(seg);
            const bool line = t > sp.global_start &&
                              (major || double(t - last) >= min_gap_us) && take_col(t);
            if (line || !label.isEmpty())
                out.push_back({t, v.c, line, major, label, lend, v.row, v.nid, false});
            if (line) last = t;
        }
        // 区段按画出扣减:生成了但未画(同列、过密、窗外)的名额退回给后续周期
        const std::size_t emitted = out.size() - out_before;
        if (segs.size() > emitted) seg_budget += segs.size() - emitted;
    }
    return out;
}

/// @brief 泳道矩形(载波上、无线下)
QRect lane_rect(const QRect& plot, Medium medium) {
    const int half = plot.height() / 2;
    if (medium == Medium::Carrier)
        return QRect(plot.x(), plot.y(), plot.width(), half);
    return QRect(plot.x(), plot.y() + half, plot.width(),
                 plot.height() - half);
}

QRect plot_rect_of(const QSize& canvas) {
    return QRect(kAxisLeft, kAxisTop,
                 std::max(10, canvas.width() - kAxisLeft - kAxisRight),
                 std::max(10, canvas.height() - kAxisTop - kAxisBottom));
}

}  // namespace

std::size_t ChannelTimeline::slot_mark_count(qint64 begin, qint64 end,
                                             double px_per_us) const {
    return collect_slot_marks(*this, begin, end, px_per_us).size();
}

std::size_t ChannelTimeline::slot_start_network_count(qint64 begin, qint64 end,
                                                      double px_per_us) const {
    std::vector<quint32> nids;
    for (const SlotMark& m : collect_slot_marks(*this, begin, end, px_per_us))
        if (m.period_start && std::find(nids.begin(), nids.end(), m.nid) == nids.end())
            nids.push_back(m.nid);
    return nids.size();
}

/// @brief 示波器计算工作线程载体:持副本模型,聚合/占用率/测量在此算
/// @details 主线程模型只供交互小查询(命中/吸附/区间,实测亚毫秒);
///          大扫描一律在副本上算,喂数按批排队同步,顺序与主模型一致。
///          清空换代,过期结果在主线程按代次丢弃,不乱序上屏。
class TimelineWorker : public QObject {
public:
    channel_timeline::Model model;
};

// ---- QPainter 回退画布 -------------------------------------------------
class ChannelTimelinePainterCanvas : public QWidget {
public:
    explicit ChannelTimelinePainterCanvas(ChannelTimeline* owner)
        : QWidget(owner), m_owner(owner) {
        setMouseTracking(true);
        setFocusPolicy(Qt::StrongFocus);
        setMinimumHeight(72);
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, false);
        const QRect plot = plot_rect_of(size());
        const qint64 begin = m_owner->m_view_begin;
        const qint64 span = m_owner->m_view_span;
        const qint64 end = begin + span;
        const QColor bg = palette().color(QPalette::Base);
        const QColor text = palette().color(QPalette::WindowText);
        const QColor dim = palette().color(QPalette::Disabled,
                                           QPalette::WindowText);
        p.fillRect(rect(), bg);

        // 示波器格线:大格=时基档(对齐到时基整数倍),每大格 5 小格细分;
        // 标签密度随每格像素宽自适应,窄时隔格标注不重叠
        const qint64 div = m_owner->timebase_div_us();
        const double px_per_div =
            double(plot.width()) / channel_timeline::kDivisions;
        // 标签宽随精度变长(微秒档绝对时刻 15 字符),按实宽定密度不重叠
        const int label_px = p.fontMetrics().horizontalAdvance(
            format_axis_time(m_owner->m_model, begin, div));
        const int label_every = axis_label_every(px_per_div, label_px);
        const auto x_of = [&](qint64 t) {
            return plot.x() +
                   int(double(t - begin) / span * plot.width());
        };
        QColor minor = dim;
        minor.setAlpha(70);
        p.setPen(minor);
        const qint64 minor_step = div / 5;
        for (qint64 t = (begin / minor_step) * minor_step; t <= end;
             t += minor_step) {
            if (t < begin || t % div == 0) continue;
            const int x = x_of(t);
            p.drawLine(x, plot.y(), x, plot.bottom());
        }
        QColor major = dim;
        major.setAlpha(150);
        int div_no = 0;
        for (qint64 t = (begin / div) * div; t <= end; t += div, ++div_no) {
            if (t < begin) continue;
            const int x = x_of(t);
            p.setPen(major);
            p.drawLine(x, kAxisTop - 4, x, plot.bottom());
            if ((t / div) % label_every != 0) continue;
            p.setPen(text);
            const int lw = label_px + 8;
            p.drawText(QRect(x - lw / 2, 0, lw, kAxisTop - 2),
                       Qt::AlignCenter,
                       format_axis_time(m_owner->m_model, t, div));
        }

        // 双泳道像素列聚合矩形(按帧型分批 drawRects,关抗锯齿)
        for (Medium medium : {Medium::Carrier, Medium::Wireless}) {
            const QRect lane = lane_rect(plot, medium);
            // 泳道圆角框比数据区左右各外扩 4px:聚合矩形与时间映射不变,
            // 贴边列距框角留出间隙,不被圆角裁掉(错误刻度/确认标记同理)
            const QRect lane_frame = lane.adjusted(-4, 0, 4, 0);
            p.setPen(text);
            p.drawText(QRect(0, lane.y(), kAxisLeft - 8, lane.height()),
                       Qt::AlignRight | Qt::AlignVCenter,
                       QString::fromLatin1(medium == Medium::Carrier ? "PLC" : "RF"));
            m_owner->ensure_aggregate(plot.width());
            const std::vector<Column>& cols =
                m_owner->cached_columns(medium);
            const int col_offset = int(std::lround(
                m_owner->aggregate_offset_px(begin, span, plot.width())));
            std::array<QVector<QRect>, channel_timeline::kFrameTypeCount>
                batches;
            // 预留尾(SOF 帧长剩余,不计占用):同帧型色浅画,先画,实心列盖在上面
            std::array<QVector<QRect>, channel_timeline::kFrameTypeCount>
                reserve_batches;
            QVector<QRect> overlap_rects;
            QVector<QRect> error_rects;
            QVector<QRect> ack_rects;
            QVector<QRect> break_rects;
            // 矩形上下各留 6px(错误刻度在上留白内、确认标记在下留白内),
            // 与左右 4px 一起保证任何矩形都落在圆角弧内,不被裁切
            const int inner_h = std::max(4, lane.height() - 12);
            const int inner_y = lane.y() + (lane.height() - inner_h) / 2;
            for (int c = 0; c < int(cols.size()); ++c) {
                const Column& col = cols[std::size_t(c)];
                const int x = plot.x() + col_offset + c;
                if (x < plot.x() || x >= plot.x() + plot.width()) continue;
                if (col.reserve > 0.0) {   // 先画浅色预留,实心列再盖在上面
                    const int h = std::max(
                        2, int(inner_h * frame_height_frac(
                                             col.reserve_max_len_bytes)));
                    reserve_batches[std::size_t(col.reserve_type)].append(
                        QRect(x, inner_y + inner_h - h, 1, h));
                }
                if (col.occupancy > 0.0 || col.frame_count > 0) {
                    // 列高按列内最大总帧长比例(满刻度 2096 字节);
                    // 零占用帧(信标/协调等无 frame_len)同口径按其
                    // 总长出高,不冒充占用宽;最小 2px 保存在可见
                    const int h = std::max(
                        2, int(inner_h *
                               frame_height_frac(col.max_total_len_bytes)));
                    batches[std::size_t(col.dominant)].append(
                        QRect(x, inner_y + inner_h - h, 1, h));
                    if (col.overlap > 1.0)  // 重叠加深:同列同高再叠一层
                        overlap_rects.append(
                            QRect(x, inner_y + inner_h - h, 1, h));
                }
                if (col.has_error)
                    error_rects.append(QRect(x, inner_y - 3, 1, 2));
                if (col.has_ack)
                    ack_rects.append(
                        QRect(x, inner_y + inner_h + 1, 1, 3));
                if (col.segment_break)
                    break_rects.append(
                        QRect(x, lane.y() + 2, 1, lane.height() - 4));
            }
            // 泳道现代圆角:聚合矩形裁进圆角框,边框最后抗锯齿描一圈
            p.save();
            QPainterPath lane_clip;
            lane_clip.addRoundedRect(
                QRectF(lane_frame.adjusted(0, 0, -1, -1)), 8, 8);
            p.setClipPath(lane_clip);
            p.setPen(Qt::NoPen);
            for (int t = 0; t < channel_timeline::kFrameTypeCount; ++t) {
                if (reserve_batches[std::size_t(t)].isEmpty()) continue;
                QColor rc = frame_type_color(FrameType(t));
                rc.setAlpha(kReserveAlpha);
                p.setBrush(rc);
                p.drawRects(reserve_batches[std::size_t(t)]);
            }
            for (int t = 0; t < channel_timeline::kFrameTypeCount; ++t) {
                if (batches[std::size_t(t)].isEmpty()) continue;
                p.setBrush(frame_type_color(FrameType(t)));
                p.drawRects(batches[std::size_t(t)]);
            }
            QColor deep(0, 0, 0, 90);
            p.setBrush(deep);
            if (!overlap_rects.isEmpty()) p.drawRects(overlap_rects);
            p.setBrush(frame_palette::crc_fail());  // 与表格 CRC 失败行同红
            if (!error_rects.isEmpty()) p.drawRects(error_rects);
            p.setBrush(frame_type_color(FrameType::Ack));
            if (!ack_rects.isEmpty()) p.drawRects(ack_rects);
            QColor brk = text;
            brk.setAlpha(140);
            p.setBrush(brk);
            if (!break_rects.isEmpty()) p.drawRects(break_rects);
            p.restore();
            p.setRenderHint(QPainter::Antialiasing, true);
            p.setPen(dim);
            p.setBrush(Qt::NoBrush);
            p.drawRoundedRect(lane_frame.adjusted(0, 0, -1, -1), 8, 8);
            p.setRenderHint(QPainter::Antialiasing, false);
        }

        // CCO 时隙分割纵线(选中网络,各网络一色;主线实、区域内细线淡)
        {
            const auto marks = collect_slot_marks(
                *m_owner, begin, end,
                span > 0 ? double(plot.width()) / double(span) : 0.0);
            QFont small = p.font();
            small.setPointSizeF(std::max(6.0, small.pointSizeF() - 1.5));
            p.save();
            p.setFont(small);
            for (const SlotMark& mk : marks) {
                const int x = x_of(std::clamp(mk.t, begin, end));
                if (mk.line && mk.t >= begin && mk.t <= end) {
                    QColor c = mk.color;
                    c.setAlpha(mk.major ? 220 : 130);
                    p.setPen(QPen(c, 1, mk.major ? Qt::SolidLine : Qt::DotLine));
                    p.drawLine(x, plot.y(), x, plot.bottom());
                }
                if (!mk.label.isEmpty()) {
                    const int x1 = x_of(std::min(mk.label_end, end));
                    if (x1 - x >= 24) {
                        p.setPen(mk.color);
                        m_owner->m_slot_row_px = 12;
                        p.drawText(QRect(x + 3, plot.y() + 1 + mk.row * 12, x1 - x - 4, 12),
                                   Qt::AlignLeft | Qt::AlignVCenter,
                                   p.fontMetrics().elidedText(
                                       mk.label, Qt::ElideRight, x1 - x - 4));
                    }
                }
            }
            p.restore();
        }

        // 叠加层:选中帧标记、悬浮帧描边、十字线、测量光标、框选
        const auto lane_of = [&](Medium m) { return lane_rect(plot, m); };
        const auto mark_frame = [&](qint64 index, const QColor& color,
                                    int width) {
            auto sp = m_owner->m_model.span_of(index);
            if (!sp || sp->global_end < begin || sp->global_start > end)
                return;
            const QRect lane = lane_of(sp->medium);
            const int x0 = x_of(std::max(sp->global_start, begin));
            const int x1 = std::max(
                x0 + 2, x_of(std::min(sp->global_end, end)));
            p.setPen(QPen(color, width));
            p.setBrush(Qt::NoBrush);
            p.drawRect(QRect(x0, lane.y() + 2, x1 - x0, lane.height() - 4));
        };
        if (m_owner->m_selected_frame >= 0)
            mark_frame(m_owner->m_selected_frame, QColor(0xF5, 0x9E, 0x0B), 2);
        if (m_owner->m_hover_frame >= 0 &&
            m_owner->m_hover_frame != m_owner->m_selected_frame)
            mark_frame(m_owner->m_hover_frame, text, 1);
        if (m_owner->m_hover_x >= plot.x() &&
            m_owner->m_hover_x <= plot.right()) {
            QColor cross = text;
            cross.setAlpha(160);
            p.setPen(QPen(cross, 1, Qt::DashLine));
            p.drawLine(m_owner->m_hover_x, plot.y(), m_owner->m_hover_x,
                       plot.bottom());
            const QString label = format_axis_time(
                m_owner->m_model, m_owner->m_hover_time,
                m_owner->timebase_div_us());
            const int tw = p.fontMetrics().horizontalAdvance(label) + 8;
            const int lx = std::clamp(m_owner->m_hover_x + 6, plot.x(),
                                      plot.right() - tw);
            p.setPen(Qt::NoPen);
            QColor chip = palette().color(QPalette::Window);
            chip.setAlpha(220);
            p.setBrush(chip);
            p.drawRect(QRect(lx, plot.y() + 2, tw, 16));
            p.setPen(text);
            p.drawText(QRect(lx, plot.y() + 2, tw, 16), Qt::AlignCenter,
                       label);
        }
        if (m_owner->m_measure_mode) {
            const struct { std::optional<qint64> t; const char* name;
                           QColor color; } cursors[2] = {
                {m_owner->m_cursor_a, "A", QColor(0x22, 0xC5, 0x5E)},
                {m_owner->m_cursor_b, "B", QColor(0xEF, 0x44, 0x44)}};
            for (const auto& c : cursors) {
                if (!c.t || *c.t < begin || *c.t > end) continue;
                const int x = x_of(*c.t);
                p.setPen(QPen(c.color, 2));
                p.drawLine(x, plot.y(), x, plot.bottom());
                p.setPen(Qt::NoPen);
                p.setBrush(c.color);
                p.drawRect(QRect(x - 7, plot.y(), 14, 14));
                p.setPen(Qt::white);
                p.drawText(QRect(x - 7, plot.y(), 14, 14),
                           Qt::AlignCenter, QString::fromLatin1(c.name));
            }
        }
        if (m_owner->m_box_selecting) {
            const int x0 = std::min(m_owner->m_box_x0, m_owner->m_box_x1);
            const int x1 = std::max(m_owner->m_box_x0, m_owner->m_box_x1);
            QColor fill = palette().color(QPalette::Highlight);
            fill.setAlpha(60);
            p.setPen(palette().color(QPalette::Highlight));
            p.setBrush(fill);
            p.drawRect(QRect(x0, plot.y(), x1 - x0, plot.height()));
        }
    }

private:
    ChannelTimeline* m_owner;
};

// ---- ImPlot(OpenGL)画布 ------------------------------------------------
class ChannelTimelineGlCanvas : public QOpenGLWidget {
public:
    explicit ChannelTimelineGlCanvas(ChannelTimeline* owner)
        : QOpenGLWidget(owner), m_owner(owner) {
        setMouseTracking(true);
        setFocusPolicy(Qt::StrongFocus);
        setMinimumHeight(72);
        QSurfaceFormat fmt;
        fmt.setVersion(3, 3);
        fmt.setProfile(QSurfaceFormat::CoreProfile);
        setFormat(fmt);
    }
    ~ChannelTimelineGlCanvas() override { destroy_contexts(true); }
    bool failed() const { return m_failed; }
    bool initialized() const { return m_imgui_ctx != nullptr; }

protected:
    void initializeGL() override {
        // 浮动/停靠切换会重建 GL 上下文并再次调 initializeGL:
        // 先释放旧 ImGui/ImPlot 上下文与字形图集,不泄漏、不叠加
        if (m_imgui_ctx) destroy_contexts(false);
        m_failed = false;
        // 上下文将销毁(浮动/停靠切换)时趁上下文还有效释放后端。
        // UniqueConnection 不支持 lambda 槽(QT_FORCE_ASSERTS 下直接
        // 断言中止),改记已连接的上下文指针防重复连接
        if (context() && context() != m_connected_ctx) {
            m_connected_ctx = context();
            connect(context(), &QOpenGLContext::aboutToBeDestroyed,
                    this, [this] {
                        m_connected_ctx = nullptr;
                        destroy_contexts(true);
                    });
        }
        // 版本门:330 着色器需 GL 3.3 核心;低版本(如远程桌面/
        // 虚拟机 GL 2.x)Init 能成功但着色器编译失败画面空白,
        // 必须在此判失败走 QPainter 回退,不能只看 Init 返回
        const QSurfaceFormat fmt =
            context() ? context()->format() : QSurfaceFormat();
        if (fmt.majorVersion() < 3 ||
            (fmt.majorVersion() == 3 && fmt.minorVersion() < 3)) {
            m_failed = true;
            return;
        }
        m_imgui_ctx = ImGui::CreateContext();
        ImGui::SetCurrentContext(m_imgui_ctx);
        m_implot_ctx = ImPlot::CreateContext();
        ImPlot::SetCurrentContext(m_implot_ctx);
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = nullptr;  // 不落盘 imgui.ini
        load_cjk_font(io);
        // 显式建设备对象并查结果:着色器编译/链接失败在此暴露,
        // 不等首帧 NewFrame 内部吞掉失败
        if (!ImGui_ImplOpenGL3_Init("#version 330") ||
            !ImGui_ImplOpenGL3_CreateDeviceObjects())
            m_failed = true;
    }

    /// @brief 释放 ImGui/ImPlot 上下文(with_gl 时先 makeCurrent 关后端)
    void destroy_contexts(bool with_gl) {
        if (!m_imgui_ctx) return;
        if (with_gl) makeCurrent();
        ImGui::SetCurrentContext(m_imgui_ctx);
        ImPlot::SetCurrentContext(m_implot_ctx);
        // 后端 GL 对象只在原上下文有效;重建路径(with_gl=false,
        // initializeGL 内当前上下文已是新上下文)跳过 GL 删除,
        // 只销毁 CPU 侧上下文与图集
        if (with_gl) ImGui_ImplOpenGL3_Shutdown();
        ImPlot::DestroyContext(m_implot_ctx);
        ImGui::DestroyContext(m_imgui_ctx);
        m_implot_ctx = nullptr;
        m_imgui_ctx = nullptr;
        if (with_gl) doneCurrent();
    }

    void paintGL() override {
        if (!m_imgui_ctx || m_failed) return;
        ImGui::SetCurrentContext(m_imgui_ctx);
        ImPlot::SetCurrentContext(m_implot_ctx);
        const qreal dpr = devicePixelRatioF();
        ImGuiIO& io = ImGui::GetIO();
        io.DisplaySize = ImVec2(float(width()), float(height()));
        io.DisplayFramebufferScale = ImVec2(float(dpr), float(dpr));
        io.DeltaTime = 1.0f / 30.0f;
        apply_theme();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui::NewFrame();

        const qint64 begin = m_owner->m_view_begin;
        const qint64 span = m_owner->m_view_span;
        const qint64 end = begin + span;
        // 时间轴单位随档位固定:每格<1ms 用 us、<1s 用 ms,否则 s
        // (放大细化/缩小收粗两方向对称,单位只在档位跨界时切换)
        const qint64 div = m_owner->timebase_div_us();
        double scale = 1.0;
        const char* unit = "us";
        if (div >= 1'000'000) { scale = 1e6; unit = "s"; }
        else if (div >= 1'000) { scale = 1e3; unit = "ms"; }
        // 大格刻度对齐时基整数倍,标签与回退层同口径(绝对/相对时刻);
        // 标签密度随每格像素宽自适应
        std::vector<double> tick_values;
        std::vector<std::string> tick_labels;
        {
            const double px_per_div =
                double(std::max(10, width() - 60)) /
                channel_timeline::kDivisions;
            // 标签实宽:与回退层 fontMetrics 同口径,按 ImGui 当前字体
            // 实测(随 DPI/字号变化),微秒档标签变长自动隔格
            const QByteArray sample =
                format_axis_time(m_owner->m_model, begin, div).toUtf8();
            const int label_px = int(std::ceil(
                ImGui::CalcTextSize(sample.constData()).x));
            const int label_every =
                axis_label_every(px_per_div, label_px);
            for (qint64 t = (begin / div) * div; t <= end; t += div) {
                if (t < begin) continue;
                tick_values.push_back(t / scale);
                tick_labels.push_back(
                    (t / div) % label_every == 0
                        ? format_axis_time(m_owner->m_model, t, div)
                              .toStdString()
                        : std::string());
            }
        }
        std::vector<const char*> tick_label_ptrs;
        for (const auto& l : tick_labels) tick_label_ptrs.push_back(l.c_str());

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("##channel_timeline", nullptr,
                     ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                         ImGuiWindowFlags_NoMove |
                         ImGuiWindowFlags_NoScrollbar |
                         ImGuiWindowFlags_NoSavedSettings);
        const ImPlotFlags flags = ImPlotFlags_NoTitle | ImPlotFlags_NoLegend |
                                  ImPlotFlags_NoMouseText |
                                  ImPlotFlags_NoInputs | ImPlotFlags_NoMenus |
                                  ImPlotFlags_NoBoxSelect;
        if (ImPlot::BeginPlot("##lanes", ImVec2(-1, -1), flags)) {
            ImPlot::SetupAxes(unit, nullptr,
                              ImPlotAxisFlags_NoHighlight,
                              ImPlotAxisFlags_NoHighlight |
                                  ImPlotAxisFlags_NoGridLines);
            ImPlot::SetupAxisLimits(ImAxis_X1, begin / scale, end / scale,
                                    ImPlotCond_Always);
            ImPlot::SetupAxisLimits(ImAxis_Y1, 0.0, 2.0, ImPlotCond_Always);
            if (!tick_values.empty())
                ImPlot::SetupAxisTicks(
                    ImAxis_X1, tick_values.data(), int(tick_values.size()),
                    tick_label_ptrs.data());
            const double lane_ticks[2] = {0.5, 1.5};
            const char* lane_labels[2] = {"RF", "PLC"};
            ImPlot::SetupAxisTicks(ImAxis_Y1, lane_ticks, 2, lane_labels);
            const ImVec2 plot_tl = ImPlot::PlotToPixels(begin / scale, 2.0);
            const ImVec2 plot_br = ImPlot::PlotToPixels(end / scale, 0.0);
            m_owner->m_gl_plot = QRectF(plot_tl.x, plot_tl.y,
                                        plot_br.x - plot_tl.x,
                                        plot_br.y - plot_tl.y);
            m_owner->m_gl_plot_valid = true;
            ImDrawList* draw = ImPlot::GetPlotDrawList();
            ImPlot::PushPlotClipRect();
            for (Medium medium : {Medium::Carrier, Medium::Wireless}) {
                const double lane_top = medium == Medium::Carrier ? 2.0 : 1.0;
                const double lane_bot = lane_top - 1.0;
                const ImVec2 p0 = ImPlot::PlotToPixels(begin / scale, lane_top);
                const ImVec2 p1 = ImPlot::PlotToPixels(end / scale, lane_bot);
                const int cols_px = std::max(10, int(p1.x - p0.x));
                m_owner->ensure_aggregate(cols_px);
                const std::vector<Column>& cols =
                    m_owner->cached_columns(medium);
                const float col_offset = float(m_owner->aggregate_offset_px(
                    begin, end - begin, cols_px));
                const float inner_top = p0.y + 4.0f;
                const float inner_bot = p1.y - 4.0f;
                const float inner_h = std::max(4.0f, inner_bot - inner_top);
                for (int c = 0; c < int(cols.size()); ++c) {
                    const Column& col = cols[std::size_t(c)];
                    const float x = p0.x + col_offset + float(c);
                    if (col.reserve > 0.0) {
                        // 预留尾:同帧型色浅画(与回退层同口径)
                        const QColor rc = frame_type_color(col.reserve_type);
                        const float h = std::max(
                            2.0f, float(inner_h * frame_height_frac(
                                                      col.reserve_max_len_bytes)));
                        draw->AddRectFilled(
                            ImVec2(x, inner_bot - h), ImVec2(x + 1.0f, inner_bot),
                            IM_COL32(rc.red(), rc.green(), rc.blue(), kReserveAlpha));
                    }
                    if (col.occupancy > 0.0 || col.frame_count > 0) {
                        // 列高按列内最大总帧长比例(满刻度 2096 字节),
                        // 与回退层同口径;零占用刻度帧高按其总长
                        const QColor qc = frame_type_color(col.dominant);
                        const float h = std::max(
                            2.0f,
                            float(inner_h * frame_height_frac(
                                                col.max_total_len_bytes)));
                        draw->AddRectFilled(
                            ImVec2(x, inner_bot - h), ImVec2(x + 1.0f, inner_bot),
                            IM_COL32(qc.red(), qc.green(), qc.blue(), 255));
                        if (col.overlap > 1.0)
                            draw->AddRectFilled(
                                ImVec2(x, inner_bot - h),
                                ImVec2(x + 1.0f, inner_bot),
                                IM_COL32(0, 0, 0, 90));
                    }
                    if (col.has_error)
                        draw->AddRectFilled(
                            ImVec2(x, inner_top - 2.0f),
                            ImVec2(x + 1.0f, inner_top),
                            IM_COL32(frame_palette::crc_fail().red(),
                                     frame_palette::crc_fail().green(),
                                     frame_palette::crc_fail().blue(), 255));
                    if (col.has_ack) {
                        const QColor qc = frame_type_color(FrameType::Ack);
                        draw->AddRectFilled(
                            ImVec2(x, inner_bot + 1.0f),
                            ImVec2(x + 1.0f, inner_bot + 4.0f),
                            IM_COL32(qc.red(), qc.green(), qc.blue(), 255));
                    }
                    if (col.segment_break)
                        draw->AddLine(ImVec2(x, p0.y), ImVec2(x, p1.y),
                                      IM_COL32(160, 160, 160, 180));
                }
            }
            // 叠加层(与回退层一致):小格细分、选中/悬浮描边、十字线、
            // 测量光标、框选
            {
                const auto x_px = [&](qint64 t) {
                    return ImPlot::PlotToPixels(t / scale, 2.0).x;
                };
                const float top = plot_tl.y;
                const float bottom = plot_br.y;
                const qint64 minor_step = div / 5;
                for (qint64 t = (begin / minor_step) * minor_step;
                     t <= end; t += minor_step) {
                    if (t < begin || t % div == 0) continue;
                    const float x = x_px(t);
                    draw->AddLine(ImVec2(x, top), ImVec2(x, bottom),
                                  IM_COL32(160, 160, 160, 60));
                }
                // CCO 时隙分割纵线(与回退层同口径)
                {
                    const float x_b = x_px(begin), x_e = x_px(end);
                    const auto marks = collect_slot_marks(
                        *m_owner, begin, end,
                        end > begin ? double(x_e - x_b) / double(end - begin) : 0.0);
                    for (const SlotMark& mk : marks) {
                        const float x = x_px(std::clamp(mk.t, begin, end));
                        const QColor& c = mk.color;
                        if (mk.line && mk.t >= begin && mk.t <= end)
                            draw->AddLine(ImVec2(x, top), ImVec2(x, bottom),
                                          IM_COL32(c.red(), c.green(), c.blue(),
                                                   mk.major ? 220 : 130),
                                          1.0f);
                        if (!mk.label.isEmpty()) {
                            const float x1 = x_px(std::min(mk.label_end, end));
                            const QByteArray txt = mk.label.toUtf8();
                            const ImVec2 sz = ImGui::CalcTextSize(txt.constData());
                            m_owner->m_slot_row_px = std::max(1, int(std::ceil(sz.y + 1.0f)));
                            if (x1 - x >= sz.x + 6.0f)
                                draw->AddText(ImVec2(x + 3.0f, top + 1.0f + float(mk.row) * (sz.y + 1.0f)),
                                              IM_COL32(c.red(), c.green(), c.blue(), 255),
                                              txt.constData());
                        }
                    }
                }
                const auto mark_frame = [&](qint64 index, ImU32 color,
                                            float width) {
                    auto sp = m_owner->m_model.span_of(index);
                    if (!sp || sp->global_end < begin ||
                        sp->global_start > end)
                        return;
                    const double lane_top =
                        sp->medium == Medium::Carrier ? 2.0 : 1.0;
                    const ImVec2 a = ImPlot::PlotToPixels(
                        std::max(sp->global_start, begin) / scale, lane_top);
                    const ImVec2 b = ImPlot::PlotToPixels(
                        std::min(sp->global_end, end) / scale, lane_top - 1.0);
                    draw->AddRect(ImVec2(a.x, a.y + 2),
                                  ImVec2(std::max(a.x + 2, b.x), b.y - 2),
                                  color, 0.0f, 0, width);
                };
                if (m_owner->m_selected_frame >= 0)
                    mark_frame(m_owner->m_selected_frame,
                               IM_COL32(0xF5, 0x9E, 0x0B, 255), 2.0f);
                if (m_owner->m_hover_frame >= 0 &&
                    m_owner->m_hover_frame != m_owner->m_selected_frame)
                    mark_frame(m_owner->m_hover_frame,
                               IM_COL32(200, 200, 200, 255), 1.0f);
                if (m_owner->m_hover_x >= int(plot_tl.x) &&
                    m_owner->m_hover_x <= int(plot_br.x)) {
                    const float x = float(m_owner->m_hover_x);
                    draw->AddLine(ImVec2(x, top), ImVec2(x, bottom),
                                  IM_COL32(200, 200, 200, 160));
                    const std::string label =
                        format_axis_time(m_owner->m_model,
                                         m_owner->m_hover_time, div)
                            .toStdString();
                    draw->AddText(ImVec2(x + 6, top + 2),
                                  IM_COL32(230, 230, 230, 255),
                                  label.c_str());
                }
                if (m_owner->m_measure_mode) {
                    const struct { std::optional<qint64> t;
                                   const char* name; ImU32 color; }
                        cursors[2] = {
                            {m_owner->m_cursor_a, "A",
                             IM_COL32(0x22, 0xC5, 0x5E, 255)},
                            {m_owner->m_cursor_b, "B",
                             IM_COL32(0xEF, 0x44, 0x44, 255)}};
                    for (const auto& c : cursors) {
                        if (!c.t || *c.t < begin || *c.t > end) continue;
                        const float x = x_px(*c.t);
                        draw->AddLine(ImVec2(x, top), ImVec2(x, bottom),
                                      c.color, 2.0f);
                        draw->AddRectFilled(ImVec2(x - 7, top),
                                            ImVec2(x + 7, top + 14),
                                            c.color);
                        draw->AddText(ImVec2(x - 3, top),
                                      IM_COL32(255, 255, 255, 255), c.name);
                    }
                }
                if (m_owner->m_box_selecting) {
                    const float x0 = float(std::min(m_owner->m_box_x0,
                                                    m_owner->m_box_x1));
                    const float x1 = float(std::max(m_owner->m_box_x0,
                                                    m_owner->m_box_x1));
                    draw->AddRectFilled(ImVec2(x0, top), ImVec2(x1, bottom),
                                        IM_COL32(80, 140, 255, 60));
                    draw->AddRect(ImVec2(x0, top), ImVec2(x1, bottom),
                                  IM_COL32(80, 140, 255, 255));
                }
            }
            ImPlot::PopPlotClipRect();
            ImPlot::EndPlot();
        }
        ImGui::End();
        ImGui::Render();
        const QColor bg = palette().color(QPalette::Base);
        // 经 Qt 解析 GL 函数,不直链系统 GL 入口(Windows 链接口径)
        QOpenGLFunctions* glf = context()->functions();
        glf->glViewport(0, 0, int(width() * dpr), int(height() * dpr));
        glf->glClearColor(float(bg.redF()), float(bg.greenF()),
                          float(bg.blueF()), 1.0f);
        glf->glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    }

private:
    /// @brief 尝试加载系统 CJK 字体进字形图集;找不到用默认字体
    /// @details GL 内文本以数字/ASCII 为主,中文走 Qt 头部与悬浮提示,
    ///          故字体缺失只影响可选中文标签,不阻塞绘制。
    void load_cjk_font(ImGuiIO& io) {
        static const char* const kCandidates[] = {
            "C:/Windows/Fonts/msyh.ttc",
            "C:/Windows/Fonts/msyh.ttf",
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        };
        for (const char* path : kCandidates) {
            if (!QFileInfo::exists(QString::fromLatin1(path))) continue;
            ImFontConfig cfg;
            cfg.FontNo = 0;
            if (io.Fonts->AddFontFromFileTTF(
                    path, 15.0f, &cfg,
                    io.Fonts->GetGlyphRangesChineseSimplifiedCommon()))
                return;
        }
        io.Fonts->AddFontDefault();
    }

    /// @brief 按 Qt 调色板同步 ImGui/ImPlot 主题(深浅随应用主题)
    void apply_theme() {
        const QColor bg = palette().color(QPalette::Base);
        const QColor text = palette().color(QPalette::WindowText);
        const bool dark = bg.lightness() < 128;
        if (dark) {
            ImGui::StyleColorsDark();
            ImPlot::StyleColorsDark();
        } else {
            ImGui::StyleColorsLight();
            ImPlot::StyleColorsLight();
        }
        ImGuiStyle& style = ImGui::GetStyle();
        style.WindowPadding = ImVec2(0, 0);
        style.Colors[ImGuiCol_WindowBg] =
            ImVec4(float(bg.redF()), float(bg.greenF()),
                   float(bg.blueF()), 1.0f);
        style.Colors[ImGuiCol_Text] =
            ImVec4(float(text.redF()), float(text.greenF()),
                   float(text.blueF()), 1.0f);
        ImPlotStyle& plot_style = ImPlot::GetStyle();
        plot_style.PlotPadding = ImVec2(2, 2);
        plot_style.Colors[ImPlotCol_PlotBg] =
            ImVec4(float(bg.redF()), float(bg.greenF()),
                   float(bg.blueF()), 1.0f);
        plot_style.Colors[ImPlotCol_AxisText] =
            ImVec4(float(text.redF()), float(text.greenF()),
                   float(text.blueF()), 1.0f);
    }

    ChannelTimeline* m_owner;
    ImGuiContext* m_imgui_ctx = nullptr;
    ImPlotContext* m_implot_ctx = nullptr;
    bool m_failed = false;
    QOpenGLContext* m_connected_ctx = nullptr;  ///< 已挂销毁释放的 GL 上下文
};


// ---- ChannelTimeline ----------------------------------------------------
ChannelTimeline::ChannelTimeline(QWidget* parent) : QWidget(parent) {
    (void)kRegistered;
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(2);

    auto* header = new QHBoxLayout();
    m_occupancy_label = new QLabel(this);
    m_occupancy_label->setObjectName(
        QStringLiteral("channelTimelineHeader"));
    // 标题时基处滚轮缩放窗口,不改变实时追踪/停留状态
    m_occupancy_label->installEventFilter(this);
    m_measure_button = new QPushButton(trl::L("测量"), this);
    m_measure_button->setCheckable(true);
    connect(m_measure_button, &QPushButton::toggled, this,
            [this](bool on) { set_measure_mode(on); });
    m_fit_button = new QPushButton(trl::L("适配全部"), this);
    connect(m_fit_button, &QPushButton::clicked, this,
            [this] { fit_all(); });
    m_live_button = new QPushButton(trl::L("实时"), this);
    m_live_button->setEnabled(false);
    connect(m_live_button, &QPushButton::clicked, this,
            [this] { go_live(); });
    // 时隙分割线:选择网络(多选),按 CCO 中央信标时隙分配条目画纵线
    m_slot_button = new QToolButton(this);
    m_slot_button->setText(trl::L("时隙"));
    m_slot_button->setToolTip(trl::L("按网络显示 CCO 信标周期时隙分割线(可多选)"));
    m_slot_button->setPopupMode(QToolButton::InstantPopup);
    m_slot_menu = new QMenu(m_slot_button);
    m_slot_menu->setObjectName(QStringLiteral("channelTimelineSlotMenu"));
    m_slot_button->setMenu(m_slot_menu);
    m_slot_menu->installEventFilter(this);   // 勾选网络不关菜单,连续多选
    connect(m_slot_menu, &QMenu::aboutToShow, this, [this] {
        if (m_slot_menu_dirty) rebuild_slot_menu();
    });
    m_slot_button->setEnabled(false);
    header->addWidget(m_occupancy_label, 1);
    header->addWidget(m_slot_button);
    header->addWidget(m_measure_button);
    header->addWidget(m_fit_button);
    header->addWidget(m_live_button);
    layout->addLayout(header);
    // 测量读数行:仅测量模式显示(A/B 时刻、时间差、区间帧数、占用率)
    m_measure_label = new QLabel(this);
    m_measure_label->setVisible(false);
    layout->addWidget(m_measure_label);

    // offscreen/minimal 平台不支持 QOpenGLWidget,直接用 QPainter 层
    const QString platform = QGuiApplication::platformName();
    m_force_painter = platform == QStringLiteral("offscreen") ||
                      platform == QStringLiteral("minimal");
    m_canvas = m_force_painter
                   ? static_cast<QWidget*>(
                         new ChannelTimelinePainterCanvas(this))
                   : static_cast<QWidget*>(
                         new ChannelTimelineGlCanvas(this));
    m_canvas->setObjectName(QStringLiteral("channelTimelineCanvas"));
    m_canvas->installEventFilter(this);
    update_canvas_cursor();
    layout->addWidget(m_canvas, 1);

    // 刷新节流:append 高频到达时合并到约 30 fps
    m_refresh_timer = new QTimer(this);
    m_refresh_timer->setSingleShot(true);
    m_refresh_timer->setInterval(33);
    connect(m_refresh_timer, &QTimer::timeout, this, [this] {
        refresh_header();
        m_canvas->update();
    });
    // 持续滚动:实时跟随时约 30fps 推进视图,不等新帧批次跳格;
    // 拖动看历史/测量时 set_live(false) 停表暂停,回到实时恢复
    m_scroll_timer = new QTimer(this);
    m_scroll_timer->setInterval(33);
    connect(m_scroll_timer, &QTimer::timeout, this, [this] {
        if (!m_live || m_measure_mode || !isVisible() || m_model.empty())
            return;
        const qint64 elapsed_us = m_scroll_clock.restart() * 1000;
        qint64 target_end = m_model.latest_end_us();
        // 实时捕获:右缘随绝对时间推进(段锚点换算当前墙钟);
        // 回放文件锚点在过去,差值过大不认墙钟,目标只认最新帧末尾,
        // 按帧相对时间追赶推进,不按回放速率压缩
        const qint64 now_us =
            QDateTime::currentMSecsSinceEpoch() * 1000;
        if (const auto now_global = m_model.global_us_at_epoch(now_us)) {
            const qint64 ahead = *now_global - target_end;
            if (ahead > 0 && ahead <= 10'000'000) target_end = *now_global;
        }
        const qint64 target_begin =
            std::max<qint64>(0, target_end - m_view_span);
        const qint64 next = channel_timeline::advance_view_begin(
            m_view_begin, target_begin, elapsed_us);
        if (next != m_view_begin) {
            m_view_begin = next;
            refresh_header();
            m_canvas->update();
        }
    });
    m_scroll_clock.start();
    m_scroll_timer->start();
    // 悬浮停留 150ms 后发 frame_hovered
    m_slot_seg_cache_timer = new QTimer(this);
    m_slot_seg_cache_timer->setSingleShot(true);
    m_slot_seg_cache_timer->setInterval(kSlotSegCacheIdleMs);
    connect(m_slot_seg_cache_timer, &QTimer::timeout, this, [this] { release_slot_seg_cache(); });
    m_hover_timer = new QTimer(this);
    m_hover_timer->setSingleShot(true);
    m_hover_timer->setInterval(150);
    connect(m_hover_timer, &QTimer::timeout, this, [this] {
        if (m_hover_frame >= 0) emit frame_hovered(m_hover_frame);
    });
    // GL 看门狗:上下文创建失败时 Qt 不调 initializeGL,画面空白
    // 且无失败信号;画布可见一段时间仍未初始化则切 QPainter 层。
    // 画布不可见(停靠折叠)时不判,延后复查
    m_gl_watchdog = new QTimer(this);
    m_gl_watchdog->setSingleShot(true);
    m_gl_watchdog->setInterval(500);
    connect(m_gl_watchdog, &QTimer::timeout, this, [this] {
        if (m_force_painter) return;
        auto* gl = dynamic_cast<ChannelTimelineGlCanvas*>(m_canvas);
        if (!gl || gl->initialized()) return;
        if (!isVisible() || !m_canvas->isVisible()) {
            m_gl_watchdog->start();  // 还没露面,等可见后再判
            return;
        }
        set_force_painter(true);
    });
    if (!m_force_painter) m_gl_watchdog->start();
    // 计算工作线程:副本模型聚合/统计,主线程只绘制与交互
    auto* worker = new TimelineWorker();
    m_worker = worker;
    m_worker_thread = new QThread(this);
    worker->moveToThread(m_worker_thread);
    m_worker_thread->start();
    refresh_header();
}

ChannelTimeline::~ChannelTimeline() {
    // 先停线程再删载体:排队中的计算随线程退出丢弃,不触已析构控件
    // (结果回投以 QPointer 守卫,且投递目标析构后 Qt 自动撤销)
    if (m_worker_thread) {
        m_worker_thread->quit();
        m_worker_thread->wait();
    }
    delete m_worker;
    m_worker = nullptr;
}

void ChannelTimeline::set_force_painter(bool force) {
    // 排队切换:调用点可能在旧画布事件过滤链内,同步换画布会
    // 在事件分发中途改控件树;延到事件循环下一轮再换
    if (force == m_force_painter) return;
    QMetaObject::invokeMethod(this, [this, force] {
        apply_force_painter(force);
    }, Qt::QueuedConnection);
}

void ChannelTimeline::apply_force_painter(bool force) {
    const QString platform = QGuiApplication::platformName();
    if (!force && (platform == QStringLiteral("offscreen") ||
                   platform == QStringLiteral("minimal")))
        return;  // 无 GL 平台不切回 OpenGL 层
    if (force == m_force_painter) return;
    m_force_painter = force;
    auto* layout = qobject_cast<QVBoxLayout*>(this->layout());
    QWidget* old = m_canvas;
    m_canvas = force ? static_cast<QWidget*>(
                           new ChannelTimelinePainterCanvas(this))
                     : static_cast<QWidget*>(
                           new ChannelTimelineGlCanvas(this));
    m_canvas->setObjectName(QStringLiteral("channelTimelineCanvas"));
    m_canvas->installEventFilter(this);
    update_canvas_cursor();
    layout->replaceWidget(old, m_canvas);
    // 本函数可能在旧画布自己的事件过滤链里被调(回退触发路径),
    // 直接 delete 是释放后使用;延后到事件循环空闲再销毁
    old->removeEventFilter(this);
    old->hide();
    old->deleteLater();
    m_gl_plot_valid = false;
    if (!force && m_gl_watchdog) m_gl_watchdog->start();
    schedule_refresh();
}

QString ChannelTimeline::renderer_name() const {
    if (m_force_painter) return QStringLiteral("qpainter");
    auto* gl = dynamic_cast<ChannelTimelineGlCanvas*>(m_canvas);
    if (gl && gl->failed()) return QStringLiteral("qpainter");
    return QStringLiteral("implot");
}

void ChannelTimeline::append_frame(const channel_timeline::Frame& frame) {
    // 新帧随到随画(刷新节流合并到约 30fps);视图推进交持续滚动
    // 定时器平滑追赶,不在批次到达时跳格
    m_model.append_frame(frame);
    m_pending_worker.push_back(frame);
    if (m_pending_worker.size() >= 8192) flush_worker_frames();
    schedule_refresh();
}

void ChannelTimeline::append_slot_period(quint32 nid, qint64 start_us,
                                         const BeaconSlotPlan& plan,
                                         quint64 cco_mac) {
    m_model.append_slot_period(nid, start_us, plan, cco_mac);
    const auto& nets = m_model.slot_networks();
    if (nets.size() != m_slot_menu_count) {
        // 清空(或启动)后出现的首个网络默认勾选,与旧选择无关;此前用户已在
        // 本轮改过选择则不再自动勾选
        if (m_slot_auto_pending && !nets.empty()) {
            m_slot_auto_pending = false;
            if (std::find(m_slot_shown.begin(), m_slot_shown.end(), nets.front()) ==
                m_slot_shown.end())
                m_slot_shown.push_back(nets.front());
        }
        m_slot_menu_count = nets.size();
        m_slot_menu_dirty = true;   // 菜单下次弹出前重建,不在任何菜单信号内清动作
        if (m_slot_button) m_slot_button->setEnabled(true);
    }
    schedule_refresh();
}

static QString us_text(quint32 us) {
    // 整毫秒不带小数;否则按实际精度到微秒,去尾零(南网 100 µs 单位、国网 1 ms 单位)
    if (us % 1000 == 0) return QStringLiteral("%1 ms").arg(us / 1000);
    QString frac = QStringLiteral("%1").arg(us % 1000, 3, 10, QLatin1Char('0'));
    while (frac.endsWith(QLatin1Char('0'))) frac.chop(1);
    return QStringLiteral("%1.%2 ms").arg(us / 1000).arg(frac);
}
static QString lines_text(const QVector<SlotLine>& v) {
    if (v.isEmpty()) return trl::L("无");
    QStringList parts;
    for (const SlotLine& l : v) {
        const QString ph = (l.line >= 1 && l.line <= 3)
            ? QString(QLatin1Char(char('A' + l.line - 1))) : QString::number(l.line);
        parts << QStringLiteral("%1 %2").arg(ph, us_text(l.len_us));
    }
    return parts.join(QStringLiteral(", "));
}

void ChannelTimeline::release_slot_seg_cache() {
    std::vector<SlotSegCacheEntry>().swap(m_slot_seg_cache);   // 连容量一起释放
}

void ChannelTimeline::set_slot_seg_cache_idle_ms(int ms) {
    if (m_slot_seg_cache_timer) m_slot_seg_cache_timer->setInterval(std::max(1, ms));
}

const std::vector<slot_plan::SlotSegment>& ChannelTimeline::cached_slot_segments(
    const channel_timeline::SlotPeriod& sp) const {
    // 每次命中/新建都顺延空闲计时;到期整体释放
    if (m_slot_seg_cache_timer) m_slot_seg_cache_timer->start();
    const int detail = slot_plan::plan_detail(sp.plan);
    const bool complete = sp.plan.complete;
    for (auto it = m_slot_seg_cache.begin(); it != m_slot_seg_cache.end(); ++it) {
        if (it->nid == sp.nid && it->segment == sp.segment &&
            it->period_start_ntb == sp.period_start_ntb &&
            it->detail == detail && it->complete == complete) {
            if (it != m_slot_seg_cache.begin())
                std::rotate(m_slot_seg_cache.begin(), it, it + 1);   // 移到最前
            return m_slot_seg_cache.front().segs;
        }
    }
    SlotSegCacheEntry e;
    e.nid = sp.nid;
    e.segment = sp.segment;
    e.period_start_ntb = sp.period_start_ntb;
    e.detail = detail;
    e.complete = complete;
    // 与绘制同一 drawable_plan:截短条目只剩信标区
    e.segs = slot_plan::slot_segments(slot_plan::drawable_plan(sp.plan));
    if (m_slot_seg_cache.size() >= kSlotSegCacheMax) m_slot_seg_cache.pop_back();
    m_slot_seg_cache.insert(m_slot_seg_cache.begin(), std::move(e));
    return m_slot_seg_cache.front().segs;
}

QString ChannelTimeline::slot_tooltip_at(qint64 time_us, int row) const {
    const auto& shown = m_slot_shown;
    if (shown.empty()) return QString();
    // 该时刻所有已选网络都列出;鼠标所在标注行的网络排第一
    std::vector<std::pair<int, const channel_timeline::SlotPeriod*>> hits;
    m_model.for_each_slot_period(time_us, time_us + 1, [&](const channel_timeline::SlotPeriod& sp) {
        const auto it = std::find(shown.begin(), shown.end(), sp.nid);
        if (it == shown.end()) return;
        const int idx = int(it - shown.begin());
        hits.push_back({idx % 3 == row ? -1 : idx, &sp});
    });
    if (hits.empty()) return QString();
    std::stable_sort(hits.begin(), hits.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    QStringList blocks;
    for (const auto& h : hits) {
        const channel_timeline::SlotPeriod* sp = h.second;
        const BeaconSlotPlan& p = sp->plan;
        const quint32 rel = quint32(std::max<qint64>(0, time_us - sp->global_start));
        QString seg_name, seg_span;
        for (const auto& seg : cached_slot_segments(*sp)) {
            if (rel >= seg.begin_us && rel < seg.end_us) {
                seg_name = seg.kind == slot_plan::SlotKind::Idle ? trl::L("未规划")
                                                                 : slot_label(seg);
                seg_span = trl::L("+%1 起,时长 %2").arg(us_text(seg.begin_us), us_text(seg.end_us - seg.begin_us));
                break;
            }
        }
        const quint64 mac = sp->cco_mac ? sp->cco_mac : m_model.slot_network_mac(sp->nid);
        int pco = 0, disc = 0;
        for (quint8 t : p.noncco_types) (t ? pco : disc) += 1;
        QStringList out;
        out << QStringLiteral("NID %1 (0x%2) · CCO MAC %3")
                   .arg(sp->nid).arg(QString::number(sp->nid, 16).toUpper())
                   .arg(mac ? format_mac_u64(mac) : trl::L("未知"));
        if (!p.complete) out << trl::L("时隙分配条目截短,只画信标区");
        if (!seg_name.isEmpty()) out << trl::L("区段 %1:%2").arg(seg_name, seg_span);
        out << trl::L("信标周期 %1,起始 NTB 0x%2")
                   .arg(us_text(p.period_us))
                   .arg(QStringLiteral("%1").arg(p.period_start_ntb, 8, 16, QLatin1Char('0')).toUpper());
        // 非中央逐个类型:全知才给代理/发现计数;发现信标省略(一个未知)只给总数;
        // 截短只解出一部分时标明已解/声明,不把部分计数当总数
        const int nc_known = int(p.noncco_types.size());
        const int nc_decl = int(p.noncco_slots);
        if (nc_decl > 0 && nc_known == 0 && p.complete)   // 截短条目一个都没解出不是省略,走下面的截短分支
            out << trl::L("信标时隙 %1 × 中央 %2 / 非中央 %3(类型省略)")
                       .arg(us_text(p.beacon_slot_us)).arg(p.cco_slots).arg(nc_decl);
        else if (nc_known < nc_decl)
            out << trl::L("信标时隙 %1 × 中央 %2 / 代理 %3 / 发现 %4(已解 %5 / 声明 %6,截短)")
                       .arg(us_text(p.beacon_slot_us)).arg(p.cco_slots).arg(pco).arg(disc)
                       .arg(nc_known).arg(nc_decl);
        else
            out << trl::L("信标时隙 %1 × 中央 %2 / 代理 %3 / 发现 %4")
                       .arg(us_text(p.beacon_slot_us)).arg(p.cco_slots).arg(pco).arg(disc);
        // 文字行与区段判定同一 drawable_plan:截短条目的 TDMA/CSMA 分片/CSMA/绑定 CSMA 图上未画,只标"截短未画"
        // (首行已有"截短,只画信标区"说明),不列出与图对不上的条数/时长
        const QString undrawn = trl::L("截短未画");
        out << trl::L("TDMA 时隙 %1,CSMA 分片 %2")
                   .arg(!p.complete ? undrawn
                                    : p.tdma_slot_us ? us_text(p.tdma_slot_us) : trl::L("无"),
                        !p.complete ? undrawn
                                    : p.csma_split_us ? us_text(p.csma_split_us) : trl::L("无"));
        out << trl::L("CSMA:%1").arg(p.complete ? lines_text(p.csma) : undrawn);
        out << trl::L("绑定 CSMA:%1").arg(p.complete ? lines_text(p.bind) : undrawn);
        blocks << out.join(QLatin1Char('\n'));
    }
    return blocks.join(QStringLiteral("\n\n"));
}

void ChannelTimeline::set_slot_networks(const std::vector<quint32>& nids) {
    m_slot_shown = nids;
    m_slot_auto_pending = false;
    sync_slot_menu_checks();   // 只改勾选态,不删动作(可能正处在某动作的信号里)
    schedule_refresh();
}

void ChannelTimeline::sync_slot_menu_checks() {
    if (!m_slot_menu) return;
    for (QAction* act : m_slot_menu->actions()) {
        if (!act->isCheckable()) continue;
        const quint32 nid = act->data().toUInt();
        const QSignalBlocker block(act);
        act->setChecked(std::find(m_slot_shown.begin(), m_slot_shown.end(), nid) !=
                        m_slot_shown.end());
    }
}

QColor ChannelTimeline::slot_network_color(quint32 nid) const {
    static const QColor kPalette[] = {
        QColor(0x22, 0xC5, 0x5E), QColor(0x3B, 0x82, 0xF6), QColor(0xEC, 0x48, 0x99),
        QColor(0xA8, 0x55, 0xF7), QColor(0x14, 0xB8, 0xA6), QColor(0xF9, 0x73, 0x16),
        QColor(0xEA, 0xB3, 0x08), QColor(0x64, 0x74, 0x8B)};
    const auto& nets = m_model.slot_networks();
    const auto it = std::find(nets.begin(), nets.end(), nid);
    const std::size_t i = it == nets.end() ? 0 : std::size_t(it - nets.begin());
    return kPalette[i % (sizeof(kPalette) / sizeof(kPalette[0]))];
}

void ChannelTimeline::rebuild_slot_menu() {
    if (!m_slot_menu) return;
    m_slot_menu_dirty = false;
    m_slot_menu->clear();
    const auto& nets = m_model.slot_networks();
    m_slot_menu_count = nets.size();
    for (quint32 nid : nets) {
        QPixmap swatch(10, 10);
        swatch.fill(slot_network_color(nid));
        QAction* act = m_slot_menu->addAction(
            QIcon(swatch), QStringLiteral("NID %1 (0x%2)").arg(nid).arg(QString::number(nid, 16).toUpper()));
        act->setCheckable(true);
        act->setData(nid);
        act->setChecked(std::find(m_slot_shown.begin(), m_slot_shown.end(), nid) !=
                        m_slot_shown.end());
        connect(act, &QAction::toggled, this, [this, nid](bool on) {
            std::vector<quint32> v = m_slot_shown;
            v.erase(std::remove(v.begin(), v.end(), nid), v.end());
            if (on) v.push_back(nid);
            set_slot_networks(v);
        });
    }
    if (!nets.empty()) {
        m_slot_menu->addSeparator();
        connect(m_slot_menu->addAction(trl::L("全选")), &QAction::triggered, this,
                [this] { set_slot_networks(m_model.slot_networks()); });
        connect(m_slot_menu->addAction(trl::L("全不选")), &QAction::triggered, this,
                [this] { set_slot_networks({}); });
    }
    if (m_slot_button) m_slot_button->setEnabled(!nets.empty());
}

void ChannelTimeline::clear() {
    ++m_generation;  // 在飞计算结果全部作废
    release_slot_seg_cache();
    m_pending_worker.clear();
    m_agg_cache_valid = false;
    m_agg_carrier.clear();
    m_agg_wireless.clear();
    m_header_stats = channel_timeline::HeaderStats{};
    if (m_worker) {
        auto* worker = static_cast<TimelineWorker*>(m_worker);
        QMetaObject::invokeMethod(worker, [worker] { worker->model.clear(); },
                                  Qt::QueuedConnection);
    }
    m_model.clear();
    // 网络列表随历史清空;已选网络保留(再次出现时照旧显示),新一轮首个网络照样默认勾选
    m_slot_auto_pending = true;
    m_slot_menu_count = 0;
    rebuild_slot_menu();   // clear() 不在菜单信号内调用,可直接重建
    m_view_begin = 0;
    m_cursor_a.reset();
    m_cursor_b.reset();
    m_selected_frame = -1;
    m_hover_frame = -1;
    m_hover_x = -1;
    set_live(true);
    schedule_refresh();
}

void ChannelTimeline::segment_break() {
    flush_worker_frames();  // 断段与帧序在工作线程保持一致
    if (m_worker) {
        auto* worker = static_cast<TimelineWorker*>(m_worker);
        QMetaObject::invokeMethod(
            worker, [worker] { worker->model.segment_break(); },
            Qt::QueuedConnection);
    }
    m_model.segment_break();
    schedule_refresh();
}

void ChannelTimeline::go_live() {
    set_live(true);
    const qint64 end = m_model.latest_end_us();
    m_view_begin = end > m_view_span ? end - m_view_span : 0;
    schedule_refresh();
}

void ChannelTimeline::set_live(bool live) {
    m_live = live;
    if (m_scroll_timer) {
        if (live) { m_scroll_clock.restart(); m_scroll_timer->start(); }
        else m_scroll_timer->stop();
    }
    m_live_button->setText(trl::L(live ? "实时" : "回到实时"));
    m_live_button->setEnabled(!live);
}

void ChannelTimeline::set_view(qint64 begin_us, qint64 span_us) {
    m_div_index = channel_timeline::timebase_index_for_span(span_us);
    m_view_span = timebase_div_us() * channel_timeline::kDivisions;
    m_view_begin = begin_us;   // 左界由 clamp_view 统一钳(含首帧前导负起点)
    clamp_view();
    set_live(false);
    emit timebase_changed(timebase_div_us());
    schedule_refresh();
}

void ChannelTimeline::clamp_view() {
    // 左界不早于 0 与首帧矩形起点中较早者(段首帧前导让出后起点可为负,细缩放也要
    // 能看到);右界钳在最新帧末尾后一格内,不拖出大片空白。
    // 总窗装得下全程历史时左界另钳在首帧之前:缩小到顶/适配全部
    // 首帧必入窗(否则右界钳制会把左界推过首帧,首帧被挤出窗外)
    const qint64 min_begin =
        m_model.empty() ? 0 : std::min<qint64>(0, m_model.first_start_us());
    m_view_begin = std::max<qint64>(min_begin, m_view_begin);
    if (!m_model.empty()) {
        qint64 max_begin = std::max<qint64>(
            min_begin, m_model.latest_end_us() + timebase_div_us() - m_view_span);
        if (m_view_span >=
            m_model.latest_end_us() - m_model.first_start_us())
            max_begin = std::min(max_begin, m_model.first_start_us());
        m_view_begin = std::min(m_view_begin, max_begin);
    }
}

int ChannelTimeline::max_div_index() const {
    if (m_model.empty())
        return channel_timeline::timebase_index_for_div(
            channel_timeline::kMaxTimebaseUs);
    return channel_timeline::timebase_max_index_for_history(
        m_model.first_start_us(), m_model.latest_end_us());
}

void ChannelTimeline::apply_div_index(int index, qint64 center_us,
                                      bool explicit_set) {
    // 逐档缩放粗化上限按全程历史动态放宽(缩小到顶首帧入窗);
    // 已越过上限的显式档位放大时逐档回来,不被上限一下拽回。
    // 显式设档(配置恢复)只钳档位表,不受动态上限限制
    const int cap = explicit_set
        ? int(channel_timeline::timebase_steps_us().size()) - 1
        : std::max(max_div_index(), m_div_index);
    const int clamped = std::clamp(index, 0, cap);
    if (center_us < 0) center_us = m_view_begin + m_view_span / 2;
    const double frac =
        m_view_span > 0
            ? double(center_us - m_view_begin) / double(m_view_span)
            : 0.5;
    m_div_index = clamped;
    m_view_span = timebase_div_us() * channel_timeline::kDivisions;
    m_view_begin = center_us - qint64(frac * m_view_span);
    clamp_view();
    emit timebase_changed(timebase_div_us());
    schedule_refresh();
}

void ChannelTimeline::set_timebase_div_us(qint64 div_us, qint64 center_us) {
    apply_div_index(channel_timeline::timebase_index_for_div(div_us),
                    center_us, true);
}

void ChannelTimeline::step_timebase(int steps, qint64 center_us) {
    // 放大=时基变细逐档细化至 10us/格钳住,缩小=逐档粗化至动态上限钳住
    apply_div_index(m_div_index - steps, center_us);
}

void ChannelTimeline::fit_all() {
    set_live(false);
    if (m_model.empty()) {
        m_view_begin = 0;
        schedule_refresh();
        return;
    }
    const qint64 span =
        std::max<qint64>(1, m_model.latest_end_us() -
                                m_model.first_start_us());
    m_div_index = channel_timeline::timebase_index_for_span(span);
    m_view_span = timebase_div_us() * channel_timeline::kDivisions;
    m_view_begin = m_model.first_start_us();
    clamp_view();
    emit timebase_changed(timebase_div_us());
    schedule_refresh();
}

void ChannelTimeline::pan_by(qint64 delta_us) {
    if (delta_us == 0) return;
    set_live(false);
    m_view_begin += delta_us;
    clamp_view();
    schedule_refresh();
}

void ChannelTimeline::set_measure_mode(bool on) {
    m_measure_mode = on;
    if (on) set_live(false);  // 测量时暂停跟随,回到实时恢复滚动
    if (m_measure_button && m_measure_button->isChecked() != on) {
        const QSignalBlocker block(m_measure_button);
        m_measure_button->setChecked(on);
    }
    if (on && !m_cursor_a) {
        m_cursor_a = m_view_begin + m_view_span / 3;
        m_cursor_b = m_view_begin + m_view_span * 2 / 3;
    }
    update_canvas_cursor();
    schedule_refresh();
}

void ChannelTimeline::set_cursors(qint64 a_us, qint64 b_us) {
    m_cursor_a = a_us;
    m_cursor_b = b_us;
    set_measure_mode(true);
    schedule_refresh();
}

void ChannelTimeline::clear_cursors() {
    m_cursor_a.reset();
    m_cursor_b.reset();
    update_canvas_cursor();
    schedule_refresh();
}

void ChannelTimeline::set_selected_frame(qint64 frame_index) {
    if (m_selected_frame == frame_index) return;
    m_selected_frame = frame_index;
    schedule_refresh();
}

void ChannelTimeline::update_canvas_cursor(int x) {
    if (!m_canvas) return;
    Qt::CursorShape shape = Qt::PointingHandCursor;
    if (m_drag_cursor != DragCursor::None) {
        shape = Qt::SizeHorCursor;
    } else if (m_box_selecting) {
        shape = Qt::CrossCursor;
    } else if (m_dragging) {
        shape = Qt::ClosedHandCursor;
    } else if (m_measure_mode && x >= 0) {
        const int w = m_canvas->width();
        if ((m_cursor_a &&
             std::abs(x - time_to_x(*m_cursor_a, w)) <= 6) ||
            (m_cursor_b &&
             std::abs(x - time_to_x(*m_cursor_b, w)) <= 6))
            shape = Qt::SizeHorCursor;
    }
    if (m_canvas->cursor().shape() != shape)
        m_canvas->setCursor(shape);
}

qint64 ChannelTimeline::plot_width_px() const {
    if (m_gl_plot_valid && !m_force_painter)
        return std::max<qint64>(10, qint64(m_gl_plot.width()));
    return std::max(10, m_canvas->width() - kAxisLeft - kAxisRight);
}

int ChannelTimeline::time_to_x(qint64 t, int canvas_width) const {
    double x;
    if (m_gl_plot_valid && !m_force_painter) {
        x = m_gl_plot.x() + double(t - m_view_begin) / m_view_span *
                                m_gl_plot.width();
    } else {
        const QRect plot = plot_rect_of(QSize(canvas_width, 100));
        x = plot.x() + double(t - m_view_begin) / m_view_span * plot.width();
    }
    return int(std::lround(x));
}

void ChannelTimeline::schedule_refresh() {
    // GL 初始化失败时自动回退 QPainter(只切一次)
    if (!m_force_painter) {
        auto* gl = dynamic_cast<ChannelTimelineGlCanvas*>(m_canvas);
        if (gl && gl->initialized() && gl->failed()) {
            set_force_painter(true);
            return;
        }
    }
    if (!m_refresh_timer->isActive()) m_refresh_timer->start();
}

QString ChannelTimeline::start_annotation() const {
    if (m_model.empty()) return QString();
    const auto epoch = m_model.epoch_us_at(m_model.first_start_us());
    if (!epoch) return QString();
    const QDateTime dt = QDateTime::fromMSecsSinceEpoch(*epoch / 1000);
    return trl::L(" · 起始 %1").arg(dt.toString(QStringLiteral("hh:mm:ss")));
}

void ChannelTimeline::flush_worker_frames() {
    if (!m_worker || m_pending_worker.empty()) return;
    auto* worker = static_cast<TimelineWorker*>(m_worker);
    std::vector<channel_timeline::Frame> batch;
    batch.swap(m_pending_worker);
    m_pending_worker.reserve(8192);
    QMetaObject::invokeMethod(
        worker,
        [worker, batch = std::move(batch)]() mutable {
            for (const auto& f : batch) worker->model.append_frame(f);
        },
        Qt::QueuedConnection);
}

void ChannelTimeline::ensure_aggregate(int columns) {
    if (columns <= 0) return;
    m_agg_desired_columns = columns;
    const bool stale = !m_agg_cache_valid || m_agg_span != m_view_span ||
                       m_agg_columns != columns ||
                       m_agg_grid.first != channel_timeline::ColumnGrid::aligned(
                                               m_view_begin, m_view_span, columns).first ||
                       m_agg_model_size != m_model.size();
    if (stale) request_aggregate();
}

void ChannelTimeline::request_aggregate() {
    if (!m_worker) return;
    if (m_agg_in_flight) {  // 合并:在飞期间只记脏,完成后再按最新视图算
        m_agg_dirty = true;
        return;
    }
    flush_worker_frames();  // 帧序在前,聚合看到请求时刻的全部帧
    m_agg_in_flight = true;
    m_agg_dirty = false;
    channel_timeline::AggregateResult req;
    req.generation = m_generation;
    req.seq = ++m_agg_seq;
    req.span_us = m_view_span;
    req.columns = m_agg_desired_columns;
    // 列网格对齐绝对时间:实时滚动只平移已有列,不随视图起点重切;
    // 多算一列补右缘,绘制时按小数像素偏移平移、窗外裁掉
    req.grid = channel_timeline::ColumnGrid::aligned(m_view_begin, m_view_span,
                                                     m_agg_desired_columns);
    req.begin_us = req.grid.begin_us();
    req.model_size = m_model.size();
    auto* worker = static_cast<TimelineWorker*>(m_worker);
    QPointer<ChannelTimeline> self(this);
    QMetaObject::invokeMethod(
        worker,
        [worker, self, req]() mutable {
            req.carrier = worker->model.aggregate(Medium::Carrier, req.grid);
            req.wireless = worker->model.aggregate(Medium::Wireless, req.grid);
            if (!self) return;
            QMetaObject::invokeMethod(
                self.data(),
                [self, req = std::move(req)]() mutable {
                    if (self) self->on_aggregate_result(std::move(req));
                },
                Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
}

void ChannelTimeline::on_aggregate_result(
    channel_timeline::AggregateResult result) {
    m_agg_in_flight = false;
    ++m_agg_completed;
    const bool accept = result.generation == m_generation &&
                        result.span_us == m_view_span &&
                        result.columns == m_agg_desired_columns;
    if (accept) {
        m_agg_carrier = std::move(result.carrier);
        m_agg_wireless = std::move(result.wireless);
        m_agg_begin = result.begin_us;
        m_agg_grid = result.grid;
        m_agg_span = result.span_us;
        m_agg_columns = result.columns;
        m_agg_model_size = result.model_size;
        m_agg_cache_valid = true;
        m_canvas->update();
    }
    // 过期(总窗/列数已变)或期间又脏:按当前视图再算一轮
    if (m_agg_dirty || !accept ||
        m_agg_grid.first != channel_timeline::ColumnGrid::aligned(
                                m_view_begin, m_view_span, m_agg_desired_columns).first ||
        m_agg_model_size != m_model.size())
        request_aggregate();
}

void ChannelTimeline::request_header_stats() {
    if (!m_worker) return;
    if (m_stats_in_flight) {
        m_stats_dirty = true;
        return;
    }
    flush_worker_frames();
    m_stats_in_flight = true;
    m_stats_dirty = false;
    channel_timeline::HeaderStats req;
    req.generation = m_generation;
    req.seq = ++m_stats_seq;
    req.has_measure = m_measure_mode && m_cursor_a && m_cursor_b;
    if (req.has_measure) {
        req.cursor_a = *m_cursor_a;
        req.cursor_b = *m_cursor_b;
    }
    auto* worker = static_cast<TimelineWorker*>(m_worker);
    QPointer<ChannelTimeline> self(this);
    QMetaObject::invokeMethod(
        worker,
        [worker, self, req]() mutable {
            req.carrier_1s = worker->model.occupancy(Medium::Carrier, 1'000'000);
            req.wireless_1s = worker->model.occupancy(Medium::Wireless, 1'000'000);
            req.carrier_10s = worker->model.occupancy(Medium::Carrier, 10'000'000);
            req.wireless_10s = worker->model.occupancy(Medium::Wireless, 10'000'000);
            if (req.has_measure)
                req.measure = worker->model.measure(req.cursor_a, req.cursor_b);
            if (!self) return;
            QMetaObject::invokeMethod(
                self.data(),
                [self, req]() {
                    if (self) self->on_header_stats(req);
                },
                Qt::QueuedConnection);
        },
        Qt::QueuedConnection);
}

void ChannelTimeline::on_header_stats(channel_timeline::HeaderStats stats) {
    m_stats_in_flight = false;
    if (stats.generation == m_generation) {
        m_header_stats = stats;
        build_header_label();
    }
    if (m_stats_dirty) request_header_stats();
}

void ChannelTimeline::refresh_header() {
    build_header_label();
    request_header_stats();
}

void ChannelTimeline::build_header_label() {
    const auto& st = m_header_stats;
    m_occupancy_label->setText(
        trl::L("时基 %1/格 总窗 %2 · 占用 1s 载波 %3% 无线 %4% · 10s 载波 %5% 无线 %6%")
            .arg(format_timebase_span(timebase_div_us()),
                         format_timebase_span(m_view_span))
            .arg(st.carrier_1s * 100.0, 0, 'f', 1)
            .arg(st.wireless_1s * 100.0, 0, 'f', 1)
            .arg(st.carrier_10s * 100.0, 0, 'f', 1)
            .arg(st.wireless_10s * 100.0, 0, 'f', 1)
        + start_annotation());
    if (m_measure_label) {
        m_measure_label->setVisible(m_measure_mode);
        if (m_measure_mode && m_cursor_a && m_cursor_b && st.has_measure &&
            st.cursor_a == *m_cursor_a && st.cursor_b == *m_cursor_b) {
            const auto& m = st.measure;
            m_measure_label->setText(
                trl::L("A %1  B %2  Δt %3  区间帧 %4  占用 载波 %5% 无线 %6%")
                    .arg(format_axis_time(m_model, *m_cursor_a,
                                          timebase_div_us()),
                         format_axis_time(m_model, *m_cursor_b,
                                          timebase_div_us()),
                         format_measure_dt(m.dt_us))
                    .arg(m.frame_count)
                    .arg(m.carrier_occupancy * 100.0, 0, 'f', 1)
                    .arg(m.wireless_occupancy * 100.0, 0, 'f', 1));
        } else if (m_measure_mode) {
            m_measure_label->setText(
                trl::L("测量:拖动 A/B 光标(靠近帧边吸附),Esc 或右键清除"));
        }
    }
}

QSize ChannelTimeline::sizeHint() const { return QSize(900, 128); }
QSize ChannelTimeline::minimumSizeHint() const { return QSize(420, 96); }

qint64 ChannelTimeline::x_to_time(int x, int canvas_width) const {
    double frac;
    if (m_gl_plot_valid && !m_force_painter) {
        frac = (x - m_gl_plot.x()) / std::max(1.0, m_gl_plot.width());
    } else {
        const QRect plot = plot_rect_of(QSize(canvas_width, 100));
        frac = double(x - plot.x()) / std::max(1, plot.width());
    }
    return m_view_begin + qint64(std::clamp(frac, 0.0, 1.0) * m_view_span);
}

std::optional<Medium> ChannelTimeline::y_to_medium(
    int y, int canvas_height) const {
    if (m_gl_plot_valid && !m_force_painter) {
        if (y < m_gl_plot.y() || y > m_gl_plot.bottom()) return std::nullopt;
        return y < m_gl_plot.center().y() ? Medium::Carrier
                                          : Medium::Wireless;
    }
    const QRect plot = plot_rect_of(QSize(100, canvas_height));
    if (y < plot.y() || y > plot.bottom()) return std::nullopt;
    return y < plot.center().y() ? Medium::Carrier : Medium::Wireless;
}

int ChannelTimeline::wheel_zoom_steps(QWheelEvent* event, double& accum) {
    // 滚轮一格一档;触控板像素滚动 40px 一档。累加器统一按「档」计
    // (像素 /40、角度 /120),余数保留不跳档;滚轮与触控板交替时
    // 余数单位一致,不会把像素余数当档数或反之
    const QPoint pixel = event->pixelDelta();
    const QPoint angle = event->angleDelta();
    if (!pixel.isNull()) accum += pixel.y() / 40.0;
    else if (angle.y() != 0) accum += angle.y() / 120.0;
    const int steps = int(accum);  // 向零截断,余数留存
    accum -= steps;
    return steps;
}

bool ChannelTimeline::eventFilter(QObject* watched, QEvent* event) {
    if (watched == m_slot_menu && event->type() == QEvent::MouseButtonRelease) {
        // 网络勾选项:就地切换并保持菜单打开(多选不必反复点开);全选/全不选照常关闭
        auto* me = static_cast<QMouseEvent*>(event);
        QAction* act = m_slot_menu->actionAt(me->position().toPoint());
        if (act && act->isCheckable() && act->isEnabled()) {
            act->trigger();
            return true;
        }
        return false;
    }
    if (watched == m_slot_menu && event->type() == QEvent::KeyPress) {
        // 键盘多选:回车/空格切换当前高亮的网络项,同样不关菜单
        const int key = static_cast<QKeyEvent*>(event)->key();
        if (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Space ||
            key == Qt::Key_Select) {
            QAction* act = m_slot_menu->activeAction();
            if (act && act->isCheckable() && act->isEnabled()) {
                act->trigger();
                return true;
            }
        }
        return false;
    }
    if (watched == m_occupancy_label) {
        if (event->type() != QEvent::Wheel)
            return QWidget::eventFilter(watched, event);
        // 标题时基处滚轮缩放窗口,不改变实时追踪/停留状态:
        // 追踪中右缘仍贴最新帧继续滚动,停留时以窗中心缩放
        const int steps =
            wheel_zoom_steps(static_cast<QWheelEvent*>(event),
                             m_header_zoom_accum);
        if (steps != 0) {
            if (m_live) {
                step_timebase(steps, m_view_begin + m_view_span);
                const qint64 end = m_model.latest_end_us();
                m_view_begin =
                    end > m_view_span ? end - m_view_span : 0;
                clamp_view();
                schedule_refresh();
            } else {
                step_timebase(steps);  // 窗中心为缩放中心
            }
        }
        return true;
    }
    if (watched != m_canvas) return QWidget::eventFilter(watched, event);
    switch (event->type()) {
        case QEvent::Wheel: {
            auto* we = static_cast<QWheelEvent*>(event);
            const QPoint pixel = we->pixelDelta();
            const QPoint angle = we->angleDelta();
            const bool horizontal =
                std::abs(pixel.x()) > std::abs(pixel.y()) ||
                (pixel.isNull() && angle.y() == 0 && angle.x() != 0);
            if (horizontal) {
                // 横向滚动平移回看(纵向滚轮才缩放)
                const double us_per_px =
                    double(m_view_span) / double(plot_width_px());
                if (!pixel.isNull()) {
                    m_pan_accum_us += -pixel.x() * us_per_px;
                    const qint64 whole = qint64(m_pan_accum_us);
                    m_pan_accum_us -= double(whole);
                    pan_by(whole);
                }
                else
                    pan_by(-qint64(angle.x() / 120.0 *
                                   timebase_div_us()));
                return true;
            }
            // 波形绘制区域滚轮以鼠标位置为中心逐档缩放:
            // 鼠标所指时刻缩放前后保持同一横向位置,缩放后停留
            const int steps = wheel_zoom_steps(we, m_zoom_accum);
            if (steps != 0) {
                set_live(false);
                step_timebase(
                    steps,
                    x_to_time(int(we->position().x()),
                              m_canvas->width()));
            }
            return true;
        }
        case QEvent::MouseButtonDblClick: {
            // 双击复位:默认时基 + 回到实时
            auto* me = static_cast<QMouseEvent*>(event);
            if (me->button() == Qt::LeftButton) {
                apply_div_index(
                    channel_timeline::timebase_index_for_div(
                        channel_timeline::kDefaultTimebaseUs),
                    -1);
                go_live();
                return true;
            }
            break;
        }
        case QEvent::MouseButtonPress: {
            auto* me = static_cast<QMouseEvent*>(event);
            m_canvas->setFocus();
            if (me->button() == Qt::RightButton) {
                clear_cursors();  // 右键清除测量光标
                return true;
            }
            if (me->button() != Qt::LeftButton) break;
            m_press_x = int(me->position().x());
            m_press_y = int(me->position().y());
            m_drag_last_x = m_press_x;
            m_dragging = true;
            m_box_selecting = bool(me->modifiers() & Qt::ShiftModifier);
            m_box_x0 = m_box_x1 = m_press_x;
            m_drag_cursor = DragCursor::None;
            if (m_measure_mode && !m_box_selecting) {
                // 抓光标线(6px 内)则拖光标,不平移不跳帧
                const int w = m_canvas->width();
                if (m_cursor_a &&
                    std::abs(m_press_x - time_to_x(*m_cursor_a, w)) <= 6)
                    m_drag_cursor = DragCursor::A;
                else if (m_cursor_b &&
                         std::abs(m_press_x - time_to_x(*m_cursor_b, w)) <= 6)
                    m_drag_cursor = DragCursor::B;
            }
            update_canvas_cursor(m_press_x);
            break;
        }
        case QEvent::MouseMove: {
            auto* me = static_cast<QMouseEvent*>(event);
            const int x = int(me->position().x());
            const int y = int(me->position().y());
            if (m_dragging && (me->buttons() & Qt::LeftButton)) {
                if (m_drag_cursor != DragCursor::None) {
                    const qint64 t = x_to_time(x, m_canvas->width());
                    // 容差 8px 换算微秒:10us/格总窗 100us 时约 0.8us,
                    // 四舍五入且至少 1us,不截断为零使吸附失效
                    const qint64 tol = std::max<qint64>(
                        1, qint64(std::llround(
                               8.0 * m_view_span /
                               double(plot_width_px()))));
                    const qint64 snapped = m_model.snap_time(t, tol);
                    if (m_drag_cursor == DragCursor::A) m_cursor_a = snapped;
                    else m_cursor_b = snapped;
                    schedule_refresh();
                } else if (m_box_selecting) {
                    m_box_x1 = x;
                    schedule_refresh();
                } else {
                    const int dx = x - m_drag_last_x;
                    m_drag_last_x = x;
                    if (dx != 0) {
                        // 分数微秒累积:10us/格一像素约 0.1us,逐事件
                        // 截断会永不平移,累积满 1us 落整微秒
                        const double us_per_px =
                            double(m_view_span) / double(plot_width_px());
                        m_pan_accum_us += -dx * us_per_px;
                        const qint64 whole = qint64(m_pan_accum_us);
                        m_pan_accum_us -= double(whole);
                        pan_by(whole);
                    }
                }
                update_canvas_cursor(x);
                break;
            }
            // 悬浮十字线 + 帧命中(精确优先,像素列回退不落空)
            m_hover_x = x;
            m_hover_time = x_to_time(x, m_canvas->width());
            {
                // 时隙标注带(泳道顶部三行):悬浮出网络/CCO MAC/划分参数提示
                // 起点与行高都取绘制层实际值:QPainter 自 plot_rect_of 顶、行高 12px;
                // GPU(ImPlot)自其绘图区顶 m_gl_plot.y()、行高字高 + 1。标注自顶 +1 起
                const bool gl = m_gl_plot_valid && !m_force_painter;
                const int band_top = gl ? int(std::lround(m_gl_plot.y()))
                                        : plot_rect_of(m_canvas->size()).y();
                const int row_px = std::max(1, m_slot_row_px);
                const int dy = y - band_top - 1;
                const QString tip = (dy >= 0 && dy < 3 * row_px)
                    ? slot_tooltip_at(m_hover_time, dy / row_px) : QString();
                if (!tip.isEmpty()) {
                    QToolTip::showText(me->globalPosition().toPoint(), tip, m_canvas);
                    m_slot_tip_shown = true;
                } else if (m_slot_tip_shown) {
                    QToolTip::hideText();
                    m_slot_tip_shown = false;
                }
            }
            const auto medium = y_to_medium(y, m_canvas->height());
            std::optional<qint64> hit;
            if (medium) {
                hit = m_model.hit_test(*medium, m_hover_time);
                if (!hit) {
                    const qint64 col_us = std::max<qint64>(
                        1, m_view_span / plot_width_px());
                    hit = m_model.hit_test_column(
                        *medium, m_hover_time - col_us / 2,
                        m_hover_time + col_us / 2 + 1);
                }
            }
            const qint64 frame = hit.value_or(-1);
            if (frame != m_hover_frame) {
                m_hover_frame = frame;
                m_hover_timer->stop();
                // 只出字段树浮窗(摘要头在浮窗内),不再叠加
                // QToolTip 摘要,避免两浮窗重叠遮挡
                if (frame >= 0) m_hover_timer->start();
            }
            update_canvas_cursor(x);
            schedule_refresh();
            break;
        }
        case QEvent::MouseButtonRelease: {
            auto* me = static_cast<QMouseEvent*>(event);
            if (me->button() != Qt::LeftButton) break;
            const int x = int(me->position().x());
            const int y = int(me->position().y());
            const bool was_box = m_box_selecting;
            const bool was_cursor = m_drag_cursor != DragCursor::None;
            m_dragging = false;
            m_box_selecting = false;
            m_drag_cursor = DragCursor::None;
            update_canvas_cursor(x);
            if (was_box) {
                // 框选放大:落到总窗不小于框宽的最近档,框中心为中心
                const qint64 t0 = x_to_time(std::min(m_box_x0, x),
                                            m_canvas->width());
                const qint64 t1 = x_to_time(std::max(m_box_x0, x),
                                            m_canvas->width());
                if (t1 - t0 > 0) {
                    set_live(false);
                    apply_div_index(
                        channel_timeline::timebase_index_for_span(t1 - t0),
                        (t0 + t1) / 2);
                }
                schedule_refresh();
                break;
            }
            // 点击跳帧:释放且位移小才跳,拖动平移/拖光标不误跳
            if (!was_cursor &&
                std::abs(x - m_press_x) <= 4 &&
                std::abs(y - m_press_y) <= 4) {
                const auto medium = y_to_medium(y, m_canvas->height());
                if (medium) {
                    const qint64 t = x_to_time(x, m_canvas->width());
                    std::optional<qint64> hit =
                        m_model.hit_test(*medium, t);
                    if (!hit) {
                        const qint64 col_us = std::max<qint64>(
                            1, m_view_span / plot_width_px());
                        hit = m_model.hit_test_column(
                            *medium, t - col_us / 2, t + col_us / 2 + 1);
                    }
                    if (hit) emit frame_clicked(*hit);
                }
            }
            break;
        }
        case QEvent::KeyPress: {
            auto* ke = static_cast<QKeyEvent*>(event);
            const qint64 div = timebase_div_us();
            switch (ke->key()) {
                case Qt::Key_Left: pan_by(-div); return true;
                case Qt::Key_Right: pan_by(div); return true;
                case Qt::Key_Plus:
                case Qt::Key_Equal: set_live(false); step_timebase(1); return true;
                case Qt::Key_Minus:
                case Qt::Key_Underscore: set_live(false); step_timebase(-1); return true;
                case Qt::Key_Escape: clear_cursors(); return true;
                case Qt::Key_M:
                    set_measure_mode(!m_measure_mode);
                    return true;
                default: break;
            }
            break;
        }
        case QEvent::Leave:
            if (m_slot_tip_shown) { QToolTip::hideText(); m_slot_tip_shown = false; }
            m_hover_frame = -1;
            m_hover_x = -1;
            m_hover_timer->stop();
            schedule_refresh();
            break;
        default:
            break;
    }
    return QWidget::eventFilter(watched, event);
}
