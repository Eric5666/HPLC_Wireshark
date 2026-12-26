/// @file channeltimeline.h
/// @brief 顶部信道时间轴控件:载波/无线双泳道帧占用窗
/// @details 数据层(channel_timeline 命名空间,纯逻辑可探针)与绘制层分离:
///          Model 保存帧区间(段内时间 + 断段),提供占用率(区间并集,
///          ACK 不重复计数)、像素列聚合(每列占用比例/错误/主导帧型/
///          首末序号)、点击定位(二分)。绘制层优先 Dear ImGui + ImPlot
///          (3rdparty,MIT)宿主于 QOpenGLWidget,GL 不可用时回退 QPainter
///          像素聚合绘制;两层共用同一聚合结果。
///          帧长换算:frame_len 为 12-bit 字段(上限 4095),载波每单位
///          10 微秒、无线每单位 100 微秒(见 bplcframe.h frame_len 注释)。
#ifndef BPLC_CHANNELTIMELINE_H
#define BPLC_CHANNELTIMELINE_H

#include <QRectF>
#include <QWidget>
#include <QtGlobal>
#include <algorithm>
#include <array>
#include <cmath>
#include <optional>
#include <vector>

class QLabel;
class QPushButton;
class QTimer;

namespace channel_timeline {

/// @brief 媒介(泳道)
enum class Medium {
    Carrier,   ///< 载波(PLC)
    Wireless,  ///< 无线(HRF)
};

/// @brief 帧型(定界符类型;颜色区分,ACK 只作小标记不重复计数)
enum class FrameType {
    Beacon,
    Sof,
    Ack,
    Coord,
    Search,
    Switch,
    Other,
};
inline constexpr int kFrameTypeCount = 7;

/// @brief frame_len 字段位宽上限(12-bit)
inline constexpr quint16 kFrameLenMax = 4095;

/// @brief 帧长字段值 → 占用时长(微秒):载波 ×10,无线 ×100,超限钳到 4095
inline qint64 duration_us_from_frame_len(quint16 frame_len, Medium medium) {
    const qint64 v = std::min<quint16>(frame_len, kFrameLenMax);
    return v * (medium == Medium::Wireless ? 100 : 10);
}

/// @brief 喂入控件的一帧(start_us 为段内时间,断段后从新段起点计)
struct Frame {
    qint64 frame_index = -1;              ///< 帧序号(列表行号)
    qint64 start_us = 0;                  ///< 段内起始时间(微秒)
    qint64 duration_us = 0;               ///< 占用时长(微秒;见 duration_us_from_frame_len)
    Medium medium = Medium::Carrier;      ///< 媒介(泳道)
    FrameType frame_type = FrameType::Other;
    bool is_ack = false;                  ///< ACK 帧:只画小标记,不计占用/帧数
    bool is_error = false;                ///< 错误帧:红边/红顶
    quint16 src = 0;                      ///< 源 TEI
    quint16 dst = 0;                      ///< 目的 TEI
    quint32 nid = 0;                      ///< 网络标识
};

/// @brief 像素列聚合结果(绘制与探针共用)
struct Column {
    double occupancy = 0.0;      ///< 占用比例 [0,1](ACK 不计)
    double overlap = 0.0;        ///< 重叠倍数(区间总长/列宽,>1 表示重叠加深)
    bool has_error = false;      ///< 列内有错误帧
    bool has_ack = false;        ///< 列内有 ACK 标记
    bool segment_break = false;  ///< 列内含断段界
    FrameType dominant = FrameType::Other;  ///< 主导帧型(按占用时长)
    qint64 first_index = -1;     ///< 列内首个非 ACK 帧序号
    qint64 last_index = -1;      ///< 列内末个非 ACK 帧序号
    int frame_count = 0;         ///< 列内非 ACK 帧数(跨列帧只在起始列计一次)
};

/// @brief 时间轴数据模型:帧区间存储 + 占用率/聚合/定位查询
/// @details 帧按全局起始时间有序存储(段内时间经段基址换算到全局轴;
///          segment_break 后新段基址接在上一段末尾,断段界单独记录,
///          占用并集与聚合不跨段连接)。查询均二分定位窗口,
///          不扫全表;聚合复杂度与窗口内帧数成正比、输出列数有界。
class Model {
public:
    /// @brief 追加一帧(乱序到达时插入有序位置)
    void append_frame(const Frame& f) {
        Stored s;
        s.frame = f;
        s.segment = m_segment;
        s.global_start = m_segment_base + f.start_us;
        s.global_end = s.global_start + std::max<qint64>(f.duration_us, 0);
        const auto it = std::upper_bound(
            m_frames.begin(), m_frames.end(), s.global_start,
            [](qint64 v, const Stored& e) { return v < e.global_start; });
        m_frames.insert(it, s);
        m_max_duration = std::max(m_max_duration, s.global_end - s.global_start);
        m_latest_end = std::max(m_latest_end, s.global_end);
        m_segment_end = std::max(m_segment_end, s.global_end);
        if (!m_has_frames) {
            m_first_start = s.global_start;
            m_has_frames = true;
        } else {
            m_first_start = std::min(m_first_start, s.global_start);
        }
    }

    /// @brief 断段:其后帧的 start_us 按新段起点计,全局轴接在上一段末尾
    void segment_break() {
        ++m_segment;
        m_segment_base = m_segment_end;
        m_breaks.push_back(m_segment_base);
    }

    void clear() {
        m_frames.clear();
        m_breaks.clear();
        m_segment = 0;
        m_segment_base = 0;
        m_segment_end = 0;
        m_first_start = 0;
        m_latest_end = 0;
        m_max_duration = 0;
        m_has_frames = false;
    }

    bool empty() const { return m_frames.empty(); }
    std::size_t size() const { return m_frames.size(); }
    qint64 first_start_us() const { return m_first_start; }
    qint64 latest_end_us() const { return m_latest_end; }
    const std::vector<qint64>& breaks() const { return m_breaks; }

    /// @brief 最近 window_us 内某媒介占用率 [0,1]
    /// @details 非 ACK 帧区间与窗口求交后按段做并集(重叠不重复计,
    ///          断段不连),总占用 / 窗口长。now_us<=0 时取最新帧末尾。
    double occupancy(Medium medium, qint64 window_us,
                     qint64 now_us = 0) const {
        if (window_us <= 0 || m_frames.empty()) return 0.0;
        const qint64 end = now_us > 0 ? now_us : m_latest_end;
        const qint64 begin = end - window_us;
        qint64 covered = 0;
        qint64 cur_begin = 0, cur_end = 0;
        int cur_segment = -1;
        bool open = false;
        for_each_overlapping(begin, end, [&](const Stored& s) {
            if (s.frame.medium != medium || s.frame.is_ack) return;
            const qint64 b = std::max(s.global_start, begin);
            const qint64 e = std::min(s.global_end, end);
            if (e <= b) return;
            if (open && s.segment == cur_segment && b <= cur_end) {
                cur_end = std::max(cur_end, e);
            } else {
                if (open) covered += cur_end - cur_begin;
                cur_begin = b;
                cur_end = e;
                cur_segment = s.segment;
                open = true;
            }
        });
        if (open) covered += cur_end - cur_begin;
        return std::min(1.0, double(covered) / double(window_us));
    }

    /// @brief 像素列聚合:[view_begin, view_end) 切 columns 列逐列统计
    /// @details 跨列帧的占用按列切分计入各列;帧数/首末序号只在起始列计;
    ///          ACK 只置 has_ack。主导帧型按列内占用时长取最大。
    std::vector<Column> aggregate(Medium medium, qint64 view_begin,
                                  qint64 view_end, int columns) const {
        std::vector<Column> out;
        if (columns <= 0 || view_end <= view_begin) return out;
        out.assign(std::size_t(columns), Column{});
        std::vector<std::array<double, kFrameTypeCount>> type_us;
        type_us.resize(std::size_t(columns));
        for (auto& a : type_us) a.fill(0.0);
        const double col_w = double(view_end - view_begin) / columns;
        const auto col_of = [&](qint64 t) {
            int c = int(double(t - view_begin) / col_w);
            return std::clamp(c, 0, columns - 1);
        };
        for_each_overlapping(view_begin, view_end, [&](const Stored& s) {
            if (s.frame.medium != medium) return;
            if (s.frame.is_ack) {
                if (s.global_start >= view_begin && s.global_start < view_end)
                    out[std::size_t(col_of(s.global_start))].has_ack = true;
                return;
            }
            const qint64 b = std::max(s.global_start, view_begin);
            const qint64 e = std::min(s.global_end, view_end);
            if (e > b) {
                const int c0 = col_of(b);
                const int c1 = col_of(e - 1);
                for (int c = c0; c <= c1; ++c) {
                    const double cb = view_begin + c * col_w;
                    const double ce = cb + col_w;
                    const double part =
                        std::min(double(e), ce) - std::max(double(b), cb);
                    if (part <= 0.0) continue;
                    Column& col = out[std::size_t(c)];
                    col.overlap += part / col_w;
                    type_us[std::size_t(c)]
                           [std::size_t(s.frame.frame_type)] += part;
                    if (s.frame.is_error) col.has_error = true;
                }
            }
            if (s.global_start >= view_begin && s.global_start < view_end) {
                Column& col = out[std::size_t(col_of(s.global_start))];
                ++col.frame_count;
                if (col.first_index < 0 ||
                    s.frame.frame_index < col.first_index)
                    col.first_index = s.frame.frame_index;
                col.last_index =
                    std::max(col.last_index, s.frame.frame_index);
                if (s.frame.is_error) col.has_error = true;
            }
        });
        for (qint64 br : m_breaks) {
            if (br > view_begin && br < view_end)
                out[std::size_t(col_of(br))].segment_break = true;
        }
        for (int c = 0; c < columns; ++c) {
            Column& col = out[std::size_t(c)];
            col.occupancy = std::min(1.0, col.overlap);
            double best = 0.0;
            for (int t = 0; t < kFrameTypeCount; ++t) {
                if (type_us[std::size_t(c)][std::size_t(t)] > best) {
                    best = type_us[std::size_t(c)][std::size_t(t)];
                    col.dominant = FrameType(t);
                }
            }
        }
        return out;
    }

    /// @brief 点击定位:某媒介在 time_us 处命中的帧序号
    /// @details 优先非 ACK,其次占用窗最短者(嵌套重叠时取最具体一帧);
    ///          无命中返回空。ACK 仅在无非 ACK 命中时返回。
    std::optional<qint64> hit_test(Medium medium, qint64 time_us) const {
        std::optional<qint64> best;
        qint64 best_dur = 0;
        bool best_ack = true;
        for_each_overlapping(time_us, time_us + 1, [&](const Stored& s) {
            if (s.frame.medium != medium) return;
            if (time_us < s.global_start || time_us >= s.global_end) return;
            const qint64 dur = s.global_end - s.global_start;
            const bool better =
                !best || (best_ack && !s.frame.is_ack) ||
                (best_ack == s.frame.is_ack && dur < best_dur);
            if (better) {
                best = s.frame.frame_index;
                best_dur = dur;
                best_ack = s.frame.is_ack;
            }
        });
        return best;
    }

    /// @brief 按帧序号查帧(悬浮摘要用;线性查,仅悬浮时调用)
    const Frame* find_frame(qint64 frame_index) const {
        for (const Stored& s : m_frames)
            if (s.frame.frame_index == frame_index) return &s.frame;
        return nullptr;
    }

private:
    struct Stored {
        Frame frame;
        int segment = 0;
        qint64 global_start = 0;
        qint64 global_end = 0;
    };

    /// @brief 二分定位后遍历与 [begin,end) 相交的帧(起始不早于 begin-最大帧长)
    template <typename Fn>
    void for_each_overlapping(qint64 begin, qint64 end, Fn&& fn) const {
        if (m_frames.empty() || end <= begin) return;
        const qint64 lo = begin - m_max_duration;
        auto it = std::lower_bound(
            m_frames.begin(), m_frames.end(), lo,
            [](const Stored& e, qint64 v) { return e.global_start < v; });
        for (; it != m_frames.end() && it->global_start < end; ++it) {
            if (it->global_end > begin) fn(*it);
        }
    }

    std::vector<Stored> m_frames;
    std::vector<qint64> m_breaks;
    int m_segment = 0;
    qint64 m_segment_base = 0;
    qint64 m_segment_end = 0;
    qint64 m_first_start = 0;
    qint64 m_latest_end = 0;
    qint64 m_max_duration = 0;
    bool m_has_frames = false;
};

/// @brief 自适应时间刻度步长(微秒):1/2/5×10^n,使刻度数约 target 个
inline qint64 tick_step_us(qint64 span_us, int target_ticks = 8) {
    if (span_us <= 0 || target_ticks <= 0) return 1;
    const double raw = double(span_us) / target_ticks;
    const double mag = std::pow(10.0, std::floor(std::log10(raw)));
    for (double m : {1.0, 2.0, 5.0, 10.0}) {
        if (mag * m >= raw) return std::max<qint64>(1, qint64(mag * m));
    }
    return std::max<qint64>(1, qint64(mag * 10.0));
}

}  // namespace channel_timeline

/// @brief 信道时间轴控件(独立控件,由 MainWindow 放入顶部)
/// @details 双泳道载波/无线;实心矩形为帧长占用窗,颜色分帧型,错误红边,
///          重叠加深,ACK 小标记不重复计数;顶部自适应时间刻度(us/ms/s);
///          头部显示最近 1s/10s 分媒介占用率;滚轮横向回看、拖动平移、
///          Ctrl+滚轮以光标为中心缩放、回到实时按钮;实时跟随时新帧从
///          右侧进入,回看暂停跟随。悬浮出摘要,停留 150ms 发
///          frame_hovered 供 MainWindow 填字段树浮窗;点击发 frame_clicked。
///          绘制优先 ImPlot(OpenGL),不可用时回退 QPainter;刷新节流。
class ChannelTimeline : public QWidget {
    Q_OBJECT
public:
    explicit ChannelTimeline(QWidget* parent = nullptr);
    ~ChannelTimeline() override;

    /// @brief 追加一帧(实时跟随时视图随之右移;刷新节流合并)
    void append_frame(const channel_timeline::Frame& frame);
    /// @brief 清空全部帧与断段,回到实时
    void clear();
    /// @brief 断段:其后帧 start_us 按新段起点计
    void segment_break();

    /// @brief 是否实时跟随
    bool live_follow() const { return m_live; }
    /// @brief 回到实时跟随(等同点击回到实时按钮)
    void go_live();
    /// @brief 当前视图窗口 [begin,end)(微秒,全局轴)
    qint64 view_begin_us() const { return m_view_begin; }
    qint64 view_end_us() const { return m_view_begin + m_view_span; }
    qint64 view_span_us() const { return m_view_span; }
    /// @brief 设置视图窗口并暂停跟随(回看定位用)
    void set_view(qint64 begin_us, qint64 span_us);
    const channel_timeline::Model& model() const { return m_model; }
    /// @brief 实际绘制层:"implot" 或 "qpainter"(GL 初始化失败自动回退)
    QString renderer_name() const;
    /// @brief 强制 QPainter 绘制(探针/无 GL 环境用;须在显示前调用)
    void set_force_painter(bool force);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

signals:
    /// @brief 悬浮停留 150ms 后发出,MainWindow 据此填字段树浮窗
    void frame_hovered(qint64 frame_index);
    /// @brief 点击命中帧时发出
    void frame_clicked(qint64 frame_index);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void schedule_refresh();
    void refresh_header();
    void set_live(bool live);
    QWidget* canvas() const { return m_canvas; }
    // 画布坐标 → 时间/泳道(画布内坐标;泳道区由绘制层布局常量决定)
    qint64 x_to_time(int x, int canvas_width) const;
    std::optional<channel_timeline::Medium> y_to_medium(
        int y, int canvas_height) const;

    channel_timeline::Model m_model;
    QWidget* m_canvas = nullptr;
    QLabel* m_occupancy_label = nullptr;
    QPushButton* m_live_button = nullptr;
    QTimer* m_refresh_timer = nullptr;
    QTimer* m_hover_timer = nullptr;
    qint64 m_view_begin = 0;
    qint64 m_view_span = 10'000'000;  // 默认 10 秒窗
    bool m_live = true;
    bool m_force_painter = false;
    bool m_dragging = false;
    int m_drag_last_x = 0;
    qint64 m_hover_frame = -1;
    QRectF m_gl_plot;            // ImPlot 实际绘图区(px,GL 画布回填)
    bool m_gl_plot_valid = false;

    friend class ChannelTimelinePainterCanvas;
    friend class ChannelTimelineGlCanvas;
};

#endif  // BPLC_CHANNELTIMELINE_H
