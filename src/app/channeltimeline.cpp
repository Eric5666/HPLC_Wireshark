/// @file channeltimeline.cpp
/// @brief 信道时间轴控件实现:ImPlot(OpenGL)绘制层 + QPainter 回退层
/// @details 两绘制层共用 Model::aggregate 像素列聚合;交互(滚轮/拖动/
///          悬浮/点击)在 ChannelTimeline 事件过滤器统一处理,与绘制层无关。
///          ImPlot 宿主:QOpenGLWidget 提供上下文,Dear ImGui OpenGL3 后端
///          渲染;ImPlot 只管坐标轴/刻度,占用窗矩形经其绘图列表按像素列
///          批量画出。中文文本走 Qt 头部/悬浮提示,GL 内仅数字与 PLC/RF
///          等 ASCII 标签,另尝试加载系统 CJK 字体进 ImGui 字形图集。
#include "channeltimeline.h"

#include "i18n.h"

#include <QEvent>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMouseEvent>
#include <QOpenGLWidget>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QTimer>
#include <QToolTip>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <imgui.h>
#include <backends/imgui_impl_opengl3.h>
#include <implot.h>

#include <QFileInfo>
#include <algorithm>
#include <cmath>

namespace {

const bool kRegistered = [] {
    trl::register_en("回到实时", "Back to Live");
    trl::register_en("实时", "Live");
    trl::register_en("占用 1s 载波 %1% 无线 %2% · 10s 载波 %3% 无线 %4%", "Occupancy 1s Carrier %1% Wireless %2% · 10s Carrier %3% Wireless %4%");
    trl::register_en("帧 #%1 %2 %3 起始 %4 时长 %5 源 %6 目的 %7 网络 %8%9", "Frame #%1 %2 %3 Start %4 Duration %5 Source %6 Destination %7 Network %8%9");
    trl::register_en(" 错误", " ERROR");
    trl::register_en("信标", "Beacon");
    trl::register_en("SOF帧", "SOF");
    trl::register_en("确认", "ACK");
    trl::register_en("协调", "Coord");
    trl::register_en("搜索", "Search");
    trl::register_en("切换", "Switch");
    trl::register_en("其他", "Other");
    return true;
}();

// 画布布局(px):左轴标签、顶部时间刻度、右侧留白
constexpr int kAxisLeft = 44;
constexpr int kAxisTop = 18;
constexpr int kAxisRight = 8;
constexpr int kAxisBottom = 6;
constexpr qint64 kMinSpanUs = 1'000;          // 最小缩放窗 1ms
constexpr qint64 kMaxSpanUs = 3'600'000'000LL;  // 最大缩放窗 1h

using channel_timeline::Column;
using channel_timeline::FrameType;
using channel_timeline::Medium;

/// @brief 帧型颜色(固定多色,深浅底均成立;错误另加红边)
QColor frame_type_color(FrameType t) {
    switch (t) {
        case FrameType::Beacon: return QColor(0x8B, 0x5C, 0xF6);
        case FrameType::Sof:    return QColor(0x25, 0x63, 0xEB);
        case FrameType::Ack:    return QColor(0x22, 0xC5, 0x5E);
        case FrameType::Coord:  return QColor(0xF5, 0x9E, 0x0B);
        case FrameType::Search: return QColor(0x06, 0xB6, 0xD4);
        case FrameType::Switch: return QColor(0xF4, 0x3F, 0x5E);
        case FrameType::Other:  return QColor(0x94, 0xA3, 0xB8);
    }
    return QColor(0x94, 0xA3, 0xB8);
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

/// @brief 时间值格式化:按跨度选 us/ms/s 单位
QString format_time(qint64 us, qint64 span_us) {
    if (span_us < 2'000) return QStringLiteral("%1us").arg(us);
    if (span_us < 2'000'000)
        return QStringLiteral("%1ms").arg(us / 1000.0, 0, 'f',
                                         span_us < 20'000 ? 2 : 1);
    return QStringLiteral("%1s").arg(us / 1'000'000.0, 0, 'f',
                                     span_us < 20'000'000 ? 2 : 1);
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

// ---- QPainter 回退画布 -------------------------------------------------
class ChannelTimelinePainterCanvas : public QWidget {
public:
    explicit ChannelTimelinePainterCanvas(ChannelTimeline* owner)
        : QWidget(owner), m_owner(owner) {
        setMouseTracking(true);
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

        // 时间刻度(顶部)
        const qint64 step = channel_timeline::tick_step_us(span);
        p.setPen(dim);
        for (qint64 t = (begin / step) * step; t <= end; t += step) {
            if (t < begin) continue;
            const int x = plot.x() + int(double(t - begin) / span *
                                         plot.width());
            p.drawLine(x, kAxisTop - 4, x, plot.bottom());
            p.setPen(text);
            p.drawText(QRect(x - 40, 0, 80, kAxisTop - 2),
                       Qt::AlignCenter, format_time(t, span));
            p.setPen(dim);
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
                       trl::L(medium == Medium::Carrier ? "载波" : "无线"));
            const std::vector<Column> cols = m_owner->m_model.aggregate(
                medium, begin, end, plot.width());
            std::array<QVector<QRect>, channel_timeline::kFrameTypeCount>
                batches;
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
                const int x = plot.x() + c;
                if (col.occupancy > 0.0) {
                    const int h = std::max(
                        2, int(inner_h * col.occupancy));
                    batches[std::size_t(col.dominant)].append(
                        QRect(x, inner_y + inner_h - h, 1, h));
                    if (col.overlap > 1.0)  // 重叠加深:同列再叠一层
                        overlap_rects.append(
                            QRect(x, inner_y, 1, inner_h));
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
                if (batches[std::size_t(t)].isEmpty()) continue;
                p.setBrush(frame_type_color(FrameType(t)));
                p.drawRects(batches[std::size_t(t)]);
            }
            QColor deep(0, 0, 0, 90);
            p.setBrush(deep);
            if (!overlap_rects.isEmpty()) p.drawRects(overlap_rects);
            p.setBrush(QColor(0xEF, 0x44, 0x44));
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
        setMinimumHeight(72);
        QSurfaceFormat fmt;
        fmt.setVersion(3, 3);
        fmt.setProfile(QSurfaceFormat::CoreProfile);
        setFormat(fmt);
    }
    ~ChannelTimelineGlCanvas() override {
        if (m_imgui_ctx) {
            makeCurrent();
            ImGui::SetCurrentContext(m_imgui_ctx);
            ImPlot::SetCurrentContext(m_implot_ctx);
            ImGui_ImplOpenGL3_Shutdown();
            ImPlot::DestroyContext(m_implot_ctx);
            ImGui::DestroyContext(m_imgui_ctx);
            doneCurrent();
        }
    }
    bool failed() const { return m_failed; }
    bool initialized() const { return m_imgui_ctx != nullptr; }

protected:
    void initializeGL() override {
        m_imgui_ctx = ImGui::CreateContext();
        ImGui::SetCurrentContext(m_imgui_ctx);
        m_implot_ctx = ImPlot::CreateContext();
        ImPlot::SetCurrentContext(m_implot_ctx);
        ImGuiIO& io = ImGui::GetIO();
        io.IniFilename = nullptr;  // 不落盘 imgui.ini
        load_cjk_font(io);
        if (!ImGui_ImplOpenGL3_Init("#version 330")) m_failed = true;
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
        // 时间轴单位自适应:us/ms/s
        double scale = 1.0;
        const char* unit = "us";
        if (span >= 2'000'000) { scale = 1e6; unit = "s"; }
        else if (span >= 2'000) { scale = 1e3; unit = "ms"; }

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
                const std::vector<Column> cols = m_owner->m_model.aggregate(
                    medium, begin, end, cols_px);
                const float inner_top = p0.y + 4.0f;
                const float inner_bot = p1.y - 4.0f;
                const float inner_h = std::max(4.0f, inner_bot - inner_top);
                for (int c = 0; c < int(cols.size()); ++c) {
                    const Column& col = cols[std::size_t(c)];
                    const float x = p0.x + float(c);
                    if (col.occupancy > 0.0) {
                        const QColor qc = frame_type_color(col.dominant);
                        const float h = std::max(
                            2.0f, float(inner_h * col.occupancy));
                        draw->AddRectFilled(
                            ImVec2(x, inner_bot - h), ImVec2(x + 1.0f, inner_bot),
                            IM_COL32(qc.red(), qc.green(), qc.blue(), 255));
                        if (col.overlap > 1.0)
                            draw->AddRectFilled(
                                ImVec2(x, inner_top),
                                ImVec2(x + 1.0f, inner_bot),
                                IM_COL32(0, 0, 0, 90));
                    }
                    if (col.has_error)
                        draw->AddRectFilled(
                            ImVec2(x, inner_top - 2.0f),
                            ImVec2(x + 1.0f, inner_top),
                            IM_COL32(0xEF, 0x44, 0x44, 255));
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
            ImPlot::PopPlotClipRect();
            ImPlot::EndPlot();
        }
        ImGui::End();
        ImGui::Render();
        const QColor bg = palette().color(QPalette::Base);
        glViewport(0, 0, int(width() * dpr), int(height() * dpr));
        glClearColor(float(bg.redF()), float(bg.greenF()),
                     float(bg.blueF()), 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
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
};

// ---- ChannelTimeline ----------------------------------------------------
ChannelTimeline::ChannelTimeline(QWidget* parent) : QWidget(parent) {
    (void)kRegistered;
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(2);

    auto* header = new QHBoxLayout();
    m_occupancy_label = new QLabel(this);
    m_live_button = new QPushButton(trl::L("实时"), this);
    m_live_button->setEnabled(false);
    connect(m_live_button, &QPushButton::clicked, this,
            [this] { go_live(); });
    header->addWidget(m_occupancy_label, 1);
    header->addWidget(m_live_button);
    layout->addLayout(header);

    // offscreen/minimal 平台不支持 QOpenGLWidget,直接用 QPainter 层
    const QString platform = QGuiApplication::platformName();
    m_force_painter = platform == QStringLiteral("offscreen") ||
                      platform == QStringLiteral("minimal");
    m_canvas = m_force_painter
                   ? static_cast<QWidget*>(
                         new ChannelTimelinePainterCanvas(this))
                   : static_cast<QWidget*>(
                         new ChannelTimelineGlCanvas(this));
    m_canvas->installEventFilter(this);
    layout->addWidget(m_canvas, 1);

    // 刷新节流:append 高频到达时合并到约 30 fps
    m_refresh_timer = new QTimer(this);
    m_refresh_timer->setSingleShot(true);
    m_refresh_timer->setInterval(33);
    connect(m_refresh_timer, &QTimer::timeout, this, [this] {
        refresh_header();
        m_canvas->update();
    });
    // 悬浮停留 150ms 后发 frame_hovered
    m_hover_timer = new QTimer(this);
    m_hover_timer->setSingleShot(true);
    m_hover_timer->setInterval(150);
    connect(m_hover_timer, &QTimer::timeout, this, [this] {
        if (m_hover_frame >= 0) emit frame_hovered(m_hover_frame);
    });
    refresh_header();
}

ChannelTimeline::~ChannelTimeline() = default;

void ChannelTimeline::set_force_painter(bool force) {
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
    m_canvas->installEventFilter(this);
    layout->replaceWidget(old, m_canvas);
    delete old;
    m_gl_plot_valid = false;
    schedule_refresh();
}

QString ChannelTimeline::renderer_name() const {
    if (m_force_painter) return QStringLiteral("qpainter");
    auto* gl = dynamic_cast<ChannelTimelineGlCanvas*>(m_canvas);
    if (gl && gl->failed()) return QStringLiteral("qpainter");
    return QStringLiteral("implot");
}

void ChannelTimeline::append_frame(const channel_timeline::Frame& frame) {
    m_model.append_frame(frame);
    if (m_live) {
        const qint64 end = m_model.latest_end_us();
        m_view_begin = std::max<qint64>(0, end - m_view_span);
        if (end < m_view_span) m_view_begin = 0;
    }
    schedule_refresh();
}

void ChannelTimeline::clear() {
    m_model.clear();
    m_view_begin = 0;
    set_live(true);
    schedule_refresh();
}

void ChannelTimeline::segment_break() {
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
    m_live_button->setText(trl::L(live ? "实时" : "回到实时"));
    m_live_button->setEnabled(!live);
}

void ChannelTimeline::set_view(qint64 begin_us, qint64 span_us) {
    m_view_span = std::clamp(span_us, kMinSpanUs, kMaxSpanUs);
    m_view_begin = std::max<qint64>(0, begin_us);
    set_live(false);
    schedule_refresh();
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

void ChannelTimeline::refresh_header() {
    const double c1 = m_model.occupancy(Medium::Carrier, 1'000'000);
    const double w1 = m_model.occupancy(Medium::Wireless, 1'000'000);
    const double c10 = m_model.occupancy(Medium::Carrier, 10'000'000);
    const double w10 = m_model.occupancy(Medium::Wireless, 10'000'000);
    m_occupancy_label->setText(
        trl::L("占用 1s 载波 %1% 无线 %2% · 10s 载波 %3% 无线 %4%")
            .arg(c1 * 100.0, 0, 'f', 1)
            .arg(w1 * 100.0, 0, 'f', 1)
            .arg(c10 * 100.0, 0, 'f', 1)
            .arg(w10 * 100.0, 0, 'f', 1));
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

bool ChannelTimeline::eventFilter(QObject* watched, QEvent* event) {
    if (watched != m_canvas) return QWidget::eventFilter(watched, event);
    switch (event->type()) {
        case QEvent::Wheel: {
            auto* we = static_cast<QWheelEvent*>(event);
            const int delta = we->angleDelta().y() != 0
                                  ? we->angleDelta().y()
                                  : we->angleDelta().x();
            if (delta == 0) break;
            set_live(false);  // 回看暂停跟随
            if (we->modifiers() & Qt::ControlModifier) {
                // Ctrl+滚轮:以光标处时间为中心缩放
                const qint64 center =
                    x_to_time(int(we->position().x()), m_canvas->width());
                const double factor = delta > 0 ? 0.8 : 1.25;
                const qint64 new_span = std::clamp(
                    qint64(m_view_span * factor), kMinSpanUs, kMaxSpanUs);
                const double frac =
                    double(center - m_view_begin) / m_view_span;
                m_view_begin = std::max<qint64>(
                    0, center - qint64(frac * new_span));
                m_view_span = new_span;
            } else {
                // 滚轮横向回看:向上看更早,向下看更新
                const qint64 shift = qint64(m_view_span * 0.1) *
                                     (delta > 0 ? -1 : 1);
                m_view_begin = std::max<qint64>(0, m_view_begin + shift);
            }
            schedule_refresh();
            return true;
        }
        case QEvent::MouseButtonPress: {
            auto* me = static_cast<QMouseEvent*>(event);
            if (me->button() == Qt::LeftButton) {
                m_dragging = true;
                m_drag_last_x = int(me->position().x());
                const auto medium =
                    y_to_medium(int(me->position().y()), m_canvas->height());
                if (medium) {
                    const qint64 t = x_to_time(int(me->position().x()),
                                               m_canvas->width());
                    if (auto hit = m_model.hit_test(*medium, t))
                        emit frame_clicked(*hit);
                }
            }
            break;
        }
        case QEvent::MouseMove: {
            auto* me = static_cast<QMouseEvent*>(event);
            if (m_dragging && (me->buttons() & Qt::LeftButton)) {
                const int dx = int(me->position().x()) - m_drag_last_x;
                m_drag_last_x = int(me->position().x());
                if (dx != 0) {
                    set_live(false);
                    const QRect plot = plot_rect_of(m_canvas->size());
                    const double us_per_px =
                        double(m_view_span) / std::max(1, plot.width());
                    m_view_begin = std::max<qint64>(
                        0, m_view_begin - qint64(dx * us_per_px));
                    schedule_refresh();
                }
                break;
            }
            // 悬浮:摘要提示 + 停留 150ms 发信号
            const auto medium =
                y_to_medium(int(me->position().y()), m_canvas->height());
            std::optional<qint64> hit;
            if (medium) {
                hit = m_model.hit_test(
                    *medium,
                    x_to_time(int(me->position().x()), m_canvas->width()));
            }
            const qint64 frame = hit.value_or(-1);
            if (frame != m_hover_frame) {
                m_hover_frame = frame;
                m_hover_timer->stop();
                if (frame >= 0) {
                    if (const auto* f = m_model.find_frame(frame)) {
                        QToolTip::showText(
                            me->globalPosition().toPoint(),
                            trl::L("帧 #%1 %2 %3 起始 %4 时长 %5 源 %6 目的 %7 网络 %8%9")
                                .arg(f->frame_index)
                                .arg(trl::L(f->medium == Medium::Carrier
                                                ? "载波"
                                                : "无线"))
                                .arg(trl::L(frame_type_label(f->frame_type)))
                                .arg(format_time(f->start_us, m_view_span))
                                .arg(format_time(f->duration_us, m_view_span))
                                .arg(f->src)
                                .arg(f->dst)
                                .arg(f->nid)
                                .arg(f->is_error ? trl::L(" 错误")
                                                 : QString()),
                            m_canvas);
                    }
                    m_hover_timer->start();
                } else {
                    QToolTip::hideText();
                }
            }
            break;
        }
        case QEvent::MouseButtonRelease:
            m_dragging = false;
            break;
        case QEvent::Leave:
            m_hover_frame = -1;
            m_hover_timer->stop();
            QToolTip::hideText();
            break;
        default:
            break;
    }
    return QWidget::eventFilter(watched, event);
}
